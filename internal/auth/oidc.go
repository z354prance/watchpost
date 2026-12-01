// Package auth implements corptools sign-in: OpenID Connect authorization
// code flow with PKCE against the shared public Keycloak client, using only the
// standard library. ID tokens are verified (RS256 signature, issuer, audience,
// expiry and nonce) before the email address is trusted.
package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type Config struct {
	Issuer      string
	ClientID    string
	RedirectURI string
}

func (c Config) Configured() bool {
	return c.Issuer != "" && c.ClientID != "" && c.RedirectURI != ""
}

type Provider struct {
	cfg    Config
	client *http.Client

	mu     sync.Mutex
	meta   *metadata
	metaAt time.Time
	keys   map[string]*rsa.PublicKey
	keysAt time.Time
}

type metadata struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	EndSessionEndpoint    string `json:"end_session_endpoint"`
}

func NewProvider(cfg Config) *Provider {
	cfg.Issuer = strings.TrimRight(cfg.Issuer, "/")
	return &Provider{cfg: cfg, client: &http.Client{Timeout: 15 * time.Second}}
}

func (p *Provider) Config() Config { return p.cfg }

// Pending holds the values that must survive the round trip to Keycloak.
type Pending struct {
	State    string
	Nonce    string
	Verifier string
	Next     string
}

func RandomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// AuthURL builds the authorization request. prompt may be "" or "none".
func (p *Provider) AuthURL(ctx context.Context, pending Pending, prompt string) (string, error) {
	meta, err := p.metadata(ctx)
	if err != nil {
		return "", err
	}
	challenge := sha256.Sum256([]byte(pending.Verifier))
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {p.cfg.ClientID},
		"redirect_uri":          {p.cfg.RedirectURI},
		"scope":                 {"openid email profile"},
		"state":                 {pending.State},
		"nonce":                 {pending.Nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	}
	if prompt != "" {
		q.Set("prompt", prompt)
	}
	sep := "?"
	if strings.Contains(meta.AuthorizationEndpoint, "?") {
		sep = "&"
	}
	return meta.AuthorizationEndpoint + sep + q.Encode(), nil
}

type Identity struct {
	Email string
	Name  string
}

// Exchange trades the code for tokens and returns the verified identity.
func (p *Provider) Exchange(ctx context.Context, code string, pending Pending) (Identity, error) {
	meta, err := p.metadata(ctx)
	if err != nil {
		return Identity{}, err
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {p.cfg.RedirectURI},
		"client_id":     {p.cfg.ClientID},
		"code_verifier": {pending.Verifier},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, meta.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Identity{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return Identity{}, fmt.Errorf("token request: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Identity{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return Identity{}, fmt.Errorf("token endpoint returned %d", resp.StatusCode)
	}
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil || tok.IDToken == "" {
		return Identity{}, errors.New("token response had no id_token")
	}
	claims, err := p.verify(ctx, tok.IDToken, meta)
	if err != nil {
		return Identity{}, err
	}
	if claims.Nonce != pending.Nonce {
		return Identity{}, errors.New("id token nonce mismatch")
	}
	email := strings.ToLower(strings.TrimSpace(claims.Email))
	if email == "" {
		return Identity{}, errors.New("id token has no email")
	}
	// The corptools realm marks many staff accounts' emails as unverified even
	// though the directory manages them, so the flag is not required (this
	// matches the company's SSO guide). Access still needs an admin to add the
	// exact address under Admin -> People.
	name := strings.TrimSpace(claims.Name)
	if name == "" {
		name = strings.TrimSpace(claims.GivenName + " " + claims.FamilyName)
	}
	return Identity{Email: email, Name: name}, nil
}

type claims struct {
	Issuer       string          `json:"iss"`
	Audience     json.RawMessage `json:"aud"`
	AuthorizedBy string          `json:"azp"`
	Expiry       int64           `json:"exp"`
	IssuedAt     int64           `json:"iat"`
	Nonce        string          `json:"nonce"`
	Email        string          `json:"email"`
	Name         string          `json:"name"`
	GivenName    string          `json:"given_name"`
	FamilyName   string          `json:"family_name"`
}

func (c claims) hasAudience(clientID string) bool {
	var one string
	if json.Unmarshal(c.Audience, &one) == nil {
		return one == clientID
	}
	var many []string
	if json.Unmarshal(c.Audience, &many) == nil {
		for _, a := range many {
			if a == clientID {
				return true
			}
		}
	}
	return false
}

func (p *Provider) verify(ctx context.Context, raw string, meta *metadata) (claims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return claims{}, errors.New("malformed id token")
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return claims{}, errors.New("malformed id token header")
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return claims{}, errors.New("malformed id token header")
	}
	if header.Alg != "RS256" {
		return claims{}, fmt.Errorf("unsupported id token algorithm %q", header.Alg)
	}
	key, err := p.key(ctx, meta, header.Kid)
	if err != nil {
		return claims{}, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return claims{}, errors.New("malformed id token signature")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig); err != nil {
		return claims{}, errors.New("id token signature invalid")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return claims{}, errors.New("malformed id token payload")
	}
	var c claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return claims{}, errors.New("malformed id token payload")
	}
	now := time.Now().Unix()
	switch {
	case c.Issuer != meta.Issuer:
		return claims{}, errors.New("id token issuer mismatch")
	case !c.hasAudience(p.cfg.ClientID):
		return claims{}, errors.New("id token audience mismatch")
	case c.Expiry == 0 || now > c.Expiry+60:
		return claims{}, errors.New("id token expired")
	case c.IssuedAt > now+300:
		return claims{}, errors.New("id token issued in the future")
	}
	return c, nil
}

func (p *Provider) metadata(ctx context.Context) (*metadata, error) {
	p.mu.Lock()
	if p.meta != nil && time.Since(p.metaAt) < time.Hour {
		m := p.meta
		p.mu.Unlock()
		return m, nil
	}
	p.mu.Unlock()
	var m metadata
	if err := p.getJSON(ctx, p.cfg.Issuer+"/.well-known/openid-configuration", &m); err != nil {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	if m.Issuer != p.cfg.Issuer || m.AuthorizationEndpoint == "" || m.TokenEndpoint == "" || m.JWKSURI == "" {
		return nil, errors.New("discovery document incomplete or issuer mismatch")
	}
	p.mu.Lock()
	p.meta, p.metaAt = &m, time.Now()
	p.mu.Unlock()
	return &m, nil
}

func (p *Provider) key(ctx context.Context, meta *metadata, kid string) (*rsa.PublicKey, error) {
	p.mu.Lock()
	k, ok := p.keys[kid]
	fresh := time.Since(p.keysAt) < time.Hour
	p.mu.Unlock()
	if ok && fresh {
		return k, nil
	}
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Use string `json:"use"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := p.getJSON(ctx, meta.JWKSURI, &set); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	keys := map[string]*rsa.PublicKey{}
	for _, jwk := range set.Keys {
		if jwk.Kty != "RSA" || (jwk.Use != "" && jwk.Use != "sig") {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(jwk.N)
		e, err2 := base64.RawURLEncoding.DecodeString(jwk.E)
		if err1 != nil || err2 != nil || len(e) > 4 {
			continue
		}
		keys[jwk.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	p.mu.Lock()
	p.keys, p.keysAt = keys, time.Now()
	p.mu.Unlock()
	if k, ok := keys[kid]; ok {
		return k, nil
	}
	return nil, errors.New("id token signed with unknown key")
}

func (p *Provider) getJSON(ctx context.Context, target string, v any) error {
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" {
		return fmt.Errorf("refusing non-https endpoint %q", target)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s returned %d", u.Host, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}
