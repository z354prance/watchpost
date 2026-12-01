package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fakeIdP struct {
	srv         *httptest.Server
	key         *rsa.PrivateKey
	claims      map[string]any
	gotVerifier string
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{key: key}
	mux := http.NewServeMux()
	f.srv = httptest.NewTLSServer(mux)
	iss := f.srv.URL + "/realms/corptools"
	mux.HandleFunc("/realms/corptools/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"issuer": iss, "authorization_endpoint": iss + "/auth",
			"token_endpoint": iss + "/token", "jwks_uri": iss + "/certs"})
	})
	mux.HandleFunc("/realms/corptools/certs", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "k1", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
	})
	mux.HandleFunc("/realms/corptools/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f.gotVerifier = r.Form.Get("code_verifier")
		json.NewEncoder(w).Encode(map[string]string{"id_token": f.sign(f.claims)})
	})
	return f
}

func (f *fakeIdP) sign(claims map[string]any) string {
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"})
	p, _ := json.Marshal(claims)
	in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	d := sha256.Sum256([]byte(in))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, d[:])
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (f *fakeIdP) provider() *Provider {
	p := NewProvider(Config{Issuer: f.srv.URL + "/realms/corptools", ClientID: "corptools", RedirectURI: "https://app.example/auth/callback"})
	p.client = f.srv.Client()
	return p
}

func goodClaims(f *fakeIdP) map[string]any {
	return map[string]any{"iss": f.srv.URL + "/realms/corptools", "aud": "corptools", "exp": time.Now().Add(time.Minute).Unix(),
		"iat": time.Now().Unix(), "nonce": "n1", "email": "Jerry.Brewer@CorporateTools.com", "email_verified": true, "name": "Jerry Brewer"}
}

func TestExchangeVerifiesAndReturnsEmail(t *testing.T) {
	f := newFakeIdP(t)
	defer f.srv.Close()
	f.claims = goodClaims(f)
	id, err := f.provider().Exchange(context.Background(), "code", Pending{Nonce: "n1", Verifier: "v1"})
	if err != nil {
		t.Fatal(err)
	}
	if id.Email != "jerry.brewer@corporatetools.com" || id.Name != "Jerry Brewer" {
		t.Fatalf("identity %+v", id)
	}
	if f.gotVerifier != "v1" {
		t.Fatal("PKCE verifier not sent")
	}
}

func TestExchangeRejectsBadTokens(t *testing.T) {
	f := newFakeIdP(t)
	defer f.srv.Close()
	cases := map[string]func(map[string]any){
		"wrong nonce":    func(c map[string]any) { c["nonce"] = "other" },
		"wrong audience": func(c map[string]any) { c["aud"] = "someone-else" },
		"wrong issuer":   func(c map[string]any) { c["iss"] = "https://evil.example" },
		"expired":        func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() },
		"no email":       func(c map[string]any) { delete(c, "email") },
	}
	for name, mutate := range cases {
		c := goodClaims(f)
		mutate(c)
		f.claims = c
		if _, err := f.provider().Exchange(context.Background(), "code", Pending{Nonce: "n1", Verifier: "v"}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestExchangeAcceptsUnverifiedEmail(t *testing.T) {
	f := newFakeIdP(t)
	defer f.srv.Close()
	c := goodClaims(f)
	c["email_verified"] = false
	f.claims = c
	id, err := f.provider().Exchange(context.Background(), "code", Pending{Nonce: "n1", Verifier: "v"})
	if err != nil || id.Email != "jerry.brewer@corporatetools.com" {
		t.Fatalf("unverified email refused: %v %+v", err, id)
	}
}

func TestExchangeRejectsForgedSignature(t *testing.T) {
	f := newFakeIdP(t)
	defer f.srv.Close()
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	real := f.key
	f.key = other // sign with a key the JWKS doesn't publish
	f.claims = goodClaims(f)
	mux := f.srv.Config.Handler.(*http.ServeMux)
	_ = mux
	p := f.provider()
	// JWKS still serves the original key because the handler captured it.
	_ = real
	if _, err := p.Exchange(context.Background(), "code", Pending{Nonce: "n1"}); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("forged token accepted or wrong error: %v", err)
	}
}

func TestAuthURLHasPKCE(t *testing.T) {
	f := newFakeIdP(t)
	defer f.srv.Close()
	u, err := f.provider().AuthURL(context.Background(), Pending{State: "s", Nonce: "n", Verifier: "v"}, "none")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"code_challenge_method=S256", "state=s", "nonce=n", "prompt=none", "client_id=corptools"} {
		if !strings.Contains(u, want) {
			t.Errorf("auth URL missing %s: %s", want, u)
		}
	}
	if strings.Contains(u, "code_verifier") {
		t.Error("verifier leaked into auth URL")
	}
}
