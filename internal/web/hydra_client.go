package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// The Hydra capture server: an external, isolated machine that screenshots a
// page as seen from a chosen country and returns a banner-stamped PNG. It is
// configured by the administrator (HYDRA_URL, HYDRA_API_KEY secret), never by
// what someone types, so it doesn't go through PublicOnlyTransport.

const (
	hydraMaxImage    = 60 << 20
	hydraMaxJSON     = 4 << 20
	hydraMaxWidth    = 4000
	hydraMaxHeight   = 20000
	hydraBatchMax    = 1000
	hydraTargetMax   = 2048
	hydraClientIDPre = "wp-"
)

type hydraClient struct {
	base, key string
	http      *http.Client
}

// hydraConfig reads the settings. ok is false until both are set.
func hydraConfig() (base, key string, ok bool) {
	base = strings.TrimRight(strings.TrimSpace(os.Getenv("HYDRA_URL")), "/")
	key = strings.TrimSpace(os.Getenv("HYDRA_API_KEY"))
	return base, key, strings.HasPrefix(base, "https://") && len(key) >= 32
}

func hydraDefaultCountry() string {
	if c := strings.ToLower(strings.TrimSpace(os.Getenv("HYDRA_DEFAULT_COUNTRY"))); hydraCountryRe(c) {
		return c
	}
	return "de"
}

func hydraCountryRe(c string) bool {
	if len(c) != 2 {
		return false
	}
	return c[0] >= 'a' && c[0] <= 'z' && c[1] >= 'a' && c[1] <= 'z'
}

func newHydraClient() (*hydraClient, bool) {
	base, key, ok := hydraConfig()
	if !ok {
		return nil, false
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		MaxIdleConns:          4,
		IdleConnTimeout:       60 * time.Second,
	}
	return &hydraClient{base: base, key: key, http: &http.Client{
		Transport:     tr,
		Timeout:       3 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, true
}

type hydraError struct {
	Status int
	Msg    string
}

func (e *hydraError) Error() string {
	if e.Status == 0 {
		return "capture server unreachable: " + e.Msg
	}
	return fmt.Sprintf("capture server answered %d: %s", e.Status, e.Msg)
}

func (c *hydraClient) do(ctx context.Context, method, path string, body any, limit int64) (*http.Response, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	req.Header.Set("User-Agent", "Watchpost")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, nil, &hydraError{Msg: clip(err.Error(), 200)}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, nil, &hydraError{Msg: clip(err.Error(), 200)}
	}
	if int64(len(data)) > limit {
		return nil, nil, &hydraError{Status: resp.StatusCode, Msg: "response too large"}
	}
	if resp.StatusCode/100 != 2 {
		var e struct{ Error string }
		json.Unmarshal(data, &e)
		if e.Error == "" {
			e.Error = http.StatusText(resp.StatusCode)
		}
		return resp, nil, &hydraError{Status: resp.StatusCode, Msg: clip(e.Error, 200)}
	}
	return resp, data, nil
}

func (c *hydraClient) getJSON(ctx context.Context, path string, out any) error {
	_, data, err := c.do(ctx, http.MethodGet, path, nil, hydraMaxJSON)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}

// HydraHealth is the capture server's /v1/health answer.
type HydraHealth struct {
	OK              bool   `json:"ok"`
	Version         string `json:"version"`
	TunnelConnected *bool  `json:"tunnel_connected"`
	TunnelChecked   string `json:"tunnel_checked_utc"`
	Workers         int    `json:"workers"`
	Queued          int    `json:"queued"`
	Running         int    `json:"running"`
	CapturedWaiting int    `json:"captured_waiting"`
	FailedWaiting   int    `json:"failed_waiting"`
	OldestQueuedS   int    `json:"oldest_queued_s"`
	DefaultCountry  string `json:"default_country"`
}

// TunnelDown is true when the server says its VPN tunnel isn't connected.
func (h HydraHealth) TunnelDown() bool { return h.TunnelConnected != nil && !*h.TunnelConnected }

func (c *hydraClient) health(ctx context.Context) (HydraHealth, error) {
	var h HydraHealth
	err := c.getJSON(ctx, "/v1/health", &h)
	return h, err
}

// HydraCountry is one country with Mullvad exits.
type HydraCountry struct {
	CC      string `json:"cc"`
	Country string `json:"country"`
	Exits   int    `json:"exits"`
}

func (c *hydraClient) countries(ctx context.Context) ([]HydraCountry, error) {
	var out struct {
		Countries []HydraCountry `json:"countries"`
	}
	err := c.getJSON(ctx, "/v1/countries", &out)
	return out.Countries, err
}

type hydraSubmitItem struct {
	Target   string `json:"target"`
	Country  string `json:"country"`
	Device   string `json:"device"`
	Ref      string `json:"ref"`
	ClientID string `json:"client_id"`
}

type hydraSubmitted struct {
	ID       string `json:"id"`
	ClientID string `json:"client_id"`
	Status   string `json:"status"`
}

func (c *hydraClient) submit(ctx context.Context, items []hydraSubmitItem) ([]hydraSubmitted, error) {
	_, data, err := c.do(ctx, http.MethodPost, "/v1/captures", map[string]any{"items": items}, hydraMaxJSON)
	if err != nil {
		return nil, err
	}
	var out struct {
		Captures []hydraSubmitted `json:"captures"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out.Captures, nil
}

// hydraRemote is one capture as the server reports it.
type hydraRemote struct {
	ID       string          `json:"id"`
	ClientID string          `json:"client_id"`
	Status   string          `json:"status"`
	Reason   string          `json:"reason"`
	Detail   string          `json:"detail"`
	Filename string          `json:"filename"`
	SHA256   string          `json:"sha256"`
	Bytes    int64           `json:"bytes"`
	Result   json.RawMessage `json:"result"`
}

func (c *hydraClient) finished(ctx context.Context, limit int) ([]hydraRemote, error) {
	var out struct {
		Captures []hydraRemote `json:"captures"`
	}
	err := c.getJSON(ctx, "/v1/captures?status=finished&limit="+strconv.Itoa(limit), &out)
	return out.Captures, err
}

// running lists the captures the server is working on right now.
func (c *hydraClient) running(ctx context.Context) ([]hydraRemote, error) {
	var out struct {
		Captures []hydraRemote `json:"captures"`
	}
	err := c.getJSON(ctx, "/v1/captures?status=running&limit=50", &out)
	return out.Captures, err
}

func (c *hydraClient) get(ctx context.Context, id string) (hydraRemote, error) {
	var out hydraRemote
	err := c.getJSON(ctx, "/v1/captures/"+url.PathEscape(id), &out)
	return out, err
}

// image downloads a capture's PNG and checks it before anything keeps it:
// the SHA-256 must match what the server recorded, and the file must be a
// complete, well-formed PNG of sensible size.
func (c *hydraClient) image(ctx context.Context, id, wantSHA string) ([]byte, string, error) {
	resp, data, err := c.do(ctx, http.MethodGet, "/v1/captures/"+url.PathEscape(id)+"/image", nil, hydraMaxImage)
	if err != nil {
		return nil, "", err
	}
	if ct := resp.Header.Get("Content-Type"); ct != "image/png" {
		return nil, "", fmt.Errorf("unexpected content type %q", ct)
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if h := strings.ToLower(resp.Header.Get("X-Hydra-SHA256")); h != "" && h != got {
		return nil, "", fmt.Errorf("SHA-256 mismatch in transfer")
	}
	if wantSHA != "" && !strings.EqualFold(wantSHA, got) {
		return nil, "", fmt.Errorf("SHA-256 does not match the capture record")
	}
	if err := checkPNG(data); err != nil {
		return nil, "", err
	}
	return data, got, nil
}

func (c *hydraClient) delete(ctx context.Context, id string) error {
	_, _, err := c.do(ctx, http.MethodDelete, "/v1/captures/"+url.PathEscape(id), nil, hydraMaxJSON)
	var he *hydraError
	if errors.As(err, &he) && he.Status == http.StatusNotFound {
		return nil // already gone
	}
	return err
}

// checkPNG walks every chunk, verifying lengths and CRCs, IHDR first, IEND
// last, nothing after it, and dimensions within limits. It does not decode
// pixels, so a huge image can't exhaust memory.
func checkPNG(b []byte) error {
	const sig = "\x89PNG\r\n\x1a\n"
	if len(b) < 8+25+12 || string(b[:8]) != sig {
		return errors.New("not a PNG")
	}
	p := 8
	first := true
	for {
		if p+12 > len(b) {
			return errors.New("truncated PNG")
		}
		n := int(binary.BigEndian.Uint32(b[p:]))
		typ := b[p+4 : p+8]
		if n < 0 || n > len(b) || p+12+n > len(b) {
			return errors.New("bad PNG chunk length")
		}
		data := b[p+8 : p+8+n]
		crc := binary.BigEndian.Uint32(b[p+8+n:])
		h := crc32.NewIEEE()
		h.Write(typ)
		h.Write(data)
		if h.Sum32() != crc {
			return errors.New("PNG chunk checksum mismatch")
		}
		for _, ch := range typ {
			if !(ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z') {
				return errors.New("bad PNG chunk type")
			}
		}
		if first {
			if string(typ) != "IHDR" || n != 13 {
				return errors.New("PNG header missing")
			}
			w, hgt := binary.BigEndian.Uint32(data), binary.BigEndian.Uint32(data[4:])
			if w == 0 || hgt == 0 || w > hydraMaxWidth || hgt > hydraMaxHeight {
				return fmt.Errorf("PNG dimensions out of range (%dx%d)", w, hgt)
			}
			first = false
		}
		p += 12 + n
		if string(typ) == "IEND" {
			break
		}
	}
	if p != len(b) {
		return errors.New("data after the end of the PNG")
	}
	return nil
}
