package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"html"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/z354prance/watchpost/internal/auth"
)

const (
	sessionCookie = "wp_session"
	loginCookie   = "wp_login"
	sessionTTL    = 12 * time.Hour
)

type User struct {
	Theme string
	Away  string
	ID    int64
	Email string
	Name  string
	Role  string
	Owner bool
	CSRF  string
	token string
}

func (u *User) IsAdmin() bool { return u.Role == "admin" }

func (u *User) Display() string {
	if u.Name != "" {
		return u.Name
	}
	return u.Email
}

type handler func(w http.ResponseWriter, r *http.Request, u *User)

func hashToken(t string) string {
	s := sha256.Sum256([]byte(t))
	return hex.EncodeToString(s[:])
}

func (a *App) secureCookies(r *http.Request) bool {
	return r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" || strings.HasPrefix(a.appURL, "https://")
}

// user loads the signed-in user, re-checking access on every request, and
// verifies the CSRF token on every state-changing request.
func (a *App) user(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, err := a.currentUser(r)
		if err != nil {
			if r.Method == http.MethodGet && strings.Contains(r.Header.Get("Accept"), "text/html") {
				target := "/auth/login?next=" + url.QueryEscape(r.URL.RequestURI())
				if a.devLogin {
					target = "/auth/dev?next=" + url.QueryEscape(r.URL.RequestURI())
				}
				http.Redirect(w, r, target, http.StatusSeeOther)
				return
			}
			if errors.Is(err, errNoAccess) {
				a.renderStatus(w, http.StatusForbidden, "No access", "Your account does not have access. Ask an administrator to add you.", false)
				return
			}
			http.Error(w, "Sign in required.", http.StatusUnauthorized)
			return
		}
		// Case data shouldn't be kept in shared or browser caches.
		w.Header().Set("Cache-Control", "private, no-store")
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, 60<<20)
			sent := r.Header.Get("X-CSRF-Token")
			if sent == "" {
				if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
					if err := r.ParseMultipartForm(8 << 20); err != nil {
						http.Error(w, "Upload too large or malformed (limit 50 MiB).", http.StatusRequestEntityTooLarge)
						return
					}
				}
				sent = r.FormValue("csrf")
			}
			if subtle.ConstantTimeCompare([]byte(sent), []byte(u.CSRF)) != 1 {
				a.renderStatus(w, http.StatusBadRequest, "Page expired", "This form was open too long or in another session. Go back, reload the page and try again.", false)
				return
			}
		}
		h(w, r, u)
	}
}

func (a *App) admin(h handler) handler {
	return func(w http.ResponseWriter, r *http.Request, u *User) {
		if !u.IsAdmin() {
			a.renderStatus(w, http.StatusForbidden, "Administrators only", "Only administrators can open this page.", false)
			return
		}
		h(w, r, u)
	}
}

var errNoAccess = errors.New("no access")

func (a *App) currentUser(r *http.Request) (*User, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return nil, errors.New("no session")
	}
	u := &User{token: c.Value}
	var active bool
	var seen time.Time
	err = a.db().QueryRowContext(r.Context(), `SELECT u.id, u.email, u.name, u.role, u.active, s.csrf, u.theme, COALESCE(u.away_until::text,''), s.last_seen_at
		FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = $1 AND s.expires_at > now()`, hashToken(c.Value)).Scan(&u.ID, &u.Email, &u.Name, &u.Role, &active, &u.CSRF, &u.Theme, &u.Away, &seen)
	if err != nil {
		return nil, errors.New("no session")
	}
	u.Owner = a.owners[u.Email]
	if u.Away != "" && u.Away < a.today() {
		u.Away = ""
	}
	if time.Since(seen) > 5*time.Minute {
		a.db().ExecContext(r.Context(), `UPDATE sessions SET last_seen_at=now() WHERE token_hash=$1`, hashToken(c.Value))
		a.db().ExecContext(r.Context(), `UPDATE users SET last_seen_at=now() WHERE id=$1`, u.ID)
	}
	if !active && !u.Owner {
		return nil, errNoAccess
	}
	return u, nil
}

func (a *App) startSession(w http.ResponseWriter, r *http.Request, userID int64) error {
	token := auth.RandomToken(32)
	_, err := a.db().ExecContext(r.Context(), `INSERT INTO sessions (token_hash, user_id, csrf, expires_at, user_agent) VALUES ($1,$2,$3,$4,$5)`,
		hashToken(token), userID, auth.RandomToken(24), time.Now().Add(sessionTTL), clip(r.UserAgent(), 300))
	if err != nil {
		return err
	}
	a.db().ExecContext(r.Context(), `UPDATE users SET last_seen_at=now() WHERE id=$1`, userID)
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: token, Path: "/", HttpOnly: true, Secure: a.secureCookies(r),
		SameSite: http.SameSiteLaxMode, MaxAge: int(sessionTTL.Seconds())})
	return nil
}

// signIn records the identity and opens a session if the person has access.
// Owners are always admitted; everyone else must have been added by an admin.
func (a *App) signIn(ctx context.Context, email, name string) (int64, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	var id int64
	var active bool
	var cur string
	var locked bool
	err := a.db().QueryRowContext(ctx, `SELECT id, active, name, name_locked FROM users WHERE email=$1`, email).Scan(&id, &active, &cur, &locked)
	switch {
	case errors.Is(err, sql.ErrNoRows) && a.owners[email]:
		err = a.db().QueryRowContext(ctx, `INSERT INTO users (email, name, role) VALUES ($1,$2,'admin') RETURNING id`, email, name).Scan(&id)
		return id, err
	case errors.Is(err, sql.ErrNoRows):
		return 0, errNoAccess
	case err != nil:
		return 0, err
	}
	if !active && !a.owners[email] {
		return 0, errNoAccess
	}
	if name != "" && name != cur && !locked {
		a.db().ExecContext(ctx, `UPDATE users SET name=$1 WHERE id=$2`, name, id)
	}
	return id, nil
}

func (a *App) sign(v string) string {
	m := hmac.New(sha256.New, a.secret)
	m.Write([]byte(v))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// safeNext only allows a path on this site. Browsers drop tabs and newlines
// from URLs and treat backslashes as slashes, so "/\t/evil.example" or
// "/\\evil.example" would otherwise become a redirect to another site.
func safeNext(next string) string {
	if next == "" || len(next) > 2000 || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "/auth/") {
		return "/"
	}
	for _, r := range next {
		if r < 0x20 || r == 0x7f || r == '\\' {
			return "/"
		}
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || strings.HasPrefix(next, "//") {
		return "/"
	}
	return next
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	if a.devLogin {
		http.Redirect(w, r, "/auth/dev?next="+url.QueryEscape(r.URL.Query().Get("next")), http.StatusSeeOther)
		return
	}
	if !a.oidc.Config().Configured() || len(a.secret) < 32 {
		a.renderStatus(w, http.StatusServiceUnavailable, "Sign-in is not configured", "Set OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_REDIRECT_URI and the SESSION_SECRET secret in Vibe, then push a redeploy commit.", false)
		return
	}
	p := auth.Pending{State: auth.RandomToken(24), Nonce: auth.RandomToken(24), Verifier: auth.RandomToken(48), Next: safeNext(r.URL.Query().Get("next"))}
	prompt := ""
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Dest"), "iframe") {
		// Keycloak's login page can't render in a frame; only try silent sign-in.
		prompt = "none"
	}
	target, err := a.oidc.AuthURL(r.Context(), p, prompt)
	if err != nil {
		a.log.Printf("sso: %v", err)
		a.renderStatus(w, http.StatusBadGateway, "Sign-in unavailable", "The company sign-in service could not be reached. Try again in a minute.", false)
		return
	}
	payload := base64.RawURLEncoding.EncodeToString([]byte(strings.Join([]string{p.State, p.Nonce, p.Verifier, p.Next}, "\n")))
	http.SetCookie(w, &http.Cookie{Name: loginCookie, Value: payload + "." + a.sign(payload), Path: "/auth/", HttpOnly: true,
		Secure: a.secureCookies(r), SameSite: http.SameSiteLaxMode, MaxAge: 600})
	http.Redirect(w, r, target, http.StatusFound)
}

func (a *App) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	switch q.Get("error") {
	case "":
	case "login_required", "interaction_required", "consent_required":
		a.renderHTML(w, http.StatusUnauthorized, "Sign in", `Sign in with your company account. <a href="/auth/login" target="_blank" rel="noopener">Sign in</a> (opens a new tab), then refresh this page.`)
		return
	default:
		a.renderStatus(w, http.StatusUnauthorized, "Sign-in failed", "The sign-in service returned an error. Try again.", false)
		return
	}
	c, err := r.Cookie(loginCookie)
	http.SetCookie(w, &http.Cookie{Name: loginCookie, Value: "", Path: "/auth/", MaxAge: -1})
	if err != nil {
		a.renderHTML(w, http.StatusBadRequest, "Sign-in expired", `The sign-in took too long or cookies are blocked. <a href="/auth/login">Try again</a>.`)
		return
	}
	payload, sig, ok := strings.Cut(c.Value, ".")
	raw, decErr := base64.RawURLEncoding.DecodeString(payload)
	parts := strings.Split(string(raw), "\n")
	if !ok || decErr != nil || !hmac.Equal([]byte(sig), []byte(a.sign(payload))) || len(parts) != 4 ||
		subtle.ConstantTimeCompare([]byte(parts[0]), []byte(q.Get("state"))) != 1 {
		a.renderHTML(w, http.StatusBadRequest, "Sign-in failed", `The sign-in response did not match this browser. <a href="/auth/login">Try again</a>.`)
		return
	}
	pending := auth.Pending{State: parts[0], Nonce: parts[1], Verifier: parts[2], Next: parts[3]}
	id, err := a.oidc.Exchange(r.Context(), q.Get("code"), pending)
	if err != nil {
		a.log.Printf("sso callback failed: %v", err) // never logs tokens
		a.renderHTML(w, http.StatusUnauthorized, "Sign-in failed", `Your sign-in could not be verified. <a href="/auth/login">Try again</a>.`)
		return
	}
	userID, err := a.signIn(r.Context(), id.Email, id.Name)
	if errors.Is(err, errNoAccess) {
		a.renderHTML(w, http.StatusForbidden, "No access", "You're signed in as <b>"+html.EscapeString(id.Email)+"</b>, but you don't have access yet. Ask an administrator to add this exact address.")
		return
	}
	if err != nil {
		a.log.Printf("sign-in: %v", err)
		http.Error(w, "Could not sign you in.", http.StatusInternalServerError)
		return
	}
	if err := a.startSession(w, r, userID); err != nil {
		http.Error(w, "Could not start a session.", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, safeNext(pending.Next), http.StatusSeeOther)
}

func (a *App) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		a.db().ExecContext(r.Context(), `DELETE FROM sessions WHERE token_hash=$1`, hashToken(c.Value))
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1})
	a.renderHTML(w, http.StatusOK, "Signed out", `You're signed out. <a href="/auth/login">Sign in again</a>.`)
}

// Development sign-in exists only for running Watchpost on a laptop without
// SSO. It is refused whenever OIDC settings are present.
// devLocal reports whether a request came straight from this machine, not
// through a proxy. Development sign-in is refused otherwise, so a stray
// WATCHPOST_DEV_LOGIN on a deployed copy can't let anyone in.
func devLocal(r *http.Request) bool {
	for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded", "X-Real-Ip"} {
		if r.Header.Get(h) != "" {
			return false
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

func (a *App) devLoginPage(w http.ResponseWriter, r *http.Request) {
	if !a.devLogin || !devLocal(r) {
		http.NotFound(w, r)
		return
	}
	a.render(w, r, nil, "devlogin", "Development sign-in", map[string]any{"Next": safeNext(r.URL.Query().Get("next"))})
}

func (a *App) devLoginSubmit(w http.ResponseWriter, r *http.Request) {
	if !a.devLogin || !devLocal(r) {
		http.NotFound(w, r)
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	userID, err := a.signIn(r.Context(), email, r.FormValue("name"))
	if err != nil {
		a.renderHTML(w, http.StatusForbidden, "No access", "<b>"+html.EscapeString(email)+"</b> has not been added. Use an owner address or add the person first.")
		return
	}
	if err := a.startSession(w, r, userID); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	http.Redirect(w, r, safeNext(r.FormValue("next")), http.StatusSeeOther)
}
