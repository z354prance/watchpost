// Package web serves the Watchpost interface.
package web

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/z354prance/watchpost/internal/auth"
	"github.com/z354prance/watchpost/internal/cache"
	"github.com/z354prance/watchpost/internal/investigate"
	"github.com/z354prance/watchpost/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

type App struct {
	log      *log.Logger
	version  string
	dbPtr    atomic.Pointer[sql.DB]
	dbErr    atomic.Value // string
	oidc     *auth.Provider
	secret   []byte
	devLogin bool
	owners   map[string]bool
	appURL   string
	tz       *time.Location
	cache    *cache.Cache
	tools    *investigate.Tools
	pages    map[string]*template.Template
	bg       sync.WaitGroup
	bgCtx    context.Context
	bgCancel context.CancelFunc

	hydraWake      chan struct{} // nudges the Hydra loop after new captures
	hydraCheckedAt time.Time     // last check for lost captures (loop goroutine only)
	hydraWatch     hydraWatch    // health checks for the down alert (loop goroutine only)
	hydraAlert     atomic.Pointer[HydraAlert]
}

func New(logger *log.Logger, version string) (*App, error) {
	a := &App{log: logger, version: version, tools: investigate.New(), hydraWake: make(chan struct{}, 1)}
	a.bgCtx, a.bgCancel = context.WithCancel(context.Background())
	a.oidc = auth.NewProvider(auth.Config{
		Issuer:      strings.TrimSpace(os.Getenv("OIDC_ISSUER")),
		ClientID:    strings.TrimSpace(os.Getenv("OIDC_CLIENT_ID")),
		RedirectURI: strings.TrimSpace(os.Getenv("OIDC_REDIRECT_URI")),
	})
	a.secret = []byte(os.Getenv("SESSION_SECRET"))
	a.appURL = strings.TrimRight(os.Getenv("APP_URL"), "/")
	a.devLogin = os.Getenv("WATCHPOST_DEV_LOGIN") == "true" && !a.oidc.Config().Configured() && !strings.HasPrefix(a.appURL, "https://")
	if a.devLogin {
		logger.Printf("WARNING: development sign-in is on. It only answers requests from this machine. Never set WATCHPOST_DEV_LOGIN on a deployed app.")
	}
	if a.oidc.Config().Configured() && len(a.secret) < 32 {
		logger.Printf("SESSION_SECRET is missing or shorter than 32 characters; sign-in is disabled until it is set")
	}
	if len(a.secret) == 0 && a.devLogin {
		a.secret = []byte(auth.RandomToken(32))
	}
	a.owners = emailSet(os.Getenv("OWNER_EMAILS"))
	tzName := os.Getenv("TEAM_TIMEZONE")
	if tzName == "" {
		tzName = "UTC"
	}
	tz, err := time.LoadLocation(tzName)
	if err != nil {
		logger.Printf("TEAM_TIMEZONE %q not recognised; using UTC", tzName)
		tz = time.UTC
	}
	a.tz = tz
	a.cache = cache.New(os.Getenv("REDIS_URL"))
	if err := a.loadTemplates(); err != nil {
		return nil, err
	}
	a.dbErr.Store("connecting to the database")
	return a, nil
}

func emailSet(raw string) map[string]bool {
	out := map[string]bool{}
	for _, e := range strings.Fields(strings.ReplaceAll(raw, ",", " ")) {
		if e = strings.ToLower(strings.TrimSpace(e)); e != "" {
			out[e] = true
		}
	}
	return out
}

func (a *App) db() *sql.DB { return a.dbPtr.Load() }

// Start connects to Postgres in the background, migrates and marks the app ready.
func (a *App) Start(ctx context.Context) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		a.dbErr.Store("DATABASE_URL is not set. Turn on the Postgres add-on in Vibe (Environment → Add-ons) and redeploy.")
		a.log.Printf("DATABASE_URL is not set")
		return
	}
	db, err := store.Connect(ctx, dsn, a.log)
	if err != nil {
		return
	}
	for attempt := 1; ; attempt++ {
		mctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		err = store.Migrate(mctx, db)
		cancel()
		if err == nil {
			break
		}
		a.log.Printf("migration failed (attempt %d): %v", attempt, err)
		a.dbErr.Store("database migration failed; see the Logs tab")
		select {
		case <-ctx.Done():
			return
		case <-time.After(15 * time.Second):
		}
	}
	if err := a.bootstrapOwners(ctx, db); err != nil {
		a.log.Printf("owner bootstrap: %v", err)
	}
	// Anything left running by a previous process cannot finish now.
	db.ExecContext(ctx, `UPDATE lookups SET status='failed', error='Interrupted by a restart before it finished', completed_at=now() WHERE status='running'`)
	db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at < now()`)
	a.dbPtr.Store(db)
	a.bg.Add(2)
	go a.runScheduler(a.bgCtx)
	go a.runHydra(a.bgCtx)
	a.log.Printf("database ready; cache: %s", map[bool]string{true: "Dragonfly add-on", false: "in-memory"}[a.cache.Remote()])
}

func (a *App) bootstrapOwners(ctx context.Context, db *sql.DB) error {
	for email := range a.owners {
		if _, err := db.ExecContext(ctx, `INSERT INTO users (email, role) VALUES ($1, 'admin')
			ON CONFLICT (email) DO UPDATE SET role='admin', active=true`, email); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) Close() {
	a.bgCancel()
	done := make(chan struct{})
	go func() { a.bg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
	}
	if db := a.db(); db != nil {
		db.Close()
	}
}

func (a *App) loadTemplates() error {
	a.pages = map[string]*template.Template{}
	names, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		return err
	}
	for _, name := range names {
		base := strings.TrimSuffix(strings.TrimPrefix(name, "templates/"), ".html")
		if base == "layout" || strings.HasPrefix(base, "_") {
			continue
		}
		files := []string{"templates/layout.html", name}
		partials, _ := fs.Glob(templateFS, "templates/_*.html")
		files = append(files, partials...)
		t, err := template.New("layout.html").Funcs(a.funcs()).ParseFS(templateFS, files...)
		if err != nil {
			return fmt.Errorf("template %s: %w", base, err)
		}
		a.pages[base] = t
	}
	return nil
}

func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", cacheStatic(http.FileServer(http.FS(static)))))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/static/favicon.png", http.StatusMovedPermanently)
	})

	// Sign-in.
	mux.HandleFunc("GET /auth/login", a.ready(a.login))
	mux.HandleFunc("GET /auth/callback", a.ready(a.callback))
	mux.HandleFunc("POST /auth/logout", a.ready(a.logout))
	mux.HandleFunc("GET /auth/dev", a.ready(a.devLoginPage))
	mux.HandleFunc("POST /auth/dev", a.ready(a.devLoginSubmit))

	u := func(h handler) http.HandlerFunc { return a.ready(a.user(h)) }
	adm := func(h handler) http.HandlerFunc { return a.ready(a.user(a.admin(h))) }

	mux.HandleFunc("GET /{$}", u(a.myWork))
	mux.HandleFunc("GET /cases", u(a.caseList))
	mux.HandleFunc("GET /cases/new", u(a.caseNew))
	mux.HandleFunc("POST /cases", u(a.caseCreate))
	mux.HandleFunc("GET /cases/{ref}", u(a.caseView))
	mux.HandleFunc("POST /cases/{ref}/update", u(a.caseUpdate))
	mux.HandleFunc("POST /cases/{ref}/claim", u(a.caseClaim))
	mux.HandleFunc("POST /cases/{ref}/set", u(a.caseSet))
	mux.HandleFunc("POST /cases/{ref}/snooze", u(a.caseSnooze))
	mux.HandleFunc("POST /cases/{ref}/watch", u(a.caseWatch))
	mux.HandleFunc("POST /cases/{ref}/notes", u(a.noteCreate))
	mux.HandleFunc("POST /cases/{ref}/notes/{id}/pin", u(a.notePin))
	mux.HandleFunc("POST /cases/{ref}/tags", u(a.tagAdd))
	mux.HandleFunc("POST /cases/{ref}/tags/remove", u(a.tagRemove))
	mux.HandleFunc("POST /cases/{ref}/links", u(a.linkAdd))
	mux.HandleFunc("POST /cases/{ref}/links/remove", u(a.linkRemove))
	mux.HandleFunc("POST /cases/{ref}/evidence", u(a.evidenceUpload))
	mux.HandleFunc("GET /cases/{ref}/evidence/{id}", u(a.evidenceDownload))
	mux.HandleFunc("POST /cases/{ref}/evidence/verify", u(a.evidenceVerify))
	mux.HandleFunc("POST /cases/{ref}/email", u(a.emailImport))
	mux.HandleFunc("POST /cases/{ref}/lookups", u(a.lookupRun))
	mux.HandleFunc("POST /cases/{ref}/schedules", u(a.scheduleCreate))
	mux.HandleFunc("POST /cases/{ref}/schedules/{id}", u(a.scheduleAction))
	mux.HandleFunc("POST /cases/{ref}/decisions", u(a.decisionCreate))
	mux.HandleFunc("POST /cases/{ref}/close", u(a.caseClose))
	mux.HandleFunc("POST /cases/{ref}/reopen", u(a.caseReopen))
	mux.HandleFunc("POST /cases/{ref}/delete", adm(a.caseDelete))
	mux.HandleFunc("POST /cases/{ref}/junk", u(a.caseJunk))
	mux.HandleFunc("POST /cases/{ref}/followups", u(a.followupCreate))
	mux.HandleFunc("POST /cases/{ref}/followups/{id}/done", u(a.followupDone))
	mux.HandleFunc("POST /cases/{ref}/escalations", u(a.escalationCreate))
	mux.HandleFunc("POST /cases/{ref}/escalations/{id}/resolve", u(a.escalationResolve))
	mux.HandleFunc("POST /cases/{ref}/communications", u(a.communicationCreate))
	mux.HandleFunc("POST /cases/{ref}/communications/{id}/responded", u(a.communicationResponded))
	mux.HandleFunc("POST /cases/{ref}/emails", u(a.emailUpload))
	mux.HandleFunc("GET /cases/{ref}/emails/{id}", u(a.emailView))
	mux.HandleFunc("GET /cases/{ref}/emails/{id}/original", u(a.emailOriginal))
	mux.HandleFunc("GET /cases/{ref}/emails/{id}/attachments/{n}", u(a.emailAttachment))
	mux.HandleFunc("POST /cases/{ref}/emails/{id}/move", u(a.emailMove))
	mux.HandleFunc("POST /cases/{ref}/emails/{id}/reply-due", u(a.emailReplyDue))
	mux.HandleFunc("POST /cases/{ref}/letters", u(a.letterCreate))
	mux.HandleFunc("GET /cases/{ref}/letters/{id}", u(a.letterView))
	mux.HandleFunc("POST /cases/{ref}/letters/{id}", u(a.letterSave))
	mux.HandleFunc("GET /cases/{ref}/letters/{id}/pdf", u(a.letterPDF))
	mux.HandleFunc("POST /cases/{ref}/letters/{id}/sent", u(a.letterSent))
	mux.HandleFunc("POST /cases/{ref}/letters/{id}/sentmatch", u(a.letterSentMatch))
	mux.HandleFunc("POST /cases/{ref}/reply", u(a.caseReply))
	mux.HandleFunc("POST /cases/{ref}/letters/{id}/delete", u(a.letterDelete))
	mux.HandleFunc("POST /cases/{ref}/exports", u(a.exportCreate))
	mux.HandleFunc("GET /cases/{ref}/exports/{id}", u(a.exportDownload))
	mux.HandleFunc("POST /mentions/read", u(a.mentionsRead))
	mux.HandleFunc("GET /calendar", u(a.calendar))
	mux.HandleFunc("GET /tools/report", u(a.reportTool))
	mux.HandleFunc("POST /tools/report", u(a.reportTool))
	mux.HandleFunc("GET /tools/url", u(a.urlTool))
	mux.HandleFunc("GET /tools/hydra", u(a.hydraPage))
	mux.HandleFunc("POST /tools/hydra", u(a.hydraSubmit))
	mux.HandleFunc("POST /tools/hydra/action", u(a.hydraAction))
	mux.HandleFunc("GET /tools/hydra/history", u(a.hydraHistory))
	mux.HandleFunc("GET /tools/hydra/{id}/view", u(a.hydraView))
	mux.HandleFunc("GET /tools/hydra/{group}/compare", u(a.hydraCompare))
	mux.HandleFunc("GET /cases/{ref}/captures/compare/{group}", u(a.caseCaptureCompare))
	mux.HandleFunc("POST /tools/hydra/{id}/download", u(a.hydraDownloadOne))
	mux.HandleFunc("POST /cases/{ref}/captures", u(a.caseCapture))
	mux.HandleFunc("POST /cases/{ref}/captures/{id}", u(a.caseCaptureAction))
	mux.HandleFunc("POST /tools/url", u(a.urlTool))
	mux.HandleFunc("GET /letterheads/{id}/logo", u(a.letterheadLogo))

	mux.HandleFunc("POST /cases/{ref}/checklists", u(a.checklistCreate))
	mux.HandleFunc("POST /cases/{ref}/checklist-items/{id}", u(a.checklistItem))
	mux.HandleFunc("POST /cases/{ref}/checklists/{id}/toggle", u(a.checklistToggle))
	mux.HandleFunc("POST /cases/{ref}/library", u(a.caseLibraryLink))
	mux.HandleFunc("POST /cases/{ref}/library/remove", u(a.caseLibraryUnlink))
	mux.HandleFunc("POST /cases/{ref}/decisions/{id}/review", u(a.reviewRequest))
	mux.HandleFunc("POST /cases/{ref}/reviews/{id}", u(a.reviewRespond))
	mux.HandleFunc("POST /cases/{ref}/related", u(a.relatedAction))
	mux.HandleFunc("POST /cases/{ref}/subdomains", u(a.subdomainAdd))
	mux.HandleFunc("POST /cases/{ref}/subdomains/{id}/remove", u(a.subdomainRemove))
	mux.HandleFunc("POST /cases/{ref}/lookups/{id}/pin", u(a.lookupPin))
	mux.HandleFunc("GET /cases/{ref}/live", u(a.caseLive))
	mux.HandleFunc("POST /cases/{ref}/takedown", u(a.takedownAction))
	mux.HandleFunc("GET /cases/check", u(a.caseCheck))
	mux.HandleFunc("POST /cases/bulk", u(a.caseBulk))
	mux.HandleFunc("GET /indicators", u(a.indicatorsPage))
	mux.HandleFunc("GET /indicators.csv", u(a.indicatorsCSV))
	mux.HandleFunc("GET /providers", u(a.providersPage))
	mux.HandleFunc("POST /cases/{ref}/lookups/retry", u(a.lookupRetry))
	mux.HandleFunc("GET /cases/{ref}/compare", u(a.lookupCompare))
	mux.HandleFunc("POST /cases/{ref}/transfer", u(a.caseTransfer))
	mux.HandleFunc("POST /cases/{ref}/merge", u(a.caseMerge))
	mux.HandleFunc("POST /cases/{ref}/summary", u(a.summarySave))
	mux.HandleFunc("GET /cases/{ref}/assistant", u(a.aiPreview))
	mux.HandleFunc("POST /cases/{ref}/assistant", u(a.aiRun))
	mux.HandleFunc("POST /cases/{ref}/letters/{id}/assistant", u(a.aiLetter))
	mux.HandleFunc("POST /case-views", u(a.caseViewSave))
	mux.HandleFunc("GET /drafts", u(a.draftGet))
	mux.HandleFunc("POST /drafts", u(a.draftSave))
	mux.HandleFunc("GET /account", u(a.accountPage))
	mux.HandleFunc("POST /account", u(a.accountSave))
	mux.HandleFunc("POST /account/alerts", u(a.alertPrefsSave))
	mux.HandleFunc("GET /alerts/poll", u(a.alertsPoll))
	mux.HandleFunc("GET /library", u(a.libraryPage))
	mux.HandleFunc("POST /library", adm(a.librarySave))
	mux.HandleFunc("POST /library/import", adm(a.libraryImport))
	mux.HandleFunc("GET /library/{id}/document", u(a.libraryDocument))

	mux.HandleFunc("GET /admin/checklists", adm(a.adminChecklists))
	mux.HandleFunc("POST /admin/checklists", adm(a.adminChecklistSave))
	mux.HandleFunc("GET /admin/presets", adm(a.adminPresets))
	mux.HandleFunc("POST /admin/presets", adm(a.adminPresetSave))
	mux.HandleFunc("GET /admin/notes", adm(a.adminNoteTemplates))
	mux.HandleFunc("POST /admin/notes", adm(a.adminNoteTemplateSave))
	mux.HandleFunc("GET /admin/groups", adm(a.adminGroups))
	mux.HandleFunc("POST /admin/groups", adm(a.adminGroupSave))
	mux.HandleFunc("GET /admin/productivity", adm(a.productivity))
	mux.HandleFunc("GET /admin/config", adm(a.adminConfigHistory))
	mux.HandleFunc("POST /admin/archive", adm(a.adminArchive))
	mux.HandleFunc("GET /admin/archive/{id}", adm(a.adminArchiveDownload))
	mux.HandleFunc("GET /admin/bin", adm(a.adminBin))
	mux.HandleFunc("POST /admin/bin", adm(a.adminBinAction))
	mux.HandleFunc("GET /admin/storage", adm(a.adminStorage))
	mux.HandleFunc("GET /admin/mail", adm(a.adminMail))
	mux.HandleFunc("POST /admin/mail", adm(a.adminMailSave))
	mux.HandleFunc("POST /account/bronkra", u(a.mailKeySave))
	mux.HandleFunc("GET /campaigns", u(a.campaignsPage))
	mux.HandleFunc("POST /campaigns", u(a.campaignsAction))
	mux.HandleFunc("GET /campaigns/{id}", u(a.campaignPage))
	mux.HandleFunc("POST /campaigns/{id}", u(a.campaignAction))
	mux.HandleFunc("GET /tools/mailboxes", u(a.mailboxesPage))
	mux.HandleFunc("GET /mail-review", u(a.mailReviewPage))
	mux.HandleFunc("POST /mail-review/bulk", u(a.mailReviewBulk))
	mux.HandleFunc("GET /mail-review/{id}", u(a.mailReviewItemPage))
	mux.HandleFunc("POST /mail-review/{id}", u(a.mailReviewAction))
	mux.HandleFunc("GET /mail-review/{id}/eml", u(a.mailReviewEml))
	mux.HandleFunc("GET /mail-review/{id}/image/{n}", u(a.mailReviewImage))
	mux.HandleFunc("GET /mail-watches", u(a.mailWatchesPage))
	mux.HandleFunc("GET /mail-watches/new", u(a.mailWatchForm))
	mux.HandleFunc("POST /mail-watches", u(a.mailWatchSave))
	mux.HandleFunc("GET /admin/hydra", adm(a.adminHydra))
	mux.HandleFunc("GET /admin/triage", adm(a.adminTriage))
	mux.HandleFunc("POST /admin/triage", adm(a.adminTriageSave))
	mux.HandleFunc("GET /admin/ai", adm(a.adminAI))
	mux.HandleFunc("POST /admin/ai", adm(a.adminAISave))
	mux.HandleFunc("GET /admin", adm(a.adminOverview))
	mux.HandleFunc("GET /admin/people", adm(a.adminUsers))
	mux.HandleFunc("POST /admin/users", adm(a.adminUserAdd))
	mux.HandleFunc("POST /admin/users/{id}", adm(a.adminUserUpdate))
	mux.HandleFunc("GET /admin/templates", adm(a.adminTemplates))
	mux.HandleFunc("POST /admin/templates", adm(a.adminTemplateSave))
	mux.HandleFunc("GET /admin/letterhead", adm(a.adminLetterhead))
	mux.HandleFunc("POST /admin/letterhead", adm(a.adminLetterheadSave))
	mux.HandleFunc("GET /admin/activity", adm(a.adminActivity))

	return a.secure(mux)
}

func cacheStatic(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("v") != "" {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "public, max-age=300")
		}
		h.ServeHTTP(w, r)
	})
}

func (a *App) secure(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "same-origin")
		hd.Set("X-Frame-Options", "SAMEORIGIN")
		if a.secureCookies(r) {
			hd.Set("Strict-Transport-Security", "max-age=31536000")
		}
		hd.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'self'; form-action 'self' "+a.formActionExtra()+"; base-uri 'none'; object-src 'none'")
		defer func() {
			if rec := recover(); rec != nil {
				a.log.Printf("panic serving %s %s: %v", r.Method, r.URL.Path, rec)
				http.Error(w, "Something went wrong. The error was logged.", http.StatusInternalServerError)
			}
		}()
		h.ServeHTTP(w, r)
	})
}

func (a *App) formActionExtra() string {
	if iss := a.oidc.Config().Issuer; iss != "" {
		if i := strings.Index(iss[min(len(iss), 8):], "/"); i >= 0 {
			return iss[:8+i]
		}
		return iss
	}
	return ""
}

// ready answers "starting up" until the database is connected and migrated.
func (a *App) ready(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.db() == nil {
			msg, _ := a.dbErr.Load().(string)
			w.Header().Set("Retry-After", "10")
			a.renderStatus(w, http.StatusServiceUnavailable, "Starting up", "The app is "+msg+". This page refreshes on its own.", true)
			return
		}
		h(w, r)
	}
}

var errNotFound = errors.New("not found")
