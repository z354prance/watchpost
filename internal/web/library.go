package web

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type LibraryItem struct {
	ID          int64
	Title       string
	Category    string
	SourceURL   string
	Body        string
	Version     int
	Active      bool
	UpdatedAt   time.Time
	By          string
	Relevance   string // when linked to a case
	Cases       int
	RefKey      string
	HasDoc      bool
	DocType     string
	DocSHA      string
	RetrievedAt *time.Time
}

var libraryCategories = []string{"Policy", "Guideline", "Procedure", "Legal", "Provider terms", "Reference"}

func (a *App) library(ctx context.Context, activeOnly bool, q string) []LibraryItem {
	return a.libraryQuery(ctx, activeOnly, q, 0)
}

func (a *App) libraryItem(ctx context.Context, id int64) *LibraryItem {
	if items := a.libraryQuery(ctx, false, "", id); len(items) == 1 {
		return &items[0]
	}
	return nil
}

func (a *App) libraryQuery(ctx context.Context, activeOnly bool, q string, only int64) []LibraryItem {
	query := `SELECT l.id, l.title, l.category, l.source_url, l.body, l.version, l.active, l.updated_at, COALESCE(` + who("u") + `,''),
		(SELECT count(*) FROM case_library c WHERE c.library_id=l.id), COALESCE(l.ref_key,''), l.doc IS NOT NULL, l.doc_type, l.doc_sha256, l.retrieved_at
		FROM library l LEFT JOIN users u ON u.id=l.updated_by WHERE true`
	var args []any
	if activeOnly {
		query += ` AND l.active`
	}
	if only > 0 {
		args = append(args, only)
		query += ` AND l.id=$1`
	} else if q = strings.TrimSpace(q); q != "" {
		args = append(args, "%"+strings.ReplaceAll(q, "%", `\%`)+"%")
		query += ` AND (l.title ILIKE $1 OR l.body ILIKE $1 OR l.category ILIKE $1)`
	}
	rows, err := a.db().QueryContext(ctx, query+` ORDER BY l.active DESC, l.category, l.title`, args...)
	if err != nil {
		a.log.Print(err)
		return nil
	}
	defer rows.Close()
	var out []LibraryItem
	for rows.Next() {
		var l LibraryItem
		var ret sql.NullTime
		rows.Scan(&l.ID, &l.Title, &l.Category, &l.SourceURL, &l.Body, &l.Version, &l.Active, &l.UpdatedAt, &l.By, &l.Cases, &l.RefKey, &l.HasDoc, &l.DocType, &l.DocSHA, &ret)
		l.RetrievedAt = nullTime(ret)
		out = append(out, l)
	}
	return out
}

func (a *App) caseLibrary(ctx context.Context, caseID int64) []LibraryItem {
	rows, err := a.db().QueryContext(ctx, `SELECT l.id, l.title, l.category, l.source_url, l.body, l.version, l.active, l.updated_at, '', 0, c.relevance
		FROM case_library c JOIN library l ON l.id=c.library_id WHERE c.case_id=$1 ORDER BY l.title`, caseID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []LibraryItem
	for rows.Next() {
		var l LibraryItem
		rows.Scan(&l.ID, &l.Title, &l.Category, &l.SourceURL, &l.Body, &l.Version, &l.Active, &l.UpdatedAt, &l.By, &l.Cases, &l.Relevance)
		out = append(out, l)
	}
	return out
}

func (a *App) libraryPage(w http.ResponseWriter, r *http.Request, u *User) {
	q := r.URL.Query().Get("q")
	data := map[string]any{"Section": "library", "Items": a.library(r.Context(), !u.IsAdmin(), q), "Q": q, "Categories": libraryCategories}
	if u.IsAdmin() {
		if e := r.URL.Query().Get("edit"); e == "new" {
			data["Edit"] = LibraryItem{Active: true, Category: "Policy"}
		} else if id := formID(e); id > 0 {
			for _, it := range data["Items"].([]LibraryItem) {
				if it.ID == id {
					data["Edit"] = it
				}
			}
		}
	}
	if id := formID(r.URL.Query().Get("open")); id > 0 {
		if it := a.libraryItem(r.Context(), id); it != nil && (it.Active || u.IsAdmin()) {
			data["Open"] = it
			versions := a.libraryVersions(r.Context(), id)
			data["Versions"] = versions
			if v := int(formID(r.URL.Query().Get("v"))); v > 0 && v != it.Version {
				for _, x := range versions {
					if x.Version == v {
						x := x
						data["Old"] = &x
						data["Diff"] = compactDiff(lineDiff(x.Body, it.Body))
					}
				}
			}
		}
	}
	if u.IsAdmin() {
		data["Official"] = a.officialStatus(r.Context())
	}
	a.render(w, r, u, "library", "Policy library", data)
}

func (a *App) librarySave(w http.ResponseWriter, r *http.Request, u *User) {
	if r.FormValue("action") == "restore" {
		a.libraryRestore(w, r, u)
		return
	}
	id := formID(r.FormValue("id"))
	it := LibraryItem{Title: clip(r.FormValue("title"), 200), Category: r.FormValue("category"), SourceURL: clip(r.FormValue("source_url"), 500),
		Body: clip(r.FormValue("body"), 100000), Active: r.FormValue("active") == "on"}
	if it.SourceURL != "" {
		if pu, err := url.Parse(it.SourceURL); err != nil || (pu.Scheme != "https" && pu.Scheme != "http") {
			it.SourceURL = ""
		}
	}
	if it.Title == "" || strings.TrimSpace(it.Body) == "" || !oneOf(it.Category, libraryCategories) {
		flashErr(w, "A library entry needs a title, a category and text.")
		http.Redirect(w, r, "/library", http.StatusSeeOther)
		return
	}
	ctx := r.Context()
	note := clip(strings.TrimSpace(r.FormValue("note")), 300)
	before := a.snapshotRow(ctx, `SELECT title, category, source_url, body, version, active FROM library WHERE id=$1`, id)
	tx, err := a.db().BeginTx(ctx, nil)
	if err != nil {
		a.fail(w, err)
		return
	}
	defer tx.Rollback()
	if id > 0 {
		// Text changes make a new version; decisions keep citing the version they used.
		tx.ExecContext(ctx, `UPDATE library SET title=$1, category=$2, source_url=$3, body=$4, active=$5, updated_by=$6, updated_at=now(),
			version = version + CASE WHEN body<>$4 THEN 1 ELSE 0 END WHERE id=$7`, it.Title, it.Category, it.SourceURL, it.Body, it.Active, u.ID, id)
	} else {
		tx.QueryRowContext(ctx, `INSERT INTO library (title, category, source_url, body, active, updated_by) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
			it.Title, it.Category, it.SourceURL, it.Body, it.Active, u.ID).Scan(&id)
		if note == "" {
			note = "First version"
		}
	}
	recordVersion(ctx, tx, id, note, "", u.ID)
	if err := tx.Commit(); err != nil {
		a.fail(w, err)
		return
	}
	a.configChange(ctx, u, "Library", it.Title, before, a.snapshotRow(ctx, `SELECT title, category, source_url, body, version, active FROM library WHERE id=$1`, id))
	flash(w, "Library entry saved.")
	http.Redirect(w, r, fmt.Sprintf("/library?open=%d", id), http.StatusSeeOther)
}

func (a *App) caseLibraryLink(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	id := formID(r.FormValue("library"))
	var title string
	if err := a.db().QueryRowContext(r.Context(), `SELECT title FROM library WHERE id=$1 AND active`, id).Scan(&title); err != nil {
		flashErr(w, "Choose a policy to link.")
	} else {
		a.db().ExecContext(r.Context(), `INSERT INTO case_library (case_id, library_id, relevance, added_by) VALUES ($1,$2,$3,$4)
			ON CONFLICT (case_id, library_id) DO UPDATE SET relevance=excluded.relevance`, c.ID, id, clip(r.FormValue("relevance"), 1000), u.ID)
		a.event(r.Context(), c.ID, u.ID, "policy linked", title)
	}
	back(w, r, caseURL(c, "decisions"))
}

func (a *App) caseLibraryUnlink(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	var title string
	a.db().QueryRowContext(r.Context(), `SELECT title FROM library WHERE id=$1`, formID(r.FormValue("library"))).Scan(&title)
	a.db().ExecContext(r.Context(), `DELETE FROM case_library WHERE case_id=$1 AND library_id=$2`, c.ID, formID(r.FormValue("library")))
	a.event(r.Context(), c.ID, u.ID, "policy unlinked", title)
	http.Redirect(w, r, caseURL(c, "decisions"), http.StatusSeeOther)
}

// Citations recorded with a decision, with the version of the text used.
type Citation struct {
	DecisionID int64
	LibraryID  int64
	Title      string
	Version    int
}

func (a *App) citations(ctx context.Context, caseID int64) map[int64][]Citation {
	out := map[int64][]Citation{}
	rows, err := a.db().QueryContext(ctx, `SELECT dc.decision_id, dc.library_id, l.title, dc.version FROM decision_citations dc
		JOIN decisions d ON d.id=dc.decision_id JOIN library l ON l.id=dc.library_id WHERE d.case_id=$1`, caseID)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var c Citation
		rows.Scan(&c.DecisionID, &c.LibraryID, &c.Title, &c.Version)
		out[c.DecisionID] = append(out[c.DecisionID], c)
	}
	return out
}

// Peer review --------------------------------------------------------------

type Review struct {
	ID          int64
	DecisionID  int64
	CaseRef     string
	CaseTitle   string
	Category    string
	Rationale   string
	RequestedBy string
	Reviewer    string
	ReviewerID  int64
	Status      string
	Comment     string
	CreatedAt   time.Time
	ResolvedAt  *time.Time
}

func (a *App) reviews(ctx context.Context, where string, args ...any) []Review {
	rows, err := a.db().QueryContext(ctx, `SELECT r.id, r.decision_id, c.ref, c.title, d.category, d.rationale, `+who("rb")+`, `+who("rv")+`,
		COALESCE(r.reviewer_id,0), r.status, r.comment, r.created_at, r.resolved_at FROM decision_reviews r JOIN decisions d ON d.id=r.decision_id
		JOIN cases c ON c.id=r.case_id LEFT JOIN users rb ON rb.id=r.requested_by LEFT JOIN users rv ON rv.id=r.reviewer_id `+where, args...)
	if err != nil {
		a.log.Print(err)
		return nil
	}
	defer rows.Close()
	var out []Review
	for rows.Next() {
		var rv Review
		var res sql.NullTime
		rows.Scan(&rv.ID, &rv.DecisionID, &rv.CaseRef, &rv.CaseTitle, &rv.Category, &rv.Rationale, &rv.RequestedBy, &rv.Reviewer, &rv.ReviewerID,
			&rv.Status, &rv.Comment, &rv.CreatedAt, &res)
		rv.ResolvedAt = nullTime(res)
		out = append(out, rv)
	}
	return out
}

func (a *App) reviewRequest(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	ctx := r.Context()
	did := formID(r.PathValue("id"))
	reviewer := formID(r.FormValue("reviewer"))
	var author int64
	var cat string
	if err := a.db().QueryRowContext(ctx, `SELECT COALESCE(author_id,0), category FROM decisions WHERE id=$1 AND case_id=$2`, did, c.ID).Scan(&author, &cat); err != nil {
		a.fail(w, errNotFound)
		return
	}
	var active bool
	a.db().QueryRowContext(ctx, `SELECT active FROM users WHERE id=$1`, reviewer).Scan(&active)
	switch {
	case !active:
		flashErr(w, "Choose an active teammate to review.")
	case reviewer == author:
		flashErr(w, "A decision can't be reviewed by the person who made it.")
	default:
		var open bool
		a.db().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM decision_reviews WHERE decision_id=$1 AND status='requested')`, did).Scan(&open)
		if open {
			flashErr(w, "This decision already has an open review request.")
			break
		}
		a.db().ExecContext(ctx, `INSERT INTO decision_reviews (decision_id, case_id, requested_by, reviewer_id) VALUES ($1,$2,$3,$4)`, did, c.ID, u.ID, reviewer)
		a.db().ExecContext(ctx, `INSERT INTO watches (case_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, c.ID, reviewer)
		name := a.personName(ctx, reviewer)
		a.event(ctx, c.ID, u.ID, "review requested", cat+" decision → "+name)
		flash(w, "Review requested from "+name+".")
	}
	http.Redirect(w, r, caseURL(c, "decisions"), http.StatusSeeOther)
}

func (a *App) reviewRespond(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	ctx := r.Context()
	id := formID(r.PathValue("id"))
	action := r.FormValue("action")
	comment := clip(r.FormValue("comment"), 5000)
	var reviewer, requester int64
	var status string
	if err := a.db().QueryRowContext(ctx, `SELECT COALESCE(reviewer_id,0), COALESCE(requested_by,0), status FROM decision_reviews WHERE id=$1 AND case_id=$2`, id, c.ID).
		Scan(&reviewer, &requester, &status); err != nil || status != "requested" {
		a.fail(w, errNotFound)
		return
	}
	switch {
	case (action == "approved" || action == "concerns") && reviewer == u.ID:
		if action == "concerns" && comment == "" {
			flashErr(w, "Say what concerns you.")
			break
		}
		a.db().ExecContext(ctx, `UPDATE decision_reviews SET status=$1, comment=$2, resolved_at=now() WHERE id=$3`, action, comment, id)
		a.event(ctx, c.ID, u.ID, map[string]string{"approved": "review: signed off", "concerns": "review: concerns raised"}[action], comment)
		flash(w, "Review recorded.")
	case action == "cancel" && (requester == u.ID || u.IsAdmin()):
		a.db().ExecContext(ctx, `UPDATE decision_reviews SET status='cancelled', comment=$1, resolved_at=now() WHERE id=$2`, comment, id)
		a.event(ctx, c.ID, u.ID, "review cancelled", comment)
	default:
		flashErr(w, "Only the requested reviewer can respond.")
	}
	back(w, r, caseURL(c, "decisions"))
}
