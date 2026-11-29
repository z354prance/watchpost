package web

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type LibraryVersion struct {
	LibraryID int64
	Version   int
	Title     string
	Category  string
	SourceURL string
	Body      string
	Note      string
	DocSHA    string
	By        string
	CreatedAt time.Time
}

type DiffLine struct {
	Op   string // "", "+", "-"
	Text string
}

// recordVersion stores the library entry's current text as its current
// version, if that version isn't stored yet. Version text never changes.
func recordVersion(ctx context.Context, tx *sql.Tx, id int64, note, docSHA string, by int64) {
	tx.ExecContext(ctx, `INSERT INTO library_versions (library_id, version, title, category, source_url, body, note, doc_sha256, created_by)
		SELECT id, version, title, category, source_url, body, $2, $3, $4 FROM library WHERE id=$1 ON CONFLICT DO NOTHING`, id, note, docSHA, by)
}

func (a *App) libraryVersions(ctx context.Context, id int64) []LibraryVersion {
	rows, err := a.db().QueryContext(ctx, `SELECT v.library_id, v.version, v.title, v.category, v.source_url, v.body, v.note, v.doc_sha256,
		COALESCE(`+who("u")+`,'Watchpost'), v.created_at FROM library_versions v LEFT JOIN users u ON u.id=v.created_by
		WHERE v.library_id=$1 ORDER BY v.version DESC`, id)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []LibraryVersion
	for rows.Next() {
		var v LibraryVersion
		rows.Scan(&v.LibraryID, &v.Version, &v.Title, &v.Category, &v.SourceURL, &v.Body, &v.Note, &v.DocSHA, &v.By, &v.CreatedAt)
		out = append(out, v)
	}
	return out
}

// libraryRestore makes an earlier version's text current again, as a new version.
func (a *App) libraryRestore(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	id, ver := formID(r.FormValue("id")), int(formID(r.FormValue("version")))
	var v LibraryVersion
	err := a.db().QueryRowContext(ctx, `SELECT title, category, source_url, body FROM library_versions WHERE library_id=$1 AND version=$2`, id, ver).
		Scan(&v.Title, &v.Category, &v.SourceURL, &v.Body)
	if err != nil {
		flashErr(w, "That version wasn't found.")
		http.Redirect(w, r, "/library", http.StatusSeeOther)
		return
	}
	before := a.snapshotRow(ctx, `SELECT title, category, source_url, body, version FROM library WHERE id=$1`, id)
	tx, err := a.db().BeginTx(ctx, nil)
	if err != nil {
		a.fail(w, err)
		return
	}
	defer tx.Rollback()
	tx.ExecContext(ctx, `UPDATE library SET title=$1, category=$2, source_url=$3, body=$4, version=version+1, updated_by=$5, updated_at=now() WHERE id=$6`,
		v.Title, v.Category, v.SourceURL, v.Body, u.ID, id)
	recordVersion(ctx, tx, id, fmt.Sprintf("Restored the text of version %d", ver), "", u.ID)
	if err := tx.Commit(); err != nil {
		a.fail(w, err)
		return
	}
	a.configChange(ctx, u, "Library", v.Title, before, a.snapshotRow(ctx, `SELECT title, category, source_url, body, version FROM library WHERE id=$1`, id))
	flash(w, fmt.Sprintf("Version %d was restored as a new version. Earlier citations still point at the versions they used.", ver))
	http.Redirect(w, r, fmt.Sprintf("/library?open=%d#open", id), http.StatusSeeOther)
}

// lineDiff is a plain longest-common-subsequence diff over lines. Inputs are
// capped so the table stays small; past the cap the rest is shown as changed.
func lineDiff(a, b string) []DiffLine {
	const max = 2500
	x, y := strings.Split(a, "\n"), strings.Split(b, "\n")
	var tailX, tailY []string
	if len(x) > max {
		x, tailX = x[:max], x[max:]
	}
	if len(y) > max {
		y, tailY = y[:max], y[max:]
	}
	n, m := len(x), len(y)
	lcs := make([][]int32, n+1)
	for i := range lcs {
		lcs[i] = make([]int32, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if x[i] == y[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else if lcs[i+1][j] >= lcs[i][j+1] {
				lcs[i][j] = lcs[i+1][j]
			} else {
				lcs[i][j] = lcs[i][j+1]
			}
		}
	}
	var out []DiffLine
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case x[i] == y[j]:
			out = append(out, DiffLine{"", x[i]})
			i++
			j++
		case lcs[i+1][j] >= lcs[i][j+1]:
			out = append(out, DiffLine{"-", x[i]})
			i++
		default:
			out = append(out, DiffLine{"+", y[j]})
			j++
		}
	}
	for ; i < n; i++ {
		out = append(out, DiffLine{"-", x[i]})
	}
	for ; j < m; j++ {
		out = append(out, DiffLine{"+", y[j]})
	}
	for _, t := range tailX {
		out = append(out, DiffLine{"-", t})
	}
	for _, t := range tailY {
		out = append(out, DiffLine{"+", t})
	}
	return out
}

// compactDiff keeps changed lines with two lines of context around them.
func compactDiff(d []DiffLine) []DiffLine {
	keep := make([]bool, len(d))
	for i, l := range d {
		if l.Op != "" {
			for k := i - 2; k <= i+2; k++ {
				if k >= 0 && k < len(d) {
					keep[k] = true
				}
			}
		}
	}
	var out []DiffLine
	gap := false
	for i, l := range d {
		if keep[i] {
			out = append(out, l)
			gap = false
		} else if !gap {
			out = append(out, DiffLine{"…", ""})
			gap = true
		}
	}
	return out
}
