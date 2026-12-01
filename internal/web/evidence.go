package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/z354prance/watchpost/internal/investigate"
)

const maxEvidence = 50 << 20

// files lists evidence and analysed emails. Correspondence originals live
// in their conversations; filesAll includes them for manifests and exports.
func (a *App) files(ctx context.Context, caseID int64) []FileRec {
	return a.fileList(ctx, caseID, false)
}
func (a *App) filesAll(ctx context.Context, caseID int64) []FileRec {
	return a.fileList(ctx, caseID, true)
}

func (a *App) fileList(ctx context.Context, caseID int64, all bool) []FileRec {
	rows, err := a.db().QueryContext(ctx, `SELECT f.id, f.kind, f.name, f.content_type, f.size, f.sha256, f.description, CASE WHEN f.uploaded_by IS NULL AND f.source_note<>'' THEN 'Watchpost' ELSE `+who("u")+` END, f.created_at,
		(SELECT count(*) FROM files g WHERE g.case_id=f.case_id AND g.sha256=f.sha256) > 1, f.source_note
		FROM files f LEFT JOIN users u ON u.id=f.uploaded_by WHERE f.case_id=$1 AND ($2 OR f.kind<>'correspondence') ORDER BY f.created_at`, caseID, all)
	if err != nil {
		a.log.Print(err)
		return nil
	}
	defer rows.Close()
	var out []FileRec
	for rows.Next() {
		var f FileRec
		rows.Scan(&f.ID, &f.Kind, &f.Name, &f.ContentType, &f.Size, &f.SHA256, &f.Description, &f.Uploader, &f.CreatedAt, &f.Duplicate, &f.SourceNote)
		out = append(out, f)
	}
	return out
}

func cleanName(name string) string {
	name = filepath.Base(strings.ReplaceAll(name, `\`, "/"))
	name = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 || strings.ContainsRune(`/\:*?"<>|`, r) {
			return '_'
		}
		return r
	}, name)
	if name == "" || name == "." || name == ".." {
		name = "evidence"
	}
	return clip(name, 200)
}

// readUpload reads the "file" field fully (bounded) and hashes it.
func readUpload(r *http.Request) (name, ctype string, data []byte, sum string, err error) {
	f, hdr, err := r.FormFile("file")
	if err != nil {
		return "", "", nil, "", fmt.Errorf("choose a file to upload")
	}
	defer f.Close()
	data, err = io.ReadAll(io.LimitReader(f, maxEvidence+1))
	if err != nil {
		return "", "", nil, "", err
	}
	if len(data) > maxEvidence {
		return "", "", nil, "", fmt.Errorf("files are limited to 50 MiB")
	}
	if len(data) == 0 {
		return "", "", nil, "", fmt.Errorf("that file is empty")
	}
	h := sha256.Sum256(data)
	ctype = hdr.Header.Get("Content-Type")
	if _, _, err := mime.ParseMediaType(ctype); err != nil || ctype == "" {
		ctype = http.DetectContentType(data)
	}
	return cleanName(hdr.Filename), ctype, data, hex.EncodeToString(h[:]), nil
}

func (a *App) duplicateOf(ctx context.Context, caseID int64, sum string) (string, bool) {
	var name, by string
	var at any
	err := a.db().QueryRowContext(ctx, `SELECT f.name, `+who("u")+`, f.created_at FROM files f LEFT JOIN users u ON u.id=f.uploaded_by
		WHERE f.case_id=$1 AND f.sha256=$2 ORDER BY f.created_at LIMIT 1`, caseID, sum).Scan(&name, &by, &at)
	if err != nil {
		return "", false
	}
	return fmt.Sprintf("%q, uploaded by %s", name, by), true
}

func (a *App) evidenceUpload(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	name, ctype, data, sum, err := readUpload(r)
	if err != nil {
		flashErr(w, "Upload failed: "+err.Error()+".")
		http.Redirect(w, r, caseURL(c, "evidence"), http.StatusSeeOther)
		return
	}
	if prev, dup := a.duplicateOf(r.Context(), c.ID, sum); dup && r.FormValue("keep_duplicate") != "on" {
		flashErr(w, "Not saved: this exact file (SHA-256 match) is already in the case as "+prev+". To keep a second copy anyway, upload it again with “Keep a second copy” ticked.")
		http.Redirect(w, r, caseURL(c, "evidence"), http.StatusSeeOther)
		return
	}
	var id int64
	err = a.db().QueryRowContext(r.Context(), `INSERT INTO files (case_id, kind, name, content_type, size, sha256, description, data, uploaded_by)
		VALUES ($1,'evidence',$2,$3,$4,$5,$6,$7,$8) RETURNING id`, c.ID, name, ctype, len(data), sum, clip(r.FormValue("description"), 1000), data, u.ID).Scan(&id)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.event(r.Context(), c.ID, u.ID, "evidence added", fmt.Sprintf("%s (%s, SHA-256 %s)", name, formatBytes(int64(len(data))), sum))
	flash(w, "Saved "+name+". SHA-256 "+sum[:16]+"…")
	http.Redirect(w, r, caseURL(c, "evidence"), http.StatusSeeOther)
}

func (a *App) evidenceDownload(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	var name, ctype, sum string
	var data []byte
	err := a.db().QueryRowContext(r.Context(), `SELECT name, content_type, sha256, data FROM files WHERE id=$1 AND case_id=$2`,
		formID(r.PathValue("id")), c.ID).Scan(&name, &ctype, &sum, &data)
	if err != nil {
		a.fail(w, errNotFound)
		return
	}
	disposition := "attachment"
	if r.URL.Query().Get("view") == "1" && (ctype == "image/png" || ctype == "image/jpeg" || ctype == "image/gif" || ctype == "image/webp") {
		disposition = "inline"
	} else {
		ctype = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", mime.FormatMediaType(disposition, map[string]string{"filename": name}))
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; img-src 'self'")
	w.Header().Set("X-Content-SHA256", sum)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Write(data)
}

// evidenceVerify recomputes every file's hash from the stored bytes.
func (a *App) evidenceVerify(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	rows, err := a.db().QueryContext(r.Context(), `SELECT id, name, sha256, data FROM files WHERE case_id=$1`, c.ID)
	if err != nil {
		a.fail(w, err)
		return
	}
	defer rows.Close()
	total, bad := 0, []string{}
	for rows.Next() {
		var id int64
		var name, sum string
		var data []byte
		rows.Scan(&id, &name, &sum, &data)
		h := sha256.Sum256(data)
		total++
		if hex.EncodeToString(h[:]) != sum {
			bad = append(bad, name)
		}
	}
	if len(bad) > 0 {
		a.event(r.Context(), c.ID, u.ID, "integrity check failed", strings.Join(bad, ", "))
		flashErr(w, fmt.Sprintf("%d of %d files no longer match their recorded SHA-256: %s", len(bad), total, strings.Join(bad, ", ")))
	} else {
		a.event(r.Context(), c.ID, u.ID, "integrity check passed", fmt.Sprintf("%d files match their recorded SHA-256", total))
		flash(w, fmt.Sprintf("All %d files match their recorded SHA-256.", total))
	}
	http.Redirect(w, r, caseURL(c, "evidence"), http.StatusSeeOther)
}

func (a *App) emails(ctx context.Context, caseID int64) []EmailRec {
	rows, err := a.db().QueryContext(ctx, `SELECT e.id, COALESCE(e.file_id,0), COALESCE(f.name,''), e.result, e.created_at, `+who("u")+`
		FROM email_analyses e LEFT JOIN files f ON f.id=e.file_id LEFT JOIN users u ON u.id=e.created_by WHERE e.case_id=$1 ORDER BY e.created_at DESC`, caseID)
	if err != nil {
		a.log.Print(err)
		return nil
	}
	defer rows.Close()
	var out []EmailRec
	for rows.Next() {
		var e EmailRec
		var raw []byte
		rows.Scan(&e.ID, &e.FileID, &e.FileName, &raw, &e.CreatedAt, &e.By)
		e.Result = jsonMap(raw)
		out = append(out, e)
	}
	return out
}

// emailImport stores an .eml as evidence (byte-exact) and records an analysis
// of it. Pasted headers are analysed and saved as a small .eml too.
func (a *App) emailImport(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	var name, ctype, sum string
	var data []byte
	var err error
	if pasted := strings.TrimSpace(r.FormValue("headers")); pasted != "" && (r.MultipartForm == nil || len(r.MultipartForm.File["file"]) == 0) {
		data = []byte(strings.ReplaceAll(pasted, "\r\n", "\n") + "\n\n")
		if len(data) > 1<<20 {
			flashErr(w, "Pasted headers are limited to 1 MiB.")
			http.Redirect(w, r, caseURL(c, "investigation"), http.StatusSeeOther)
			return
		}
		h := sha256.Sum256(data)
		name, ctype, sum = "pasted-headers.eml", "message/rfc822", hex.EncodeToString(h[:])
	} else {
		name, ctype, data, sum, err = readUpload(r)
		if err != nil {
			flashErr(w, "Import failed: "+err.Error()+".")
			http.Redirect(w, r, caseURL(c, "investigation"), http.StatusSeeOther)
			return
		}
		ctype = "message/rfc822"
	}
	analysis := investigate.AnalyzeEmail(data)
	result, _ := json.Marshal(analysis)
	tx, err := a.db().BeginTx(r.Context(), nil)
	if err != nil {
		a.fail(w, err)
		return
	}
	defer tx.Rollback()
	var fileID int64
	if err := tx.QueryRow(`INSERT INTO files (case_id, kind, name, content_type, size, sha256, description, data, uploaded_by)
		VALUES ($1,'email',$2,$3,$4,$5,$6,$7,$8) RETURNING id`, c.ID, name, ctype, len(data), sum, "Email message: "+clip(analysis.Subject, 200), data, u.ID).Scan(&fileID); err != nil {
		a.fail(w, err)
		return
	}
	if _, err := tx.Exec(`INSERT INTO email_analyses (case_id, file_id, result, created_by) VALUES ($1,$2,$3,$4)`, c.ID, fileID, result, u.ID); err != nil {
		a.fail(w, err)
		return
	}
	if err := tx.Commit(); err != nil {
		a.fail(w, err)
		return
	}
	a.event(r.Context(), c.ID, u.ID, "email imported", fmt.Sprintf("%s · %q · %d links, %d attachments", name, clip(analysis.Subject, 80), len(analysis.Links), len(analysis.Attachments)))
	flash(w, "Email saved as evidence and analysed.")
	http.Redirect(w, r, caseURL(c, "investigation")+"#email", http.StatusSeeOther)
}
