package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/z354prance/watchpost/internal/investigate"
	"github.com/z354prance/watchpost/internal/pdftext"
)

// Official reference documents are fetched only from these fixed addresses,
// so the importer can never be pointed at an arbitrary URL.
type OfficialSource struct {
	Key, Title, URL, Marker, About string
}

var officialSources = []OfficialSource{
	{"icann-raa", "ICANN Registrar Accreditation Agreement (2013, as amended)", "https://itp.cdn.icann.org/en/files/accredited-registrars/registrar-accreditation-agreement-21jan24-en.htm", "3.18", "Registrar obligations, including 3.18 on abuse reports."},
	{"icann-raa-2024", "ICANN RAA global amendment (April 2024)", "https://itp.cdn.icann.org/en/files/accredited-registrars/registrar-accreditation-agreement-global-amendment-05apr24-en.htm", "dns abuse", "The 2024 amendment adding DNS abuse mitigation duties."},
	{"icann-dns-abuse", "ICANN advisory: DNS abuse obligations", "https://www.icann.org/en/contracted-parties/advisories/documents/advisory-compliance-with-dns-abuse-obligations-in-the-registrar-accreditation-agreement-and-the-registry-agreement-05-02-2024-en", "dns abuse", "How ICANN Compliance reads the DNS abuse obligations."},
	{"icann-rdp", "ICANN Registration Data Policy", "https://www.icann.org/en/contracted-parties/consensus-policies/registration-data-policy/", "registration data", "What registration data is collected and disclosed."},
	{"icann-transfer", "ICANN Transfer Policy", "https://www.icann.org/resources/pages/transfer-policy-2024-02-21-en", "domain name", "Rules for moving domains between registrars and registrants."},
	{"icann-udrp", "Uniform Domain-Name Dispute-Resolution Policy (UDRP)", "https://www.icann.org/resources/pages/policy-2024-02-21-en", "domain name", "Trademark disputes over domain names."},
	{"icann-udrp-rules", "Rules for the UDRP", "https://www.icann.org/resources/pages/udrp-rules-2024-02-21-en", "complaint", "Procedure for UDRP complaints."},
	{"icann-urs", "Uniform Rapid Suspension (URS) procedure", "https://newgtlds.icann.org/sites/default/files/procedure-21feb24-en.pdf", "complaint", "Fast suspension for clear-cut trademark abuse in new gTLDs."},
	{"icann-urs-rules", "Uniform Rapid Suspension (URS) rules", "https://newgtlds.icann.org/sites/default/files/rules-21feb24-en.pdf", "complaint", "Procedural rules for URS complaints."},
}

var officialHosts = map[string]bool{"www.icann.org": true, "icann.org": true, "itp.cdn.icann.org": true, "newgtlds.icann.org": true}

// officialClient is replaced in tests.
var officialClient = &http.Client{Timeout: 25 * time.Second}

// officialAnyPort lets tests use a local server on a random port.
var officialAnyPort = false

func officialURLAllowed(u *url.URL) bool {
	return u.Scheme == "https" && u.User == nil && (u.Port() == "" || u.Port() == "443" || officialAnyPort) && officialHosts[u.Hostname()]
}

type OfficialDoc struct {
	OfficialSource
	LibraryID   int64
	Version     int
	RetrievedAt *time.Time
}

func (a *App) officialStatus(ctx context.Context) []OfficialDoc {
	out := make([]OfficialDoc, 0, len(officialSources))
	for _, s := range officialSources {
		d := OfficialDoc{OfficialSource: s}
		var ret sql.NullTime
		a.db().QueryRowContext(ctx, `SELECT id, version, retrieved_at FROM library WHERE ref_key=$1`, s.Key).Scan(&d.LibraryID, &d.Version, &ret)
		d.RetrievedAt = nullTime(ret)
		out = append(out, d)
	}
	return out
}

type fetchedDoc struct {
	Text, Type, FinalURL, SHA string
	Data                      []byte
	TextFromPDF               bool
}

var (
	mainRe     = regexp.MustCompile(`(?is)<(main|article)\b[^>]*>(.*)</(main|article)>`)
	bodyRe     = regexp.MustCompile(`(?is)<body\b[^>]*>(.*)</body>`)
	chromeRe   = regexp.MustCompile(`(?is)<(nav|header|footer|aside|form|script|style|noscript|svg)\b.*?</(nav|header|footer|aside|form|script|style|noscript|svg)>`)
	headingTag = regexp.MustCompile(`(?i)<h[1-4]\b`)
)

func fetchOfficial(ctx context.Context, src OfficialSource) (*fetchedDoc, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
	if err != nil || !officialURLAllowed(req.URL) {
		return nil, errors.New("not an official source")
	}
	req.Header.Set("User-Agent", "Watchpost/1.0 (private reference library)")
	client := *officialClient
	client.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if len(via) >= 5 || !officialURLAllowed(r.URL) {
			return errors.New("the document redirected away from icann.org")
		}
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		if strings.Contains(err.Error(), "redirected away") {
			return nil, err
		}
		return nil, fmt.Errorf("could not reach %s. On Vibe, outbound traffic to ICANN may need to be allowed", req.URL.Hostname())
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ICANN returned HTTP %d", resp.StatusCode)
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20+1))
	if len(data) > 8<<20 {
		return nil, errors.New("the document is larger than the 8 MiB import limit")
	}
	d := &fetchedDoc{Data: data, FinalURL: resp.Request.URL.String(), SHA: fmt.Sprintf("%x", sha256.Sum256(data))}
	if bytes.HasPrefix(data, []byte("%PDF-")) {
		d.Type = "application/pdf"
		if t, err := pdftext.Extract(data); err == nil && pdftext.Readable(t) {
			d.Text, d.TextFromPDF = t, true
		}
	} else {
		d.Type = "text/html"
		if !utf8.Valid(data) {
			return nil, errors.New("the page wasn't readable text")
		}
		page := string(data)
		if m := mainRe.FindStringSubmatch(page); m != nil && headingTag.MatchString(m[2]) {
			page = m[2]
		} else if m := bodyRe.FindStringSubmatch(page); m != nil {
			page = m[1]
		}
		d.Text = investigate.HTMLToText(chromeRe.ReplaceAllString(page, ""))
		if utf8.RuneCountInString(d.Text) < 300 {
			return nil, errors.New("the page didn't contain the document text")
		}
	}
	if d.Text != "" && src.Marker != "" && !strings.Contains(strings.ToLower(d.Text), src.Marker) {
		return nil, errors.New("the response didn't look like the expected document, so nothing was saved")
	}
	if len(d.Text) > 100000 {
		d.Text = d.Text[:100000] + "\n\n[…the text is cut here; open the original document for the rest]"
	}
	return d, nil
}

// libraryImport fetches one official document (or every missing one) and
// saves it as a new library version when it has changed.
func (a *App) libraryImport(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	key := r.FormValue("key")
	back := "/library"
	if !a.cache.Allow(ctx, "icann-import", 20, time.Minute) {
		flashErr(w, "Too many imports at once. Wait a minute.")
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	}
	var todo []OfficialSource
	for _, s := range officialSources {
		if s.Key == key {
			todo = append(todo, s)
		}
	}
	if key == "missing" {
		for _, d := range a.officialStatus(ctx) {
			if d.LibraryID == 0 {
				todo = append(todo, d.OfficialSource)
			}
		}
	}
	if len(todo) == 0 {
		flash(w, "Nothing to import.")
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	}
	var done, same []string
	var failed []string
	var lastID int64
	for _, s := range todo {
		id, changed, err := a.saveOfficial(ctx, s, u)
		switch {
		case err != nil:
			failed = append(failed, s.Title+": "+err.Error())
		case changed:
			done = append(done, s.Title)
			lastID = id
		default:
			same = append(same, s.Title)
			lastID = id
		}
	}
	var msg []string
	if len(done) > 0 {
		msg = append(msg, fmt.Sprintf("Imported %d document(s): %s.", len(done), strings.Join(done, "; ")))
	}
	if len(same) > 0 {
		msg = append(msg, "No change since the last import: "+strings.Join(same, "; ")+".")
	}
	if len(failed) > 0 {
		msg = append(msg, "Not imported: "+strings.Join(failed, " · ")+".")
		flashErr(w, strings.Join(msg, " "))
	} else {
		flash(w, strings.Join(msg, " "))
	}
	if len(todo) == 1 && lastID > 0 {
		back = fmt.Sprintf("/library?open=%d#open", lastID)
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

func (a *App) saveOfficial(ctx context.Context, s OfficialSource, u *User) (int64, bool, error) {
	d, err := fetchOfficial(ctx, s)
	if err != nil {
		return 0, false, err
	}
	body := d.Text
	if body == "" {
		body = "This official document is a PDF whose text couldn't be extracted here. Download the original from this page to read it.\n\n" + s.About
	}
	tx, err := a.db().BeginTx(ctx, nil)
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback()
	var id int64
	var oldSHA string
	err = tx.QueryRowContext(ctx, `SELECT id, doc_sha256 FROM library WHERE ref_key=$1 FOR UPDATE`, s.Key).Scan(&id, &oldSHA)
	note := fmt.Sprintf("Imported from %s (SHA-256 %s…)", hostOf(d.FinalURL), d.SHA[:12])
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if err := tx.QueryRowContext(ctx, `INSERT INTO library (title, category, source_url, body, updated_by, ref_key, doc, doc_type, doc_sha256, retrieved_at)
			VALUES ($1,'Reference',$2,$3,$4,$5,$6,$7,$8,now()) RETURNING id`, s.Title, d.FinalURL, body, u.ID, s.Key, d.Data, d.Type, d.SHA).Scan(&id); err != nil {
			return 0, false, err
		}
	case err != nil:
		return 0, false, err
	case oldSHA == d.SHA:
		tx.ExecContext(ctx, `UPDATE library SET retrieved_at=now() WHERE id=$1`, id)
		return id, false, tx.Commit()
	default:
		if _, err := tx.ExecContext(ctx, `UPDATE library SET source_url=$1, body=$2, doc=$3, doc_type=$4, doc_sha256=$5, retrieved_at=now(), updated_by=$6, updated_at=now(),
			version = version + CASE WHEN body<>$2 THEN 1 ELSE 0 END WHERE id=$7`, d.FinalURL, body, d.Data, d.Type, d.SHA, u.ID, id); err != nil {
			return 0, false, err
		}
		tx.ExecContext(ctx, `UPDATE library_versions SET doc_sha256=$1 WHERE library_id=$2 AND version=(SELECT version FROM library WHERE id=$2) AND doc_sha256=''`, d.SHA, id)
	}
	recordVersion(ctx, tx, id, note, d.SHA, u.ID)
	if err := tx.Commit(); err != nil {
		return 0, false, err
	}
	a.event(ctx, 0, u.ID, "official document imported", s.Title+" · "+d.SHA[:12])
	return id, true, nil
}

// libraryDocument downloads an imported original. It is served as a download
// in a sandbox, never rendered as part of Watchpost.
func (a *App) libraryDocument(w http.ResponseWriter, r *http.Request, u *User) {
	var data []byte
	var typ, sha, key string
	err := a.db().QueryRowContext(r.Context(), `SELECT doc, doc_type, doc_sha256, COALESCE(ref_key,'') FROM library WHERE id=$1 AND doc IS NOT NULL AND (active OR $2)`,
		formID(r.PathValue("id")), u.IsAdmin()).Scan(&data, &typ, &sha, &key)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ext := ".html"
	if typ == "application/pdf" {
		ext = ".pdf"
	}
	w.Header().Set("Content-Type", typ)
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-%s%s"`, key, sha[:12], ext))
	w.Write(data)
}
