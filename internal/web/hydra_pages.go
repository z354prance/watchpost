package web

import (
	"archive/zip"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/z354prance/watchpost/internal/investigate"
)

// HydraItem is one capture as the pages show it.
type HydraItem struct {
	ID           int64
	BatchID      int64
	BatchLabel   string
	CaseRef      string // started from this case
	Target       string
	Country      string
	CountryName  string
	Device       string
	Status       string
	Reason       string
	Detail       string
	Filename     string
	SHA256       string
	Size         int64
	Result       HydraResult
	By           string
	CreatedAt    time.Time
	FinishedAt   *time.Time
	RemovedAt    *time.Time
	RemovedBy    string
	LinkedRef    string
	StartedAt    *time.Time // when the server started it (nil: still in line)
	CompareGroup int64      // captures of the same page from several countries
	EvidenceID   int64
	HasImage     bool
}

func (h HydraItem) ReasonText() string { return hydraReasonText(h.Reason) }

// ExtraDetail is the server's detail when it adds something to ReasonText.
func (h HydraItem) ExtraDetail() string {
	norm := func(s string) string {
		s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
		return strings.TrimPrefix(s, "the ")
	}
	d := strings.TrimSpace(h.Detail)
	switch {
	case d == "", norm(d) == norm(h.ReasonText()):
		return ""
	case strings.HasPrefix(d, "timed out after "):
		return "Stopped after " + strings.TrimPrefix(d, "timed out after ") + ": the page was too slow, or too long, to finish."
	}
	return d
}

// Waiting is true until the capture server has answered.
func (h HydraItem) Waiting() bool { return h.Status == "pending" || h.Status == "queued" }

func (h HydraItem) StatusLabel() string {
	switch h.Status {
	case "pending":
		if h.Detail != "" {
			return "waiting to send"
		}
		return "sending"
	case "queued":
		if h.StartedAt != nil {
			return fmt.Sprintf("capturing now · %ds", int(time.Since(*h.StartedAt).Seconds()))
		}
		return "in line"
	}
	return h.Status
}

func (h HydraItem) StatusClass() string {
	switch h.Status {
	case "captured", "linked", "downloaded":
		return "ok"
	case "failed":
		return "bad"
	case "pending", "queued":
		return "waiting"
	}
	return "closed"
}

const hydraItemCols = `h.id, COALESCE(h.batch_id,0), COALESCE(b.label,''), COALESCE(sc.ref,''), h.target, h.country, h.device, h.status,
	h.reason, h.detail, h.filename, h.sha256, h.size, COALESCE(h.result::text,''), ` + `COALESCE(NULLIF(ru.name,''), ru.email, 'former user')` + `,
	h.created_at, h.finished_at, h.removed_at, COALESCE(NULLIF(xu.name,''), xu.email, ''), COALESCE(lc.ref,''),
	COALESCE(h.compare_group,0), COALESCE(h.evidence_id,0), h.image IS NOT NULL, h.started_at`

const hydraItemFrom = ` FROM hydra_captures h
	LEFT JOIN hydra_batches b ON b.id=h.batch_id
	LEFT JOIN case_rows sc ON sc.id=h.case_id
	LEFT JOIN case_rows lc ON lc.id=h.linked_case_id
	LEFT JOIN users ru ON ru.id=h.requested_by
	LEFT JOIN users xu ON xu.id=h.removed_by `

func (a *App) hydraItems(ctx context.Context, where string, args ...any) []HydraItem {
	rows, err := a.db().QueryContext(ctx, `SELECT `+hydraItemCols+hydraItemFrom+where, args...)
	if err != nil {
		a.log.Printf("hydra items: %v", err)
		return nil
	}
	defer rows.Close()
	names := a.hydraCountryNames(ctx)
	var out []HydraItem
	for rows.Next() {
		var h HydraItem
		var result string
		var fin, rem sql.NullTime
		if err := rows.Scan(&h.ID, &h.BatchID, &h.BatchLabel, &h.CaseRef, &h.Target, &h.Country, &h.Device, &h.Status,
			&h.Reason, &h.Detail, &h.Filename, &h.SHA256, &h.Size, &result, &h.By, &h.CreatedAt, &fin, &rem, &h.RemovedBy, &h.LinkedRef,
			&h.CompareGroup, &h.EvidenceID, &h.HasImage, &h.StartedAt); err != nil {
			a.log.Printf("hydra items: %v", err)
			return out
		}
		h.FinishedAt, h.RemovedAt = nullTime(fin), nullTime(rem)
		h.Result = parseHydraResult([]byte(result))
		h.CountryName = names[h.Country]
		if h.CountryName == "" {
			h.CountryName = strings.ToUpper(h.Country)
		}
		out = append(out, h)
	}
	return out
}

// hydraTarget checks one typed target. Defanged input is accepted.
func hydraTarget(raw string) (string, error) {
	t := strings.Trim(investigate.Refang(strings.TrimSpace(raw)), "<>\"'")
	if t == "" {
		return "", errors.New("empty")
	}
	if len(t) > hydraTargetMax {
		return "", errors.New("longer than 2,048 characters")
	}
	for _, r := range t {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", errors.New("contains spaces or control characters")
		}
	}
	host := t
	if strings.Contains(t, "://") {
		u, err := url.Parse(t)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return "", errors.New("only http:// and https:// addresses can be captured")
		}
		host = u.Hostname()
	} else {
		if i := strings.IndexAny(host, "/?#"); i >= 0 {
			host = host[:i]
		}
		if strings.HasPrefix(host, "[") {
			if end := strings.Index(host, "]"); end > 0 {
				host = host[1:end]
			}
		} else if h, _, ok := strings.Cut(host, ":"); ok && strings.Count(host, ":") == 1 {
			host = h
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !investigate.IsPublic(addr) {
			return "", errors.New("is a private or reserved address")
		}
		return t, nil
	}
	if !strings.Contains(host, ".") || strings.HasPrefix(host, ".") || strings.Contains(host, "..") {
		return "", errors.New("doesn't look like a domain, URL or IP address")
	}
	return t, nil
}

type hydraLine struct{ Target, Country string }

// parseHydraList reads one target per line, optionally followed by a
// two-letter country code: "example.com nl" or "https://x.example/login, jp".
func parseHydraList(text, def string, valid map[string]bool) ([]hydraLine, []string) {
	var out []hydraLine
	var problems []string
	seen := map[hydraLine]bool{}
	for n, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ';' || unicode.IsSpace(r) })
		if len(f) == 0 {
			continue
		}
		t, err := hydraTarget(f[0])
		if err != nil {
			problems = append(problems, fmt.Sprintf("line %d (%s): %v", n+1, clip(f[0], 60), err))
			continue
		}
		cc := def
		if len(f) > 1 {
			cc = strings.ToLower(f[1])
			if !hydraCountryRe(cc) || (len(valid) > 0 && !valid[cc]) {
				problems = append(problems, fmt.Sprintf("line %d: %q isn't an available two-letter country code", n+1, clip(f[1], 20)))
				continue
			}
		}
		if len(f) > 2 {
			problems = append(problems, fmt.Sprintf("line %d: one target per line, optionally followed by a country code", n+1))
			continue
		}
		l := hydraLine{t, cc}
		if !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	return out, problems
}

func (a *App) hydraValidCountries(ctx context.Context) map[string]bool {
	out := map[string]bool{}
	for _, c := range a.hydraCountries(ctx) {
		out[c.CC] = true
	}
	return out
}

func (a *App) hydraCountry(ctx context.Context, raw string) (string, bool) {
	cc := strings.ToLower(strings.TrimSpace(raw))
	if cc == "" {
		cc = hydraDefaultCountry()
	}
	if !hydraCountryRe(cc) {
		return "", false
	}
	if valid := a.hydraValidCountries(ctx); len(valid) > 0 && !valid[cc] {
		return "", false
	}
	return cc, true
}

func hydraDevice(raw string) string {
	if raw == "mobile" {
		return "mobile"
	}
	return "desktop"
}

func (a *App) hydraCommon(ctx context.Context) map[string]any {
	_, _, ok := hydraConfig()
	d := map[string]any{"HydraOn": ok, "Countries": a.hydraCountries(ctx), "DefaultCountry": hydraDefaultCountry()}
	if ok {
		h, msg := a.hydraHealth(ctx, false)
		d["Health"], d["HealthErr"] = h, msg
	}
	return d
}

// ------------------------------------------------------------ Tools page --

func (a *App) hydraPage(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	data := a.hydraCommon(ctx)
	data["Section"] = "hydra"
	q := r.URL.Query()
	data["Q"] = q
	data["Compares"] = a.hydraCompareGroups(ctx, `h.case_id IS NULL AND h.created_at > now() - interval '30 days'`)
	where := []string{"h.case_id IS NULL", "h.removed_at IS NULL"}
	var args []any
	arg := func(v any) string { args = append(args, v); return fmt.Sprintf("$%d", len(args)) }
	if s := strings.TrimSpace(q.Get("q")); s != "" {
		where = append(where, "h.target ILIKE "+arg("%"+strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(investigate.Refang(s))+"%"))
	}
	switch q.Get("status") {
	case "waiting":
		where = append(where, "h.status IN ('pending','queued')")
	case "captured", "failed":
		where = append(where, "h.status="+arg(q.Get("status")))
	}
	if c := strings.ToLower(q.Get("country")); hydraCountryRe(c) {
		where = append(where, "h.country="+arg(c))
	}
	if b := formID(q.Get("batch")); b > 0 {
		where = append(where, "h.batch_id="+arg(b))
		var label string
		var at time.Time
		if a.db().QueryRowContext(ctx, `SELECT label, created_at FROM hydra_batches WHERE id=$1`, b).Scan(&label, &at) == nil {
			data["Batch"] = map[string]any{"ID": b, "Label": label, "At": at}
		}
	}
	if q.Get("mine") == "1" {
		where = append(where, "h.requested_by="+arg(u.ID))
	}
	if d, err := time.ParseInLocation("2006-01-02", q.Get("from"), a.tz); err == nil {
		where = append(where, "h.created_at >= "+arg(d))
	}
	if d, err := time.ParseInLocation("2006-01-02", q.Get("to"), a.tz); err == nil {
		where = append(where, "h.created_at < "+arg(d.AddDate(0, 0, 1)))
	}
	items := a.hydraItems(ctx, "WHERE "+strings.Join(where, " AND ")+" ORDER BY h.id DESC LIMIT 500", args...)
	data["Items"] = items
	waiting := false
	for _, it := range items {
		if it.Waiting() {
			waiting = true
		}
	}
	data["Waiting"] = waiting
	var c struct{ Waiting, Captured, Failed int }
	a.db().QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE status IN ('pending','queued')), count(*) FILTER (WHERE status='captured'),
		count(*) FILTER (WHERE status='failed') FROM hydra_captures WHERE case_id IS NULL AND removed_at IS NULL`).Scan(&c.Waiting, &c.Captured, &c.Failed)
	data["Counts"] = c
	if c.Waiting > 0 {
		data["Progress"] = a.hydraProgress(ctx)
	}
	type batch struct {
		ID                         int64
		Label, Country, By         string
		At                         time.Time
		Total, Waiting, Done, Fail int
		Now, Line                  int
	}
	var batches []batch
	rows, err := a.db().QueryContext(ctx, `SELECT b.id, b.label, b.default_country, `+who("u")+`, b.created_at, count(h.id),
		count(h.id) FILTER (WHERE h.status IN ('pending','queued')), count(h.id) FILTER (WHERE h.status IN ('captured','downloaded','linked')),
		count(h.id) FILTER (WHERE h.status='failed'),
		count(h.id) FILTER (WHERE h.status='queued' AND h.started_at IS NOT NULL)
		FROM hydra_batches b LEFT JOIN users u ON u.id=b.created_by LEFT JOIN hydra_captures h ON h.batch_id=b.id
		GROUP BY b.id, u.name, u.email ORDER BY b.id DESC LIMIT 12`)
	if err == nil {
		for rows.Next() {
			var b batch
			rows.Scan(&b.ID, &b.Label, &b.Country, &b.By, &b.At, &b.Total, &b.Waiting, &b.Done, &b.Fail, &b.Now)
			b.Line = b.Waiting - b.Now
			batches = append(batches, b)
		}
		rows.Close()
	}
	data["Batches"] = batches
	data["Return"] = r.URL.RequestURI()
	a.render(w, r, u, "hydra", "Hydra", data)
}

func (a *App) hydraSubmit(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	fail := func(msg string) {
		flashErr(w, msg)
		http.Redirect(w, r, "/tools/hydra", http.StatusSeeOther)
	}
	if _, _, ok := hydraConfig(); !ok {
		fail("Hydra isn't set up yet. An administrator needs to add HYDRA_URL and the HYDRA_API_KEY secret in Vibe.")
		return
	}
	cc, ok := a.hydraCountry(ctx, r.FormValue("country"))
	if !ok {
		fail("Choose a country from the list.")
		return
	}
	lines, problems := parseHydraList(r.FormValue("targets"), cc, a.hydraValidCountries(ctx))
	if len(problems) > 0 {
		more := ""
		if len(problems) > 5 {
			more = fmt.Sprintf(" (and %d more)", len(problems)-5)
			problems = problems[:5]
		}
		fail("Nothing was queued. Fix these lines and submit again: " + strings.Join(problems, "; ") + more + ".")
		return
	}
	if len(lines) == 0 {
		fail("Paste at least one domain, URL or IP address.")
		return
	}
	if len(lines) > hydraBatchMax {
		fail(fmt.Sprintf("A batch can hold up to %d targets; this one has %d. Split it up.", hydraBatchMax, len(lines)))
		return
	}
	device := hydraDevice(r.FormValue("device"))
	label := clip(strings.TrimSpace(r.FormValue("label")), 120)
	compare, bad := a.hydraCompareCountries(ctx, r)
	if bad != "" {
		fail(bad)
		return
	}
	if len(lines)*(1+len(compare)) > hydraBatchMax {
		fail(fmt.Sprintf("Comparing from %d countries makes %d captures; a batch can hold up to %d. Split it up.", 1+len(compare), len(lines)*(1+len(compare)), hydraBatchMax))
		return
	}
	tx, err := a.db().BeginTx(ctx, nil)
	if err != nil {
		a.fail(w, err)
		return
	}
	defer tx.Rollback()
	var bid int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO hydra_batches (label, default_country, device, created_by) VALUES ($1,$2,$3,$4) RETURNING id`,
		label, cc, device, u.ID).Scan(&bid); err != nil {
		a.fail(w, err)
		return
	}
	ref := fmt.Sprintf("Hydra batch %d", bid)
	if label != "" {
		ref += " · " + label
	}
	total := 0
	for _, l := range lines {
		n, err := insertHydraCaptures(ctx, tx, hydraNew{BatchID: bid, Target: l.Target, Device: device, Ref: clip(ref, 120), By: u.ID}, l.Country, compare)
		if err != nil {
			a.fail(w, err)
			return
		}
		total += n
	}
	if err := tx.Commit(); err != nil {
		a.fail(w, err)
		return
	}
	also := ""
	if len(compare) > 0 {
		also = ", compared with " + strings.ToUpper(strings.Join(compare, ", "))
	}
	a.event(ctx, 0, u.ID, "hydra batch", fmt.Sprintf("Batch %d: %d target(s), default country %s%s, %s", bid, len(lines), strings.ToUpper(cc), also, device))
	a.wakeHydra()
	flash(w, fmt.Sprintf("Queued %d capture(s) as batch %d. This page refreshes while they run.", total, bid))
	http.Redirect(w, r, fmt.Sprintf("/tools/hydra?batch=%d", bid), http.StatusSeeOther)
}

func formIDs(r *http.Request) []int64 {
	var ids []int64
	for _, s := range r.Form["ids"] {
		if id := formID(s); id > 0 && len(ids) < 2000 {
			ids = append(ids, id)
		}
	}
	return ids
}

func (a *App) hydraAction(w http.ResponseWriter, r *http.Request, u *User) {
	ids := formIDs(r)
	ret := safeNext(r.FormValue("return"))
	if !strings.HasPrefix(ret, "/tools/hydra") {
		ret = "/tools/hydra"
	}
	if len(ids) == 0 {
		flashErr(w, "Select at least one capture.")
		http.Redirect(w, r, ret, http.StatusSeeOther)
		return
	}
	switch r.FormValue("action") {
	case "download":
		a.hydraDownload(w, r, u, ids, ret)
	case "link":
		a.hydraLink(w, r, u, ids, ret)
	case "retry":
		a.hydraRetry(w, r, u, ids, ret, "h.case_id IS NULL")
	case "dismiss":
		a.hydraDismiss(w, r, u, ids, ret, "h.case_id IS NULL")
	default:
		flashErr(w, "Choose an action.")
		http.Redirect(w, r, ret, http.StatusSeeOther)
	}
}

func (a *App) hydraDownloadOne(w http.ResponseWriter, r *http.Request, u *User) {
	a.hydraDownload(w, r, u, []int64{formID(r.PathValue("id"))}, "/tools/hydra")
}

// hydraDownload sends the selected captured images (one PNG, or a ZIP of
// PNGs) and then deletes them here, keeping each row as the record.
func (a *App) hydraDownload(w http.ResponseWriter, r *http.Request, u *User, ids []int64, ret string) {
	ctx := r.Context()
	rows, err := a.db().QueryContext(ctx, `SELECT id, filename, sha256, image FROM hydra_captures
		WHERE id = ANY($1::bigint[]) AND case_id IS NULL AND removed_at IS NULL AND status='captured' AND image IS NOT NULL ORDER BY id`, int64Array(ids))
	if err != nil {
		a.fail(w, err)
		return
	}
	type img struct {
		id        int64
		name, sum string
		data      []byte
	}
	var list []img
	for rows.Next() {
		var x img
		rows.Scan(&x.id, &x.name, &x.sum, &x.data)
		list = append(list, x)
	}
	rows.Close()
	if len(list) == 0 {
		flashErr(w, "None of the selected captures has an image to download (they may have failed, still be running, or been downloaded already).")
		http.Redirect(w, r, ret, http.StatusSeeOther)
		return
	}
	var done []int64
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	if len(list) == 1 {
		x := list[0]
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": x.name}))
		w.Header().Set("X-Content-SHA256", x.sum)
		if _, err := w.Write(x.data); err != nil {
			return
		}
		done = append(done, x.id)
	} else {
		name := "hydra-captures-" + time.Now().In(a.tz).Format("2006-01-02-150405") + ".zip"
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
		zw := zip.NewWriter(w)
		used := map[string]int{}
		for _, x := range list {
			n := x.name
			if used[n] > 0 {
				n = strings.TrimSuffix(n, ".png") + fmt.Sprintf("_%d.png", used[n]+1)
			}
			used[x.name]++
			f, err := zw.CreateHeader(&zip.FileHeader{Name: n, Method: zip.Store, Modified: time.Now()})
			if err != nil {
				return
			}
			if _, err := f.Write(x.data); err != nil {
				return
			}
			done = append(done, x.id)
		}
		if err := zw.Close(); err != nil {
			return
		}
	}
	// Written out in full: now delete the images and keep the records.
	a.db().ExecContext(context.WithoutCancel(ctx), `UPDATE hydra_captures SET status='downloaded', image=NULL, removed_at=now(), removed_by=$2
		WHERE id = ANY($1::bigint[]) AND status='captured'`, int64Array(done), u.ID)
	a.event(context.WithoutCancel(ctx), 0, u.ID, "hydra download", fmt.Sprintf("Downloaded and removed %d capture(s) from Hydra", len(done)))
}

func (a *App) hydraLink(w http.ResponseWriter, r *http.Request, u *User, ids []int64, ret string) {
	ctx := r.Context()
	c, err := a.loadCase(ctx, strings.TrimSpace(r.FormValue("case")), u)
	if err != nil {
		flashErr(w, "No case "+clip(strings.TrimSpace(r.FormValue("case")), 40)+" was found. Use the case ID, for example WP-1234.")
		http.Redirect(w, r, ret, http.StatusSeeOther)
		return
	}
	rows, err := a.db().QueryContext(ctx, `SELECT id, target, country, COALESCE(requested_by,0), filename, sha256, COALESCE(result::text,''), image FROM hydra_captures
		WHERE id = ANY($1::bigint[]) AND case_id IS NULL AND removed_at IS NULL AND status='captured' AND image IS NOT NULL ORDER BY id`, int64Array(ids))
	if err != nil {
		a.fail(w, err)
		return
	}
	type img struct {
		id, by                         int64
		target, country, name, sum, rs string
		data                           []byte
	}
	var list []img
	for rows.Next() {
		var x img
		rows.Scan(&x.id, &x.target, &x.country, &x.by, &x.name, &x.sum, &x.rs, &x.data)
		list = append(list, x)
	}
	rows.Close()
	if len(list) == 0 {
		flashErr(w, "None of the selected captures has an image to add (only captured ones can be added to a case).")
		http.Redirect(w, r, ret, http.StatusSeeOther)
		return
	}
	tx, err := a.db().BeginTx(ctx, nil)
	if err != nil {
		a.fail(w, err)
		return
	}
	defer tx.Rollback()
	var names []string
	for _, x := range list {
		res := parseHydraResult([]byte(x.rs))
		fid, err := hydraEvidence(ctx, tx, c.ID, u.ID, x.target, x.country, res, x.name, x.sum, x.data)
		if err != nil {
			a.fail(w, err)
			return
		}
		if _, err := tx.ExecContext(ctx, `UPDATE hydra_captures SET status='linked', linked_case_id=$2, evidence_id=$3, image=NULL, removed_at=now(), removed_by=$4
			WHERE id=$1 AND status='captured'`, x.id, c.ID, fid, u.ID); err != nil {
			a.fail(w, err)
			return
		}
		names = append(names, clip(x.target, 80))
	}
	if err := tx.Commit(); err != nil {
		a.fail(w, err)
		return
	}
	a.event(ctx, c.ID, u.ID, "evidence added", fmt.Sprintf("%d website capture(s) from Hydra: %s", len(list), clip(strings.Join(names, ", "), 600)))
	msg := fmt.Sprintf("Added %d capture(s) to %s as evidence and removed them from Hydra.", len(list), c.Ref)
	if skipped := len(ids) - len(list); skipped > 0 {
		msg += fmt.Sprintf(" %d selected item(s) had no image and were left as they were.", skipped)
	}
	flash(w, msg)
	http.Redirect(w, r, ret, http.StatusSeeOther)
}

// hydraRetry queues the selected captures again, from another country if
// one was chosen. Failed originals are dismissed; captured ones stay.
func (a *App) hydraRetry(w http.ResponseWriter, r *http.Request, u *User, ids []int64, ret, scope string) {
	ctx := r.Context()
	var cc string
	if raw := strings.TrimSpace(r.FormValue("retry_country")); raw != "" {
		var ok bool
		if cc, ok = a.hydraCountry(ctx, raw); !ok {
			flashErr(w, "Choose a country from the list.")
			http.Redirect(w, r, ret, http.StatusSeeOther)
			return
		}
	}
	res, err := a.db().ExecContext(ctx, `INSERT INTO hydra_captures (batch_id, case_id, target, country, device, ref, retry_of, requested_by)
		SELECT h.batch_id, h.case_id, h.target, COALESCE(NULLIF($2,''), h.country), h.device, h.ref, h.id, $3 FROM hydra_captures h
		WHERE h.id = ANY($1::bigint[]) AND h.removed_at IS NULL AND h.status IN ('failed','captured') AND `+scope, int64Array(ids), cc, u.ID)
	if err != nil {
		a.fail(w, err)
		return
	}
	n, _ := res.RowsAffected()
	a.db().ExecContext(ctx, `UPDATE hydra_captures h SET status='dismissed', removed_at=now(), removed_by=$2
		WHERE h.id = ANY($1::bigint[]) AND h.removed_at IS NULL AND h.status='failed' AND `+scope, int64Array(ids), u.ID)
	if n == 0 {
		flashErr(w, "Only failed or captured items can be retried.")
	} else {
		where := "the same country"
		if cc != "" {
			where = strings.ToUpper(cc)
		}
		flash(w, fmt.Sprintf("Queued %d capture(s) again from %s.", n, where))
		a.wakeHydra()
	}
	http.Redirect(w, r, ret, http.StatusSeeOther)
}

func (a *App) hydraDismiss(w http.ResponseWriter, r *http.Request, u *User, ids []int64, ret, scope string) {
	ctx := r.Context()
	rows, err := a.db().QueryContext(ctx, `UPDATE hydra_captures h SET status='dismissed', image=NULL, removed_at=now(), removed_by=$2
		WHERE h.id = ANY($1::bigint[]) AND h.removed_at IS NULL AND `+scope+` RETURNING COALESCE(h.remote_id,''), h.status`, int64Array(ids), u.ID)
	if err != nil {
		a.fail(w, err)
		return
	}
	var remotes []string
	n := 0
	for rows.Next() {
		var rid, st string
		rows.Scan(&rid, &st)
		n++
		if rid != "" {
			remotes = append(remotes, rid)
		}
	}
	rows.Close()
	// Tell the server to forget anything still waiting there (best effort;
	// the sync loop deletes leftovers it finds too).
	if c, ok := newHydraClient(); ok && len(remotes) > 0 {
		go func() {
			bctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			for _, id := range remotes {
				c.delete(bctx, id)
			}
		}()
	}
	flash(w, fmt.Sprintf("Dismissed %d item(s). Their images, if any, were deleted; the records stay in Hydra's history.", n))
	http.Redirect(w, r, ret, http.StatusSeeOther)
}

// hydraView shows a captured image from the inbox in the browser.
func (a *App) hydraView(w http.ResponseWriter, r *http.Request, u *User) {
	var name, sum string
	var data []byte
	err := a.db().QueryRowContext(r.Context(), `SELECT filename, sha256, image FROM hydra_captures WHERE id=$1 AND case_id IS NULL AND removed_at IS NULL AND image IS NOT NULL`,
		formID(r.PathValue("id"))).Scan(&name, &sum, &data)
	if err != nil {
		a.fail(w, errNotFound)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("inline", map[string]string{"filename": name}))
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; img-src 'self'")
	w.Header().Set("X-Content-SHA256", sum)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Write(data)
}

func (a *App) hydraHistory(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	q := r.URL.Query()
	where := []string{"h.removed_at IS NOT NULL"}
	var args []any
	arg := func(v any) string { args = append(args, v); return fmt.Sprintf("$%d", len(args)) }
	if s := strings.TrimSpace(q.Get("q")); s != "" {
		like := arg("%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(investigate.Refang(s)) + "%")
		where = append(where, "(h.target ILIKE "+like+" OR h.sha256 ILIKE "+like+")")
	}
	if s := q.Get("how"); oneOf(s, []string{"downloaded", "linked", "dismissed"}) {
		where = append(where, "h.status="+arg(s))
	}
	if d, err := time.ParseInLocation("2006-01-02", q.Get("from"), a.tz); err == nil {
		where = append(where, "h.removed_at >= "+arg(d))
	}
	if d, err := time.ParseInLocation("2006-01-02", q.Get("to"), a.tz); err == nil {
		where = append(where, "h.removed_at < "+arg(d.AddDate(0, 0, 1)))
	}
	data := map[string]any{"Section": "hydra", "Q": q,
		"Items": a.hydraItems(ctx, "WHERE "+strings.Join(where, " AND ")+" ORDER BY h.removed_at DESC LIMIT 500", args...)}
	a.render(w, r, u, "hydra_history", "Hydra history", data)
}

// ------------------------------------------------------------- case page --

// HydraTarget is something on a case that can be captured.
type HydraTarget struct {
	Value, Source string
	Checked       bool
}

func (a *App) hydraCaseTargets(ctx context.Context, c *Case) []HydraTarget {
	var out []HydraTarget
	seen := map[string]bool{}
	add := func(v, src string, checked bool) {
		if t, err := hydraTarget(v); err == nil && !seen[strings.ToLower(t)] && len(out) < 60 {
			seen[strings.ToLower(t)] = true
			out = append(out, HydraTarget{t, src, checked})
		}
	}
	switch c.Kind {
	case "domain", "url", "ip":
		add(c.Target, "Case target", true)
	}
	for _, s := range a.subdomains(ctx, c.ID) {
		add(s.Name, "Subdomain", false)
	}
	rows, err := a.db().QueryContext(ctx, `SELECT kind, value, sources FROM case_indicators WHERE case_id=$1 AND kind IN ('url','domain','ip')
		ORDER BY CASE kind WHEN 'url' THEN 0 WHEN 'domain' THEN 1 ELSE 2 END, value LIMIT 80`, c.ID)
	if err == nil {
		for rows.Next() {
			var kind, v, src string
			rows.Scan(&kind, &v, &src)
			add(v, src, false)
		}
		rows.Close()
	}
	return out
}

func (a *App) hydraCaseData(ctx context.Context, c *Case) map[string]any {
	d := a.hydraCommon(ctx)
	if !d["HydraOn"].(bool) {
		return d
	}
	d["Targets"] = a.hydraCaseTargets(ctx, c)
	items := a.hydraItems(ctx, `WHERE h.case_id=$1 AND h.removed_at IS NULL ORDER BY h.id DESC LIMIT 50`, c.ID)
	d["Items"] = items
	d["Compares"] = a.hydraCompareGroups(ctx, `h.case_id=$1`, c.ID)
	for _, it := range items {
		if it.Waiting() {
			d["Waiting"] = true
		}
	}
	return d
}

func (a *App) caseCapture(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	ctx := r.Context()
	dest := caseURL(c, "evidence") + "#captures"
	fail := func(msg string) {
		flashErr(w, msg)
		http.Redirect(w, r, dest, http.StatusSeeOther)
	}
	if _, _, ok := hydraConfig(); !ok {
		fail("Hydra isn't set up yet.")
		return
	}
	cc, ok := a.hydraCountry(ctx, r.FormValue("country"))
	if !ok {
		fail("Choose a country from the list.")
		return
	}
	var targets []string
	seen := map[string]bool{}
	raw := append([]string{}, r.Form["target"]...)
	for _, line := range strings.Split(r.FormValue("extra"), "\n") {
		raw = append(raw, line)
	}
	for _, v := range raw {
		if strings.TrimSpace(v) == "" {
			continue
		}
		t, err := hydraTarget(v)
		if err != nil {
			fail(clip(strings.TrimSpace(v), 80) + " " + err.Error() + ".")
			return
		}
		if !seen[strings.ToLower(t)] {
			seen[strings.ToLower(t)] = true
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		fail("Tick at least one target, or type another page or subdomain.")
		return
	}
	if len(targets) > 60 {
		fail("Capture up to 60 targets at a time from a case. Use Tools → Hydra for bigger lists.")
		return
	}
	device := hydraDevice(r.FormValue("device"))
	compare, bad := a.hydraCompareCountries(ctx, r)
	if bad != "" {
		fail(bad)
		return
	}
	tx, err := a.db().BeginTx(ctx, nil)
	if err != nil {
		a.fail(w, err)
		return
	}
	defer tx.Rollback()
	for _, t := range targets {
		if _, err := insertHydraCaptures(ctx, tx, hydraNew{CaseID: c.ID, Target: t, Device: device, Ref: c.Ref, By: u.ID}, cc, compare); err != nil {
			a.fail(w, err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		a.fail(w, err)
		return
	}
	from := strings.ToUpper(cc)
	if len(compare) > 0 {
		from += " and " + strings.ToUpper(strings.Join(compare, ", ")) + " to compare"
	}
	a.event(ctx, c.ID, u.ID, "screenshot requested", fmt.Sprintf("%s from %s (%s)", clip(strings.Join(targets, ", "), 600), from, device))
	a.wakeHydra()
	flash(w, fmt.Sprintf("Capturing %d page(s) from %s. They'll appear in Evidence when done; this page refreshes meanwhile.", len(targets), from))
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func (a *App) caseCaptureAction(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	ids := []int64{formID(r.PathValue("id"))}
	scope := fmt.Sprintf("h.case_id=%d", c.ID)
	dest := caseURL(c, "evidence") + "#captures"
	switch r.FormValue("action") {
	case "retry":
		a.hydraRetry(w, r, u, ids, dest, scope)
	case "dismiss":
		a.hydraDismiss(w, r, u, ids, dest, scope)
	default:
		http.Redirect(w, r, dest, http.StatusSeeOther)
	}
}

// ---------------------------------------------------------------- admin ---

func (a *App) adminHydra(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	base, key, ok := hydraConfig()
	data := map[string]any{"Section": "admin", "Admin": "hydra", "HydraOn": ok, "URL": base, "KeySet": key != "",
		"KeyShort": key != "" && len(key) < 32, "DefaultCountry": hydraDefaultCountry()}
	if ok {
		h, msg := a.hydraHealth(ctx, true)
		data["Health"], data["HealthErr"] = h, msg
		data["Countries"] = a.hydraCountries(ctx)
	}
	var s struct {
		Pending, Queued, Captured, Failed, Day int
		Bytes                                  int64
	}
	a.db().QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE status='pending'), count(*) FILTER (WHERE status='queued'),
		count(*) FILTER (WHERE status='captured'), count(*) FILTER (WHERE status='failed' AND removed_at IS NULL),
		count(*) FILTER (WHERE finished_at > now() - interval '24 hours' AND status IN ('captured','linked','downloaded')),
		COALESCE(sum(length(image)),0) FROM hydra_captures`).Scan(&s.Pending, &s.Queued, &s.Captured, &s.Failed, &s.Day, &s.Bytes)
	data["Stats"] = s
	data["Failures"] = a.hydraItems(ctx, `WHERE h.status='failed' ORDER BY h.finished_at DESC NULLS LAST LIMIT 15`)
	a.render(w, r, u, "admin_hydra", "Hydra capture server", data)
}
