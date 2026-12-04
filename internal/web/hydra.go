package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Hydra background work, inside the web process like the scheduler. One
// replica at a time does it (Postgres advisory lock):
//   - send pending captures to the capture server (client_id = "wp-<id>")
//   - collect finished ones: verify the PNG and its SHA-256, store it (case
//     evidence, or the Hydra inbox), then delete it from the server
//   - notice captures the server has lost, and sends that keep failing

const hydraLockKey = 0x48594452 // "HYDR"

func (a *App) wakeHydra() {
	select {
	case a.hydraWake <- struct{}{}:
	default:
	}
}

func (a *App) runHydra(ctx context.Context) {
	defer a.bg.Done()
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		a.hydraTick(ctx)
		a.hydraWatchTick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-a.hydraWake:
		}
	}
}

func (a *App) hydraTick(ctx context.Context) {
	db := a.db()
	if db == nil {
		return
	}
	client, ok := newHydraClient()
	if !ok {
		return
	}
	var work int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM hydra_captures WHERE status IN ('pending','queued')`).Scan(&work); err != nil || work == 0 {
		return
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return
	}
	defer conn.Close()
	var got bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, hydraLockKey).Scan(&got); err != nil || !got {
		return
	}
	defer conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, hydraLockKey)

	tctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	a.hydraSend(tctx, client)
	a.hydraCollect(tctx, client)
	a.hydraMarkRunning(tctx, client)
	if time.Since(a.hydraCheckedAt) > 10*time.Minute {
		a.hydraCheckLost(tctx, client)
		a.hydraCheckedAt = time.Now()
	}
}

func hydraClientID(id int64) string { return hydraClientIDPre + strconv.FormatInt(id, 10) }

func hydraIDFromClient(cid string) (int64, bool) {
	if !strings.HasPrefix(cid, hydraClientIDPre) {
		return 0, false
	}
	n, err := strconv.ParseInt(cid[len(hydraClientIDPre):], 10, 64)
	return n, err == nil && n > 0
}

func (a *App) hydraSend(ctx context.Context, c *hydraClient) {
	db := a.db()
	rows, err := db.QueryContext(ctx, `SELECT id, target, country, device, ref, send_attempts FROM hydra_captures
		WHERE status='pending' AND (next_send_at IS NULL OR next_send_at <= now()) ORDER BY id LIMIT 500`)
	if err != nil {
		a.log.Printf("hydra: %v", err)
		return
	}
	var items []hydraSubmitItem
	var ids []int64
	attempts := 0
	for rows.Next() {
		var it hydraSubmitItem
		var id int64
		var n int
		rows.Scan(&id, &it.Target, &it.Country, &it.Device, &it.Ref, &n)
		it.ClientID = hydraClientID(id)
		items, ids = append(items, it), append(ids, id)
		attempts = max(attempts, n)
	}
	rows.Close()
	if len(items) == 0 {
		return
	}
	sent, err := c.submit(ctx, items)
	if err != nil {
		var he *hydraError
		if errors.As(err, &he) && he.Status == 400 {
			// The server refused the request as a whole; say why on each item.
			db.ExecContext(ctx, `UPDATE hydra_captures SET status='failed', reason='rejected', detail=$2, finished_at=now()
				WHERE id = ANY($1::bigint[]) AND status='pending'`, int64Array(ids), "The capture server refused this: "+he.Msg)
			a.log.Printf("hydra: submit rejected: %v", err)
			return
		}
		backoff := time.Duration(min(600, 10<<min(attempts, 6))) * time.Second
		db.ExecContext(ctx, `UPDATE hydra_captures SET send_attempts=send_attempts+1, next_send_at=now()+$2::interval, detail=$3
			WHERE id = ANY($1::bigint[]) AND status='pending'`, int64Array(ids), fmt.Sprintf("%d seconds", int(backoff.Seconds())),
			"Waiting for the capture server: "+clip(err.Error(), 200))
		a.log.Printf("hydra: submit failed (%d items): %v", len(items), err)
		return
	}
	for _, s := range sent {
		id, ok := hydraIDFromClient(s.ClientID)
		if !ok || s.ID == "" {
			continue
		}
		res, err := db.ExecContext(ctx, `UPDATE hydra_captures SET status='queued', remote_id=$2, submitted_at=now(), detail=''
			WHERE id=$1 AND status='pending'`, id, s.ID)
		if err != nil {
			a.log.Printf("hydra: %v", err)
			continue
		}
		if n, _ := res.RowsAffected(); n == 0 {
			c.delete(ctx, s.ID) // dismissed while it was being sent
		}
	}
}

type hydraRow struct {
	ID, CaseID, By                         int64
	Target, Country, Status, Ref, Filename string
	Removed                                bool
}

func (a *App) hydraRowByID(ctx context.Context, id int64) (hydraRow, error) {
	var r hydraRow
	var removed sql.NullTime
	err := a.db().QueryRowContext(ctx, `SELECT id, COALESCE(case_id,0), COALESCE(requested_by,0), target, country, status, ref, removed_at
		FROM hydra_captures WHERE id=$1`, id).Scan(&r.ID, &r.CaseID, &r.By, &r.Target, &r.Country, &r.Status, &r.Ref, &removed)
	r.Removed = removed.Valid
	return r, err
}

func (a *App) hydraCollect(ctx context.Context, c *hydraClient) {
	for page := 0; page < 10; page++ {
		list, err := c.finished(ctx, 200)
		if err != nil {
			a.log.Printf("hydra: list finished: %v", err)
			return
		}
		handled := 0
		for _, r := range list {
			id, ok := hydraIDFromClient(r.ClientID)
			if !ok {
				continue // not ours (e.g. a test capture made by hand)
			}
			handled++
			row, err := a.hydraRowByID(ctx, id)
			if err != nil || row.Removed || (row.Status != "pending" && row.Status != "queued") {
				c.delete(ctx, r.ID) // nobody here is waiting for it any more
				continue
			}
			if r.Status == "captured" {
				img, sum, err := c.image(ctx, r.ID, r.SHA256)
				if err != nil {
					var he *hydraError
					if errors.As(err, &he) && (he.Status == 0 || he.Status >= 500) {
						a.log.Printf("hydra: fetch %s: %v", r.ID, err)
						return // try again next round
					}
					a.hydraFailed(ctx, row, r, "invalid_image", "The image did not pass checks on arrival: "+err.Error())
				} else if err := a.hydraStore(ctx, row, r, img, sum); err != nil {
					a.log.Printf("hydra: store %d: %v", row.ID, err)
					return
				}
			} else {
				a.hydraFailed(ctx, row, r, r.Reason, r.Detail)
			}
			if err := c.delete(ctx, r.ID); err != nil {
				a.log.Printf("hydra: delete %s: %v", r.ID, err)
			}
		}
		if len(list) < 200 || handled == 0 {
			return
		}
	}
}

// hydraMarkRunning notes which sent captures the server has started, so the
// pages can tell "capturing now" from "in line".
func (a *App) hydraMarkRunning(ctx context.Context, c *hydraClient) {
	list, err := c.running(ctx)
	if err != nil {
		return
	}
	var ids []int64
	for _, r := range list {
		if id, ok := hydraIDFromClient(r.ClientID); ok {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return
	}
	a.db().ExecContext(ctx, `UPDATE hydra_captures SET started_at=now() WHERE id = ANY($1::bigint[]) AND status='queued' AND started_at IS NULL`, int64Array(ids))
}

// HydraResult is what the capture server reports about a capture.
type HydraResult struct {
	FinalURL    string  `json:"final_url"`
	HTTPStatus  int     `json:"http_status"`
	Title       string  `json:"title"`
	CapturedUTC string  `json:"captured_utc"`
	ExitIP      string  `json:"exit_ip"`
	ExitCountry string  `json:"exit_country"`
	ExitCity    string  `json:"exit_city"`
	ExitRelay   string  `json:"exit_relay"`
	Truncated   bool    `json:"truncated"`
	PageHeight  int     `json:"page_height"`
	Width       int     `json:"width"`
	Height      int     `json:"height"`
	DurationS   float64 `json:"duration_s"`
}

func (h HydraResult) ViewedFrom() string {
	s := h.ExitCountry
	if h.ExitCity != "" {
		s += " (" + h.ExitCity + ")"
	}
	return s
}

func parseHydraResult(raw []byte) HydraResult {
	var h HydraResult
	if len(raw) > 0 {
		json.Unmarshal(raw, &h)
	}
	return h
}

func hydraResultJSON(raw json.RawMessage) any {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var probe map[string]any
	if json.Unmarshal(raw, &probe) != nil {
		return nil
	}
	return []byte(raw)
}

func hydraFileName(name, target string) string {
	if strings.HasPrefix(name, "evidence_") && strings.HasSuffix(name, ".png") {
		return cleanName(name)
	}
	return cleanName("evidence_" + target + ".png")
}

// hydraEvidence puts a captured image into a case as evidence, the same way
// an upload is stored (byte-for-byte, with its SHA-256).
func hydraEvidence(ctx context.Context, tx *sql.Tx, caseID, by int64, target, country string, res HydraResult, name, sum string, img []byte) (int64, error) {
	desc := "Website capture of " + clip(target, 300)
	if res.ExitCountry != "" {
		desc += ", viewed from " + res.ViewedFrom()
	}
	if res.FinalURL != "" && res.FinalURL != target {
		desc += " · landed on " + clip(res.FinalURL, 300)
	}
	note := "Hydra capture"
	if res.ExitIP != "" {
		note += " · exit IP " + res.ExitIP
	}
	if res.ExitRelay != "" {
		note += " (" + res.ExitRelay + ")"
	}
	if res.CapturedUTC != "" {
		note += " · " + strings.Replace(strings.TrimSuffix(res.CapturedUTC, "Z"), "T", " ", 1) + " UTC"
	}
	var byArg any
	if by != 0 {
		byArg = by
	}
	var id int64
	err := tx.QueryRowContext(ctx, `INSERT INTO files (case_id, kind, name, content_type, size, sha256, description, data, uploaded_by, source_note)
		VALUES ($1,'evidence',$2,'image/png',$3,$4,$5,$6,$7,$8) RETURNING id`,
		caseID, name, len(img), sum, clip(desc, 1000), img, byArg, clip(note, 300)).Scan(&id)
	return id, err
}

func (a *App) hydraStore(ctx context.Context, row hydraRow, r hydraRemote, img []byte, sum string) error {
	res := parseHydraResult(r.Result)
	name := hydraFileName(r.Filename, row.Target)
	db := a.db()
	if row.CaseID == 0 {
		_, err := db.ExecContext(ctx, `UPDATE hydra_captures SET status='captured', image=$2, sha256=$3, size=$4, filename=$5, result=$6,
			reason='captured', detail='', finished_at=now() WHERE id=$1 AND status IN ('pending','queued') AND removed_at IS NULL`,
			row.ID, img, sum, len(img), name, hydraResultJSON(r.Result))
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	fileID, err := hydraEvidence(ctx, tx, row.CaseID, row.By, row.Target, row.Country, res, name, sum, img)
	if err != nil {
		return err
	}
	resq, err := tx.ExecContext(ctx, `UPDATE hydra_captures SET status='linked', linked_case_id=case_id, evidence_id=$2, sha256=$3, size=$4,
		filename=$5, result=$6, reason='captured', detail='', finished_at=now(), removed_at=now()
		WHERE id=$1 AND status IN ('pending','queued') AND removed_at IS NULL`, row.ID, fileID, sum, len(img), name, hydraResultJSON(r.Result))
	if err != nil {
		return err
	}
	if n, _ := resq.RowsAffected(); n == 0 {
		return nil // dismissed meanwhile: roll back, keep nothing
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	detail := fmt.Sprintf("%s as seen from %s (%s, SHA-256 %s)", clip(row.Target, 200), orDash(res.ViewedFrom()), formatBytes(int64(len(img))), sum)
	a.event(ctx, row.CaseID, row.By, "screenshot captured", detail)
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func (a *App) hydraFailed(ctx context.Context, row hydraRow, r hydraRemote, reason, detail string) {
	if reason == "" {
		reason = "failed"
	}
	res, err := a.db().ExecContext(ctx, `UPDATE hydra_captures SET status='failed', reason=$2, detail=$3, result=$4, finished_at=now()
		WHERE id=$1 AND status IN ('pending','queued') AND removed_at IS NULL`, row.ID, clip(reason, 60), clip(detail, 500), hydraResultJSON(r.Result))
	if err != nil {
		a.log.Printf("hydra: %v", err)
		return
	}
	if n, _ := res.RowsAffected(); n > 0 && row.CaseID != 0 {
		a.event(ctx, row.CaseID, row.By, "screenshot failed", fmt.Sprintf("%s from %s: %s", clip(row.Target, 200), strings.ToUpper(row.Country), hydraReasonText(reason)))
	}
}

// hydraCheckLost fails captures the server no longer knows about, and sends
// that have been failing for a day.
func (a *App) hydraCheckLost(ctx context.Context, c *hydraClient) {
	db := a.db()
	rows, err := db.QueryContext(ctx, `SELECT id, remote_id FROM hydra_captures WHERE status='queued' AND submitted_at < now() - interval '30 minutes' ORDER BY id LIMIT 50`)
	if err != nil {
		return
	}
	type q struct {
		id     int64
		remote string
	}
	var list []q
	for rows.Next() {
		var x q
		rows.Scan(&x.id, &x.remote)
		list = append(list, x)
	}
	rows.Close()
	for _, x := range list {
		_, err := c.get(ctx, x.remote)
		var he *hydraError
		if errors.As(err, &he) && he.Status == 404 {
			row, err := a.hydraRowByID(ctx, x.id)
			if err == nil {
				a.hydraFailed(ctx, row, hydraRemote{}, "lost", "The capture server no longer has this capture (it was restarted or cleaned up before Watchpost collected it). Retry it.")
			}
		}
	}
	res, _ := db.ExecContext(ctx, `UPDATE hydra_captures SET status='failed', reason='not_sent', finished_at=now(),
		detail='Watchpost could not reach the capture server for a day. ' || detail
		WHERE status='pending' AND send_attempts > 0 AND created_at < now() - interval '24 hours'`)
	if n, _ := res.RowsAffected(); n > 0 {
		a.log.Printf("hydra: gave up sending %d captures after a day", n)
	}
}

var hydraReasons = map[string]string{
	"captured":               "Captured",
	"unreachable":            "The site couldn't be loaded",
	"not_resolving":          "The domain doesn't resolve: likely suspended or deleted",
	"timeout":                "The page did not load in time",
	"proxy_error":            "The exit in that country failed",
	"blocked_destination":    "Private, local or internal address: not visited",
	"egress_check_failed":    "Could not confirm the exit country, so nothing was captured",
	"wrong_country":          "The exit reported a different country, so nothing was captured",
	"wrong_exit":             "The exit check didn't match the chosen exit, so nothing was captured",
	"screenshot_failed":      "The page loaded but the screenshot failed",
	"invalid_image":          "The image did not pass checks",
	"sandbox_error":          "The capture sandbox failed to start",
	"browser_error":          "The browser failed to start",
	"container_failed":       "The capture container failed",
	"no_exit_in_country":     "No exit available in that country",
	"relay_list_unavailable": "The capture server couldn't get its exit list",
	"storage_error":          "The capture server couldn't store the image",
	"internal_error":         "The capture server hit an error",
	"rejected":               "Refused by the capture server",
	"lost":                   "Lost on the capture server",
	"not_sent":               "Never reached the capture server",
}

func hydraReasonText(r string) string {
	if s, ok := hydraReasons[r]; ok {
		return s
	}
	return strings.ReplaceAll(r, "_", " ")
}

func int64Array(ids []int64) string {
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = strconv.FormatInt(id, 10)
	}
	return "{" + strings.Join(s, ",") + "}"
}

// ----------------------------------------------------------- cached info --

func (a *App) hydraCountries(ctx context.Context) []HydraCountry {
	if v, ok := a.cache.Get(ctx, "hydra:countries"); ok {
		var out []HydraCountry
		if json.Unmarshal([]byte(v), &out) == nil && len(out) > 0 {
			return out
		}
	}
	c, ok := newHydraClient()
	if !ok {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	list, err := c.countries(cctx)
	if err != nil || len(list) == 0 {
		return nil
	}
	if b, err := json.Marshal(list); err == nil {
		a.cache.Set(ctx, "hydra:countries", string(b), 6*time.Hour)
	}
	return list
}

func (a *App) hydraCountryNames(ctx context.Context) map[string]string {
	out := map[string]string{}
	for _, c := range a.hydraCountries(ctx) {
		out[c.CC] = c.Country
	}
	return out
}

// hydraHealth asks the server, caching for 30 seconds. err is a plain message.
func (a *App) hydraHealth(ctx context.Context, fresh bool) (*HydraHealth, string) {
	if !fresh {
		if v, ok := a.cache.Get(ctx, "hydra:health"); ok {
			var h HydraHealth
			if strings.HasPrefix(v, "!") {
				return nil, v[1:]
			}
			if json.Unmarshal([]byte(v), &h) == nil {
				return &h, ""
			}
		}
	}
	c, ok := newHydraClient()
	if !ok {
		return nil, "Hydra is not configured."
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	h, err := c.health(cctx)
	if err != nil {
		a.cache.Set(ctx, "hydra:health", "!"+err.Error(), 30*time.Second)
		return nil, err.Error()
	}
	if b, err := json.Marshal(h); err == nil {
		a.cache.Set(ctx, "hydra:health", string(b), 30*time.Second)
	}
	return &h, ""
}
