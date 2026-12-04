package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Merging a duplicate case into another: its emails (with their files and
// analyses), evidence, notes (with their mentions), Hydra captures,
// subdomains, open follow-ups, contact log, tags and watchers move to the
// kept case. The duplicate is closed as "Duplicate", linked to the kept case
// and keeps its own history (events, decisions, letters, exports, lookups,
// checklists), so nothing is lost and both sides say what happened.

var errMergeSelf = errors.New("a case can't be merged into itself")

// mergeCase moves dup's material into keep. It returns what moved, as text.
func (a *App) mergeCase(ctx context.Context, u *User, dup, keep *Case) (string, error) {
	if dup.ID == keep.ID {
		return "", errMergeSelf
	}
	if keep.Status == "closed" {
		return "", fmt.Errorf("%s is closed; reopen it first, or merge the other way round", keep.Ref)
	}
	tx, err := a.db().BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	count := map[string]int64{}
	move := func(label, q string) error {
		res, err := tx.ExecContext(ctx, q, dup.ID, keep.ID)
		if err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			count[label] += n
		}
		return nil
	}
	steps := []struct{ label, q string }{
		{"emails", `UPDATE emails SET case_id=$2 WHERE case_id=$1`},
		{"files", `UPDATE files SET case_id=$2 WHERE case_id=$1`},
		{"", `UPDATE email_analyses SET case_id=$2 WHERE case_id=$1`},
		{"notes", `UPDATE notes SET case_id=$2 WHERE case_id=$1`},
		{"", `UPDATE mentions SET case_id=$2 WHERE case_id=$1`},
		{"captures", `UPDATE hydra_captures SET case_id=$2 WHERE case_id=$1`},
		{"", `UPDATE hydra_captures SET linked_case_id=$2 WHERE linked_case_id=$1`},
		{"follow-ups", `UPDATE followups SET case_id=$2 WHERE case_id=$1 AND done_at IS NULL`},
		{"contact log entries", `UPDATE communications SET case_id=$2 WHERE case_id=$1`},
		{"subdomains", `INSERT INTO case_subdomains (case_id, name, note, added_by)
			SELECT $2, name, note, added_by FROM case_subdomains WHERE case_id=$1 ON CONFLICT DO NOTHING`},
		{"", `INSERT INTO case_tags (case_id, tag) SELECT $2, tag FROM case_tags WHERE case_id=$1 ON CONFLICT DO NOTHING`},
		{"", `INSERT INTO watches (case_id, user_id) SELECT $2, user_id FROM watches WHERE case_id=$1 ON CONFLICT DO NOTHING`},
	}
	for _, s := range steps {
		if err := move(s.label, s.q); err != nil {
			return "", err
		}
	}
	// The kept case also gets the duplicate's target as a subdomain or
	// note when it differs, so nothing reported is lost.
	if dup.Target != "" && !strings.EqualFold(dup.Target, keep.Target) && (dup.Kind == "domain") {
		tx.ExecContext(ctx, `INSERT INTO case_subdomains (case_id, name, note, added_by) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
			keep.ID, strings.ToLower(dup.Target), "Target of merged case "+dup.Ref, u.ID)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE cases SET status='closed', outcome='Duplicate', closed_at=now(),
		summary = summary || $2, version=version+1, updated_at=now() WHERE id=$1`,
		dup.ID, "\n\nMerged into "+keep.Ref+"; its emails, evidence, notes and captures are there now."); err != nil {
		return "", err
	}
	tx.ExecContext(ctx, `UPDATE cases SET updated_at=now(), version=version+1 WHERE id=$1`, keep.ID)
	for _, pair := range [][2]int64{{dup.ID, keep.ID}, {keep.ID, dup.ID}} {
		tx.ExecContext(ctx, `INSERT INTO case_links (case_id, other_id, note, added_by) VALUES ($1,$2,$3,$4)
			ON CONFLICT (case_id, other_id) DO UPDATE SET note=EXCLUDED.note`, pair[0], pair[1], "merged", u.ID)
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	var parts []string
	for _, k := range []string{"emails", "files", "notes", "captures", "subdomains", "follow-ups", "contact log entries"} {
		if n := count[k]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, k))
		}
	}
	moved := strings.Join(parts, ", ")
	if moved == "" {
		moved = "nothing but its tags and watchers"
	}
	a.event(ctx, dup.ID, u.ID, "merged", "into "+keep.Ref+": moved "+moved+"; closed as Duplicate")
	a.event(ctx, keep.ID, u.ID, "merged", dup.Ref+" ("+clip(dup.Title, 120)+") merged in: "+moved)
	a.scheduleIndex(keep.ID)
	a.scheduleIndex(dup.ID)
	return moved, nil
}

func (a *App) caseMerge(w http.ResponseWriter, r *http.Request, u *User) {
	dup := a.caseFor(w, r, u)
	if dup == nil {
		return
	}
	ctx := r.Context()
	into := strings.TrimSpace(r.FormValue("into"))
	keep, err := a.loadCase(ctx, into, u)
	if err != nil {
		flashErr(w, "No open case "+clip(into, 40)+" was found. Use the case ID of the case to keep, for example WP-1234.")
		http.Redirect(w, r, caseURL(dup, ""), http.StatusSeeOther)
		return
	}
	moved, err := a.mergeCase(ctx, u, dup, keep)
	if err != nil {
		flashErr(w, "Not merged: "+err.Error()+".")
		http.Redirect(w, r, caseURL(dup, ""), http.StatusSeeOther)
		return
	}
	flash(w, dup.Ref+" was merged into "+keep.Ref+" (moved "+moved+") and closed as Duplicate.")
	http.Redirect(w, r, caseURL(keep, ""), http.StatusSeeOther)
}

// bulkMerge merges each selected case into the one named.
func (a *App) bulkMerge(ctx context.Context, w http.ResponseWriter, u *User, ids []int64, into string) {
	keep, err := a.loadCase(ctx, strings.TrimSpace(into), u)
	if err != nil {
		flashErr(w, "Enter the case ID to merge the selected cases into, for example WP-1234.")
		return
	}
	var done, failed []string
	for _, id := range ids {
		if id == keep.ID {
			continue
		}
		var ref string
		if a.db().QueryRowContext(ctx, `SELECT ref FROM cases WHERE id=$1`, id).Scan(&ref) != nil {
			continue
		}
		dup, err := a.loadCase(ctx, ref, u)
		if err != nil {
			continue
		}
		if _, err := a.mergeCase(ctx, u, dup, keep); err != nil {
			failed = append(failed, ref+" ("+err.Error()+")")
			continue
		}
		done = append(done, ref)
	}
	msg := fmt.Sprintf("Merged %d case(s) into %s and closed them as Duplicate.", len(done), keep.Ref)
	if len(failed) > 0 {
		flashErr(w, msg+" Not merged: "+strings.Join(failed, "; "))
		return
	}
	flash(w, msg)
}
