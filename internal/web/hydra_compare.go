package web

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strings"
)

// Comparing countries: the same page captured from up to three countries at
// once, shown side by side. The captures share compare_group, the id of the
// first one.

const hydraCompareMax = 2 // extra countries, besides the main one

type hydraNew struct {
	BatchID, CaseID int64
	Target, Device  string
	Ref             string
	By              int64
}

// hydraCompareCountries reads the "compare" fields: up to two more countries.
func (a *App) hydraCompareCountries(ctx context.Context, r *http.Request) ([]string, string) {
	var out []string
	seen := map[string]bool{}
	for _, raw := range r.Form["compare"] {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		cc, ok := a.hydraCountry(ctx, raw)
		if !ok {
			return nil, "Choose the countries to compare from the list."
		}
		if !seen[cc] {
			seen[cc] = true
			out = append(out, cc)
		}
	}
	if len(out) > hydraCompareMax {
		return nil, fmt.Sprintf("Compare with up to %d other countries.", hydraCompareMax)
	}
	return out, ""
}

// insertHydraCaptures queues one target from country, plus one capture from
// each compare country (skipping country itself), grouped to compare. It
// returns how many captures it queued.
func insertHydraCaptures(ctx context.Context, tx *sql.Tx, n hydraNew, country string, compare []string) (int, error) {
	ins := func(cc string, group any) (int64, error) {
		var id int64
		err := tx.QueryRowContext(ctx, `INSERT INTO hydra_captures (batch_id, case_id, target, country, device, ref, requested_by, compare_group)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
			nullID(n.BatchID), nullID(n.CaseID), n.Target, cc, n.Device, n.Ref, n.By, group).Scan(&id)
		return id, err
	}
	var extra []string
	for _, cc := range compare {
		if cc != country {
			extra = append(extra, cc)
		}
	}
	if len(extra) == 0 {
		_, err := ins(country, nil)
		return 1, err
	}
	first, err := ins(country, nil)
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE hydra_captures SET compare_group=id WHERE id=$1`, first); err != nil {
		return 0, err
	}
	for _, cc := range extra {
		if _, err := ins(cc, first); err != nil {
			return 0, err
		}
	}
	return 1 + len(extra), nil
}

// HydraCompare is one comparison as the lists show it.
type HydraCompare struct {
	Group     int64
	Target    string
	Countries string
	Done      int
	Total     int
}

func (a *App) hydraCompareGroups(ctx context.Context, where string, args ...any) []HydraCompare {
	rows, err := a.db().QueryContext(ctx, `SELECT h.compare_group, min(h.target), string_agg(upper(h.country), ' · ' ORDER BY h.id),
		count(*) FILTER (WHERE h.status NOT IN ('pending','queued')), count(*)
		FROM hydra_captures h WHERE h.compare_group IS NOT NULL AND `+where+`
		GROUP BY h.compare_group ORDER BY h.compare_group DESC LIMIT 30`, args...)
	if err != nil {
		a.log.Printf("hydra compares: %v", err)
		return nil
	}
	defer rows.Close()
	var out []HydraCompare
	for rows.Next() {
		var c HydraCompare
		rows.Scan(&c.Group, &c.Target, &c.Countries, &c.Done, &c.Total)
		out = append(out, c)
	}
	return out
}

// HydraCompareCol is one country's column on the compare page.
type HydraCompareCol struct {
	HydraItem
	ImageURL string
	Gone     string // why there's no image any more
}

func (a *App) hydraCompareRender(w http.ResponseWriter, r *http.Request, u *User, items []HydraItem, c *Case) {
	if len(items) == 0 {
		a.fail(w, errNotFound)
		return
	}
	var cols []HydraCompareCol
	waiting := false
	for _, it := range items {
		col := HydraCompareCol{HydraItem: it}
		switch {
		case it.Waiting():
			waiting = true
		case c != nil && it.EvidenceID != 0:
			col.ImageURL = fmt.Sprintf("%s/evidence/%d?view=1", caseURL(c, ""), it.EvidenceID)
		case c == nil && it.HasImage && it.RemovedAt == nil:
			col.ImageURL = fmt.Sprintf("/tools/hydra/%d/view", it.ID)
		case it.Status == "linked" && it.LinkedRef != "":
			col.Gone = "Added to " + it.LinkedRef + " as evidence."
		case it.Status == "downloaded":
			col.Gone = "Downloaded by " + it.RemovedBy + "; the image was then removed."
		case it.Status == "dismissed":
			col.Gone = "Dismissed."
		}
		cols = append(cols, col)
	}
	back, backText := "/tools/hydra", "Hydra"
	if c != nil {
		back, backText = caseURL(c, "evidence"), c.Ref
	}
	section := "hydra"
	if c != nil {
		section = "cases"
	}
	a.render(w, r, u, "hydra_compare", "Compare: "+clip(items[0].Target, 60), map[string]any{
		"Section": section, "Target": items[0].Target, "Cols": cols, "Waiting": waiting, "Back": back, "BackText": backText,
	})
}

func (a *App) hydraCompare(w http.ResponseWriter, r *http.Request, u *User) {
	items := a.hydraItems(r.Context(), `WHERE h.compare_group=$1 AND h.case_id IS NULL ORDER BY h.id`, formID(r.PathValue("group")))
	a.hydraCompareRender(w, r, u, items, nil)
}

func (a *App) caseCaptureCompare(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	items := a.hydraItems(r.Context(), `WHERE h.compare_group=$1 AND h.case_id=$2 ORDER BY h.id`, formID(r.PathValue("group")), c.ID)
	a.hydraCompareRender(w, r, u, items, c)
}
