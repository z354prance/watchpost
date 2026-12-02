package web

import (
	"context"
	"sync"
	"time"

	"github.com/lib/pq"
	"github.com/z354prance/watchpost/internal/investigate"
)

// The learning sorter's model is rebuilt from sorter_examples when labels
// change, and at most every ten minutes otherwise.
var sorterState struct {
	sync.Mutex
	model *investigate.SorterModel
	built time.Time
	dirty bool
}

func (a *App) sorterModel(ctx context.Context) *investigate.SorterModel {
	sorterState.Lock()
	defer sorterState.Unlock()
	if sorterState.model != nil && !sorterState.dirty && time.Since(sorterState.built) < 10*time.Minute {
		return sorterState.model
	}
	m := investigate.NewSorterModel()
	rows, err := a.db().QueryContext(ctx, `SELECT label, features, weight FROM sorter_examples WHERE label<>'' ORDER BY labeled_at DESC LIMIT 20000`)
	if err != nil {
		if sorterState.model != nil {
			return sorterState.model
		}
		return m
	}
	defer rows.Close()
	for rows.Next() {
		var label string
		var feats []string
		var w float64
		if rows.Scan(&label, pq.Array(&feats), &w) == nil {
			c := investigate.SortReport
			if label == "junk" {
				c = investigate.SortJunk
			}
			m.Learn(c, feats, w)
		}
	}
	sorterState.model, sorterState.built, sorterState.dirty = m, time.Now(), false
	return m
}

func sorterChanged() {
	sorterState.Lock()
	sorterState.dirty = true
	sorterState.Unlock()
}

// sorterSave keeps a message's features. A label from a person (weight 1)
// replaces one from a rule (weight below 1); an empty label never clears one.
func (a *App) sorterSave(ctx context.Context, watchID int64, key string, caseID int64, feats []string, label string, weight float64, source string) {
	if key == "" || len(feats) == 0 {
		return
	}
	a.db().ExecContext(context.WithoutCancel(ctx), `INSERT INTO sorter_examples (watch_id, remote_key, case_id, features, label, weight, source, labeled_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7, CASE WHEN $5='' THEN NULL ELSE now() END)
		ON CONFLICT (remote_key) DO UPDATE SET
			case_id = COALESCE(EXCLUDED.case_id, sorter_examples.case_id),
			features = EXCLUDED.features,
			label = CASE WHEN EXCLUDED.label<>'' AND (sorter_examples.label='' OR EXCLUDED.weight >= sorter_examples.weight) THEN EXCLUDED.label ELSE sorter_examples.label END,
			weight = CASE WHEN EXCLUDED.label<>'' AND (sorter_examples.label='' OR EXCLUDED.weight >= sorter_examples.weight) THEN EXCLUDED.weight ELSE sorter_examples.weight END,
			source = CASE WHEN EXCLUDED.label<>'' AND (sorter_examples.label='' OR EXCLUDED.weight >= sorter_examples.weight) THEN EXCLUDED.source ELSE sorter_examples.source END,
			labeled_at = CASE WHEN EXCLUDED.label<>'' AND (sorter_examples.label='' OR EXCLUDED.weight >= sorter_examples.weight) THEN now() ELSE sorter_examples.labeled_at END`,
		nullID(watchID), key, nullID(caseID), pq.Array(feats), label, weight, source)
	if label != "" {
		sorterChanged()
	}
}

// sorterTeach records a person's decision about a message already seen,
// found by its key or by the case it opened.
func (a *App) sorterTeach(ctx context.Context, key string, caseID int64, label, source string, onlyIfUnlabelled bool) {
	q := `UPDATE sorter_examples SET label=$1, weight=1, source=$2, labeled_at=now() WHERE (remote_key=$3 OR (case_id=$4 AND $4 > 0))`
	if onlyIfUnlabelled {
		q += ` AND label=''`
	}
	if res, err := a.db().ExecContext(context.WithoutCancel(ctx), q, label, source, key, caseID); err == nil {
		if n, _ := res.RowsAffected(); n > 0 {
			sorterChanged()
		}
	}
}

// SorterStatus is what the watch page says about the sorter.
type SorterStatus struct {
	Reports, Junk float64
	Ready         bool
}

func (a *App) sorterStatus(ctx context.Context) SorterStatus {
	m := a.sorterModel(ctx)
	return SorterStatus{Reports: m.Docs[investigate.SortReport], Junk: m.Docs[investigate.SortJunk], Ready: m.Ready()}
}
