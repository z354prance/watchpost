package web

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// LookupDiff lists what changed between two runs of the same lookup.
type LookupDiff struct {
	Section string
	Added   []string
	Removed []string
	Same    int
}

// flatten turns a lookup result into comparable "section → values" sets.
func flatten(kind string, r map[string]any) map[string][]string {
	out := map[string][]string{}
	switch kind {
	case "dns":
		if recs, ok := r["records"].(map[string]any); ok {
			for typ, vals := range recs {
				for _, v := range asList(vals) {
					out[typ] = append(out[typ], v)
				}
			}
		}
	case "rdap":
		if s, ok := r["summary"].(map[string]any); ok {
			for k, v := range s {
				out["Registration"] = append(out["Registration"], k+": "+fmt.Sprint(v))
			}
		}
		for _, v := range asList(r["entities"]) {
			out["Contacts"] = append(out["Contacts"], v)
		}
	case "network":
		for _, m := range asListAny(r["mappings"]) {
			if mm, ok := m.(map[string]any); ok {
				out["Routes"] = append(out["Routes"], fmt.Sprintf("AS%v %v %v (%v)", mm["asn"], mm["prefix"], mm["as_name"], mm["country"]))
			}
		}
	case "contacts":
		for _, p := range asListAny(r["parties"]) {
			if m, ok := p.(map[string]any); ok {
				line := fmt.Sprint(m["name"])
				for _, e := range asListAny(m["emails"]) {
					line += " <" + fmt.Sprint(e) + ">"
				}
				out[reportRoleNames[fmt.Sprint(m["role"])]] = append(out[reportRoleNames[fmt.Sprint(m["role"])]], line)
			}
		}
	case "reputation":
		out["SpamCop"] = []string{map[bool]string{true: "Listed", false: "Not listed"}[r["listed"] == true]}
	}
	for k := range out {
		sort.Strings(out[k])
	}
	return out
}

func asListAny(v any) []any {
	l, _ := v.([]any)
	return l
}

func asList(v any) []string {
	var out []string
	for _, x := range asListAny(v) {
		out = append(out, fmt.Sprint(x))
	}
	return out
}

func diffLookups(kind string, older, newer map[string]any) []LookupDiff {
	a, b := flatten(kind, older), flatten(kind, newer)
	sections := map[string]bool{}
	for k := range a {
		sections[k] = true
	}
	for k := range b {
		sections[k] = true
	}
	var names []string
	for k := range sections {
		names = append(names, k)
	}
	sort.Strings(names)
	var out []LookupDiff
	for _, s := range names {
		d := LookupDiff{Section: s}
		inA := map[string]bool{}
		for _, v := range a[s] {
			inA[v] = true
		}
		inB := map[string]bool{}
		for _, v := range b[s] {
			inB[v] = true
			if !inA[v] {
				d.Added = append(d.Added, v)
			} else {
				d.Same++
			}
		}
		for _, v := range a[s] {
			if !inB[v] {
				d.Removed = append(d.Removed, v)
			}
		}
		out = append(out, d)
	}
	return out
}

// lookupCompare shows two completed runs of the same lookup side by side.
// With no choice made it compares the newest two.
func (a *App) lookupCompare(w http.ResponseWriter, r *http.Request, u *User) {
	c := a.caseFor(w, r, u)
	if c == nil {
		return
	}
	all := a.lookups(r.Context(), c.ID)
	kind, target := r.URL.Query().Get("kind"), r.URL.Query().Get("target")
	var runs []Lookup
	for _, l := range all {
		if l.Kind == kind && strings.EqualFold(l.Target, target) && l.Status == "done" {
			runs = append(runs, l)
		}
	}
	if len(runs) < 2 {
		flashErr(w, "There need to be at least two completed runs of the same lookup to compare.")
		http.Redirect(w, r, caseURL(c, "investigation"), http.StatusSeeOther)
		return
	}
	pick := func(param string, def Lookup) Lookup {
		id := formID(r.URL.Query().Get(param))
		for _, l := range runs {
			if l.ID == id {
				return l
			}
		}
		return def
	}
	newer, older := pick("b", runs[0]), pick("a", runs[1])
	if older.StartedAt.After(newer.StartedAt) {
		older, newer = newer, older
	}
	diffs := diffLookups(kind, older.Result, newer.Result)
	changed := false
	for _, d := range diffs {
		if len(d.Added)+len(d.Removed) > 0 {
			changed = true
		}
	}
	a.render(w, r, u, "compare", "Compare lookups · "+c.Ref, map[string]any{"Section": "cases", "Case": c, "Kind": kind, "KindName": lookupKinds[kind],
		"Target": target, "Runs": runs, "Older": older, "Newer": newer, "Diffs": diffs, "Changed": changed})
}
