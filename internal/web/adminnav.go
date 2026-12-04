package web

import "net/http"

// The admin area, laid out like AbuseDesk: a left-hand menu, and an overview
// page that groups the same links with a line about each.

type adminLink struct {
	Key, Title, URL, Desc string
}

type adminGroup struct {
	Name  string
	Links []adminLink
}

var adminGroups = []adminGroup{
	{"People & workload", []adminLink{
		{"users", "Team accounts", "/admin/people", "Give people access, change roles and deactivate accounts. Shows how sign-in, the database and the cache are set up."},
		{"groups", "Working groups", "/admin/groups", "Group investigators so cases can be routed and claimed by team."},
		{"productivity", "Team productivity", "/admin/productivity", "Review assignments, case ages and closures by person."},
	}},
	{"Shared resources", []adminLink{
		{"templates", "Letter templates", "/admin/templates", "Reusable abuse and compliance letters, with fields filled from the case."},
		{"letterhead", "Letterheads", "/admin/letterhead", "The letterheads letters and PDFs are printed on, and which one is the default."},
		{"checklists", "Checklist templates", "/admin/checklists", "Publish reusable investigation checklists."},
		{"notes", "Internal note templates", "/admin/notes", "Note scaffolds investigators can start from, without changing saved notes."},
		{"presets", "Intake presets", "/admin/presets", "Starting points for new cases: type, priority, tags, group and checklist."},
		{"triage", "Intake & triage", "/admin/triage", "Which registrars are ours, how long each kind of request has before it's due, and reply reminders for internal mail."},
	}},
	{"Connections", []adminLink{
		{"ai", "AI connector", "/admin/ai", "The company AI provider and who may use it. The assistant only suggests; nothing is applied without a person."},
		{"mail", "Email & watch folders", "/admin/mail", "Turn on read-only company mail through Bronkra and see every watched folder."},
		{"hydra", "Hydra capture server", "/admin/hydra", "The external server that screenshots websites from a chosen country: its status, queue and recent failures."},
	}},
	{"System & records", []adminLink{
		{"activity", "Audit & archives", "/admin/activity", "Who did what, searchable, with archive downloads."},
		{"config", "Configuration history", "/admin/config", "Every change to shared settings, with before and after."},
		{"storage", "Storage", "/admin/storage", "How much the database, files and lookup results use."},
		{"bin", "Recycle bin", "/admin/bin", "Restore deleted cases or remove them for good."},
	}},
}

// adminPageFor returns the menu entry for a page key, for its heading.
func adminPageFor(key string) adminLink {
	if key == "overview" {
		return adminLink{Key: "overview", Title: "Admin dashboard", URL: "/admin", Desc: "Team management, shared settings and system maintenance in one place."}
	}
	for _, g := range adminGroups {
		for _, l := range g.Links {
			if l.Key == key {
				return l
			}
		}
	}
	return adminLink{Key: key, Title: "Administration"}
}

func (a *App) adminOverview(w http.ResponseWriter, r *http.Request, u *User) {
	a.render(w, r, u, "admin_overview", "Admin dashboard", map[string]any{"Section": "admin", "Admin": "overview", "Groups": adminGroups})
}
