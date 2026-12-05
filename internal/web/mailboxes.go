package web

import (
	"context"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Tools → Mailboxes: the folders your Bronkra key can read, mailbox by
// mailbox (your own and each shared one), with how many messages each holds
// and which are watched. Read-only.

type MailboxFolder struct {
	ID, Name, Path string
	Depth          int
	Total          int
	Watches        []string
	Sent           bool
}

type Mailbox struct {
	Address string
	Own     bool
	Folders []MailboxFolder
	Total   int
	Watched int
}

func (a *App) mailboxesPage(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	data := map[string]any{"Section": "tools"}
	client, account, err := a.mailClient(ctx, u.ID)
	data["Account"] = account
	if err != nil {
		data["Error"] = err.Error()
		a.render(w, r, u, "mailboxes", "Mailboxes", data)
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	folders, err := client.Folders(cctx)
	if err != nil {
		data["Error"] = err.Error()
		a.render(w, r, u, "mailboxes", "Mailboxes", data)
		return
	}
	watches := map[string][]string{}
	if rows, err := a.db().QueryContext(ctx, `SELECT folder_id, name FROM mail_watches WHERE active`); err == nil {
		for rows.Next() {
			var id, name string
			rows.Scan(&id, &name)
			watches[id] = append(watches[id], name)
		}
		rows.Close()
	}
	byBox := map[string]*Mailbox{}
	var order []string
	for _, f := range folders {
		box := strings.ToLower(f.Owner)
		if box == "" {
			box = strings.ToLower(account)
		}
		mb, ok := byBox[box]
		if !ok {
			mb = &Mailbox{Address: box, Own: box == strings.ToLower(account)}
			byBox[box] = mb
			order = append(order, box)
		}
		path := strings.Trim(f.Path, "/")
		depth := strings.Count(path, "/")
		// Shared mounts often repeat the mailbox's own name at the top.
		if !mb.Own && depth > 0 {
			depth--
		}
		mf := MailboxFolder{ID: f.ID, Name: fallback(f.Name, path), Path: path, Depth: depth, Total: f.Total, Watches: watches[f.ID], Sent: isSentFolder(f)}
		mb.Folders = append(mb.Folders, mf)
		mb.Total += f.Total
		if len(mf.Watches) > 0 {
			mb.Watched++
		}
	}
	var boxes []*Mailbox
	for _, k := range order {
		mb := byBox[k]
		sort.SliceStable(mb.Folders, func(i, j int) bool { return strings.ToLower(mb.Folders[i].Path) < strings.ToLower(mb.Folders[j].Path) })
		boxes = append(boxes, mb)
	}
	sort.SliceStable(boxes, func(i, j int) bool {
		if boxes[i].Own != boxes[j].Own {
			return boxes[i].Own
		}
		return boxes[i].Address < boxes[j].Address
	})
	data["Boxes"] = boxes
	a.render(w, r, u, "mailboxes", "Mailboxes", data)
}
