package web

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/z354prance/watchpost/internal/bronkra"
	"github.com/z354prance/watchpost/internal/investigate"
)

// Company mail through the Bronkra API. Read-only: watched folders open
// cases from new mail, and replies to sent letters are matched into case
// conversations. Each investigator uses their own key.

type MailSettings struct {
	Enabled      bool
	URL          string
	AllowPrivate bool
	Replies      bool
}

func (a *App) mailSettings(ctx context.Context) MailSettings {
	s := MailSettings{URL: bronkra.DefaultBaseURL, Replies: true}
	a.db().QueryRowContext(ctx, `SELECT bronkra_enabled, bronkra_url, bronkra_allow_private, bronkra_replies FROM app_settings LIMIT 1`).
		Scan(&s.Enabled, &s.URL, &s.AllowPrivate, &s.Replies)
	return s
}

func (s MailSettings) config() bronkra.Config {
	return bronkra.Config{BaseURL: s.URL, AllowPrivate: s.AllowPrivate}
}

type MailKey struct {
	Account, Scopes, RepliesNote string
	CheckedAt                    time.Time
	RepliesCheckedAt             *time.Time
}

func (a *App) mailKeyInfo(ctx context.Context, userID int64) *MailKey {
	var k MailKey
	var rc sql.NullTime
	if a.db().QueryRowContext(ctx, `SELECT account, scopes, checked_at, replies_checked_at, replies_note FROM user_mail_keys WHERE user_id=$1`, userID).
		Scan(&k.Account, &k.Scopes, &k.CheckedAt, &rc, &k.RepliesNote) != nil {
		return nil
	}
	k.RepliesCheckedAt = nullTime(rc)
	return &k
}

var errNoMailKey = errors.New("no Bronkra key is saved for this person")

// mailClient opens a Bronkra client with one investigator's saved key.
func (a *App) mailClient(ctx context.Context, userID int64) (*bronkra.Client, string, error) {
	s := a.mailSettings(ctx)
	if !s.Enabled {
		return nil, "", errors.New("company mail through Bronkra is turned off (Admin → Mail)")
	}
	var sealed []byte
	var account string
	var active bool
	if err := a.db().QueryRowContext(ctx, `SELECT k.credential, k.account, u.active FROM user_mail_keys k JOIN users u ON u.id=k.user_id WHERE k.user_id=$1`, userID).
		Scan(&sealed, &account, &active); err != nil {
		return nil, "", errNoMailKey
	}
	if !active {
		return nil, "", errors.New("the key belongs to a deactivated person")
	}
	key, err := a.open(sealed)
	if err != nil {
		return nil, "", errors.New("the saved Bronkra key can't be opened (AI_ENCRYPTION_KEY changed?); save it again on Account")
	}
	c, err := bronkra.New(s.config(), key)
	return c, account, err
}

// mailKeySave checks a key with Bronkra (who it belongs to, what it may do)
// and stores it encrypted. Keys that can change or delete mail are refused.
func (a *App) mailKeySave(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	back := "/account#bronkra"
	defer http.Redirect(w, r, back, http.StatusSeeOther)
	switch r.FormValue("action") {
	case "remove":
		a.db().ExecContext(ctx, `DELETE FROM user_mail_keys WHERE user_id=$1`, u.ID)
		var n int
		a.db().QueryRowContext(ctx, `SELECT count(*) FROM mail_watches WHERE owner_id=$1 AND active`, u.ID).Scan(&n)
		a.db().ExecContext(ctx, `UPDATE mail_watches SET active=false, last_note='Paused: the owner removed their Bronkra key.' WHERE owner_id=$1 AND active`, u.ID)
		msg := "Your Bronkra key was removed."
		if n > 0 {
			msg += fmt.Sprintf(" %d watched folder(s) that used it were paused.", n)
		}
		flash(w, msg)
		return
	case "replies":
		if !a.cache.Allow(ctx, fmt.Sprintf("bronkra:replies:%d", u.ID), 4, 10*time.Minute) {
			flashErr(w, "Checked a few times already. Replies are also checked automatically every 5 minutes.")
			return
		}
		n, err := a.checkReplies(ctx, u.ID)
		if err != nil {
			flashErr(w, "Checking for replies stopped: "+err.Error())
		} else {
			flash(w, fmt.Sprintf("Checked Bronkra for replies: %d new.", n))
		}
		return
	}
	s := a.mailSettings(ctx)
	if !s.Enabled {
		flashErr(w, "Company mail through Bronkra is turned off. An administrator can turn it on under Admin → Mail.")
		return
	}
	if len(a.aiKeyKey()) == 0 {
		flashErr(w, "Keys can't be saved until an administrator sets an AI_ENCRYPTION_KEY secret of at least 32 characters in Vibe.")
		return
	}
	key := strings.TrimSpace(r.FormValue("key"))
	client, err := bronkra.New(s.config(), key)
	if err != nil {
		flashErr(w, err.Error())
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	me, err := client.Me(cctx)
	if err == nil {
		err = bronkra.CheckScopes(me.Scopes)
	}
	if err == nil && !bronkra.ValidAddress(me.Account) {
		err = errors.New("Bronkra did not say which account this key belongs to.")
	}
	if err != nil {
		flashErr(w, err.Error()+" The key was not saved.")
		return
	}
	sealed, err := a.seal(key)
	if err != nil {
		flashErr(w, "The key could not be encrypted: "+err.Error())
		return
	}
	scopes := clip(strings.Join(me.Scopes, ", "), 1000)
	if _, err := a.db().ExecContext(ctx, `INSERT INTO user_mail_keys (user_id, credential, account, scopes) VALUES ($1,$2,$3,$4)
		ON CONFLICT (user_id) DO UPDATE SET credential=EXCLUDED.credential, account=EXCLUDED.account, scopes=EXCLUDED.scopes, checked_at=now()`,
		u.ID, sealed, me.Account, scopes); err != nil {
		a.fail(w, err)
		return
	}
	a.event(ctx, 0, u.ID, "Bronkra key saved", me.Account+" · "+scopes)
	flash(w, "Bronkra key saved for "+me.Account+" ("+scopes+").")
}

// ---- Admin ----------------------------------------------------------------

func (a *App) adminMail(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	a.render(w, r, u, "admin_mail", "Mail", map[string]any{"Section": "admin", "Admin": "mail", "S": a.mailSettings(ctx),
		"Watches": a.mailWatches(ctx, 0), "Keys": a.mailKeyCount(ctx), "CanSeal": len(a.aiKeyKey()) > 0, "Default": bronkra.DefaultBaseURL})
}

func (a *App) mailKeyCount(ctx context.Context) int {
	var n int
	a.db().QueryRowContext(ctx, `SELECT count(*) FROM user_mail_keys`).Scan(&n)
	return n
}

func (a *App) adminMailSave(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	defer http.Redirect(w, r, "/admin/mail", http.StatusSeeOther)
	cfg, err := bronkra.Normalize(bronkra.Config{BaseURL: r.FormValue("url"), AllowPrivate: r.FormValue("allow_private") == "on"})
	if err != nil {
		flashErr(w, err.Error())
		return
	}
	before := a.snapshotRow(ctx, `SELECT bronkra_enabled, bronkra_url, bronkra_allow_private, bronkra_replies FROM app_settings WHERE $1::int=1 LIMIT 1`, 1)
	if _, err := a.db().ExecContext(ctx, `UPDATE app_settings SET bronkra_enabled=$1, bronkra_url=$2, bronkra_allow_private=$3, bronkra_replies=$4`,
		r.FormValue("enabled") == "on", cfg.BaseURL, cfg.AllowPrivate, r.FormValue("replies") == "on"); err != nil {
		a.fail(w, err)
		return
	}
	a.configChange(ctx, u, "Mail", "Bronkra", before, a.snapshotRow(ctx, `SELECT bronkra_enabled, bronkra_url, bronkra_allow_private, bronkra_replies FROM app_settings WHERE $1::int=1 LIMIT 1`, 1))
	flash(w, "Mail settings saved. Nothing was contacted.")
}

// ---- Watched folders ---------------------------------------------------------

type MailWatch struct {
	ID            int64
	Name          string
	OwnerID       int64
	Owner         string
	FolderID      string
	FolderPath    string
	EveryMinutes  int
	Priority      string
	GroupID       int64
	AssignOwner   bool
	Tags          string
	ChecklistID   int64
	StartAfter    time.Time
	Active        bool
	NextCheck     time.Time
	LastCheck     *time.Time
	LastNote      string
	Failures      int
	CreatedAt     time.Time
	Created       int // cases opened in the last 30 days
	Address       string
	InboxKind     string
	LetterheadID  int64
	Subfolders    bool
	JunkFilter    string // off, standard or strict
	AIWriteup     bool
	IgnoreSenders string
	Recent        []FolderItem
}

type FolderItem struct {
	Outcome, Note, Subject, Sender, CaseRef, Key string
	HandledAt                                    time.Time
}

var watchCols = `w.id, w.name, w.owner_id, ` + who("u") + `, w.folder_id, w.folder_path, w.every_minutes, w.priority, COALESCE(w.group_id,0), w.assign_owner,
	w.tags, COALESCE(w.checklist_id,0), w.start_after, w.active, w.next_check, w.last_check, w.last_note, w.failures, w.created_at,
	(SELECT count(*) FROM mail_watch_items i WHERE i.watch_id=w.id AND i.outcome='created' AND i.handled_at > now() - interval '30 days'),
	w.address, w.inbox_kind, COALESCE(w.letterhead_id,0), w.include_subfolders, w.junk_filter, w.ignore_senders, w.ai_writeup`

func (m *MailWatch) InboxLabel() string {
	return map[string]string{"abuse": "Abuse inbox", "compliance": "Compliance inbox", "other": "Inbox"}[m.InboxKind]
}

var inboxKinds = []string{"abuse", "compliance", "other"}

func scanWatch(sc interface{ Scan(...any) error }) (MailWatch, error) {
	var m MailWatch
	var last sql.NullTime
	err := sc.Scan(&m.ID, &m.Name, &m.OwnerID, &m.Owner, &m.FolderID, &m.FolderPath, &m.EveryMinutes, &m.Priority, &m.GroupID, &m.AssignOwner,
		&m.Tags, &m.ChecklistID, &m.StartAfter, &m.Active, &m.NextCheck, &last, &m.LastNote, &m.Failures, &m.CreatedAt, &m.Created,
		&m.Address, &m.InboxKind, &m.LetterheadID, &m.Subfolders, &m.JunkFilter, &m.IgnoreSenders, &m.AIWriteup)
	m.LastCheck = nullTime(last)
	return m, err
}

// mailWatches lists watches: all of them, or one owner's when owner > 0.
func (a *App) mailWatches(ctx context.Context, owner int64) []MailWatch {
	rows, err := a.db().QueryContext(ctx, `SELECT `+watchCols+` FROM mail_watches w JOIN users u ON u.id=w.owner_id WHERE $1::bigint=0 OR w.owner_id=$1 ORDER BY w.name`, owner)
	if err != nil {
		a.log.Print(err)
		return nil
	}
	defer rows.Close()
	var out []MailWatch
	for rows.Next() {
		if m, err := scanWatch(rows); err == nil {
			out = append(out, m)
		}
	}
	return out
}

func (a *App) mailWatch(ctx context.Context, id int64) *MailWatch {
	m, err := scanWatch(a.db().QueryRowContext(ctx, `SELECT `+watchCols+` FROM mail_watches w JOIN users u ON u.id=w.owner_id WHERE w.id=$1`, id))
	if err != nil {
		return nil
	}
	rows, err := a.db().QueryContext(ctx, `SELECT i.outcome, i.note, i.subject, i.sender, COALESCE(c.ref,''), i.remote_key, i.handled_at FROM mail_watch_items i
		LEFT JOIN cases c ON c.id=i.case_id WHERE i.watch_id=$1 AND i.note <> 'In the folder before the watch started' ORDER BY i.handled_at DESC LIMIT 50`, id)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var it FolderItem
			rows.Scan(&it.Outcome, &it.Note, &it.Subject, &it.Sender, &it.CaseRef, &it.Key, &it.HandledAt)
			m.Recent = append(m.Recent, it)
		}
	}
	return &m
}

// canManageWatch: the owner or an administrator.
func canManageWatch(u *User, m *MailWatch) bool {
	return m != nil && (u.IsAdmin() || m.OwnerID == u.ID)
}

func (a *App) mailWatchesPage(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	owner := u.ID
	if u.IsAdmin() {
		owner = 0
	}
	data := map[string]any{"Section": "watches", "Watches": a.mailWatches(ctx, owner), "S": a.mailSettings(ctx), "Key": a.mailKeyInfo(ctx, u.ID),
		"Sorter": a.sorterStatus(ctx), "AIForMe": a.aiAvailable(ctx, u)}
	if id := formID(r.URL.Query().Get("open")); id > 0 {
		if m := a.mailWatch(ctx, id); canManageWatch(u, m) {
			data["Open"] = m
			data["CanManageOpen"] = canManageWatch(u, m)
		}
	}
	a.render(w, r, u, "mail_watches", "Watched folders", data)
}

// mailWatchForm lists the creator's folders live from Bronkra.
func (a *App) mailWatchForm(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	data := map[string]any{"Section": "watches", "Priorities": priorities, "Groups": a.groups(ctx), "Checklists": a.checklistTemplates(ctx, true),
		"Every": []int{5, 15, 30, 60}, "InboxKinds": inboxKinds, "Letterheads": a.letterheads(ctx, true)}
	edit := &MailWatch{EveryMinutes: 15, Priority: "normal", Active: true, OwnerID: u.ID, InboxKind: "abuse"}
	if id := formID(r.URL.Query().Get("id")); id > 0 {
		m := a.mailWatch(ctx, id)
		if !canManageWatch(u, m) {
			http.NotFound(w, r)
			return
		}
		edit = m
	} else if f := r.URL.Query().Get("folder"); f != "" {
		edit.FolderID = clip(f, 200) // from Tools → Mailboxes
	}
	data["Edit"] = edit
	client, account, err := a.mailClient(ctx, edit.OwnerID)
	data["Account"] = account
	if err == nil {
		cctx, cancel := context.WithTimeout(ctx, 40*time.Second)
		defer cancel()
		var folders []bronkra.Folder
		folders, err = client.Folders(cctx)
		// Each mailbox's folders together, parents before the folders inside them.
		sort.SliceStable(folders, func(i, j int) bool {
			oi, oj := strings.ToLower(folders[i].Owner), strings.ToLower(folders[j].Owner)
			if oi != oj {
				return oi < oj
			}
			return strings.ToLower(folders[i].Path) < strings.ToLower(folders[j].Path)
		})
		data["Folders"] = folders
	}
	if err != nil {
		data["FolderError"] = err.Error()
	}
	a.render(w, r, u, "mail_watch_edit", "Watch a folder", data)
}

func (a *App) mailWatchSave(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	id := formID(r.FormValue("id"))
	var m *MailWatch
	if id > 0 {
		if m = a.mailWatch(ctx, id); !canManageWatch(u, m) {
			http.NotFound(w, r)
			return
		}
	}
	back := "/mail-watches"
	if id > 0 {
		back = fmt.Sprintf("/mail-watches?open=%d", id)
	}
	switch r.FormValue("action") {
	case "pause", "resume":
		a.db().ExecContext(ctx, `UPDATE mail_watches SET active=$1, failures=0, next_check=now(), last_note=CASE WHEN $1 THEN '' ELSE 'Paused by '||$3 END WHERE id=$2`,
			r.FormValue("action") == "resume", id, u.Display())
		a.event(ctx, 0, u.ID, "watched folder "+r.FormValue("action")+"d", m.Name)
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	case "check":
		a.db().ExecContext(ctx, `UPDATE mail_watches SET next_check=now() WHERE id=$1 AND active`, id)
		flash(w, "The folder will be checked within a minute.")
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	case "import":
		// "Open a case anyway" for a message that was skipped.
		key := r.FormValue("item")
		var outcome string
		if a.db().QueryRowContext(ctx, `SELECT outcome FROM mail_watch_items WHERE watch_id=$1 AND remote_key=$2`, id, key).Scan(&outcome) != nil || (outcome != "junk" && outcome != "skipped") {
			flash(w, "That message isn't waiting for a decision.")
			http.Redirect(w, r, back, http.StatusSeeOther)
			return
		}
		rid, err := a.importAnyway(ctx, m, key, u)
		if err != nil {
			flashErr(w, "Couldn't move it to Mail review: "+err.Error())
			http.Redirect(w, r, back, http.StatusSeeOther)
			return
		}
		flash(w, "Moved to Mail review: read it and create a case or add it to one.")
		http.Redirect(w, r, fmt.Sprintf("/mail-review/%d", rid), http.StatusSeeOther)
		return
	case "ignore":
		// "Ignore this sender" from a message in the list.
		sender := strings.ToLower(strings.TrimSpace(r.FormValue("sender")))
		if addr := parseAddrs(sender); len(addr) > 0 {
			sender = strings.ToLower(addr[0])
		}
		if r.FormValue("scope") == "domain" {
			if _, d, ok := strings.Cut(sender, "@"); ok {
				sender = "@" + d
			}
		}
		if sender == "" || !strings.Contains(sender, "@") {
			http.Redirect(w, r, back, http.StatusSeeOther)
			return
		}
		if key := r.FormValue("item"); key != "" {
			a.sorterTeach(ctx, key, 0, "junk", "ignored sender", false)
		}
		list := cleanSenderList(m.IgnoreSenders + "\n" + sender)
		a.db().ExecContext(ctx, `UPDATE mail_watches SET ignore_senders=$2 WHERE id=$1`, id, clip(list, 4000))
		a.configChange(ctx, u, "watched folder ignore list", m.Name, m.IgnoreSenders, list)
		flash(w, "No more cases from "+sender+" on this watch.")
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	case "delete":
		a.db().ExecContext(ctx, `DELETE FROM mail_watches WHERE id=$1`, id)
		a.event(ctx, 0, u.ID, "watched folder removed", m.Name+" · "+m.FolderPath)
		flash(w, "Stopped watching "+m.FolderPath+". Cases it opened are kept.")
		http.Redirect(w, r, "/mail-watches", http.StatusSeeOther)
		return
	}
	owner := u.ID
	if m != nil {
		owner = m.OwnerID
	}
	folderID, rest, _ := strings.Cut(r.FormValue("folder"), "|")
	folderPath, folderOwner, _ := strings.Cut(rest, "|")
	name := clip(strings.TrimSpace(r.FormValue("name")), 120)
	if folderID == "" || folderPath == "" {
		flashErr(w, "Choose a folder to watch.")
		http.Redirect(w, r, "/mail-watches/new", http.StatusSeeOther)
		return
	}
	if name == "" {
		name = folderPath
	}
	every := int(formID(r.FormValue("every")))
	if !containsInt([]int{5, 15, 30, 60}, every) {
		every = 15
	}
	prio := r.FormValue("priority")
	if !oneOf(prio, priorities) {
		prio = "normal"
	}
	address := strings.ToLower(strings.TrimSpace(r.FormValue("address")))
	if address == "" {
		// The shared mailbox's own address, or the key owner's account.
		address = strings.ToLower(folderOwner)
		if address == "" {
			if k := a.mailKeyInfo(ctx, owner); k != nil {
				address = strings.ToLower(k.Account)
			}
		}
	}
	if address != "" && !bronkra.ValidAddress(address) {
		flashErr(w, "Enter the address this inbox receives mail on, like abuse@example.com.")
		http.Redirect(w, r, "/mail-watches/new", http.StatusSeeOther)
		return
	}
	inboxKind := r.FormValue("inbox_kind")
	if !oneOf(inboxKind, inboxKinds) {
		inboxKind = "abuse"
	}
	var tags []string
	for _, t := range strings.Split(r.FormValue("tags"), ",") {
		if t = normTag(t); t != "" {
			tags = append(tags, t)
		}
	}
	args := []any{name, owner, clip(folderID, 200), clip(folderPath, 500), every, prio, nullID(formID(r.FormValue("group"))), r.FormValue("assign_owner") == "on",
		strings.Join(tags, ","), nullID(formID(r.FormValue("checklist"))), address, inboxKind, nullID(formID(r.FormValue("letterhead"))),
		r.FormValue("subfolders") == "on", junkLevel(r.FormValue("junk")), clip(cleanSenderList(r.FormValue("ignore")), 4000), r.FormValue("aiwriteup") == "on"}
	if id > 0 {
		args = append(args, id)
		_, err := a.db().ExecContext(ctx, `UPDATE mail_watches SET name=$1, owner_id=$2, folder_id=$3, folder_path=$4, every_minutes=$5, priority=$6, group_id=$7,
			assign_owner=$8, tags=$9, checklist_id=$10, address=$11, inbox_kind=$12, letterhead_id=$13, include_subfolders=$14, junk_filter=$15, ignore_senders=$16, ai_writeup=$17, next_check=now() WHERE id=$18`, args...)
		if err != nil {
			a.fail(w, err)
			return
		}
		a.event(ctx, 0, u.ID, "watched folder updated", name+" · "+folderPath)
		flash(w, "Saved.")
	} else {
		start := time.Now()
		if r.FormValue("backfill") == "7" {
			start = start.AddDate(0, 0, -7)
		}
		args = append(args, start, u.ID)
		if err := a.db().QueryRowContext(ctx, `INSERT INTO mail_watches (name, owner_id, folder_id, folder_path, every_minutes, priority, group_id, assign_owner, tags, checklist_id,
			address, inbox_kind, letterhead_id, include_subfolders, junk_filter, ignore_senders, ai_writeup, start_after, created_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19) RETURNING id`, args...).Scan(&id); err != nil {
			a.fail(w, err)
			return
		}
		a.event(ctx, 0, u.ID, "watched folder added", name+" · "+folderPath)
		flash(w, "Watching "+folderPath+". The first check runs within a minute.")
		back = fmt.Sprintf("/mail-watches?open=%d", id)
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// fromWatchedFolder reports whether a message in a case was brought in by a
// watched folder (so its complete copy should fill in the attachments).
func (a *App) fromWatchedFolder(ctx context.Context, caseID int64, messageID string) bool {
	if strings.TrimSpace(messageID) == "" {
		return false
	}
	var ok bool
	a.db().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM mail_watch_items WHERE case_id=$1 AND message_id=$2)`, caseID, strings.TrimSpace(messageID)).Scan(&ok)
	return ok
}

// ---- Runner ------------------------------------------------------------------

// runDueMailWatches claims due watches (safe across replicas) and checks them.
func (a *App) runDueMailWatches(ctx context.Context) {
	db := a.db()
	if db == nil {
		return
	}
	var enabled bool
	db.QueryRowContext(ctx, `SELECT bronkra_enabled FROM app_settings LIMIT 1`).Scan(&enabled)
	if !enabled {
		return
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT id FROM mail_watches WHERE active AND next_check <= now() ORDER BY next_check LIMIT 3 FOR UPDATE SKIP LOCKED`)
	if err != nil {
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		rows.Scan(&id)
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		tx.ExecContext(ctx, `UPDATE mail_watches SET next_check = now() + make_interval(mins => every_minutes) WHERE id=$1`, id)
	}
	if tx.Commit() != nil {
		return
	}
	for _, id := range ids {
		a.bg.Add(1)
		go func(id int64) {
			defer a.bg.Done()
			c, cancel := context.WithTimeout(a.bgCtx, 4*time.Minute)
			defer cancel()
			a.checkWatch(c, id)
		}(id)
	}
}

// Per check, at most this many new messages are imported and this many
// Bronkra calls made (Bronkra allows 120 a minute per key).
const (
	watchMessagesPerRun = 15
	watchCallsPerRun    = 80
)

func (a *App) checkWatch(ctx context.Context, id int64) {
	m := a.mailWatch(ctx, id)
	if m == nil || !m.Active {
		return
	}
	note, failed := a.runWatch(ctx, m)
	db := a.db()
	ctx = context.WithoutCancel(ctx)
	if failed {
		// Back off after repeated failures; pause after a day of them.
		db.ExecContext(ctx, `UPDATE mail_watches SET last_check=now(), last_note=$2, failures=failures+1,
			next_check = now() + make_interval(mins => LEAST(every_minutes * (failures+2), 240)),
			active = failures+1 < 48 WHERE id=$1`, id, clip(note, 500))
		return
	}
	db.ExecContext(ctx, `UPDATE mail_watches SET last_check=now(), last_note=$2, failures=0 WHERE id=$1`, id, clip(note, 500))
}

func (a *App) runWatch(ctx context.Context, m *MailWatch) (string, bool) {
	client, _, err := a.mailClient(ctx, m.OwnerID)
	if err != nil {
		return "Not checked: " + err.Error(), true
	}
	db := a.db()
	calls := 0
	// Zimbra's after: is by day, so look from the day before and let the
	// list of handled messages stop repeats.
	query := "after:" + m.StartAfter.In(a.tz).AddDate(0, 0, -1).Format("01/02/2006")
	firstRun := m.LastCheck == nil && m.StartAfter.After(m.CreatedAt.Add(-time.Minute))
	var fresh []bronkra.Found
	for offset := 0; offset >= 0 && calls < 10; {
		calls++
		page, next, err := client.InFolder(ctx, m.FolderID, query, m.Subfolders, offset, 50)
		if err != nil {
			return "Not checked: " + err.Error(), true
		}
		known := 0
		for _, f := range page {
			var seen bool
			db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM mail_watch_items WHERE watch_id=$1 AND remote_key=$2)`, m.ID, watchKey(f)).Scan(&seen)
			if seen {
				known++
			} else {
				fresh = append(fresh, f)
			}
		}
		// Results are newest first: a page of messages already handled means
		// everything older has been handled too.
		if len(page) == 0 || known == len(page) || next <= offset {
			break
		}
		offset = next
	}
	if firstRun {
		// Mail already in the folder when the watch started is noted, not imported.
		for _, f := range fresh {
			db.ExecContext(ctx, `INSERT INTO mail_watch_items (watch_id, remote_key, outcome, note, subject, sender) VALUES ($1,$2,'skipped','In the folder before the watch started',$3,$4) ON CONFLICT DO NOTHING`,
				m.ID, watchKey(f), clip(f.Subject, 300), clip(f.From, 300))
		}
		return fmt.Sprintf("Started. %d message(s) already in the folder were left alone; new mail will open cases.", len(fresh)), false
	}
	// Oldest first, so conversations are built in order.
	for i, j := 0, len(fresh)-1; i < j; i, j = i+1, j-1 {
		fresh[i], fresh[j] = fresh[j], fresh[i]
	}
	created, added, dups, failed, junk := 0, 0, 0, 0, 0
	var lastErr error
	for i, f := range fresh {
		if i >= watchMessagesPerRun || calls >= watchCallsPerRun {
			break
		}
		outcome, err := a.importWatched(ctx, m, client, f, &calls, false)
		switch {
		case err != nil:
			failed++
			lastErr = err
			var be *bronkra.Error
			if errors.As(err, &be) && (be.Code == "rate_limited" || be.Code == "invalid_token" || be.Code == "signin_required" || be.Code == "network") {
				// Stop now and try again next time; nothing was recorded for this message.
				return fmt.Sprintf("Stopped after %d new case(s): %s", created, err.Error()), created == 0 && added == 0
			}
		case outcome == "created":
			created++
		case outcome == "added":
			added++
		case outcome == "duplicate":
			dups++
		case outcome == "junk":
			junk++
		}
	}
	note := fmt.Sprintf("%d new case(s), %d added to existing cases", created, added)
	if dups > 0 {
		note += fmt.Sprintf(", %d already in a case", dups)
	}
	if junk > 0 {
		note += fmt.Sprintf(", %d skipped as junk", junk)
	}
	if failed > 0 {
		note += fmt.Sprintf(", %d failed (%v)", failed, lastErr)
	}
	if len(fresh) > watchMessagesPerRun {
		note += fmt.Sprintf(". %d more will be handled on the next checks", len(fresh)-watchMessagesPerRun)
	}
	return note + ".", false
}

func watchKey(f bronkra.Found) string { return "bronkra:" + strings.ToLower(f.Mailbox) + ":" + f.ID }

const shortenedNote = "Shortened: Bronkra returns at most 30,000 characters of a message's source, so this copy and its attachments are incomplete. Upload the complete .eml (from Bronkra or your mail program) under Correspondence to replace it and copy every attachment exactly."

// importWatched handles one new message: it records it in the case of its
// conversation, or opens a new case, then copies its attachments.
func (a *App) importWatched(ctx context.Context, m *MailWatch, client *bronkra.Client, f bronkra.Found, calls *int, force bool) (string, error) {
	db := a.db()
	record := func(outcome, note, msgID, subject, sender string, caseID int64) {
		db.ExecContext(context.WithoutCancel(ctx), `INSERT INTO mail_watch_items (watch_id, remote_key, message_id, case_id, outcome, note, subject, sender)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`, m.ID, watchKey(f), clip(msgID, 500), nullID(caseID), outcome, clip(note, 1000), clip(subject, 300), clip(sender, 300))
	}
	*calls++
	source, truncated, err := client.Original(ctx, f.ID)
	if err != nil {
		var be *bronkra.Error
		if errors.As(err, &be) && be.Code == "tool_error" {
			record("failed", err.Error(), "", f.Subject, f.From, 0)
		}
		return "", err
	}
	raw := []byte(source)
	an := investigate.AnalyzeEmail(raw)
	if an.From == "" && an.Subject == "" {
		record("failed", "Bronkra returned something that isn't an email", "", f.Subject, f.From, 0)
		return "failed", nil
	}
	msgID := strings.TrimSpace(an.MessageID)
	subject := fallback(strings.TrimSpace(an.Subject), "(no subject)")
	// Already in a case (forwarded twice, or watched from two folders)?
	if msgID != "" {
		var caseID int64
		var ref string
		var inbox string
		if db.QueryRowContext(ctx, `SELECT e.case_id, c.ref, c.inbox_address FROM emails e JOIN cases c ON c.id=e.case_id WHERE e.message_id=$1 ORDER BY e.id LIMIT 1`, msgID).Scan(&caseID, &ref, &inbox) == nil {
			if m.Address != "" && !strings.EqualFold(m.Address, inbox) {
				// The same message was sent to more than one watched address.
				a.event(ctx, caseID, 0, "also received", fmt.Sprintf("%s (%s)", m.Address, strings.ToLower(m.InboxLabel())))
				record("duplicate", "Already in "+ref+"; noted that it also came in on "+m.Address, msgID, subject, an.From, caseID)
				return "duplicate", nil
			}
			record("duplicate", "Already in "+ref, msgID, subject, an.From, caseID)
			return "duplicate", nil
		}
	}
	// Part of a conversation already in a case: add it there.
	var caseID int64
	threadWhy := ""
	outcome := "created"
	var suggestID int64
	suggestWhy := ""
	// Bounces and other mail delivery notices only matter when they're about a
	// message sent from a case; everything else from a mail system is ignored.
	if dn := investigate.CheckDeliveryNotice(raw); dn.IsNotice {
		var ref string
		if len(dn.About) > 0 {
			db.QueryRowContext(ctx, `SELECT e.case_id, c.ref FROM emails e JOIN cases c ON c.id=e.case_id
				WHERE e.direction='sent' AND e.message_id = ANY($1) ORDER BY e.id DESC LIMIT 1`, pqArray(dn.About)).Scan(&caseID, &ref)
		}
		if caseID == 0 {
			record("skipped", "Mail delivery notice ("+dn.Reason+") ignored: it isn't about a message sent from a case", msgID, subject, an.From, 0)
			return "skipped", nil
		}
		outcome = "added"
		a.event(ctx, caseID, 0, "delivery notice", subject+" ("+dn.Reason+")")
	} else if id, why, sure := a.threadCase(ctx, m, an, msgID); id > 0 && sure {
		caseID, outcome = id, "added"
		threadWhy = why
	} else if id > 0 {
		suggestID, suggestWhy = id, why
	}
	text := ""
	var msg bronkra.Message
	haveMsg := false
	if truncated && *calls < watchCallsPerRun {
		*calls++
		if msg, err = client.GetMessage(ctx, f.ID); err == nil {
			haveMsg = true
			text = msg.Text
		}
	}
	fresh, _ := splitQuoted(fallback(text, an.BodyText))
	feats := investigate.SorterFeatures(raw, subject, fresh)
	sorterNote := ""
	if caseID == 0 && !force {
		if isInternal(senderAddr(an.From)) {
			sorterNote = "internal mail, so the junk filter doesn't apply"
		}
		if blocked := senderIgnored(m.IgnoreSenders, an.From); blocked != "" {
			note := blocked + " is on this watch's ignore list"
			record("junk", "Not opened: "+note, msgID, subject, an.From, 0)
			a.sorterSave(ctx, m.ID, watchKey(f), 0, feats, "junk", 0.5, "ignore list")
			a.queueReview(ctx, m, f, raw, text, truncated, an, subject, true, note, 0, "")
			return "junk", nil
		}
		if m.JunkFilter != "off" && !isInternal(senderAddr(an.From)) {
			j := investigate.CheckJunk(raw, fresh, m.JunkFilter == "strict")
			model := a.sorterModel(ctx)
			pj := -1.0
			if model.Ready() {
				pj = model.PJunk(feats)
			}
			lessons := fmt.Sprintf("%.0f", model.Docs[investigate.SortReport]+model.Docs[investigate.SortJunk])
			switch {
			case j.Junk && (j.Hard || pj < 0 || pj >= 0.10):
				record("junk", "Not opened: "+j.Reason, msgID, subject, an.From, 0)
				a.sorterSave(ctx, m.ID, watchKey(f), 0, feats, "junk", 0.5, "rules")
				a.queueReview(ctx, m, f, raw, text, truncated, an, subject, true, j.Reason, 0, "")
				return "junk", nil
			case j.Junk:
				// The rules weren't sure (no report wording, or sales-like);
				// the sorter has seen enough of your reports to keep it.
				sorterNote = fmt.Sprintf("kept by the sorter (%.0f%% likely a report, from %s decisions) although %s", (1-pj)*100, lessons, j.Reason)
			case pj >= 0.98 && !j.Hard:
				note := fmt.Sprintf("the sorter is %.0f%% sure it's junk, from %s decisions by your team", pj*100, lessons)
				record("junk", "Not opened: "+note, msgID, subject, an.From, 0)
				a.sorterSave(ctx, m.ID, watchKey(f), 0, feats, "", 0, "sorter")
				a.queueReview(ctx, m, f, raw, text, truncated, an, subject, true, note, 0, "")
				return "junk", nil
			}
		}
	}
	if caseID == 0 {
		// A new report: nothing is opened automatically. It waits in Mail
		// review, with what Watchpost worked out offered as suggestions.
		id := a.queueReview(ctx, m, f, raw, text, truncated, an, subject, false, sorterNote, suggestID, suggestWhy)
		if id == 0 {
			record("failed", "Could not put it in Mail review", msgID, subject, an.From, 0)
			return "failed", nil
		}
		a.sorterSave(ctx, m.ID, watchKey(f), 0, feats, "", 0, "review")
		record("review", fmt.Sprintf("Waiting in Mail review (#%d)", id), msgID, subject, an.From, 0)
		return "review", nil
	}
	in := incoming{CaseID: caseID, Name: cleanName(clip(subject, 80)) + ".eml", Data: raw, Dir: "received", RemoteKey: watchKey(f)}
	if truncated {
		in.SourceNote = shortenedNote
		in.Text = text
	}
	if _, skip, err := a.saveConversationEmail(ctx, in); err != nil || skip != "" {
		a.log.Printf("watch %d: saving email: %v %s", m.ID, err, skip)
	}
	if isInternal(senderAddr(an.From)) {
		a.internalReplyFollowup(ctx, caseID, subject, an.From)
	}
	origin := fmt.Sprintf("From the watched folder %s (Bronkra)", m.FolderPath)
	var notes []string
	if !truncated {
		res := a.importAttachments(ctx, caseID, 0, raw, origin)
		if len(res.Added) > 0 {
			notes = append(notes, fmt.Sprintf("%d attachment(s) copied to evidence", len(res.Added)))
		}
		if len(res.Skipped) > 0 {
			notes = append(notes, "kept only in the email: "+strings.Join(res.Skipped, ", "))
		}
	} else if haveMsg {
		copied, missing := a.copyBronkraAttachments(ctx, client, caseID, msg, origin, calls)
		if copied > 0 {
			notes = append(notes, fmt.Sprintf("%d attachment(s) copied through Bronkra", copied))
		}
		if len(missing) > 0 {
			notes = append(notes, "not copied yet: "+strings.Join(missing, ", "))
			a.db().ExecContext(ctx, `UPDATE cases SET summary = summary || $2 WHERE id=$1`, caseID,
				"\n\nAttachments Bronkra couldn't hand over: "+strings.Join(missing, ", ")+". Upload the complete .eml under Correspondence to copy them exactly.")
		}
	}
	if truncated {
		notes = append(notes, "message shortened by Bronkra")
	}
	if threadWhy != "" {
		notes = append([]string{"added because " + threadWhy}, notes...)
	}
	if sorterNote != "" {
		notes = append([]string{sorterNote}, notes...)
	}
	if outcome == "created" {
		label, w, src := "", 0.0, "opened"
		if force {
			label, w, src = "report", 1, "opened anyway"
		}
		a.sorterSave(ctx, m.ID, watchKey(f), caseID, feats, label, w, src)
	}
	var ref string
	db.QueryRowContext(ctx, `SELECT ref FROM cases WHERE id=$1`, caseID).Scan(&ref)
	record(outcome, strings.Join(notes, "; "), msgID, subject, an.From, caseID)
	return outcome, nil
}

// ourAddresses lists the addresses mail is received on (every watched
// inbox, and the key owner's account) and their domains, so they're never
// mistaken for what a report is about or for the other side of a thread.
func (a *App) ourAddresses(ctx context.Context, m *MailWatch) (addrs map[string]bool, domains map[string]bool) {
	addrs, domains = map[string]bool{}, map[string]bool{}
	add := func(x string) {
		x = strings.ToLower(strings.TrimSpace(x))
		if _, d, ok := strings.Cut(x, "@"); ok && d != "" {
			addrs[x] = true
			domains[d] = true
		}
	}
	add(m.Address)
	if rows, err := a.db().QueryContext(ctx, `SELECT address FROM mail_watches WHERE address<>''`); err == nil {
		for rows.Next() {
			var x string
			if rows.Scan(&x) == nil {
				add(x)
			}
		}
		rows.Close()
	}
	if k := a.mailKeyInfo(ctx, m.OwnerID); k != nil {
		add(k.Account)
	}
	return
}

var caseRefInSubject = regexp.MustCompile(`(?i)\bWP-\d{3,9}\b`)

// threadCase finds the case a message belongs to, and says why:
//  1. it shares a Message-ID with an email already on a case, in either
//     direction (its In-Reply-To/References, or theirs);
//  2. it has the same Outlook thread (Thread-Index) as one;
//  3. its subject names a case (WP-1234);
//  4. it's a reply ("Re:" or In-Reply-To) with the same subject, once
//     Re:/Fwd:/[EXTERNAL] are removed, as an email on a case in the last 90
//     days that the same outside person was on.
//
// threadCase finds the case an email belongs to. sure is true for replies
// (the same conversation, the case's reference in the subject, a reply with
// the same people): those join their case on their own. A resend by the same
// sender or a message in an internal chain is only a suggestion, confirmed in
// Mail review.
func (a *App) threadCase(ctx context.Context, m *MailWatch, an investigate.EmailAnalysis, msgID string) (int64, string, bool) {
	db := a.db()
	var ids []string
	for _, x := range append([]string{an.InReplyTo, msgID}, an.References...) {
		if x = strings.TrimSpace(x); x != "" {
			ids = append(ids, x)
		}
	}
	var caseID int64
	if len(ids) > 0 && db.QueryRowContext(ctx, `SELECT e.case_id FROM emails e JOIN cases c ON c.id=e.case_id
		WHERE e.message_id = ANY($1) OR (e.in_reply_to <> '' AND e.in_reply_to = ANY($1)) OR (e.refs <> '' AND string_to_array(e.refs, ' ') && $1::text[])
		ORDER BY e.id DESC LIMIT 1`, pqArray(ids)).Scan(&caseID) == nil {
		return caseID, "it's part of an email conversation already on the case", true
	}
	if root := investigate.ThreadIndexRoot(an.ThreadIndex); root != "" && db.QueryRowContext(ctx, `SELECT e.case_id FROM emails e JOIN cases c ON c.id=e.case_id
		WHERE e.thread_root=$1 AND e.sent_at > now() - interval '180 days' ORDER BY e.id DESC LIMIT 1`, root).Scan(&caseID) == nil {
		return caseID, "it's in the same Outlook conversation as an email on the case", true
	}
	for _, ref := range caseRefInSubject.FindAllString(an.Subject, 3) {
		if db.QueryRowContext(ctx, `SELECT id FROM cases WHERE upper(ref)=upper($1)`, ref).Scan(&caseID) == nil {
			return caseID, "its subject names " + strings.ToUpper(ref), true
		}
	}
	key := investigate.NormalizeSubject(an.Subject)
	// The same report sent again: the same sender and the same specific
	// subject (one naming a site, a reference number or long enough to be
	// particular) within 30 days. "Abuse report" alone isn't specific.
	isReply := investigate.LooksLikeReply(an.Subject) || an.InReplyTo != ""
	// For a report a colleague forwarded, "the sender" is the original
	// reporter inside the forward, not the colleague.
	sender := senderAddr(an.From)
	internal := isInternal(sender)
	if internal {
		_, sender = forwardedReporter(an.BodyText)
	}
	if sender != "" && !isReply && specificSubject(key) {
		var when time.Time
		if db.QueryRowContext(ctx, `SELECT e.case_id, e.sent_at FROM emails e JOIN cases c ON c.id=e.case_id
			WHERE e.subject_key=$1 AND e.direction='received' AND (position($2 in lower(e.from_addr)) > 0 OR position($2 in lower(c.reporter)) > 0)
			AND e.sent_at > now() - interval '30 days'
			ORDER BY e.id DESC LIMIT 1`, key, sender).Scan(&caseID, &when) == nil {
			return caseID, "the same sender sent the same report on " + when.In(a.tz).Format("Jan 2"), false
		}
	}
	if internal && len([]rune(key)) >= 6 {
		if id, why := a.internalChain(ctx, m, an, key); id > 0 {
			return id, why, false
		}
	}
	if len([]rune(key)) < 6 || !isReply {
		return 0, "", false
	}
	ours, ourDomains := a.ourAddresses(ctx, m)
	outside := map[string]bool{}
	for _, list := range []string{an.From, an.To, an.Cc} {
		for _, x := range parseAddrs(list) {
			x = strings.ToLower(x)
			_, d, _ := strings.Cut(x, "@")
			if !ours[x] && !ourDomains[d] && x != "" {
				outside[x] = true
			}
		}
	}
	if len(outside) == 0 {
		return 0, "", false
	}
	rows, err := db.QueryContext(ctx, `SELECT e.case_id, e.from_addr, e.to_addr, e.cc_addr FROM emails e JOIN cases c ON c.id=e.case_id
		WHERE e.subject_key=$1 AND e.sent_at > now() - interval '90 days' ORDER BY e.id DESC LIMIT 50`, key)
	if err != nil {
		return 0, "", false
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var from, to, cc string
		if rows.Scan(&id, &from, &to, &cc) != nil {
			continue
		}
		for _, list := range []string{from, to, cc} {
			for _, x := range parseAddrs(list) {
				if outside[strings.ToLower(x)] {
					return id, "it replies to the same subject with " + strings.ToLower(x), true
				}
			}
		}
	}
	return 0, "", false
}

// internalChain keeps a chain of internal messages on one topic (legal
// writing, a colleague following up) in one case: an open case from the
// last 90 days with an email of the same subject that involved someone
// internal, when the subject is specific, or when someone besides this
// message's sender was on both.
func (a *App) internalChain(ctx context.Context, m *MailWatch, an investigate.EmailAnalysis, key string) (int64, string) {
	ours, _ := a.ourAddresses(ctx, m)
	me := senderAddr(an.From)
	here := map[string]bool{}
	for _, list := range []string{an.From, an.To, an.Cc} {
		for _, x := range parseAddrs(list) {
			if x != me && !ours[x] {
				here[x] = true
			}
		}
	}
	rows, err := a.db().QueryContext(ctx, `SELECT e.case_id, c.ref, e.from_addr, e.to_addr, e.cc_addr FROM emails e JOIN cases c ON c.id=e.case_id
		WHERE e.subject_key=$1 AND c.status<>'closed' AND e.sent_at > now() - interval '90 days' ORDER BY e.id DESC LIMIT 50`, key)
	if err != nil {
		return 0, ""
	}
	defer rows.Close()
	specific := specificSubject(key)
	for rows.Next() {
		var id int64
		var ref, from, to, cc string
		if rows.Scan(&id, &ref, &from, &to, &cc) != nil {
			continue
		}
		hasInternal, shared := false, ""
		for _, list := range []string{from, to, cc} {
			for _, x := range parseAddrs(list) {
				if isInternal(x) && !ours[x] {
					hasInternal = true
				}
				if here[x] && shared == "" {
					shared = x
				}
			}
		}
		switch {
		case hasInternal && specific:
			return id, "it continues an internal email chain on the same subject (" + ref + ")"
		case hasInternal && shared != "":
			return id, "it continues an internal email chain on the same subject with " + shared + " (" + ref + ")"
		}
	}
	return 0, ""
}

// sameSenderSameTarget finds an open case for the same target that the same
// sender reported in the last 7 days: a second report about the same site
// (another link on it, a follow-up worded differently) joins the first.
func (a *App) sameSenderSameTarget(ctx context.Context, sender, kind, target string) (int64, string) {
	if target == "" || sender == "" {
		return 0, ""
	}
	var id int64
	var ref string
	var when time.Time
	err := a.db().QueryRowContext(ctx, `SELECT c.id, c.ref, max(e.sent_at) FROM cases c JOIN emails e ON e.case_id=c.id
		WHERE c.status<>'closed' AND c.kind=$1 AND lower(c.target)=lower($2) AND e.direction='received'
		AND (position($3 in lower(e.from_addr)) > 0 OR position($3 in lower(c.reporter)) > 0) AND e.sent_at > now() - interval '7 days'
		GROUP BY c.id, c.ref ORDER BY max(e.sent_at) DESC LIMIT 1`, kind, target, strings.ToLower(sender)).Scan(&id, &ref, &when)
	if err != nil {
		return 0, ""
	}
	return id, fmt.Sprintf("the same sender reported %s on %s (%s is still open)", target, when.In(a.tz).Format("Jan 2"), ref)
}

// specificSubject says whether a subject is particular enough that the same
// subject from the same sender is the same report.
func specificSubject(key string) bool {
	return strings.ContainsAny(key, ".0123456789") || len([]rune(key)) >= 30
}

func firstNStr(s []string, n int) []string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// copyBronkraAttachments copies what Bronkra can hand over for a message
// whose source was cut short: pictures (Bronkra's viewing copy, which may be
// resized) and small text files. Everything else is listed as missing.
func (a *App) copyBronkraAttachments(ctx context.Context, client *bronkra.Client, caseID int64, msg bronkra.Message, origin string, calls *int) (int, []string) {
	copied := 0
	var missing []string
	for _, p := range msg.Attachments {
		name := fallback(p.Name, "attachment-"+p.Part)
		if !isEvidenceAttachment(p.Name, p.Type) {
			continue
		}
		if *calls >= watchCallsPerRun {
			missing = append(missing, name)
			continue
		}
		switch {
		case p.PictureID != "":
			*calls++
			img, err := client.Picture(ctx, p.PictureID)
			if err != nil || len(img.Data) < minEvidenceImage {
				if err != nil {
					missing = append(missing, name)
				}
				continue
			}
			if _, _, err := a.addEvidenceFile(ctx, caseID, 0, name, img.MimeType, img.Data, "Attachment: "+name,
				"Bronkra picture copy: Bronkra may have resized or re-encoded it, so it is not the original file. "+origin+"."); err == nil {
				copied++
			}
		case p.Part != "" && (strings.HasPrefix(p.Type, "text/") || p.Type == "application/json") && p.Size <= 64<<10:
			*calls++
			text, ok, err := client.AttachmentText(ctx, msg.AttachmentsID, p.Part)
			if err != nil || !ok {
				missing = append(missing, name)
				continue
			}
			if _, _, err := a.addEvidenceFile(ctx, caseID, 0, name, p.Type, []byte(text), "Attachment: "+name,
				"Text read through Bronkra's attachment reader. "+origin+"."); err == nil {
				copied++
			}
		default:
			missing = append(missing, name)
		}
	}
	return copied, missing
}

// importAnyway opens a case for a message the watch skipped as junk, after a
// person decided it's a report. It fetches the message again.
func (a *App) importAnyway(ctx context.Context, m *MailWatch, key string, u *User) (int64, error) {
	// Already in Mail review as junk: move it to the review list.
	var id int64
	if a.db().QueryRowContext(ctx, `UPDATE mail_review SET junk=false WHERE watch_id=$1 AND remote_key=$2 AND status='waiting' RETURNING id`, m.ID, key).Scan(&id) == nil {
		a.db().ExecContext(ctx, `UPDATE mail_watch_items SET outcome='review', note='Moved to Mail review by '||$3 WHERE watch_id=$1 AND remote_key=$2`, m.ID, key, u.Display())
		a.sorterTeach(ctx, key, 0, "report", "opened anyway", false)
		return id, nil
	}
	rest, ok := strings.CutPrefix(key, "bronkra:")
	mailbox, msgID, ok2 := strings.Cut(rest, ":")
	if !ok || !ok2 {
		return 0, errors.New("the message can't be found again")
	}
	// Shared-mailbox IDs contain a colon themselves: the mailbox part never does.
	client, _, err := a.mailClient(ctx, m.OwnerID)
	if err != nil {
		return 0, err
	}
	var subject, sender string
	a.db().QueryRowContext(ctx, `SELECT subject, sender FROM mail_watch_items WHERE watch_id=$1 AND remote_key=$2`, m.ID, key).Scan(&subject, &sender)
	a.db().ExecContext(ctx, `DELETE FROM mail_watch_items WHERE watch_id=$1 AND remote_key=$2`, m.ID, key)
	calls := 0
	f := bronkra.Found{ID: msgID, Mailbox: mailbox, Subject: subject, From: sender}
	outcome, err := a.importWatched(ctx, m, client, f, &calls, true)
	if err != nil {
		return 0, err
	}
	a.db().QueryRowContext(ctx, `SELECT id FROM mail_review WHERE watch_id=$1 AND remote_key=$2`, m.ID, key).Scan(&id)
	if id == 0 {
		return 0, fmt.Errorf("the message was %s, not put in Mail review", outcome)
	}
	a.sorterTeach(ctx, key, 0, "report", "opened anyway", false)
	a.event(ctx, 0, u.ID, "mail review", "Moved a skipped message to Mail review: "+subject)
	return id, nil
}

// cleanSenderList tidies an ignore list: one address or @domain per line.
func cleanSenderList(s string) string {
	seen := map[string]bool{}
	var out []string
	for _, x := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return r == '\n' || r == ',' || r == ';' || r == ' ' || r == '\r' || r == '\t' }) {
		x = strings.Trim(x, "<>\"'")
		if !strings.Contains(x, "@") || seen[x] || len(x) > 254 {
			continue
		}
		seen[x] = true
		out = append(out, x)
	}
	return strings.Join(out, "\n")
}

// senderIgnored returns the ignore-list entry that matches a From header.
func senderIgnored(list, from string) string {
	if list == "" {
		return ""
	}
	addrs := parseAddrs(from)
	if len(addrs) == 0 {
		return ""
	}
	addr := strings.ToLower(addrs[0])
	_, domain, _ := strings.Cut(addr, "@")
	for _, e := range strings.Split(list, "\n") {
		e = strings.TrimSpace(e)
		switch {
		case e == "":
		case strings.HasPrefix(e, "@") && (domain == e[1:] || strings.HasSuffix(domain, "."+e[1:])):
			return e
		case e == addr:
			return e
		}
	}
	return ""
}

func junkLevel(v string) string {
	if oneOf(v, []string{"off", "standard", "strict"}) {
		return v
	}
	return "strict"
}
