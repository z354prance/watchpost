package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
)

type Case struct {
	ID         int64
	Ref        string
	Kind       string
	Title      string
	Target     string
	Summary    string
	Reporter   string
	Status     string
	Priority   string
	AssigneeID int64
	Assignee   string
	CreatedBy  string
	DueOn      string
	Outcome    string
	ClosedAt   *time.Time
	Version    int
	CreatedAt  time.Time
	UpdatedAt  time.Time
	Tags       []string
	Watching   bool
	// Where a case from a watched inbox came in, and its default letterhead.
	InboxAddress string
	ReportedAs   string // the target as the report wrote it, when it differs
	SnoozedUntil string // hidden from My work until this date
	InboxKind    string
	LetterheadID int64
}

func (c *Case) InboxLabel() string {
	return map[string]string{"abuse": "Abuse inbox", "compliance": "Compliance inbox", "other": "Inbox"}[c.InboxKind]
}

const caseCols = `c.id, c.ref, c.kind, c.title, c.target, c.summary, c.reporter, c.status, c.priority,
	COALESCE(c.assignee_id,0), COALESCE(NULLIF(au.name,''), au.email, ''), COALESCE(NULLIF(cu.name,''), cu.email, ''),
	COALESCE(c.due_on::text,''), c.outcome, c.closed_at, c.version, c.created_at, c.updated_at,
	COALESCE((SELECT array_to_string(array_agg(tag ORDER BY tag), ',') FROM case_tags t WHERE t.case_id=c.id), ''),
	c.inbox_address, c.inbox_kind, COALESCE(c.letterhead_id,0), c.reported_as, COALESCE(c.snoozed_until::text,'')`

const caseFrom = ` FROM cases c LEFT JOIN users au ON au.id=c.assignee_id LEFT JOIN users cu ON cu.id=c.created_by `

func scanCase(sc interface{ Scan(...any) error }) (*Case, error) {
	c := &Case{}
	var tags string
	var closed sql.NullTime
	err := sc.Scan(&c.ID, &c.Ref, &c.Kind, &c.Title, &c.Target, &c.Summary, &c.Reporter, &c.Status, &c.Priority,
		&c.AssigneeID, &c.Assignee, &c.CreatedBy, &c.DueOn, &c.Outcome, &closed, &c.Version, &c.CreatedAt, &c.UpdatedAt, &tags,
		&c.InboxAddress, &c.InboxKind, &c.LetterheadID, &c.ReportedAs, &c.SnoozedUntil)
	if err != nil {
		return nil, err
	}
	if closed.Valid {
		c.ClosedAt = &closed.Time
	}
	if tags != "" {
		c.Tags = strings.Split(tags, ",")
	}
	return c, nil
}

func (a *App) loadCase(ctx context.Context, ref string, u *User) (*Case, error) {
	c, err := scanCase(a.db().QueryRowContext(ctx, `SELECT `+caseCols+caseFrom+` WHERE c.ref=$1`, strings.ToUpper(ref)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errNotFound
	}
	if err != nil {
		return nil, err
	}
	if u != nil {
		a.db().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM watches WHERE case_id=$1 AND user_id=$2)`, c.ID, u.ID).Scan(&c.Watching)
	}
	return c, nil
}

func (a *App) queryCases(ctx context.Context, where string, args ...any) ([]*Case, error) {
	rows, err := a.db().QueryContext(ctx, `SELECT `+caseCols+caseFrom+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Case
	for rows.Next() {
		c, err := scanCase(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

type Person struct {
	ID       int64
	Email    string
	Name     string
	Role     string
	Active   bool
	LastSeen *time.Time
	Created  time.Time
	Owner    bool
}

func (p Person) Display() string {
	if p.Name != "" {
		return p.Name
	}
	return p.Email
}

// Handle is what people type after @ to mention this person.
func (p Person) Handle() string { return strings.ToLower(strings.Split(p.Email, "@")[0]) }

func (a *App) people(ctx context.Context, activeOnly bool) ([]Person, error) {
	q := `SELECT id, email, name, role, active, last_seen_at, created_at FROM users`
	if activeOnly {
		q += ` WHERE active`
	}
	rows, err := a.db().QueryContext(ctx, q+` ORDER BY lower(COALESCE(NULLIF(name,''), email))`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Person
	for rows.Next() {
		var p Person
		var seen sql.NullTime
		if err := rows.Scan(&p.ID, &p.Email, &p.Name, &p.Role, &p.Active, &seen, &p.Created); err != nil {
			return nil, err
		}
		if seen.Valid {
			p.LastSeen = &seen.Time
		}
		p.Owner = a.owners[p.Email]
		out = append(out, p)
	}
	return out, rows.Err()
}

type Note struct {
	ID        int64
	Author    string
	AuthorID  int64
	Body      string
	Pinned    bool
	CreatedAt time.Time
	Mine      bool
}

type FileRec struct {
	ID          int64
	Kind        string
	Name        string
	ContentType string
	Size        int64
	SHA256      string
	Description string
	Uploader    string
	CreatedAt   time.Time
	Duplicate   bool
	SourceNote  string
}

type Lookup struct {
	ID          int64
	Kind        string
	Target      string
	Status      string
	Result      map[string]any
	Raw         json.RawMessage
	Error       string
	By          string
	StartedAt   time.Time
	CompletedAt *time.Time
	Scheduled   bool
	Pinned      bool
}

type EmailRec struct {
	ID        int64
	FileID    int64
	FileName  string
	Result    map[string]any
	CreatedAt time.Time
	By        string
}

type Decision struct {
	ID        int64
	Author    string
	Category  string
	Rationale string
	CreatedAt time.Time
}

type Followup struct {
	ID         int64
	CaseID     int64
	CaseRef    string
	CaseTitle  string
	Title      string
	DueOn      string
	AssigneeID int64
	Assignee   string
	DoneAt     *time.Time
	DoneBy     string
	CreatedBy  string
}

type Escalation struct {
	ID         int64
	CaseRef    string
	CaseTitle  string
	RaisedBy   string
	To         string
	ToID       int64
	Reason     string
	Status     string
	Resolution string
	ResolvedBy string
	CreatedAt  time.Time
	ResolvedAt *time.Time
}

type Communication struct {
	ID           int64
	Direction    string
	Channel      string
	Counterparty string
	Subject      string
	Body         string
	OccurredAt   time.Time
	ResponseDue  string
	RespondedAt  *time.Time
	LetterID     int64
	By           string
}

type Letter struct {
	LetterheadID int64
	ID           int64
	CaseID       int64
	TemplateID   int64
	ThreadID     int64
	Recipient    string
	Subject      string
	Body         string
	Status       string
	PDFSHA       string
	HasPDF       bool
	By           string
	CreatedAt    time.Time
	UpdatedAt    time.Time
	SentAt       *time.Time
	SentBy       string
}

type Export struct {
	ID        int64
	Kind      string
	Name      string
	Size      int64
	SHA256    string
	Scope     string
	By        string
	CreatedAt time.Time
}

type Event struct {
	ID        int64
	CaseRef   string
	Actor     string
	Action    string
	Detail    string
	CreatedAt time.Time
}

type LinkedCase struct {
	Ref    string
	Title  string
	Status string
	Note   string
}

type Template struct {
	LetterheadID int64
	ID           int64
	Name         string
	Subject      string
	Body         string
	Active       bool
	UpdatedAt    time.Time
	By           string
}

type Letterhead struct {
	ID        int64
	Name      string
	IsDefault bool
	Active    bool
	Letters   int
	OrgName   string
	Address   string
	Contact   string
	Logo      []byte
	LogoType  string
	HasLogo   bool
}

var mentionRe = regexp.MustCompile(`(?:^|[^\w.])@([a-zA-Z0-9._-]+)`)

func nullTime(t sql.NullTime) *time.Time {
	if t.Valid {
		return &t.Time
	}
	return nil
}

// who is the SQL expression for a joined user's display name.
func who(alias string) string {
	return "COALESCE(NULLIF(" + alias + ".name,''), " + alias + ".email, 'former user')"
}
