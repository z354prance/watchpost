package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/z354prance/watchpost/internal/investigate"
)

// Shared saving for email files, whoever brings them in: an investigator's
// upload, a watched folder, or a reply found in Bronkra.

func nullID(id int64) any {
	if id <= 0 {
		return nil
	}
	return id
}

func sum256(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// addEvidenceFile stores one evidence file. A file already in the case
// (same SHA-256) is not stored again; its name is returned as dup.
func (a *App) addEvidenceFile(ctx context.Context, caseID, userID int64, name, ctype string, data []byte, description, sourceNote string) (id int64, dup string, err error) {
	sum := sum256(data)
	if prev, ok := a.duplicateOf(ctx, caseID, sum); ok {
		return 0, prev, nil
	}
	if ctype == "" {
		ctype = "application/octet-stream"
	}
	err = a.db().QueryRowContext(ctx, `INSERT INTO files (case_id, kind, name, content_type, size, sha256, description, data, uploaded_by, source_note)
		VALUES ($1,'evidence',$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id`, caseID, cleanName(name), clip(ctype, 200), len(data), sum,
		clip(description, 1000), data, nullID(userID), clip(sourceNote, 500)).Scan(&id)
	if err == nil {
		a.event(ctx, caseID, userID, "evidence added", fmt.Sprintf("%s (%s, SHA-256 %s)%s", cleanName(name), formatBytes(int64(len(data))), sum, map[bool]string{true: " · " + clip(sourceNote, 120), false: ""}[sourceNote != ""]))
	}
	return id, "", err
}

// addEmailEvidence stores an email message as evidence and analyses it.
func (a *App) addEmailEvidence(ctx context.Context, caseID, userID int64, name string, data []byte, sourceNote string) (int64, error) {
	analysis := investigate.AnalyzeEmail(data)
	result, _ := json.Marshal(analysis)
	tx, err := a.db().BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var fileID int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO files (case_id, kind, name, content_type, size, sha256, description, data, uploaded_by, source_note)
		VALUES ($1,'email',$2,'message/rfc822',$3,$4,$5,$6,$7,$8) RETURNING id`, caseID, cleanName(name), len(data), sum256(data),
		"Email message: "+clip(analysis.Subject, 200), data, nullID(userID), clip(sourceNote, 500)).Scan(&fileID); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO email_analyses (case_id, file_id, result, created_by) VALUES ($1,$2,$3,$4)`, caseID, fileID, result, nullID(userID)); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	a.event(ctx, caseID, userID, "email imported", fmt.Sprintf("%s · %q · %d links, %d attachments", cleanName(name), clip(analysis.Subject, 80), len(analysis.Links), len(analysis.Attachments)))
	return fileID, nil
}

// Attachment types copied into evidence automatically: screenshots and other
// pictures, documents, and forwarded emails. Anything else (archives,
// programs, scripts) stays inside the saved email for someone to look at.
var evidenceExt = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".bmp": true, ".tif": true, ".tiff": true, ".heic": true,
	".pdf": true, ".doc": true, ".docx": true, ".xls": true, ".xlsx": true, ".ppt": true, ".pptx": true, ".odt": true, ".ods": true, ".rtf": true,
	".txt": true, ".csv": true, ".json": true, ".htm": true, ".html": true, ".eml": true, ".msg": true,
}

var evidenceTypes = map[string]bool{
	"application/pdf": true, "application/msword": true, "application/rtf": true, "text/plain": true, "text/csv": true, "text/html": true,
	"application/json": true, "message/rfc822": true, "application/vnd.ms-excel": true, "application/vnd.ms-powerpoint": true,
}

func isEvidenceAttachment(name, ctype string) bool {
	ctype = strings.ToLower(ctype)
	if strings.HasPrefix(ctype, "image/") && ctype != "image/svg+xml" {
		return true
	}
	if evidenceTypes[ctype] || strings.HasPrefix(ctype, "application/vnd.openxmlformats-officedocument.") || strings.HasPrefix(ctype, "application/vnd.oasis.opendocument.") {
		return true
	}
	return evidenceExt[strings.ToLower(path.Ext(name))]
}

// Tiny inline pictures are almost always signature logos and spacers.
const minEvidenceImage = 2 << 10

type attachmentResult struct {
	Added, Duplicate, Skipped []string
}

// importAttachments copies screenshots, documents and forwarded emails from
// a complete message into evidence, byte for byte. Stand-in copies of the
// same files (for example Bronkra's picture copies) are marked superseded.
func (a *App) importAttachments(ctx context.Context, caseID, userID int64, raw []byte, origin string) attachmentResult {
	var res attachmentResult
	an := investigate.AnalyzeEmail(raw)
	for i, att := range an.Attachments {
		label := att.Name
		if label == "" {
			label = att.Type
		}
		if !isEvidenceAttachment(att.Name, att.Type) {
			res.Skipped = append(res.Skipped, label)
			continue
		}
		meta, data, ok := investigate.ExtractAttachment(raw, i)
		if !ok || len(data) == 0 {
			res.Skipped = append(res.Skipped, label+" (could not be read)")
			continue
		}
		if strings.HasPrefix(strings.ToLower(meta.Type), "image/") && len(data) < minEvidenceImage {
			continue
		}
		name := meta.Name
		if name == "" || name == "attached message" {
			name = fmt.Sprintf("attachment-%d%s", i+1, map[bool]string{true: ".eml", false: ""}[meta.Type == "message/rfc822"])
		}
		var id int64
		var dup string
		var err error
		if meta.Type == "message/rfc822" || strings.HasSuffix(strings.ToLower(name), ".eml") {
			if prev, ok := a.duplicateOf(ctx, caseID, sum256(data)); ok {
				dup = prev
			} else {
				id, err = a.addEmailEvidence(ctx, caseID, userID, name, data, origin)
			}
		} else {
			id, dup, err = a.addEvidenceFile(ctx, caseID, userID, name, meta.Type, data, "Attachment: "+name, origin)
		}
		switch {
		case err != nil:
			res.Skipped = append(res.Skipped, label+" (could not be saved)")
		case dup != "":
			res.Duplicate = append(res.Duplicate, name)
			// A stand-in copy that turns out to be byte-identical to the original.
			a.db().ExecContext(ctx, `UPDATE files SET source_note = 'Bronkra picture copy, verified identical to the original attachment (SHA-256 matches the complete message).'
				WHERE case_id=$1 AND sha256=$2 AND source_note LIKE 'Bronkra picture copy:%'`, caseID, sum256(data))
		default:
			res.Added = append(res.Added, name)
			a.db().ExecContext(ctx, `UPDATE files SET source_note = source_note || ' Superseded by the exact original, file #' || $3::text || '.'
				WHERE case_id=$1 AND id<>$3 AND kind='evidence' AND name=$2 AND source_note LIKE 'Bronkra picture copy%' AND source_note NOT LIKE '%Superseded%'`, caseID, cleanName(name), id)
		}
	}
	return res
}

// incoming describes one email being added to a case conversation.
type incoming struct {
	CaseID     int64
	UserID     int64  // 0 when Watchpost brought it in itself
	UserEmail  string // to tell sent from received when Dir is ""
	Name       string
	Data       []byte
	Dir        string // "sent", "received" or "" to decide from the sender
	Thread     int64  // conversation to join when it can't be matched
	RemoteKey  string // where Watchpost fetched it, if it did
	SourceNote string // how complete the copy is
	Text       string // text to show instead of the parsed body (shortened copies)
}

type savedEmail struct {
	ID, Thread int64
	Dir        string
	Completed  bool // a shortened copy was replaced by the complete message
}

// saveConversationEmail adds an email to a case conversation. A message
// already in the case is skipped, unless the stored copy was shortened and
// this one is complete: then the complete file replaces it.
func (a *App) saveConversationEmail(ctx context.Context, in incoming) (savedEmail, string, error) {
	an := investigate.AnalyzeEmail(in.Data)
	if an.From == "" && an.Subject == "" {
		return savedEmail{}, "not an email message", nil
	}
	dir := in.Dir
	if dir != "sent" && dir != "received" {
		dir = "received"
		if emailDomain(an.From) != "" && emailDomain(an.From) == emailDomain(in.UserEmail) {
			dir = "sent"
		}
	}
	msgID := strings.TrimSpace(an.MessageID)
	sum := sum256(in.Data)
	att, _ := json.Marshal(an.Attachments)
	if an.Attachments == nil {
		att = []byte("[]")
	}
	body := an.BodyText
	if in.Text != "" {
		body = in.Text
	}
	db := a.db()
	if msgID != "" {
		var existing int64
		var note string
		if db.QueryRowContext(ctx, `SELECT id, source_note FROM emails WHERE case_id=$1 AND message_id=$2`, in.CaseID, msgID).Scan(&existing, &note) == nil {
			if !strings.HasPrefix(note, "Shortened") || in.SourceNote != "" {
				return savedEmail{}, "already in this case", nil
			}
			// The complete message for a shortened copy: replace the file and text.
			var fileID int64
			if err := db.QueryRowContext(ctx, `INSERT INTO files (case_id, kind, name, content_type, size, sha256, description, data, uploaded_by)
				VALUES ($1,'correspondence',$2,'message/rfc822',$3,$4,$5,$6,$7) RETURNING id`, in.CaseID, cleanName(in.Name), len(in.Data), sum,
				clip("Complete message: "+an.Subject, 300), in.Data, nullID(in.UserID)).Scan(&fileID); err != nil {
				return savedEmail{}, "", err
			}
			if _, err := db.ExecContext(ctx, `UPDATE emails SET file_id=$1, body=$2, attachments=$3, source_note='' WHERE id=$4`, fileID, body, att, existing); err != nil {
				return savedEmail{}, "", err
			}
			a.event(ctx, in.CaseID, in.UserID, "complete email added", fmt.Sprintf("%s · replaced the shortened copy", clip(an.Subject, 120)))
			return savedEmail{ID: existing, Dir: dir, Completed: true}, "", nil
		}
	}
	thread := a.findThread(ctx, in.CaseID, an.References, an.Subject)
	if thread == 0 && in.Thread > 0 {
		thread = in.Thread
	}
	sentAt := time.Now()
	if an.SentAt != nil {
		sentAt = *an.SentAt
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return savedEmail{}, "", err
	}
	defer tx.Rollback()
	var fileID, id int64
	err = tx.QueryRowContext(ctx, `INSERT INTO files (case_id, kind, name, content_type, size, sha256, description, data, uploaded_by, source_note)
		VALUES ($1,'correspondence',$2,'message/rfc822',$3,$4,$5,$6,$7,$8) RETURNING id`,
		in.CaseID, cleanName(in.Name), len(in.Data), sum, clip(map[string]string{"sent": "Sent: ", "received": "Received: "}[dir]+an.Subject, 300), in.Data,
		nullID(in.UserID), clip(in.SourceNote, 500)).Scan(&fileID)
	matched := false
	if err == nil && dir == "sent" {
		// The Sent Items copy of a letter already recorded as sent: attach
		// the original to that entry instead of adding a duplicate.
		var lid int64
		if tx.QueryRowContext(ctx, `SELECT e.id FROM emails e WHERE e.case_id=$1 AND e.direction='sent' AND e.letter_id IS NOT NULL AND e.file_id IS NULL
			AND lower(regexp_replace(e.subject, '\s+', ' ', 'g')) = lower(regexp_replace($2, '\s+', ' ', 'g'))
			ORDER BY e.sent_at DESC LIMIT 1`, in.CaseID, strings.TrimSpace(an.Subject)).Scan(&lid) == nil {
			_, err = tx.ExecContext(ctx, `UPDATE emails SET file_id=$1, message_id=$2, from_addr=$3, to_addr=$4, cc_addr=$5, sent_at=$6, attachments=$7 WHERE id=$8`,
				fileID, clip(msgID, 500), clip(an.From, 500), clip(an.To, 2000), clip(an.Cc, 2000), sentAt, att, lid)
			id, matched = lid, true
		}
	}
	if err == nil && !matched {
		err = tx.QueryRowContext(ctx, `INSERT INTO emails (case_id, thread_id, direction, file_id, subject, from_addr, to_addr, cc_addr, sent_at, message_id,
			in_reply_to, refs, body, attachments, created_by, remote_key, source_note, thread_root, subject_key) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19) RETURNING id`,
			in.CaseID, nullID(thread), dir, fileID, clip(an.Subject, 500), clip(an.From, 500), clip(an.To, 2000), clip(an.Cc, 2000), sentAt, clip(msgID, 500),
			clip(an.InReplyTo, 500), clip(strings.Join(an.References, " "), 5000), body, att, nullID(in.UserID), clip(in.RemoteKey, 600), clip(in.SourceNote, 500),
			investigate.ThreadIndexRoot(an.ThreadIndex), clip(investigate.NormalizeSubject(an.Subject), 500)).Scan(&id)
	}
	if err != nil {
		return savedEmail{}, "", err
	}
	if dir == "received" && thread > 0 {
		// A reply arrived: complete any "expect a reply" follow-up on the thread.
		tx.ExecContext(ctx, `UPDATE followups SET done_at=now(), done_by=$1 WHERE done_at IS NULL AND id IN
			(SELECT followup_id FROM emails WHERE COALESCE(thread_id,id)=$2 AND followup_id IS NOT NULL)`, nullID(in.UserID), thread)
	}
	if err := tx.Commit(); err != nil {
		return savedEmail{}, "", err
	}
	verb := map[string]string{"sent": "sent email saved", "received": "reply received"}[dir]
	if thread == 0 && dir == "received" {
		verb = "email received"
	}
	a.event(ctx, in.CaseID, in.UserID, verb, fmt.Sprintf("%s · %s", Email{From: an.From}.Sender(), clip(an.Subject, 120)))
	return savedEmail{ID: id, Thread: thread, Dir: dir}, "", nil
}

// backfillSubjectKeys fills in the reply-matching subject for emails saved
// before it was kept. It runs once at start-up, a batch at a time.
func (a *App) backfillSubjectKeys(ctx context.Context) {
	for i := 0; i < 200 && ctx.Err() == nil; i++ {
		rows, err := a.db().QueryContext(ctx, `SELECT id, subject FROM emails WHERE subject_key='' AND subject<>'' ORDER BY id LIMIT 500`)
		if err != nil {
			return
		}
		type row struct {
			id  int64
			key string
		}
		var batch []row
		for rows.Next() {
			var id int64
			var subj string
			if rows.Scan(&id, &subj) == nil {
				key := investigate.NormalizeSubject(subj)
				if key == "" {
					key = "-"
				}
				batch = append(batch, row{id, clip(key, 500)})
			}
		}
		rows.Close()
		if len(batch) == 0 {
			return
		}
		for _, r := range batch {
			a.db().ExecContext(ctx, `UPDATE emails SET subject_key=$2 WHERE id=$1`, r.id, r.key)
		}
	}
}
