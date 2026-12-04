package web

import (
	"net/http"
)

type StorageRow struct {
	Label string
	Note  string
	Count int64
	Bytes int64
}

type StorageCase struct {
	Ref, Title string
	Files      int64
	Bytes      int64
}

// adminStorage shows how much of the database the stored files use. Every
// file lives in Postgres, so this is where growth shows up.
func (a *App) adminStorage(w http.ResponseWriter, r *http.Request, u *User) {
	ctx := r.Context()
	db := a.db()
	var dbSize int64
	db.QueryRowContext(ctx, `SELECT pg_database_size(current_database())`).Scan(&dbSize)

	sum := func(label, note, q string) StorageRow {
		row := StorageRow{Label: label, Note: note}
		db.QueryRowContext(ctx, q).Scan(&row.Count, &row.Bytes)
		return row
	}
	live := `JOIN cases c ON c.id=x.case_id`
	rows := []StorageRow{
		sum("Evidence files", "Uploaded evidence, byte-for-byte.", `SELECT count(*), COALESCE(sum(x.size),0) FROM files x `+live+` WHERE x.kind='evidence'`),
		sum("Email files", "Original .eml files in conversations.", `SELECT count(*), COALESCE(sum(x.size),0) FROM files x `+live+` WHERE x.kind<>'evidence'`),
		sum("Saved exports", "Case reports and ZIPs kept with their hashes.", `SELECT count(*), COALESCE(sum(x.size),0) FROM exports x `+live),
		sum("Sent letter PDFs", "The exact PDF recorded when a letter was sent.", `SELECT count(*), COALESCE(sum(length(x.pdf)),0) FROM letters x `+live+` WHERE x.pdf IS NOT NULL`),
		sum("Lookup results", "DNS, RDAP, network and reputation results.", `SELECT count(*), COALESCE(sum(pg_column_size(x.*)),0) FROM lookups x `+live),
		sum("Recycle bin", "Files, exports and letters on deleted cases.", `SELECT count(DISTINCT c.id), COALESCE((SELECT sum(size) FROM files f JOIN case_rows d ON d.id=f.case_id WHERE d.deleted_at IS NOT NULL),0)
			+ COALESCE((SELECT sum(size) FROM exports e JOIN case_rows d ON d.id=e.case_id WHERE d.deleted_at IS NOT NULL),0)
			+ COALESCE((SELECT sum(length(pdf)) FROM letters l JOIN case_rows d ON d.id=l.case_id WHERE d.deleted_at IS NOT NULL),0)
			FROM case_rows c WHERE c.deleted_at IS NOT NULL`),
		sum("Policy library documents", "Official documents fetched into the library.", `SELECT count(*), COALESCE(sum(length(doc)),0) FROM library WHERE doc IS NOT NULL`),
		sum("Activity archives", "Compressed activity older than 90 days.", `SELECT count(*), COALESCE(sum(length(data)),0) FROM audit_archives`),
		sum("Letterhead logos", "", `SELECT count(*), COALESCE(sum(length(logo)),0) FROM letterheads WHERE logo IS NOT NULL`),
		sum("Hydra images waiting", "Website captures in Tools → Hydra not yet downloaded, added to a case or dismissed.", `SELECT count(*), COALESCE(sum(length(image)),0) FROM hydra_captures WHERE image IS NOT NULL`),
	}
	var stored int64
	for _, r := range rows {
		stored += r.Bytes
	}

	var top []StorageCase
	if q, err := db.QueryContext(ctx, `SELECT c.ref, c.title,
			(SELECT count(*) FROM files WHERE case_id=c.id),
			COALESCE((SELECT sum(size) FROM files WHERE case_id=c.id),0) + COALESCE((SELECT sum(size) FROM exports WHERE case_id=c.id),0)
			+ COALESCE((SELECT sum(length(pdf)) FROM letters WHERE case_id=c.id),0) AS b
		FROM cases c ORDER BY b DESC LIMIT 10`); err == nil {
		defer q.Close()
		for q.Next() {
			var s StorageCase
			q.Scan(&s.Ref, &s.Title, &s.Files, &s.Bytes)
			if s.Bytes > 0 {
				top = append(top, s)
			}
		}
	}
	a.render(w, r, u, "admin_storage", "Storage", map[string]any{"Section": "admin", "Admin": "storage",
		"DBSize": dbSize, "Rows": rows, "Stored": stored, "Top": top})
}
