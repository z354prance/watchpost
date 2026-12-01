-- Several addresses feed Watchpost (abuse and compliance inboxes for
-- different brands). Each watch says which address and kind of inbox it
-- covers and which letterhead replies should use; each case remembers where
-- it came in.
ALTER TABLE mail_watches ADD COLUMN address text NOT NULL DEFAULT '';
ALTER TABLE mail_watches ADD COLUMN inbox_kind text NOT NULL DEFAULT 'abuse' CHECK (inbox_kind IN ('abuse','compliance','other'));
ALTER TABLE mail_watches ADD COLUMN letterhead_id bigint REFERENCES letterheads(id) ON DELETE SET NULL;

ALTER TABLE case_rows ADD COLUMN inbox_address text NOT NULL DEFAULT '';
ALTER TABLE case_rows ADD COLUMN inbox_kind text NOT NULL DEFAULT '';
ALTER TABLE case_rows ADD COLUMN letterhead_id bigint REFERENCES letterheads(id) ON DELETE SET NULL;
CREATE INDEX case_rows_inbox ON case_rows(inbox_address) WHERE inbox_address <> '';

-- case_rows gained columns, so the view is recreated (see AGENTS.md).
DROP VIEW cases;
CREATE VIEW cases AS SELECT * FROM case_rows WHERE deleted_at IS NULL;
