-- Junk mail in watched inboxes: a filter level per watch, senders it never
-- opens cases for, and a 'junk' outcome so skipped mail can be reviewed.
ALTER TABLE mail_watches ADD COLUMN junk_filter text NOT NULL DEFAULT 'strict' CHECK (junk_filter IN ('off','standard','strict'));
ALTER TABLE mail_watches ADD COLUMN ignore_senders text NOT NULL DEFAULT '';
ALTER TABLE mail_watch_items DROP CONSTRAINT IF EXISTS mail_watch_items_outcome_check;
ALTER TABLE mail_watch_items ADD CONSTRAINT mail_watch_items_outcome_check CHECK (outcome IN ('created','added','duplicate','skipped','failed','junk'));
