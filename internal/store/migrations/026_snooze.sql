-- Snooze: a case can be hidden from My work until a date (it stays open and
-- in the case list).
ALTER TABLE case_rows ADD COLUMN snoozed_until date;
DROP VIEW cases;
CREATE VIEW cases AS SELECT * FROM case_rows WHERE deleted_at IS NULL;
