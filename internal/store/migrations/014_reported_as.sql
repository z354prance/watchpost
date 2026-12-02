-- How the target first appeared in a report (a subdomain or page link), kept
-- beside the root domain the case opens on.
ALTER TABLE case_rows ADD COLUMN reported_as text NOT NULL DEFAULT '';
DROP VIEW cases;
CREATE VIEW cases AS SELECT * FROM case_rows WHERE deleted_at IS NULL;
