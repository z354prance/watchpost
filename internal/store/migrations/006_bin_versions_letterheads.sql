-- Recycle bin: deleted cases are kept for 30 days and can be restored.
-- The table is renamed and "cases" becomes a view of the cases that are not
-- in the bin, so every existing query skips binned cases automatically.
-- NOTE for later migrations: a view's column list is fixed when it is created.
-- After adding columns to case_rows, recreate the view (see the end of this file).
ALTER TABLE cases ADD COLUMN deleted_at timestamptz;
ALTER TABLE cases ADD COLUMN deleted_by bigint REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE cases ADD COLUMN delete_reason text NOT NULL DEFAULT '';
ALTER TABLE cases RENAME TO case_rows;
CREATE INDEX case_rows_deleted ON case_rows(deleted_at) WHERE deleted_at IS NOT NULL;

-- Policy library: every version's text is kept, so a decision's citation can
-- always show the exact wording it relied on.
CREATE TABLE library_versions (
    library_id  bigint NOT NULL REFERENCES library(id) ON DELETE CASCADE,
    version     integer NOT NULL,
    title       text NOT NULL,
    category    text NOT NULL,
    source_url  text NOT NULL DEFAULT '',
    body        text NOT NULL,
    note        text NOT NULL DEFAULT '',
    doc_sha256  text NOT NULL DEFAULT '',
    created_by  bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (library_id, version)
);
INSERT INTO library_versions (library_id, version, title, category, source_url, body, note, created_by, created_at)
    SELECT id, version, title, category, source_url, body, 'Existing text when version history began', updated_by, updated_at FROM library;

-- Official reference documents fetched from fixed ICANN sources.
ALTER TABLE library ADD COLUMN ref_key text UNIQUE;
ALTER TABLE library ADD COLUMN doc bytea;
ALTER TABLE library ADD COLUMN doc_type text NOT NULL DEFAULT '';
ALTER TABLE library ADD COLUMN doc_sha256 text NOT NULL DEFAULT '';
ALTER TABLE library ADD COLUMN retrieved_at timestamptz;

-- Several letterheads. Each letter uses one; sent letters keep their PDF.
CREATE TABLE letterheads (
    id          bigserial PRIMARY KEY,
    name        text NOT NULL,
    org_name    text NOT NULL DEFAULT '',
    address     text NOT NULL DEFAULT '',
    contact     text NOT NULL DEFAULT '',
    logo        bytea,
    logo_type   text NOT NULL DEFAULT '',
    is_default  boolean NOT NULL DEFAULT false,
    active      boolean NOT NULL DEFAULT true,
    updated_by  bigint REFERENCES users(id) ON DELETE SET NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX letterheads_one_default ON letterheads(is_default) WHERE is_default;
INSERT INTO letterheads (name, org_name, address, contact, logo, logo_type, is_default, updated_by, updated_at)
    SELECT CASE WHEN org_name = '' THEN 'Main' ELSE org_name END, org_name, address, contact, logo, logo_type, true, updated_by, updated_at
    FROM letterhead WHERE id = 1;
INSERT INTO letterheads (name, is_default) SELECT 'Main', true WHERE NOT EXISTS (SELECT 1 FROM letterheads);
DROP TABLE letterhead;
ALTER TABLE letters ADD COLUMN letterhead_id bigint REFERENCES letterheads(id) ON DELETE SET NULL;
ALTER TABLE letter_templates ADD COLUMN letterhead_id bigint REFERENCES letterheads(id) ON DELETE SET NULL;
UPDATE letters SET letterhead_id = (SELECT id FROM letterheads WHERE is_default);

-- Recreate this view whenever case_rows gains columns.
CREATE VIEW cases AS SELECT * FROM case_rows WHERE deleted_at IS NULL;
