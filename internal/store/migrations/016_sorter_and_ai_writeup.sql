-- The learning sorter: one row per incoming message it has seen, with its
-- features (words and header signs, not the message itself) and, once a
-- person or rule decides, whether it was a report or junk.
CREATE TABLE sorter_examples (
    id          bigserial PRIMARY KEY,
    watch_id    bigint REFERENCES mail_watches(id) ON DELETE SET NULL,
    remote_key  text NOT NULL,
    case_id     bigint REFERENCES case_rows(id) ON DELETE SET NULL,
    features    text[] NOT NULL,
    label       text NOT NULL DEFAULT '' CHECK (label IN ('', 'report', 'junk')),
    weight      real NOT NULL DEFAULT 1,
    source      text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    labeled_at  timestamptz
);
CREATE UNIQUE INDEX sorter_examples_key ON sorter_examples(remote_key);
CREATE INDEX sorter_examples_case ON sorter_examples(case_id) WHERE case_id IS NOT NULL;
CREATE INDEX sorter_examples_labeled ON sorter_examples(labeled_at DESC) WHERE label <> '';

-- Whether a watch asks the AI (company or the owner's own key) to write up
-- the cases it opens.
ALTER TABLE mail_watches ADD COLUMN ai_writeup boolean NOT NULL DEFAULT true;
