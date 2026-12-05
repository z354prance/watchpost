-- Mail review: new reports from watched folders wait here instead of opening
-- cases automatically. Each row keeps the message and what Watchpost
-- suggests, and records who decided what (created, added, dismissed).
CREATE TABLE mail_review (
    id              bigserial PRIMARY KEY,
    watch_id        bigint REFERENCES mail_watches(id) ON DELETE SET NULL,
    remote_key      text NOT NULL,
    message_id      text NOT NULL DEFAULT '',
    subject         text NOT NULL DEFAULT '',
    sender          text NOT NULL DEFAULT '',
    received_at     timestamptz,
    raw             bytea NOT NULL,
    body_text       text NOT NULL DEFAULT '',  -- Bronkra's text when its copy is shortened
    truncated       boolean NOT NULL DEFAULT false,
    junk            boolean NOT NULL DEFAULT false,
    note            text NOT NULL DEFAULT '',  -- why it's junk, or what the sorter thought
    kind            text NOT NULL DEFAULT 'complaint',
    target          text NOT NULL DEFAULT '',
    title           text NOT NULL DEFAULT '',
    request_type    text NOT NULL DEFAULT 'complaint',
    due_on          date,
    suggest_case_id bigint REFERENCES case_rows(id) ON DELETE SET NULL,
    suggest_why     text NOT NULL DEFAULT '',
    status          text NOT NULL DEFAULT 'waiting' CHECK (status IN ('waiting','created','added','dismissed')),
    case_id         bigint REFERENCES case_rows(id) ON DELETE SET NULL,
    dismiss_reason  text NOT NULL DEFAULT '',
    handled_by      bigint REFERENCES users(id) ON DELETE SET NULL,
    handled_at      timestamptz,
    claimed_by      bigint REFERENCES users(id) ON DELETE SET NULL,
    claimed_at      timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX mail_review_key ON mail_review(watch_id, remote_key);
CREATE INDEX mail_review_waiting ON mail_review(created_at DESC) WHERE status='waiting';

ALTER TABLE mail_watch_items DROP CONSTRAINT IF EXISTS mail_watch_items_outcome_check;
ALTER TABLE mail_watch_items ADD CONSTRAINT mail_watch_items_outcome_check
    CHECK (outcome IN ('created','added','duplicate','skipped','failed','junk','review','dismissed'));
