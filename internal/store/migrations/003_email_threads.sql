-- Email correspondence threads. Every message the team sent (a letter
-- recorded as sent, or an uploaded .eml from Sent Items) and every reply
-- received (an uploaded .eml) is one row, grouped into threads.

ALTER TABLE files DROP CONSTRAINT IF EXISTS files_kind_check;
ALTER TABLE files ADD CONSTRAINT files_kind_check CHECK (kind IN ('evidence','email','correspondence'));

CREATE TABLE emails (
    id           bigserial PRIMARY KEY,
    case_id      bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    thread_id    bigint REFERENCES emails(id) ON DELETE SET NULL,
    direction    text NOT NULL CHECK (direction IN ('sent','received')),
    channel      text NOT NULL DEFAULT 'email',
    file_id      bigint REFERENCES files(id) ON DELETE SET NULL,
    letter_id    bigint REFERENCES letters(id) ON DELETE SET NULL,
    subject      text NOT NULL DEFAULT '',
    from_addr    text NOT NULL DEFAULT '',
    to_addr      text NOT NULL DEFAULT '',
    cc_addr      text NOT NULL DEFAULT '',
    sent_at      timestamptz NOT NULL DEFAULT now(),
    message_id   text NOT NULL DEFAULT '',
    in_reply_to  text NOT NULL DEFAULT '',
    refs         text NOT NULL DEFAULT '',
    body         text NOT NULL DEFAULT '',
    attachments  jsonb NOT NULL DEFAULT '[]',
    reply_due    date,
    followup_id  bigint REFERENCES followups(id) ON DELETE SET NULL,
    created_by   bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX emails_case ON emails(case_id, sent_at);
CREATE INDEX emails_thread ON emails(thread_id);
CREATE UNIQUE INDEX emails_message_id ON emails(case_id, message_id) WHERE message_id <> '';

-- A draft written as a reply belongs to that conversation once sent.
ALTER TABLE letters ADD COLUMN thread_id bigint REFERENCES emails(id) ON DELETE SET NULL;
