-- Sent detection: draft letters and replies found in Sent folders (the
-- drafter's own and shared mailboxes'), read-only. A close match records the
-- letter as sent; a looser one waits for a person to confirm it.
ALTER TABLE user_mail_keys ADD COLUMN sent_checked_at timestamptz;
CREATE TABLE letter_sent_matches (
    id           bigserial PRIMARY KEY,
    letter_id    bigint NOT NULL REFERENCES letters(id) ON DELETE CASCADE,
    remote_key   text NOT NULL,
    score        real NOT NULL,
    sent_at      timestamptz,
    from_addr    text NOT NULL DEFAULT '',
    to_addr      text NOT NULL DEFAULT '',
    subject      text NOT NULL DEFAULT '',
    raw          bytea,
    status       text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','confirmed','rejected')),
    confirmed_by bigint REFERENCES users(id) ON DELETE SET NULL,
    found_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (letter_id, remote_key)
);
