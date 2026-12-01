-- Reading company mail through the Bronkra API with each investigator's own
-- key: watched folders that open cases, and replies matched to sent letters.
-- Read-only: Watchpost never sends, moves, marks read or deletes mail.
ALTER TABLE app_settings ADD COLUMN bronkra_enabled boolean NOT NULL DEFAULT false;
ALTER TABLE app_settings ADD COLUMN bronkra_url text NOT NULL DEFAULT 'https://bronkra.corporatetools.com/api/v1' CHECK (length(bronkra_url) BETWEEN 8 AND 300);
ALTER TABLE app_settings ADD COLUMN bronkra_allow_private boolean NOT NULL DEFAULT false;
ALTER TABLE app_settings ADD COLUMN bronkra_replies boolean NOT NULL DEFAULT true;

-- One key per investigator, encrypted with AI_ENCRYPTION_KEY.
CREATE TABLE user_mail_keys (
    user_id             bigint PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    credential          bytea NOT NULL,
    account             text NOT NULL,
    scopes              text NOT NULL DEFAULT '',
    checked_at          timestamptz NOT NULL DEFAULT now(),
    replies_checked_at  timestamptz,
    replies_note        text NOT NULL DEFAULT ''
);

-- Where each conversation email came from when Watchpost fetched it.
ALTER TABLE emails ADD COLUMN remote_key text NOT NULL DEFAULT '';
ALTER TABLE emails ADD COLUMN source_note text NOT NULL DEFAULT '';
CREATE UNIQUE INDEX emails_remote_key ON emails(case_id, remote_key) WHERE remote_key <> '';
CREATE INDEX emails_message_lookup ON emails(message_id) WHERE message_id <> '';

-- Files can be marked as a stand-in (for example Bronkra's picture copy) and
-- superseded once the exact original arrives.
ALTER TABLE files ADD COLUMN source_note text NOT NULL DEFAULT '';

-- Messages already looked at that were not replies. Ids only, no content.
CREATE TABLE bronkra_seen (
    user_id     bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    remote_key  text NOT NULL,
    seen_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, remote_key)
);

-- Watched folders: each new message opens a case (or joins the case of the
-- conversation it belongs to).
CREATE TABLE mail_watches (
    id            bigserial PRIMARY KEY,
    name          text NOT NULL,
    owner_id      bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    folder_id     text NOT NULL,
    folder_path   text NOT NULL,
    mailbox       text NOT NULL DEFAULT '',
    every_minutes integer NOT NULL DEFAULT 15 CHECK (every_minutes IN (5, 15, 30, 60)),
    priority      text NOT NULL DEFAULT 'normal',
    group_id      bigint REFERENCES work_groups(id) ON DELETE SET NULL,
    assign_owner  boolean NOT NULL DEFAULT false,
    tags          text NOT NULL DEFAULT '',
    checklist_id  bigint REFERENCES checklist_templates(id) ON DELETE SET NULL,
    start_after   timestamptz NOT NULL DEFAULT now(),
    active        boolean NOT NULL DEFAULT true,
    next_check    timestamptz NOT NULL DEFAULT now(),
    last_check    timestamptz,
    last_note     text NOT NULL DEFAULT '',
    failures      integer NOT NULL DEFAULT 0,
    created_by    bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX mail_watches_due ON mail_watches(next_check) WHERE active;

-- Every message a watch has handled, so it is never imported twice.
CREATE TABLE mail_watch_items (
    watch_id    bigint NOT NULL REFERENCES mail_watches(id) ON DELETE CASCADE,
    remote_key  text NOT NULL,
    message_id  text NOT NULL DEFAULT '',
    case_id     bigint REFERENCES case_rows(id) ON DELETE SET NULL,
    outcome     text NOT NULL CHECK (outcome IN ('created','added','duplicate','skipped','failed')),
    note        text NOT NULL DEFAULT '',
    subject     text NOT NULL DEFAULT '',
    sender      text NOT NULL DEFAULT '',
    handled_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (watch_id, remote_key)
);
CREATE INDEX mail_watch_items_recent ON mail_watch_items(watch_id, handled_at DESC);
