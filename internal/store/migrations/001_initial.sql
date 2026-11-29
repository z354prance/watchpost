-- Watchpost initial schema. Every file (evidence, email messages, exports,
-- letter PDFs, logos) is stored here as bytea because Vibe source-code apps
-- have no persistent disk.

CREATE TABLE users (
    id            bigserial PRIMARY KEY,
    email         text NOT NULL UNIQUE,
    name          text NOT NULL DEFAULT '',
    role          text NOT NULL DEFAULT 'investigator' CHECK (role IN ('admin','investigator')),
    active        boolean NOT NULL DEFAULT true,
    added_by      bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz
);

CREATE TABLE sessions (
    token_hash  text PRIMARY KEY,
    user_id     bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf        text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL
);
CREATE INDEX sessions_user ON sessions(user_id);

CREATE SEQUENCE case_number_seq START 1001;

CREATE TABLE cases (
    id           bigserial PRIMARY KEY,
    ref          text NOT NULL UNIQUE,
    kind         text NOT NULL CHECK (kind IN ('domain','ip','url','email','complaint')),
    title        text NOT NULL,
    target       text NOT NULL DEFAULT '',
    summary      text NOT NULL DEFAULT '',
    reporter     text NOT NULL DEFAULT '',
    status       text NOT NULL DEFAULT 'new' CHECK (status IN ('new','investigating','waiting','closed')),
    priority     text NOT NULL DEFAULT 'normal' CHECK (priority IN ('low','normal','high','urgent')),
    assignee_id  bigint REFERENCES users(id) ON DELETE SET NULL,
    created_by   bigint REFERENCES users(id) ON DELETE SET NULL,
    due_on       date,
    outcome      text NOT NULL DEFAULT '',
    closed_at    timestamptz,
    version      integer NOT NULL DEFAULT 1,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    search       tsvector GENERATED ALWAYS AS (
        to_tsvector('simple', ref || ' ' || title || ' ' || target || ' ' || summary || ' ' || reporter)
    ) STORED
);
CREATE INDEX cases_status ON cases(status);
CREATE INDEX cases_assignee ON cases(assignee_id);
CREATE INDEX cases_search ON cases USING gin(search);

CREATE TABLE case_tags (
    case_id  bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    tag      text NOT NULL,
    PRIMARY KEY (case_id, tag)
);

CREATE TABLE case_links (
    case_id   bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    other_id  bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    note      text NOT NULL DEFAULT '',
    added_by  bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (case_id, other_id),
    CHECK (case_id <> other_id)
);

-- Notes are append-only: there is no update path in the application.
CREATE TABLE notes (
    id          bigserial PRIMARY KEY,
    case_id     bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    author_id   bigint REFERENCES users(id) ON DELETE SET NULL,
    body        text NOT NULL,
    pinned      boolean NOT NULL DEFAULT false,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX notes_case ON notes(case_id, created_at);

CREATE TABLE mentions (
    id        bigserial PRIMARY KEY,
    note_id   bigint NOT NULL REFERENCES notes(id) ON DELETE CASCADE,
    case_id   bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    user_id   bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    read_at   timestamptz,
    UNIQUE (note_id, user_id)
);

CREATE TABLE files (
    id            bigserial PRIMARY KEY,
    case_id       bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    kind          text NOT NULL DEFAULT 'evidence' CHECK (kind IN ('evidence','email')),
    name          text NOT NULL,
    content_type  text NOT NULL DEFAULT 'application/octet-stream',
    size          bigint NOT NULL,
    sha256        text NOT NULL,
    description   text NOT NULL DEFAULT '',
    data          bytea NOT NULL,
    uploaded_by   bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX files_case ON files(case_id);
CREATE INDEX files_sha ON files(case_id, sha256);

CREATE TABLE email_analyses (
    id          bigserial PRIMARY KEY,
    case_id     bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    file_id     bigint REFERENCES files(id) ON DELETE CASCADE,
    result      jsonb NOT NULL,
    created_by  bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE lookups (
    id            bigserial PRIMARY KEY,
    case_id       bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    kind          text NOT NULL CHECK (kind IN ('dns','rdap','network','reputation')),
    target        text NOT NULL,
    status        text NOT NULL DEFAULT 'running' CHECK (status IN ('running','done','failed')),
    result        jsonb,
    error         text NOT NULL DEFAULT '',
    requested_by  bigint REFERENCES users(id) ON DELETE SET NULL,
    started_at    timestamptz NOT NULL DEFAULT now(),
    completed_at  timestamptz
);
CREATE INDEX lookups_case ON lookups(case_id, started_at DESC);

CREATE TABLE decisions (
    id          bigserial PRIMARY KEY,
    case_id     bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    author_id   bigint REFERENCES users(id) ON DELETE SET NULL,
    category    text NOT NULL,
    rationale   text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE followups (
    id           bigserial PRIMARY KEY,
    case_id      bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    title        text NOT NULL,
    due_on       date NOT NULL,
    assignee_id  bigint REFERENCES users(id) ON DELETE SET NULL,
    created_by   bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    done_at      timestamptz,
    done_by      bigint REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX followups_due ON followups(due_on) WHERE done_at IS NULL;

CREATE TABLE escalations (
    id           bigserial PRIMARY KEY,
    case_id      bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    raised_by    bigint REFERENCES users(id) ON DELETE SET NULL,
    to_user_id   bigint REFERENCES users(id) ON DELETE SET NULL,
    reason       text NOT NULL,
    status       text NOT NULL DEFAULT 'open' CHECK (status IN ('open','resolved')),
    resolution   text NOT NULL DEFAULT '',
    resolved_by  bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    resolved_at  timestamptz
);

CREATE TABLE watches (
    case_id    bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    user_id    bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (case_id, user_id)
);

CREATE TABLE communications (
    id            bigserial PRIMARY KEY,
    case_id       bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    direction     text NOT NULL CHECK (direction IN ('outbound','inbound')),
    channel       text NOT NULL DEFAULT 'email',
    counterparty  text NOT NULL DEFAULT '',
    subject       text NOT NULL DEFAULT '',
    body          text NOT NULL DEFAULT '',
    occurred_at   timestamptz NOT NULL DEFAULT now(),
    response_due  date,
    responded_at  timestamptz,
    letter_id     bigint,
    recorded_by   bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX communications_case ON communications(case_id, occurred_at);

CREATE TABLE letter_templates (
    id          bigserial PRIMARY KEY,
    name        text NOT NULL,
    subject     text NOT NULL,
    body        text NOT NULL,
    active      boolean NOT NULL DEFAULT true,
    updated_by  bigint REFERENCES users(id) ON DELETE SET NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE letterhead (
    id           integer PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    org_name     text NOT NULL DEFAULT '',
    address      text NOT NULL DEFAULT '',
    contact      text NOT NULL DEFAULT '',
    logo         bytea,
    logo_type    text NOT NULL DEFAULT '',
    updated_by   bigint REFERENCES users(id) ON DELETE SET NULL,
    updated_at   timestamptz NOT NULL DEFAULT now()
);
INSERT INTO letterhead (id) VALUES (1);

CREATE TABLE letters (
    id           bigserial PRIMARY KEY,
    case_id      bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    template_id  bigint REFERENCES letter_templates(id) ON DELETE SET NULL,
    recipient    text NOT NULL DEFAULT '',
    subject      text NOT NULL,
    body         text NOT NULL,
    status       text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','sent')),
    pdf          bytea,
    pdf_sha256   text NOT NULL DEFAULT '',
    created_by   bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    sent_at      timestamptz,
    sent_by      bigint REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE exports (
    id          bigserial PRIMARY KEY,
    case_id     bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    kind        text NOT NULL CHECK (kind IN ('pdf','zip','selected')),
    name        text NOT NULL,
    size        bigint NOT NULL,
    sha256      text NOT NULL,
    scope       text NOT NULL DEFAULT '',
    data        bytea NOT NULL,
    created_by  bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Activity history. Rows are only ever inserted.
CREATE TABLE events (
    id          bigserial PRIMARY KEY,
    case_id     bigint REFERENCES cases(id) ON DELETE CASCADE,
    actor_id    bigint REFERENCES users(id) ON DELETE SET NULL,
    action      text NOT NULL,
    detail      text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX events_case ON events(case_id, created_at);
CREATE INDEX events_time ON events(created_at DESC);
