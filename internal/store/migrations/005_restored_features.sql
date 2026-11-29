-- Features restored from AbuseDesk.

-- Checklists: reusable templates and per-case copies. Task aids, not evidence.
CREATE TABLE checklist_templates (
    id          bigserial PRIMARY KEY,
    name        text NOT NULL,
    steps       jsonb NOT NULL DEFAULT '[]',   -- [{"text":"…","response":true}]
    active      boolean NOT NULL DEFAULT true,
    updated_by  bigint REFERENCES users(id) ON DELETE SET NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE case_checklists (
    id          bigserial PRIMARY KEY,
    case_id     bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    name        text NOT NULL,
    hidden      boolean NOT NULL DEFAULT false,
    created_by  bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE checklist_items (
    id            bigserial PRIMARY KEY,
    checklist_id  bigint NOT NULL REFERENCES case_checklists(id) ON DELETE CASCADE,
    pos           integer NOT NULL,
    text          text NOT NULL,
    needs_response boolean NOT NULL DEFAULT false,
    response      text NOT NULL DEFAULT '',
    done_at       timestamptz,
    done_by       bigint REFERENCES users(id) ON DELETE SET NULL
);

-- Intake presets pre-fill the new-case form.
CREATE TABLE intake_presets (
    id                    bigserial PRIMARY KEY,
    name                  text NOT NULL,
    kind                  text NOT NULL CHECK (kind IN ('domain','ip','url','email','complaint')),
    priority              text NOT NULL DEFAULT 'normal',
    title_prefix          text NOT NULL DEFAULT '',
    tags                  text NOT NULL DEFAULT '',
    summary               text NOT NULL DEFAULT '',
    checklist_template_id bigint REFERENCES checklist_templates(id) ON DELETE SET NULL,
    active                boolean NOT NULL DEFAULT true,
    updated_by            bigint REFERENCES users(id) ON DELETE SET NULL,
    updated_at            timestamptz NOT NULL DEFAULT now()
);

-- Internal note templates.
CREATE TABLE note_templates (
    id          bigserial PRIMARY KEY,
    name        text NOT NULL,
    body        text NOT NULL,
    active      boolean NOT NULL DEFAULT true,
    updated_by  bigint REFERENCES users(id) ON DELETE SET NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- Private recovery drafts (expire after 7 days).
CREATE TABLE drafts (
    user_id     bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    key         text NOT NULL,
    body        text NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, key)
);

-- Policy and guideline library, linked to cases and cited in decisions.
CREATE TABLE library (
    id          bigserial PRIMARY KEY,
    title       text NOT NULL,
    category    text NOT NULL DEFAULT 'Policy',
    source_url  text NOT NULL DEFAULT '',
    body        text NOT NULL,
    version     integer NOT NULL DEFAULT 1,
    active      boolean NOT NULL DEFAULT true,
    updated_by  bigint REFERENCES users(id) ON DELETE SET NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE case_library (
    case_id     bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    library_id  bigint NOT NULL REFERENCES library(id) ON DELETE CASCADE,
    relevance   text NOT NULL DEFAULT '',
    added_by    bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (case_id, library_id)
);
CREATE TABLE decision_citations (
    decision_id bigint NOT NULL REFERENCES decisions(id) ON DELETE CASCADE,
    library_id  bigint NOT NULL REFERENCES library(id) ON DELETE CASCADE,
    version     integer NOT NULL,
    PRIMARY KEY (decision_id, library_id)
);

-- Peer review of decisions.
CREATE TABLE decision_reviews (
    id            bigserial PRIMARY KEY,
    decision_id   bigint NOT NULL REFERENCES decisions(id) ON DELETE CASCADE,
    case_id       bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    requested_by  bigint REFERENCES users(id) ON DELETE SET NULL,
    reviewer_id   bigint REFERENCES users(id) ON DELETE SET NULL,
    status        text NOT NULL DEFAULT 'requested' CHECK (status IN ('requested','approved','concerns','cancelled')),
    comment       text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now(),
    resolved_at   timestamptz
);

-- Dismissed "possible related case" suggestions (per person).
CREATE TABLE related_dismissals (
    case_id   bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    other_id  bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    user_id   bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (case_id, other_id, user_id)
);

-- Known subdomains on domain cases.
CREATE TABLE case_subdomains (
    id          bigserial PRIMARY KEY,
    case_id     bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    name        text NOT NULL,
    note        text NOT NULL DEFAULT '',
    added_by    bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (case_id, name)
);

-- Pinned lookups appear with pinned notes under Key findings.
ALTER TABLE lookups ADD COLUMN pinned boolean NOT NULL DEFAULT false;

-- People: availability, chosen display name, theme.
ALTER TABLE users ADD COLUMN away_until date;
ALTER TABLE users ADD COLUMN away_note text NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN name_locked boolean NOT NULL DEFAULT false;
ALTER TABLE users ADD COLUMN theme text NOT NULL DEFAULT 'system' CHECK (theme IN ('system','light','dark'));
ALTER TABLE sessions ADD COLUMN user_agent text NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN last_seen_at timestamptz NOT NULL DEFAULT now();

-- Working groups and case transfers.
CREATE TABLE work_groups (
    id          bigserial PRIMARY KEY,
    name        text NOT NULL UNIQUE,
    description text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE group_members (
    group_id  bigint NOT NULL REFERENCES work_groups(id) ON DELETE CASCADE,
    user_id   bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, user_id)
);
ALTER TABLE cases ADD COLUMN group_id bigint REFERENCES work_groups(id) ON DELETE SET NULL;

-- Shared working summaries across linked cases, with every version kept.
CREATE TABLE working_summaries (
    id          bigserial PRIMARY KEY,
    title       text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE working_summary_versions (
    id          bigserial PRIMARY KEY,
    summary_id  bigint NOT NULL REFERENCES working_summaries(id) ON DELETE CASCADE,
    body        text NOT NULL,
    author_id   bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE cases ADD COLUMN summary_id bigint REFERENCES working_summaries(id) ON DELETE SET NULL;

-- Saved case views.
CREATE TABLE case_views (
    id          bigserial PRIMARY KEY,
    user_id     bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name        text NOT NULL,
    query       text NOT NULL,
    shared      boolean NOT NULL DEFAULT false,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Configuration history: before/after of shared settings.
CREATE TABLE config_changes (
    id          bigserial PRIMARY KEY,
    area        text NOT NULL,
    item        text NOT NULL,
    actor_id    bigint REFERENCES users(id) ON DELETE SET NULL,
    actor_name  text NOT NULL DEFAULT '',
    before      jsonb,
    after       jsonb,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX config_changes_time ON config_changes(created_at DESC);

-- Activity archives (gzip JSON of pruned activity rows).
CREATE TABLE audit_archives (
    id          bigserial PRIMARY KEY,
    before_date date NOT NULL,
    rows        integer NOT NULL,
    sha256      text NOT NULL,
    data        bytea NOT NULL,
    created_by  bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- AI drafting requests (metadata only: no prompt or output text is kept).
CREATE TABLE ai_requests (
    id          bigserial PRIMARY KEY,
    case_id     bigint REFERENCES cases(id) ON DELETE CASCADE,
    user_id     bigint REFERENCES users(id) ON DELETE SET NULL,
    provider    text NOT NULL,
    model       text NOT NULL,
    status      text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Starter content.
INSERT INTO checklist_templates (name, steps) VALUES
('Phishing domain', '[{"text":"Record DNS and RDAP for the domain"},{"text":"Identify the hosting provider and registrar from lookups"},{"text":"Save the reported email or screenshot as evidence"},{"text":"Note what brand or service is impersonated","response":true},{"text":"Send abuse reports to host and registrar"},{"text":"Schedule a follow-up check"}]'),
('Abusive IP address', '[{"text":"Run network context and reputation lookups"},{"text":"Find the network owner''s abuse contact in RDAP"},{"text":"Summarise the observed activity with timestamps","response":true},{"text":"Report to the network owner"}]'),
('Case handoff', '[{"text":"Summarise where the case stands","response":true},{"text":"List open follow-ups and who is waiting on whom","response":true},{"text":"Reassign the case to the new owner"}]');

INSERT INTO note_templates (name, body) VALUES
('Investigation update', E'What I checked:\n- \n\nWhat I found:\n- \n\nNext step:\n- '),
('Handoff', E'Handing off to @\n\nWhere it stands:\n\nOpen items:\n- \n\nContacts so far:\n- '),
('Review request', E'Please review:\n\nWhat I decided and why:\n\nAnything I am unsure about:\n');

INSERT INTO intake_presets (name, kind, priority, title_prefix, tags, summary, checklist_template_id) VALUES
('Phishing report', 'domain', 'high', 'Phishing: ', 'phishing', E'Reported by:\nWhat the page impersonates:\nHow it was received:', (SELECT id FROM checklist_templates WHERE name='Phishing domain')),
('Spam source IP', 'ip', 'normal', 'Spam source: ', 'spam', E'Observed activity:\nTime window (UTC):', (SELECT id FROM checklist_templates WHERE name='Abusive IP address')),
('General complaint', 'complaint', 'normal', 'Complaint: ', '', E'Who complained:\nWhat they reported:', NULL);

-- AI: a person's own provider settings (key encrypted with AI_ENCRYPTION_KEY),
-- and permission to use the company key.
ALTER TABLE users ADD COLUMN ai_provider text NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN ai_base_url text NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN ai_model text NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN ai_key bytea;
ALTER TABLE users ADD COLUMN ai_allowed boolean NOT NULL DEFAULT false;

-- Shared settings (one row): the company AI provider; its key is the
-- AI_API_KEY secret in Vibe.
CREATE TABLE app_settings (
    id              integer PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    ai_enabled      boolean NOT NULL DEFAULT false,
    ai_provider     text NOT NULL DEFAULT 'openai',
    ai_base_url     text NOT NULL DEFAULT '',
    ai_model        text NOT NULL DEFAULT '',
    ai_everyone     boolean NOT NULL DEFAULT false,
    updated_by      bigint REFERENCES users(id) ON DELETE SET NULL,
    updated_at      timestamptz NOT NULL DEFAULT now()
);
INSERT INTO app_settings (id) VALUES (1);
