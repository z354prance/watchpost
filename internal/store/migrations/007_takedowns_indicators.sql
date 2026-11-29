-- Takedown tracking: after a report, recheck the target on a schedule with
-- passive lookups and record when it stops resolving, goes on hold, is no
-- longer registered, or moves to another host.
CREATE TABLE takedown_watches (
    case_id       bigint PRIMARY KEY REFERENCES case_rows(id) ON DELETE CASCADE,
    target        text NOT NULL,
    every_hours   integer NOT NULL DEFAULT 6 CHECK (every_hours IN (1, 3, 6, 12, 24)),
    started_by    bigint REFERENCES users(id) ON DELETE SET NULL,
    started_at    timestamptz NOT NULL DEFAULT now(),
    ends_at       timestamptz NOT NULL,
    next_check    timestamptz NOT NULL DEFAULT now(),
    last_check    timestamptz,
    checks        integer NOT NULL DEFAULT 0,
    state         text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','live','moved','down','unknown')),
    detail        text NOT NULL DEFAULT '',
    baseline      jsonb,
    last          jsonb,
    down_since    timestamptz,
    confirmed_at  timestamptz,
    stopped_at    timestamptz,
    stop_reason   text NOT NULL DEFAULT ''
);
CREATE INDEX takedown_watches_due ON takedown_watches(next_check) WHERE stopped_at IS NULL;

-- Lookups run by takedown tracking are labelled as such.
ALTER TABLE lookups ADD COLUMN takedown boolean NOT NULL DEFAULT false;

-- Indicators found on each case (targets, subdomains, email senders, links,
-- IPs from mail headers, file and attachment hashes), kept current from the
-- case's own data so they can be searched and matched across cases.
CREATE TABLE case_indicators (
    case_id     bigint NOT NULL REFERENCES case_rows(id) ON DELETE CASCADE,
    kind        text NOT NULL CHECK (kind IN ('domain','ip','url','email','sha256')),
    value       text NOT NULL,
    sources     text NOT NULL DEFAULT '',
    first_seen  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (case_id, kind, value)
);
CREATE INDEX case_indicators_value ON case_indicators(kind, value);

-- Registrar and hosting network for each case, from its lookups.
CREATE TABLE case_providers (
    case_id  bigint NOT NULL REFERENCES case_rows(id) ON DELETE CASCADE,
    role     text NOT NULL CHECK (role IN ('registrar','network')),
    name     text NOT NULL,
    PRIMARY KEY (case_id, role, name)
);
CREATE INDEX case_providers_name ON case_providers(role, name);
