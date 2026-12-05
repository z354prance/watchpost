-- Campaigns: open cases that look like one operation (shared nameservers,
-- hosting or registrant). Watchpost suggests them; a person makes them.
CREATE TABLE case_signals (
    case_id  bigint NOT NULL REFERENCES case_rows(id) ON DELETE CASCADE,
    kind     text NOT NULL CHECK (kind IN ('ns','ip','registrant','regday','registrar')),
    value    text NOT NULL,
    PRIMARY KEY (case_id, kind, value)
);
CREATE INDEX case_signals_value ON case_signals(kind, value);

CREATE TABLE campaigns (
    id          bigserial PRIMARY KEY,
    name        text NOT NULL,
    note        text NOT NULL DEFAULT '',
    basis       text NOT NULL DEFAULT '',   -- what the cases shared when it was made
    created_by  bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    closed_at   timestamptz
);
CREATE TABLE campaign_cases (
    campaign_id bigint NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
    case_id     bigint NOT NULL REFERENCES case_rows(id) ON DELETE CASCADE,
    added_by    bigint REFERENCES users(id) ON DELETE SET NULL,
    added_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (campaign_id, case_id)
);
CREATE INDEX campaign_cases_case ON campaign_cases(case_id);
CREATE TABLE campaign_dismissed (
    kind         text NOT NULL,
    value        text NOT NULL,
    dismissed_by bigint REFERENCES users(id) ON DELETE SET NULL,
    dismissed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (kind, value)
);
