-- Hydra: website screenshots taken by the external capture server.
--
-- A capture is either part of a Hydra batch (Tools → Hydra) or started from a
-- case. Case captures go straight into the case's evidence. Batch captures
-- wait in the Hydra inbox until someone downloads them, links them to a case
-- or dismisses them; the image is then deleted and the row stays as the audit
-- record (target, when, where from, SHA-256, who took it where).

CREATE TABLE hydra_batches (
    id               bigserial PRIMARY KEY,
    label            text NOT NULL DEFAULT '',
    default_country  text NOT NULL,
    device           text NOT NULL DEFAULT 'desktop' CHECK (device IN ('desktop','mobile')),
    created_by       bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at       timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE hydra_captures (
    id              bigserial PRIMARY KEY,
    batch_id        bigint REFERENCES hydra_batches(id) ON DELETE SET NULL,
    case_id         bigint REFERENCES case_rows(id) ON DELETE SET NULL,   -- started from this case
    target          text NOT NULL,
    country         text NOT NULL,
    device          text NOT NULL DEFAULT 'desktop' CHECK (device IN ('desktop','mobile')),
    ref             text NOT NULL DEFAULT '',                            -- printed in the banner
    -- pending: not yet sent · queued: on the capture server · captured: image here
    -- failed: no image · downloaded / linked / dismissed: image gone, row kept as the record
    status          text NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending','queued','captured','failed','downloaded','linked','dismissed')),
    remote_id       text,
    reason          text NOT NULL DEFAULT '',
    detail          text NOT NULL DEFAULT '',
    result          jsonb,
    filename        text NOT NULL DEFAULT '',
    sha256          text NOT NULL DEFAULT '',
    size            bigint NOT NULL DEFAULT 0,
    image           bytea,
    retry_of        bigint REFERENCES hydra_captures(id) ON DELETE SET NULL,
    requested_by    bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    submitted_at    timestamptz,
    finished_at     timestamptz,
    send_attempts   int NOT NULL DEFAULT 0,
    next_send_at    timestamptz,
    linked_case_id  bigint REFERENCES case_rows(id) ON DELETE SET NULL,
    evidence_id     bigint REFERENCES files(id) ON DELETE SET NULL,
    removed_by      bigint REFERENCES users(id) ON DELETE SET NULL,
    removed_at      timestamptz
);
CREATE INDEX hydra_captures_open ON hydra_captures(status, id) WHERE status IN ('pending','queued');
CREATE INDEX hydra_captures_inbox ON hydra_captures(created_at DESC) WHERE removed_at IS NULL AND case_id IS NULL;
CREATE INDEX hydra_captures_batch ON hydra_captures(batch_id);
CREATE INDEX hydra_captures_case ON hydra_captures(case_id) WHERE case_id IS NOT NULL;
CREATE UNIQUE INDEX hydra_captures_remote ON hydra_captures(remote_id) WHERE remote_id IS NOT NULL;
