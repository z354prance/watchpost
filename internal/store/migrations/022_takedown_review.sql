-- Takedown confirmation: tracking starts on its own for new domain cases,
-- and a confirmed takedown waits for a person to confirm and close it (or
-- say "not yet", which restarts tracking).
ALTER TABLE takedown_watches ADD COLUMN auto boolean NOT NULL DEFAULT false;
ALTER TABLE takedown_watches ADD COLUMN reviewed_at timestamptz;
ALTER TABLE takedown_watches ADD COLUMN reviewed_by bigint REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE takedown_watches ADD COLUMN after_capture_id bigint REFERENCES hydra_captures(id) ON DELETE SET NULL;
