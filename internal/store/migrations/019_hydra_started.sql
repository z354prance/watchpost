-- When the capture server actually started a capture (it runs a few at a
-- time; the rest wait in line). Learned from the server's running list.
ALTER TABLE hydra_captures ADD COLUMN started_at timestamptz;
