-- Mail review extras: passive pre-checks of the reported domain (DNS and
-- registration data, never the site), ICANN Compliance notices, and the
-- sender's address for trusted-reporter labels and track records.
ALTER TABLE mail_review ADD COLUMN precheck jsonb;
ALTER TABLE mail_review ADD COLUMN icann_round smallint;   -- 1-3 notices, 4 breach, 0 inquiry
ALTER TABLE mail_review ADD COLUMN icann_reply_by date;
ALTER TABLE mail_review ADD COLUMN sender_addr text NOT NULL DEFAULT '';
CREATE INDEX mail_review_sender ON mail_review(sender_addr);
ALTER TABLE app_settings ADD COLUMN trusted_reporters text NOT NULL DEFAULT '';
