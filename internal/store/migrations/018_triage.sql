-- Triage settings (Admin → Intake & triage):
--   our_registrars       registrar names and IANA IDs that count as "ours",
--                        one per line; cases are tagged our-registrar /
--                        other-registrar from their RDAP lookups
--   due_days             working days to respond, by request type, for
--                        cases opened from watched inboxes
--   internal_reply_days  working days until a follow-up to reply to
--                        internal mail (legal, colleagues); 0 turns it off
ALTER TABLE app_settings ADD COLUMN our_registrars text NOT NULL DEFAULT '';
ALTER TABLE app_settings ADD COLUMN due_days jsonb NOT NULL
    DEFAULT '{"law_enforcement": 1, "legal_request": 3, "data_request": 5, "takedown_request": 2, "abuse_report": 2, "complaint": 5}';
ALTER TABLE app_settings ADD COLUMN internal_reply_days integer NOT NULL DEFAULT 2;

-- Hydra: captures of the same page from several countries, to compare.
ALTER TABLE hydra_captures ADD COLUMN compare_group bigint;
CREATE INDEX hydra_captures_compare ON hydra_captures(compare_group) WHERE compare_group IS NOT NULL;
