-- Matching replies to their case: Outlook's thread root, the subject without
-- Re:/Fwd:/[EXTERNAL], and a fast lookup of References.
ALTER TABLE emails ADD COLUMN thread_root text NOT NULL DEFAULT '';
ALTER TABLE emails ADD COLUMN subject_key text NOT NULL DEFAULT '';
CREATE INDEX emails_thread_root ON emails(thread_root) WHERE thread_root <> '';
CREATE INDEX emails_subject_key ON emails(subject_key) WHERE subject_key <> '';
CREATE INDEX emails_in_reply_to ON emails(in_reply_to) WHERE in_reply_to <> '';
CREATE INDEX emails_refs ON emails USING gin (string_to_array(refs, ' ')) WHERE refs <> '';
CREATE INDEX emails_message_id_any ON emails(message_id) WHERE message_id <> '';
