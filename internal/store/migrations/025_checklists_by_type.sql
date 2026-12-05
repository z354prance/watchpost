-- Checklists by request type: a template can be attached automatically to
-- cases opened from Mail review with one of these request types.
ALTER TABLE checklist_templates ADD COLUMN request_types text[] NOT NULL DEFAULT '{}';

INSERT INTO checklist_templates (name, steps, request_types)
SELECT 'ICANN Compliance notice', '[{"text":"Read the notice and note the reply-by date"},{"text":"Check the domain''s registration data and status"},{"text":"Gather what was done and when (evidence, decisions, letters)"},{"text":"Draft the reply to ICANN","response":true},{"text":"Send the reply before the deadline (it is recorded as sent from Sent Items)"}]', '{icann_notice}'
WHERE NOT EXISTS (SELECT 1 FROM checklist_templates WHERE name='ICANN Compliance notice');

INSERT INTO checklist_templates (name, steps, request_types)
SELECT 'Law-enforcement or legal request', '[{"text":"Verify the requester (official domain or a call back to a known number)"},{"text":"Check the legal basis (subpoena, court order, emergency request)"},{"text":"Preserve the records if asked"},{"text":"Decide what can be disclosed, with legal review if needed","response":true},{"text":"Send the response and keep a copy on the case"}]', '{law_enforcement,legal_request}'
WHERE NOT EXISTS (SELECT 1 FROM checklist_templates WHERE name='Law-enforcement or legal request');

INSERT INTO checklist_templates (name, steps, request_types)
SELECT 'Data request', '[{"text":"Verify the requester"},{"text":"Check the lawful basis for disclosure"},{"text":"Decide what can be disclosed","response":true},{"text":"Send the response and keep a copy on the case"}]', '{data_request}'
WHERE NOT EXISTS (SELECT 1 FROM checklist_templates WHERE name='Data request');

INSERT INTO checklist_templates (name, steps, request_types)
SELECT 'Abuse takedown', '[{"text":"Capture evidence (screenshot)"},{"text":"Confirm the registrar: ours or not"},{"text":"Decide: suspend, forward to the registrar or host, or no action","response":true},{"text":"Reply to the reporter"},{"text":"Confirm the takedown"}]', '{takedown_request,abuse_report}'
WHERE NOT EXISTS (SELECT 1 FROM checklist_templates WHERE name='Abuse takedown');
