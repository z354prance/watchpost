-- Starter correspondence templates. Bracketed prompts must be replaced
-- before a letter is sent; {{...}} fields are filled in from the case.
INSERT INTO letter_templates (name, subject, body) VALUES
('Abuse report to hosting provider',
 'Abuse report: {{case.target}} ({{case.ref}})',
 'Hello {{recipient}},

We are writing to report abusive activity involving a resource on your network:

  {{case.target}}

Summary of what we observed:
[Describe the activity, when it was observed and how it affects our customers or brand.]

Supporting evidence:
[List the evidence attached or available on request, with timestamps in UTC.]

We ask that you review this report and take the action your acceptable use policy requires. Please reply quoting reference {{case.ref}}.

Regards,
{{investigator.name}}
{{org.name}}'),
('Abuse report to domain registrar',
 'Domain abuse report: {{case.target}} ({{case.ref}})',
 'Hello {{recipient}},

We are reporting the domain {{case.target}}, registered through your service, for:

[Phishing / malware distribution / brand impersonation / other: describe.]

First observed: [date and time, UTC]
Evidence: [summarize and list attachments]

Please investigate under your registration agreement and abuse policy and let us know the outcome. Our reference is {{case.ref}}.

Regards,
{{investigator.name}}
{{org.name}}'),
('Acknowledgement to reporter',
 'We received your report ({{case.ref}})',
 'Hello {{recipient}},

Thank you for your report about {{case.target}}. We have opened case {{case.ref}} and an investigator is reviewing it.

[Optional: anything you need from the reporter.]

We may not be able to share the outcome in detail, but we will contact you if we need more information.

Regards,
{{investigator.name}}
{{org.name}}'),
('Follow-up on earlier report',
 'Follow-up: {{case.target}} ({{case.ref}})',
 'Hello {{recipient}},

On [date of first report] we reported {{case.target}} under reference {{case.ref}}. As of {{today}} we still observe:

[Describe what is still happening.]

Please let us know the status of your review.

Regards,
{{investigator.name}}
{{org.name}}');
