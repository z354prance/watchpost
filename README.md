<p align="center"><img src="docs/logo.png" width="96" alt="Watchpost logo"></p>

# Watchpost

Watchpost is the team's abuse-investigation workspace. It is a ground-up rebuild of AbuseDesk for the **Vibe Apps Platform**: one Go service, all data in the Vibe Postgres add-on, an optional Dragonfly cache, and company sign-in through **corptools SSO**. There's no Docker, no worker process and no disk.

## What it does

| Area | Features |
| --- | --- |
| **Cases** | Domain, IP, URL, email and complaint cases. Owner, status, priority, due date, tags, linked cases. Edits are protected against conflicting saves. |
| **Notes** | Append-only investigator notes, `@mentions` (the part of a teammate's email before the `@`), and pinned key findings. |
| **Evidence** | Uploads up to 50 MiB, stored byte-for-byte in Postgres with SHA-256. Duplicate files trigger a warning. A one-click integrity re-check is available. |
| **Website screenshots (Hydra)** | **Tools → Hydra** captures websites in bulk as seen from a chosen country, for evidence when a site hides itself from US visitors. Paste up to 1,000 domains, URLs or IPs (defanged is fine), with a default country and an optional per-line country code. Each one becomes a full-page PNG with a banner showing the address, the final URL after redirects, the UTC time, and the country, exit IP and VPN exit it was viewed from. Captured images wait in Hydra until someone downloads them (one PNG, or a ZIP), adds them to a case as evidence, or dismisses them. The image is then deleted and the record stays in **History** (target, time, where from, SHA-256, who took it where). Failed captures show why, and can be retried from another country. On a case, **Evidence → Capture screenshot** captures the case target, its subdomains and other domains and URLs on the case, or any page typed in, and the PNGs go straight into the case's evidence. Both forms can **also compare from** up to two more countries: the same page is captured from each and shown side by side, so geo-blocking and cloaking stand out. If the capture server stops answering, or its VPN tunnel stays down, for several checks in a row, a banner says so (to administrators on every page, and to everyone on Hydra and case pages) until it recovers. |
| **Investigation** | Passive DNS, RDAP (via rdap.org), IP network context (Team Cymru) and IP email reputation (SpamCop, with resolver controls). **Where to report** (run automatically with DNS and RDAP when a case is created, and available as a page under **Tools**) lists the registrar, reseller, registrant, hosting provider, email provider and DNS provider for a domain, URL, address or IP, with the abuse emails and phone numbers they publish in RDAP. CDNs in front of a site (Cloudflare, CloudFront, Akamai, Fastly and others) are flagged, because the report goes to the CDN, not the hidden host. Defanged input is accepted everywhere a target is typed: `example[.]com`, `example(.)com`, `example[dot]com`, `hxxps://`, `user[@]example[.]com`. Includes a URL inspector that never visits the link, and `.eml` / pasted-header analysis covering routing, authentication claims, links with mismatched text, and attachment hashes. |
| **Scheduled collection** | Run DNS, RDAP, network-context or reputation lookups once at a set time, or every day or week, in the team time zone (daylight-saving aware). Results land on the case tagged *scheduled*. Runs are skipped while a case is closed, and late runs after downtime happen once, marked as late. Safe with several replicas: each due run is claimed once in Postgres. |
| **Takedown tracking** | After a report, recheck a domain (or the host of a URL or email case) every 1–24 hours for 7–60 days with passive DNS, RDAP and network lookups. Records when it stops resolving, goes on registrar or registry hold, is no longer registered, or moves to another host or network. A takedown is confirmed when two checks in a row agree; unavailable lookups never count as down. Can start automatically when a letter is recorded as sent. |
| **Indicators** | Every domain, IP, URL, email address and file SHA-256 found in cases (targets, subdomains, lookups, analysed emails, replies, evidence), searchable, with how many cases each appears in and a CSV export. |
| **Duplicate warning** | The New case form warns while you type if the target, or another name under the same registered domain, is already in an open or recently closed case, and asks before creating one anyway. |
| **Provider scorecard** | For each registrar and hosting network: cases, reports sent, takedowns confirmed, median time from report to takedown, and tracked cases with no action after 7 days. |
| **Bulk actions** | Tick cases in the case list to assign, tag, move to a group, change status or close them with an outcome together, or merge them into one case. |
| **Merging duplicates** | **Duplicate? → Merge into another case** on a case (or the bulk action) moves its emails, evidence, notes, Hydra captures, subdomains, open follow-ups, contact log, tags and watchers into the case you keep. The duplicate keeps its own history, decisions and letters, is linked to the kept case, and is closed as *Duplicate*; both cases record what moved. |
| **Triage** | **Admin → Intake & triage**: a list of the company's registrars (names or IANA IDs), used to tag domain cases *our-registrar* or *other-registrar* from their RDAP results; due dates by request type for cases opened from watched inboxes (law enforcement, legal, data requests, takedowns, abuse reports, complaints, in working days); and a reply follow-up for mail from internal domains. A deadline written in the email, or a more urgent type spotted by the AI write-up, can only bring the due date earlier. |
| **Watched mail folders** | New messages in a watched Bronkra folder wait in **Mail review**; replies to a case join that case's conversation on their own. Uses the key of the investigator who set the watch up; read-only. |
| **Mail review** | Nothing opens a case on its own. Each new report waits with what Watchpost worked out (reported target, request type and due date, a related case when the same sender reported the same site or it's part of an internal chain). Read the email (text, pictures, attachments, links as text), then **Create case** from a prefilled form you check, **Add to a case** (the suggested one in one click), or **Dismiss** with a reason (kept under Handled, can be brought back). **Claim** shows who's looking at an email. Junk waits on its own tab. Tick several to add them to one case, dismiss, claim or move them between Junk and the list. Decisions teach the sorter. |
| **Mail review screen** | A split screen: the list, the open email, and what to do with it. Keys: J/K next/previous, C create case, A add to case, D dismiss, X junk, M claim; each decision opens the next email. Each report's domain is pre-checked as it arrives (registrar and whether it's ours, registration date, whether it resolves, on hold) from DNS and registration data only. Trusted reporters (Admin → Intake & triage) get a label and a track record. ICANN Compliance notices are recognised, with their round and the reply-by date read from the notice. |
| **Takedown confirmation** | New domain cases are tracked automatically (every 6 hours for 30 days). When a takedown is confirmed, Hydra takes an "after" screenshot and the case appears on My work under **Appear taken down**: **Confirm & close** (outcome *Taken down*) or **Not yet** (keeps watching). Moves to new hosting are listed too. |
| **My work** | The day at a glance: overdue, due today, Mail review, ICANN notices and taken-down counts; **Do first**; a plain **next step** on every case; Mail review, campaigns and **Team today** (open and overdue cases per person). |
| **Case header** | Stays in view while you scroll: target, registrar (ours or not), whether it resolves, evidence and campaign, with status, priority, owner, due date and title editable in place. The main button always does the next step (take the case, capture a screenshot, record the decision, write to the registrar, reply to ICANN, confirm & close). Four tabs: Overview (with decisions), Evidence & lookups, Correspondence, Activity (with exports); empty or rarely used sidebar boxes sit under **More**. |
| **Checklists by request type** | Admin → Checklists: each template can be added automatically to cases opened from Mail review with chosen request types. Starters for ICANN notices, law-enforcement/legal requests, data requests and abuse takedowns. |
| **Case list** | A next-step column; hover a row (or use J/K) for **Assign to me**, **Snooze** (hide from My work until a date) and **Close**. Keys: X tick, Enter open, A assign, S snooze, C close. |
| **Desktop alerts** | Account → Desktop alerts: while Watchpost is open, new ICANN notices, legal requests, trusted reporters (or every report) and cases assigned to you pop up as desktop notifications through the system's notification service (Linux included). The tab title shows how many emails wait in Mail review. Nothing is sent anywhere. |
| **Replies to reporters** | Ready-to-paste replies (acknowledgement, law-enforcement acknowledgement, action taken, couldn't confirm, not registered with us, ask for more) signed as the case's company (its inbox's letterhead) and Abuse or Compliance team, never mentioning the case number. Copying one saves it as a draft letter. |
| **Sent detection** | Every 10 minutes Watchpost looks for recent draft letters and replies in the Sent folders each drafter's key can read (their own and shared mailboxes). A close match records the letter as sent with the real time and attaches the sent copy; a looser one is offered on the letter page to confirm. Read-only. |
| **Campaigns** | When three or more open cases share nameservers, hosting or a registrant (big shared providers like Cloudflare are ignored), Watchpost suggests a campaign; you name it or dismiss it. A campaign page lists its cases with what they share and acts on the ticked ones: assign, capture screenshots, record the same decision, remove. |
| **Mailboxes** | Tools → Mailboxes shows the folder tree of every mailbox your key can read, with message counts, which folders are watched, and a link to watch one. |
| **Replies from Bronkra** | Replies to letters you record as sent are found in Bronkra with your key (the sent message's Message-ID is read from your Sent folder) and added to the case conversation, only when their headers refer to your letter. |
| **Response templates** | The abuse team's 45 email response templates. Bracketed prompts like `[Option]` or `[hosting provider]` must be filled in or deleted before a letter can be exported as a PDF or recorded as sent. |
| **Live updates** | An open case page picks up new notes as they're added, and shows a small bar when someone else changes the case. |
| **Team workflow** | My work home, follow-ups, a month calendar, escalations, watched cases and a mention inbox. Working groups with a shared queue, case transfer with a hand-off note, away status shown when assigning, saved case-list views, and shared working summaries across related cases. |
| **Guided work** | Checklists (steps can require a written response), intake presets on the New case form, note templates, and draft autosave for notes, decisions and summaries (kept 7 days, offered back if you return). Conflicting edits get a field-by-field merge screen. |
| **Investigation extras** | A lookup health panel showing, for the case target, known subdomains and anything else looked up, whether each DNS, RDAP, network and reputation lookup is current, out of date (over 7 days), unavailable, stuck or never run, with one-click retry (the Overview flags problems too). Pin lookups as key findings, compare two runs of the same lookup, known-subdomain tracking, links to outside tools, and "possible related cases" leads (same target, identical files or attachments, shared uncommon link hosts, DNS cross-references) that can be dismissed. |
| **Policy library** | Policies, guidelines and provider terms with full version history: every version's text is kept, you can compare any version with the current one and restore it, and a decision's citation opens the exact version it relied on (case ZIPs include that text). Admins can import official ICANN documents (RAA and its 2024 amendment, the DNS abuse advisory, Registration Data Policy, Transfer Policy, UDRP and its rules, URS procedure and rules) from fixed icann.org addresses; each import keeps the original file and its SHA-256, and a changed document becomes a new version. Link entries to cases and ask a teammate for peer review of a decision. |
| **AI assistant** | Optional. Reads a case and suggests which library policies apply, a decision, next steps, and which letter, checklist and note templates fit. It can also suggest better wording for a draft letter. You see exactly what will be sent and can untick sections; nothing is applied unless you click it. Works with OpenAI-compatible APIs (OpenAI, OpenRouter and similar), Azure OpenAI, Anthropic and Google Gemini. |
| **Correspondence** | Email conversations kept with the case. Add `.eml` files you sent or received; each opens in a mail-style reading view, and replies join their conversation automatically (by `In-Reply-To`/`References`, then by subject). Every conversation has **Draft reply** (quotes the last message) and **Add a message** at the bottom. Letters are drafted from templates and letterhead and printed to PDF. Watchpost never sends email: send from your own mail, then **Record as sent**. A Sent Items copy added later attaches to the same entry. Includes reply reminders and a log for phone, web form and other non-email contact. |
| **Exports** | Full case PDF report (including every conversation), complete ZIP (report, `case.json`, evidence and correspondence originals, sent letter PDFs, `SHA256SUMS`), and a selected-content PDF. All exports are kept with their hashes. |
| **Admin** | Manage people, letter templates, several letterheads (each with its own logo; templates and letters can pick one, and sent letters keep their PDF), checklists, presets, note templates, groups and AI settings. Productivity report, a history of every settings change, a searchable activity record that can archive entries over 90 days old into a downloadable file, a storage page showing what the stored files use, and a recycle bin: deleted cases are hidden everywhere, can be restored for 30 days, and are then removed automatically. |
| **Personal** | Account page with display name, light/dark/system theme, away status, signed-in sessions (sign out elsewhere) and an optional personal AI key. A phone action bar on case pages. |

The built-in backup feature from AbuseDesk was left out on purpose: the Postgres add-on is durable across restarts and redeploys. Website screenshots are back, through Hydra: Vibe source-code apps can't run a sandboxed browser, so pages are opened on a separate, isolated capture server and only the finished PNGs come into Watchpost (see *Optional: Hydra website screenshots* below).

## Deploy on Vibe (production)

The app already exists in Vibe as **watchpost** (`https://watchpost.vibe-apps.corporatetools.com`). It uses the standard source-code setup (buildpacks).

1. **Add-ons**: on the app's **Environment** tab, under Add-ons, turn on **Postgres** (required) and **Dragonfly cache** (optional, used for lookup caching and shared rate limits). Then click **Save add-ons**.
2. **Environment variables** (plain, not secret):

   ```
   APP_URL=https://watchpost.vibe-apps.corporatetools.com
   OIDC_ISSUER=https://id.corporatetools.com/auth/realms/corptools
   OIDC_CLIENT_ID=corptools
   OIDC_REDIRECT_URI=https://watchpost.vibe-apps.corporatetools.com/auth/callback
   OWNER_EMAILS=you@corporatetools.com
   TEAM_TIMEZONE=America/Chicago
   ```

   `OWNER_EMAILS` is a comma-separated list of people who are always administrators. Use each person's exact work email as SSO reports it. Watchpost accepts the email the company login sends whether or not it's marked verified (many corptools accounts aren't), so access depends on admins adding the exact address under **Admin → People**.
3. **Secret**: add `SESSION_SECRET` under **Secrets**. Generate it with:

   ```
   python3 -c "import secrets; print(secrets.token_urlsafe(48))"
   ```

   If you set secrets through the API, remember that `PUT /secrets` replaces *all* secrets, so send the full set.
4. **Push**:

   ```
   git remote add vibe https://vibe.corporatetools.com/git/watchpost.git
   git push vibe HEAD:main     # username = corporate username, password = Vibe access token
   ```

5. **Check**: the Builds tab should show green, then `curl -fsS https://watchpost.vibe-apps.corporatetools.com/healthz` should print `ok`. Open the app, sign in with company SSO, then add teammates under **Admin → People**.

> ⚠️ Changing environment variables or secrets does **not** restart the app, and neither does **Deploy now**. Push an empty commit to pick up the change:
> `git commit --allow-empty -m "redeploy: settings" && git push vibe HEAD:main`
>
> Adding or removing *people* in Admin doesn't need this, because the access list lives in the database.

### Optional: the AI assistant

Both kinds of key can be used together. A person's own key is used first; otherwise the company key, if they're allowed.

- **Company key**: add the provider's API key as the `AI_API_KEY` secret, redeploy, then choose the provider, model and who may use it under **Admin → AI**.
- **Personal keys**: add an `AI_ENCRYPTION_KEY` secret of at least 32 random characters (generate it like `SESSION_SECRET`). People can then add their own key on their **Account** page. Keys are encrypted with AES-256-GCM and never shown again. Changing `AI_ENCRYPTION_KEY` makes saved personal keys unreadable, so people would need to re-enter them.
- Vibe may need to allow outbound traffic to the provider's host (for example `api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, or your OpenRouter or Azure endpoint). If it's blocked, the assistant says it couldn't reach the provider.
- A personal base URL must be `https://` and point to a public address; Watchpost refuses to send requests from personal settings to private, loopback, link-local or internal hosts. Only the administrator's company setting may point at an internal gateway.
- Watchpost records that a request was made (who, which case, model, success) but not the prompt or reply.

### Optional: company mail through Bronkra

1. **Admin → Mail:** tick **Turn on Bronkra mail**. The address defaults to `https://bronkra.corporatetools.com/api/v1`; tick **trusted private address** only if it resolves to an internal network address. Saving contacts nothing. Keys are encrypted with the `AI_ENCRYPTION_KEY` secret, so that must be set.
2. **Each investigator → Account → Company mail (Bronkra):** in Bronkra open Settings → Apps & API → API keys, create a key with **mail read** access only, and paste it. Watchpost asks Bronkra who it belongs to and what it may do; keys that can change or delete mail are refused.
3. **Watched folders** (**Tools → Watched folders**; any investigator can watch the folders their own key can read, and admins see and manage everyone's under Admin → Mail): add one watch per address, for example each brand's abuse and compliance inboxes. For each, choose the folder (listed live from Bronkra, shared mailboxes included), the address it receives on (blank uses the shared mailbox's address), whether it's an abuse, compliance or other inbox, the letterhead replies should use, how often to check, and the new cases' priority, group, checklist and tags. Mail already in the folder is left alone unless you choose to import the last 7 days.

The folder list includes the folders inside shared inboxes (through Bronkra's read-only `folders_list`), and a watch can **include the folders inside it**, so mail that rules file into subfolders is picked up too (on by default for new watches).

**How a new message becomes a case.** Watchpost reads what the message reports: defanged domains first (reporters defang what they report), then link hosts (with Outlook Safe Links, Proofpoint and Google redirect wrappers removed), then domains in the subject and the new part of the text. The people on the message, our own inbox addresses and their domains, webmail providers and common signature links are left out. The case opens on the **root domain** of the most likely reported site: a subdomain or page link is trimmed to its registered domain using the embedded [Public Suffix List](https://publicsuffix.org), so `https://secure.login.evil-bank.co.uk/auth` opens a case on `evil-bank.co.uk`. What the email actually wrote is kept in the case's **Reported as** field, shown beside the target, included in search, and noted in the summary and the case's first event. A customer site on a hosting platform in the list's private section keeps its own name (`brand-verify.github.io`), with a note to report it to the platform too. When the reported site is a subdomain, DNS and Where to report also run for it, since it can be hosted apart from the root domain. Otherwise the most likely domain becomes the case target (or a public IP if there's no domain; with neither it's a complaint case), other domains, IPs and links are listed in the summary with the message's new text, the case is tagged with the kind of abuse its words describe (phishing, malware, spam, fraud, trademark, copyright), and DNS, RDAP and Where to report run just as for a hand-made case.

**Internal mail.** Mail from the company's own domains (`epik.com`, `domainregistry.com` and `corporatetools.com` by default, subdomains included; set `INTERNAL_DOMAINS` to change the list) is handled differently:
- It is never skipped as junk.
- The company's domains are never a case's target, whoever sends the mail.
- A report a colleague forwarded is read from the forwarded part, and its original sender (from the forwarded `From:` line) becomes the case's reporter. That person, not the colleague, counts for "the same sender" when deciding whether a message joins an earlier case, so one colleague forwarding different reports doesn't merge them.
- A chain of internal messages on one topic (legal writing in, a colleague following up) stays in one case: a message joins an open case from the last 90 days with an email of the same subject that involved someone internal, when the subject is specific (it names a site, has a number or is long) or someone besides the sender was on both.

Such cases are tagged `internal`, and their summary notes that they may need a reply.

**Junk mail.** Bronkra doesn't sort junk into its own folder, so each watch has a junk filter. *Standard* skips automatic replies (out of office), newsletters and marketing (mailing-list and bulk-sender headers, unsubscribe footers, sales pitches) and mail the server marked as spam. *Strict*, the default, also skips mail with no report-like wording at all. Mail that reads like a report is kept even when a spam filter flagged it, since reports carry phishing links; mailing-list mail needs wording only a report uses, so security newsletters don't get through. Each watch also has a **Never open cases from** list of addresses and @domains. Skipped mail is listed on the watch with **Open a case anyway**, **Ignore this sender** and **Ignore the domain**. Replies to existing cases are always added, junk or not.

**The learning sorter.** A small built-in filter (naive Bayes, like a spam filter, in plain Go with no outside service) learns which mail your team treats as reports and which as junk, from people's decisions: **Open a case anyway** and closing a case that came from email teach "report"; **Ignore this sender** and **This is junk mail** on a case teach "junk" (rule-skipped mail counts for half). It stores each message's words and header signs, not the message. Once it has seen 15 of each it helps: it keeps borderline mail the rules would skip when it's very likely a report, and skips mail it's at least 98% sure is junk. Hard rule decisions (automatic replies, spam verdicts, mailing lists) always stand. Its status is shown on the Watched folders page.

**This is junk mail.** On an open case from a watched inbox, anyone working it can move it to the recycle bin as junk (an administrator can restore it), which teaches the sorter, and optionally stop cases from that sender.

**AI write-up.** When a watch's **Have AI write up each new case** option is on (the default) and an AI key is available to the watch's owner (their own key first, then the company key if they're allowed), each new case's email is sent to the AI once, in the background. It returns a specific title, a short English summary, the kind of request (abuse report, takedown, law-enforcement, legal, data request, complaint), the target, abuse types, priority, any stated deadline, references, requested actions and key facts. The email is treated as untrusted: the target must be one the email names, the AI can raise but never lower the watch's priority, a deadline must be within the next year, and nothing is applied if a person edited the case first. The automatic details and the original email stay on the case, and the history records the model, which key, and what changed. Each use is logged with the assistant's requests.

**Choosing the target.** Each domain earns credit once per part of the message (subject, new text, links, whole text), so a brand repeated in a footer can't outweigh the one site a report names. Defanged links and names count most. Text after a sign-off ("Regards", "Mit freundlichen Grüßen"...) is treated as signature and earns nothing, and government, police and education domains are never the target on their own (a police request about a site opens on that site; one naming no site opens as a complaint).

**How replies find their case.** A message joins an existing case, instead of opening one, when: it shares a Message-ID with an email on a case in either direction (its In-Reply-To or References, or theirs), which also catches replies to answers sent straight from the mailbox; it's in the same Outlook conversation (Thread-Index); its subject names a case (WP-1234); or it's the same report sent again (the same sender and the same specific subject within 30 days, or the same sender reporting the same target within 7 days while that case is still open), or it's a reply ("Re:" or In-Reply-To) whose subject, without Re:/Fwd:/[EXTERNAL], matches an email on a case from the last 90 days that the same outside person was on. Messages are handled oldest first, so an original and its reply arriving together end up in one case. The watch's page says why each message was added where it was.

Automatic notices from mail delivery systems (bounces and delivery reports from Mail Delivery System, mailer-daemon, postmaster and the like) don't open cases. A notice about a message sent from a case, matched by its In-Reply-To, References or the quoted original's Message-ID, is added to that case with a "delivery notice" event; every other one is skipped and listed as such on the watch.

Cases from a watched inbox show the address and kind of inbox, are tagged with it (for example `compliance-inbox`), can be filtered by it on the case list, and start letters on that inbox's letterhead. A message sent to several watched addresses opens one case; the others are noted on it as "also received".

What Bronkra can hand over: up to 30,000 characters of a message's source, image attachments through its picture viewer (possibly resized), and text attachments up to 64 KB. It can't return PDF or Word files. Messages that fit are copied exactly. For longer ones, the email is saved shortened and marked so, pictures are saved as clearly labelled viewer copies, and missing documents are listed in the case summary. Uploading the complete `.eml` under the case's Correspondence replaces the shortened copy and copies every attachment exactly, and the picture copies are marked superseded.

Watchpost only calls Bronkra's read tools (`mail_list_folders`, `folders_list`, `mail_search`, `mail_original`, `mail_get_message`, `mail_get_attachment_text`, `pictures_view`); the client refuses any other. Bronkra keys may only work from the company network; if Vibe can't reach Bronkra, checks report it and back off.

### Optional: Hydra website screenshots

Hydra needs its capture server: an external VPS that opens each page in a throwaway, network-less, locked-down browser container and sends all traffic through Mullvad VPN, choosing the exit country per capture. Watchpost never visits the captured sites itself.

1. **Environment variables** (plain): `HYDRA_URL=https://<capture server IP>` and, optionally, `HYDRA_DEFAULT_COUNTRY` (two letters, default `de`).
2. **Secret**: `HYDRA_API_KEY`, from `/etc/hydra/api.env` on the capture server. Remember that `PUT /secrets` replaces all secrets.
3. Vibe must allow outbound HTTPS to the capture server's address.
4. Push an empty commit to pick up the settings, then check **Admin → Hydra capture server**.

How it works: captures are queued in Postgres, and the web process sends them to the server and collects results every few seconds. One replica does this at a time, by advisory lock. Every image is checked when it arrives: a complete, well-formed PNG within size limits, whose SHA-256 matches the server's record. Only then is it stored and deleted from the server. Before each capture, the server confirms the exit country and exact VPN exit through the same route. If they don't match, the capture fails instead of producing evidence from the wrong place. Captures that can't be sent are retried for a day, and the server deletes anything nobody collects after 7 days.

### Optional: ICANN document import

**Library → Official ICANN documents** fetches documents from `www.icann.org`, `itp.cdn.icann.org` and `newgtlds.icann.org`. If Vibe blocks outbound traffic to those hosts, the import says it couldn't reach them; everything else keeps working.

For staging, use `vibe.staging.corporatetools.com`, the `*.staging.corporatetools.com` app URL, and `OIDC_ISSUER=https://id.staging.corporatetools.com/auth/realms/corptools`.

## Configuration reference

| Variable | Required | Meaning |
| --- | --- | --- |
| `PORT` | set by Vibe | Port to listen on (binds `0.0.0.0`). |
| `DATABASE_URL` | set by Vibe | Postgres add-on connection. The app starts listening immediately and connects in the background with retries. |
| `REDIS_URL` | optional, set by Vibe | Dragonfly add-on. If it's missing or down, Watchpost falls back to process memory. |
| `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_REDIRECT_URI` | yes | corptools SSO (OIDC authorization code + PKCE; shared public client, no client secret). |
| `SESSION_SECRET` | yes (secret) | At least 32 characters. Signs the short-lived sign-in state cookie. |
| `OWNER_EMAILS` | yes | Always-admin addresses. |
| `APP_URL` | recommended | Public URL; also makes cookies `Secure`. |
| `TEAM_TIMEZONE` | optional | IANA zone for dates and due dates (default `UTC`). |
| `AI_API_KEY` | optional (secret) | Company key for the AI assistant. |
| `AI_ENCRYPTION_KEY` | optional (secret) | At least 32 characters. Enables personal AI keys. |
| `INTERNAL_DOMAINS` | optional | The company's own mail domains, comma separated (default `epik.com, domainregistry.com, corporatetools.com`). See *Internal mail*. |
| `HYDRA_URL` | optional | Hydra capture server, `https://…`. Hydra is off until this and the key are set. |
| `HYDRA_API_KEY` | optional (secret) | Hydra capture server's API key (32+ characters). |
| `HYDRA_DEFAULT_COUNTRY` | optional | Two-letter country Hydra uses when none is chosen (default `de`). |
| `WATCHPOST_DEV_LOGIN` | **local only** | `true` enables a password-less sign-in form, but only when no OIDC settings are present. Never set it on Vibe. |

## Run locally

```
createdb watchpost
DATABASE_URL=postgres://localhost/watchpost?sslmode=disable \
WATCHPOST_DEV_LOGIN=true OWNER_EMAILS=you@corporatetools.com \
go run .
```

Then open http://localhost:8080 and sign in with your owner address.

Tests: `go test ./...`. To also exercise a real cache, set `WATCHPOST_TEST_REDIS=redis://localhost:6379/0`.

## How it's built

```
main.go                     listens on $PORT, starts background DB connect
internal/web/               handlers, templates, static assets (embedded)
internal/store/             Postgres connect-with-retry and embedded migrations
internal/auth/              stdlib OIDC: discovery, PKCE, RS256 ID-token verification
internal/investigate/       DNS, RDAP, Team Cymru, SpamCop, Where to report, refanging, URL inspector, .eml parser
internal/pdf/               small dependency-free PDF writer (reports and letters)
internal/cache/             tiny Redis-protocol client with in-memory fallback
vendor/                     lib/pq, the only dependency
```

Security notes:
- Every request re-checks the session and that the person is still active. Deactivating someone signs them out everywhere.
- Every form carries a per-session CSRF token. The CSP forbids inline script and styles.
- Evidence downloads are always served as attachments with a sandbox CSP.
- Lookups never contact the investigated host. Private and reserved addresses are refused, and failed lookups are shown as *unavailable*, never as clean.
- Notes, decisions and activity rows are insert-only, and sent letters are locked along with their PDF hash.

### Saving emails as .eml

- **Outlook on the web / new Outlook:** open the message → ⋯ → *Download* (saves `.eml`).
- **Gmail:** open the message → ⋮ → *Download message*.
- **Apple Mail / Thunderbird:** drag the message to the desktop.
- **Classic Outlook for Windows** saves `.msg`, which isn't supported yet. Forward the message as an attachment from web Outlook, or use *Download* there.

## Third-party data

`internal/investigate/public_suffix_list.dat` is the [Public Suffix List](https://publicsuffix.org), included unchanged under the Mozilla Public License 2.0. To update it, replace the file with the current copy from https://publicsuffix.org/list/public_suffix_list.dat.
