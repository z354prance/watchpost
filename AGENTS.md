# Notes for coding agents

Watchpost ships to the **Vibe Apps Platform** with the standard source-code setup (buildpacks). Keep it that way:

- Bind `0.0.0.0:$PORT`; keep `/healthz` open and fast. Start listening before touching the database.
- `Procfile` (`web: watchpost`) is the launch process. Do **not** add a Dockerfile or Kubernetes/Flux YAML.
- All durable data lives in the Postgres add-on (`DATABASE_URL`), files included (bytea). There is no persistent disk.
- `REDIS_URL` (Dragonfly) is disposable: cache and rate limits only, always with a memory fallback.
- Configuration comes from the environment, and secrets (`SESSION_SECRET`) come from Vibe's secret store. Never commit them.
- After changing env vars or secrets in Vibe, push an empty commit; "Deploy now" does not restart an unchanged build.
- Deploy: `git push vibe HEAD:main` (remote `https://vibe.corporatetools.com/git/watchpost.git`).

Code conventions:
- Standard library first. The only dependency is `lib/pq`, vendored in `vendor/`. Run `go mod vendor` if you change dependencies.
- Schema changes are new files in `internal/store/migrations/NNN_name.sql`. Never edit an applied migration.
- Cases live in the table `case_rows`; `cases` is a view of the ones not in the recycle bin, so ordinary queries skip deleted cases. A view's column list is fixed when it's created: after adding columns to `case_rows`, `DROP VIEW cases; CREATE VIEW cases AS SELECT * FROM case_rows WHERE deleted_at IS NULL;` in the same migration. Only the recycle bin code should touch `case_rows` directly.
- Every state-changing handler sits behind `a.user(...)`, which checks the session and CSRF. Admin-only handlers also go through `a.admin(...)`.
- Record meaningful changes with `a.event(...)`. Notes, decisions and events are insert-only.
- No inline `<script>` or `style=""`, because the CSP blocks them. Add classes to `internal/web/static/app.css`.
- Outbound requests whose address a user can influence (personal AI base URLs, RDAP redirects) must use `investigate.PublicOnlyTransport()` so they can't reach internal services.
- Redirect targets from requests go through `safeNext`. Development sign-in only answers direct requests from the same machine.
- Bronkra (company mail) is read-only: `internal/bronkra` refuses every tool not in its read-only list. Keep it that way.
- Letters can't be exported or recorded as sent while `[bracketed prompts]` or `{{fields}}` remain (`letterBlanks`).
- Lookups must stay passive and must report failure as "unavailable", never as a clean result. "Where to report" never visits the site, so it can't follow website redirects; say so rather than fetching.
- Typed targets go through `investigate.Refang` (via `TargetFor`) so defanged input like `example[.]com` works.
- AI on incoming mail (`mailai.go`) writes up cases but treats the email as untrusted: targets must appear in the email, priority may only rise, and edits made by people win (version check). Keep those guards.
- The sorter learns only from people's decisions (and, at half weight, rule skips), never from its own, so it can't reinforce itself.
- Hydra (website screenshots) never fetches target sites from Watchpost; only the external capture server does. Images from it are untrusted until `checkPNG` and the SHA-256 match pass (`hydraClient.image`). Keep those checks before anything is stored, and keep its address and key admin-configured (environment), never user-supplied.
- Hydra rows are the audit record: when an image leaves Hydra (downloaded, linked to a case, dismissed), clear `image` and set `removed_at`/`removed_by`; don't delete the row.
- Internal mail (`internalmail.go`, `INTERNAL_DOMAINS`): never junk-filtered, the company's domains are never targets, sender-based merging uses the forwarded original reporter (never the colleague), and internal chains join by subject only when specific or sharing another participant.
- Request types (`triage.go`): in the email body only unmistakable law-enforcement phrases count, so a forwarded phish pretending to be the police doesn't become a one-day case. Due dates from rules, the email or the AI only ever move earlier.
- Merging (`merge.go`) moves material, never deletes it; the duplicate keeps its history and is closed as Duplicate. Events, decisions, letters and exports stay where they were made.
- Mail review (`mailreview.go`): watched folders never open cases on their own. Only certain replies (same conversation, the case's reference in the subject, a reply with the same people) join a case automatically; a resend by the same sender, same sender + same target, and internal chains are suggestions. `takeReview` stops two people acting on one email at once. Created cases keep the reviewer's title, type and target even when the AI write-up runs (`KeepFields`).
- Pre-checks (`precheck.go`), takedown tracking and campaign signals use DNS and RDAP only; never the site. Generic providers (Cloudflare and similar nameservers and networks, privacy registrants) never count as a shared signal.
- Sent detection (`sentdetect.go`) only searches and reads Sent folders. Only a close text match (`sentSure`) records a letter on its own; anything looser waits for a person.
- Reporter replies (`reporterreply.go`) never include the case number; they sign as the case's letterhead company.
- Run `go vet ./... && go test ./...` before pushing.
