# ZeroTrace

ZeroTrace helps website owners review existing security evidence, track remediation and export private reports. **Live vulnerability scanning is not implemented.** Assessments use synthetic or supplied evidence. A separate opt-in service measures HTTPS availability on an authorized hostname.

[Local start](#start-in-powershell) · [Deployment and recovery](deploy/README.md) · [Release checklist](RELEASE.md) · [Screenshots and verification](#browser-walkthrough)

## Health, timeline and guided AI

Visit /demo without signing in. Its eight dated examples, guidance and status edits live in the browser. Choose a bar, try changing a status, then use Print or save PDF for a copy. Refreshing resets the example. The demo does not use customer records, call a model or change the database.

On Overview, select a completed or partial record. For a nine-check owner or synthetic assessment, the health score is 100 times the number of passes divided by nine, rounded to the nearest integer. Unknowns contribute zero. Fewer than six conclusive answers leave the score blank. The measure gives all controls equal weight and cannot certify a site's security. Imported reports show finding counts instead. The timeline shows up to eight comparable records at a time from the latest 50, grouped by target, source and rule version. Dates reflect assessment creation in UTC. Status edits do not rewrite results.

Open Ask security copilot below the timeline and select a finding or the whole-record priority question. The server accepts only predefined questions, requires consent and rechecks membership and the original grant. The model receives the same restricted evidence fields as AI Insights. Answers are temporary, include expandable citations, and never replace report guidance. Changing records clears the conversation. Hosted Gemini requests count toward provider quotas. Free-tier data may be used for product improvement.

Type “Explain E2”, then “How do I fix it?” to continue with that observation. Local topic matching keeps the actual prompt in the tab. “Show unresolved critical findings” and “What changed?” work offline on loaded records. The AI checklist uses only open and in-progress observations. The last six turns are visible until cleared or the record changes.

## Security activity and issue tracking

Open **OWASP & activity** to filter the last 91 UTC days by host, source or day. The dashboard uses current grants, the latest 200 completed or partial records and up to 1,000 grouped status updates. Selecting a date filters by record creation date. Pending counts reflect the latest workflow decision. Synthetic records have their own filter.

The [OWASP Top 10 for 2025](https://owasp.org/Top10/2025/) view groups observations by control, exact recognized title or supported CWE. A zerotrace-1 finding may include an optional `owasp` code from A01 through A10. Conflicts with known mappings are rejected. Importer labels remain claims. Empty categories provide no assurance.

Expand an owner or imported finding on Overview, choose **GitHub issue**, enter owner/repository and preview the sanitized draft. Approval reveals a [prefilled GitHub issue link](https://docs.github.com/en/issues/tracking-your-work-with-issues/using-issues/creating-an-issue). Use a private repository and check visibility before submitting on GitHub. Draft URLs can remain in browser history. ZeroTrace stores no GitHub credentials and does not sync issue status.

## Reading a report

For imported SQL injection and cross-site scripting (XSS), download the [example report](apps/web/public/report.example.json). Replace its hostname and sample rows with your own assessment data. Upload it from Overview for the exact authorized target. Use **Weakness category** to filter the results, then expand a finding to see its source and defensive guidance.

Use `"cwe": "CWE-89"` for SQL injection or `"cwe": "CWE-79"` for XSS. Exact titles such as SQL injection, SQLi, Stored XSS, Reflected XSS and DOM-based XSS also work on historical imports. A conflicting recognized title and CWE rejects the whole upload. The classification describes an imported claim, preserves the reported severity and never initiates a website test. Generate a new report for updated guidance. Prior snapshots remain unchanged.

New reports include a plain-language executive summary. The first open or in-progress finding in severity order is expanded in the preview. Each finding includes the original evidence and status, an explanation of the issue, possible impact, numbered remediation steps and a way to verify the change. Existing snapshots remain unchanged. Create a fresh report from the same assessment for the new layout.

JSON retains the original recommendation field and adds executive_summary, priority_ref and the per-finding title, issue, impact, fix_steps and verification fields. Advisory entries include next_step. Only exact recognized import titles get conditional control-specific advice. Other imported findings direct the reader back to the source for validation. Guidance is bundled locally and never requires an AI call. Reference material includes the [OWASP header guide](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html), [OWASP TLS guide](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html) and [MDN cookie attributes](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie).

## Automated evidence reviews

Apply migration 012 and rebuild the API, worker and web images. Open /dashboard/reviews for a currently authorized target. **Review now** saves a workspace snapshot immediately. **Enable daily reviews** requests a first review on the next one-minute worker tick and another every 24 hours. **Stop daily reviews** removes your schedule. Schedule references are per member, target and grant in Redis. A Redis data reset requires opting in again. The worker processes up to 25 due reviews per tick, skips duplicates and checks membership and the original grant before writing. Revocation or replacement hides the previous grant's snapshots and stops its schedule at the next due check.

Each review selects the latest finished owner observation, imported report and imported CycloneDX inventory under the active grant. Counts describe those records, not unique vulnerabilities across sources. The review recalculates open and in-progress severities, resolved and accepted counts, unknowns and saved OSV package statuses. Missing advisory lookups stay unknown. No sample, generated hypothesis, outbound request or AI charge enters automated review. Use the linked evidence pages to approve a new advisory lookup or AI request separately. PDF and JSON links create reports for individual source records using current remediation decisions.

Certificate alerts use only the latest stored certificate expiry for the active grant. Reviews show the observation date and flag 30 days, 7 days and expiry. No email is sent. A renewal will only appear after another successful monitoring observation. The ten latest summaries are shown, with a 30-day retention window. Starts are limited to eight per target and thirty per workspace per hour. Stopping remains available without a quota. GET /api/reviews returns authorized history. POST /api/reviews/{target}/now, /daily and /stop manage reviews.

## HTTPS availability monitoring

Migration 011 adds tenant-isolated history. Set `MONITOR_HOST` in the private environment to **one exact bare hostname** you own. Empty disables collection. Rebuild with `docker compose build migrate web` then `docker compose up -d --no-build --wait`. After a settings-only change run `docker compose up -d --no-deps --wait api monitor`.

1. Verify and authorize the same hostname in Targets. Keep the DNS proof or HTTPS file published.
2. Open **Monitoring**. Choose one check or four checks at 0, 15, 30 and 45 minutes. Confirm consent and click **Check availability**. Setting the hostname alone never schedules work.
3. Refresh the page for later observations. Stop pending checks to cancel the remaining series. Revoking authorization also prevents queued checks and removes access to history for that grant. An in-flight operation can finish before revocation obtains the target lock.
4. Download the JSON report for up to 50 recent records including scheduled and cancelled checks. Monitoring is excluded from security findings, severity charts and AI prompts. Results are readable for 30 days. Production cleanup runs daily and local cleanup uses the existing retention command.

The API validates membership, exact consent and grant at dispatch. The dedicated Celery collector repeats grant checks, revalidates ownership and validates DNS before each observation. File proof adds a GET of the fixed verification file. The collector pins the first validated address and uses TLS hostname validation on port 443. Only one HEAD request to / is allowed per observation, with no proxy, credentials, redirect following or response body processing. The response header budget is 16 KiB and the request timeout is six seconds. No raw response headers or certificate are stored.

Response time includes connection setup and TLS through response headers, excluding DNS and ownership checks. A redirect is recorded as a redirect. A 405 may indicate that the site does not support HEAD. Only trusted TLS connections provide certificate dates. A failed ownership check blocks measurement and cancels remaining checks. This can happen during an outage if the ownership file is unreachable. Missed jobs become inconclusive after two minutes. These checks are samples from one network, not an uptime guarantee. No continuous schedule runs after the last check.

Limits per hour are four starts per target, twelve per workspace, eight attempted observations per hostname and thirty exports per workspace. Ownership limits also apply. The current API supports GET /api/monitor, POST /api/monitor/{target}, POST /api/monitor/{target}/stop and GET /api/monitor/{target}/report.

## Architecture

```mermaid
flowchart LR
  Browser -->|HTTPS| Edge[Operator TLS proxy]
  Edge -->|Loopback only| Web[Next.js]
  Web -->|Server-side bearer| API[FastAPI]
  API -->|Identity| Auth[Supabase Auth]
  API -->|Proof and addresses| DNS[DNS resolver]
  API --> DB[(PostgreSQL with RLS)]
  API --> R[(Redis)]
  R --> Worker[Offline Celery worker]
  Worker -->|Offline daily evidence review| DB
  R --> Monitor[Dedicated availability collector]
  Monitor --> DB
  Monitor -->|Proof check and HEAD /| Host[Allowed HTTPS hostname]
  Cleanup[Daily retention] --> DB
  API -. Optional structured guidance .-> LLM[LLM provider]
  API -. Optional package coordinates .-> OSV[OSV]
```

```mermaid
flowchart TD
  Member[Authenticated workspace member] --> Scope[Exact hostname, DNS or file proof and active grant]
  Scope --> Fixture[Synthetic fixture]
  Scope --> Owner[Owner declarations]
  Scope --> Import[Validated JSON or inventory]
  Fixture --> History[Stored observations and provenance]
  Owner --> History
  Import --> History
  History --> Workflow[Remediation events and comparisons]
  History --> Extra[Optional separate AI and advisory records]
  History --> Snap[Private PDF and JSON snapshots]
  Workflow --> Snap
  Extra --> Snap
```

## Security model

- Authentication uses a random opaque cookie, a hashed Redis lookup key and server-side Supabase validation. Cookies are HttpOnly and SameSite=Lax. The release requires HTTPS, Secure and the __Host- prefix. Mutating web requests require the exact Origin and expected Host. FastAPI accepts API credentials via Authorization and rejects browser-originated writes. No cross-origin cookie API is exposed.
- Dynamic pages use a per-request script nonce with frame and object restrictions. CSS still permits inline styles. Only loopback is published in the release file. The developer stack additionally exposes the API on loopback.
- Each protected request checks membership. RLS is an additional layer. The API and worker are trusted to set the correct actor, so a compromised runtime credential or database administrator remains a privileged threat. Workspace members share access to the selected workspace. There are no enterprise roles.
- The API limits ordinary write bodies to 16 KiB, import bodies to 256 KiB and Next actions to 320 KiB including form overhead. Compressed API input, duplicate JSON keys and invalid input are rejected. Redis enforces 240 authenticated calls per session per minute, 12 login or registration attempts per normalized email per 15 minutes and 240 combined attempts per minute per installation. The last limit is shared. Use additional per-client throttling at the edge.
- Secrets belong in an ignored local .env or mounted release files. Never share raw logs, docker inspect output, environment dumps or keys. Run `python tests/check-example.py` before staging. It checks common patterns only. If a key is exposed, revoke it with its issuer, review usage and replace it before enabling the integration.
- Hostname verification performs real DNS lookups and, for file challenges, one HTTPS GET to a fixed path. Opt-in monitoring also contacts the configured host. Provider requests use configured service endpoints. Returned text is displayed as data. No uploaded URL is fetched. AI output cannot invoke tools, initiate assessments or overwrite evidence.

## Retention

Revision 009 installs a fixed-cutoff database function. The release service invokes it on startup and once daily. The local developer stack does not automatically delete evidence. Run `docker compose exec -T api python -m app.retention` only if you intend to purge expired local records. Tests run both retention calls within a rolled-back transaction.

| Data | Policy |
| --- | --- |
| Auth sessions | At most one hour in Redis |
| Expired ownership proof | Clear challenge text after verification or pending challenge expiry |
| Reports and enrichments | Hidden by RLS after 30 days and removed in batches |
| Assessment evidence and remediation | 180 days, deferred while a newer report or enrichment still references the assessment |
| Audit events | 365 days |
| Accounts, memberships, target and consent metadata | Retained until administrative offboarding |

Deletion is logical database removal. It does not erase downloaded copies, backups, database logs or provider records. Operators must manage those separately. The fixed intervals are project defaults. Confirm them against your own requirements before running the release stack.

## Landing page video

The locally hosted 42-second product tour appears at /#tour. The MP4 uses H.264 video, AI narration over original music and written instructions. A WebVTT caption track and an expandable walkthrough provide text alternatives. Playback starts on demand. No account or external player is required.

Run `node tests/browser/tour-test.mjs` against the local web service to check chapters, caption loading and responsive playback. To recreate the demo, start only the synthetic walkthrough stack as described below. Install the export dependency with `npm install --prefix artifacts/mux --ignore-scripts mp4-muxer@5.2.2`, then run `node tests/browser/tour-capture.mjs` and `node tests/browser/tour-render.mjs` with Chrome supporting H.264 and AAC encoding. The renderer writes the instrumental cut to `artifacts/tour/bed.mp4`. Stop the walkthrough stack after rendering. To add narration, run `./tests/browser/tour-mix.ps1 -Voice path/to/narration.wav` with FFmpeg available. This replaces the public MP4. Keep the original voice recording private. Review the generated media before publishing and update tour.vtt and the transcript when changing the timing or instructions. Keep the fixture origin isolated from production data.

## Browser walkthrough

With the local development web container running on port 3000 and the browser dependencies installed, run `node tests/browser/design.mjs` to check the home and authentication pages in Chrome. This script uses the local origin only. It exercises keyboard navigation and FAQ disclosure, checks horizontal overflow and captures PNGs in `artifacts/` at 320, 390, 768 and 1440 pixels. The two smallest sizes emulate reduced motion. The public pages use locally bundled Manrope, Lucide icons, GSAP and ScrollTrigger with native scrolling. No font CDN is needed.


Use the development images built below and a fresh browser profile. The test-only provider mount lives outside the image contexts. Never attach it to a deployment. The disposable stack uses loopback port 3417, separate database storage and synthetic identities. Chrome is required. Set CHROME_PATH if the installed executable has a different path.

```powershell
npm.cmd ci --prefix tests/browser --ignore-scripts --no-audit
docker compose -f tests/browser/compose.yaml up -d --wait --wait-timeout 120
node tests/browser/walkthrough.mjs
docker compose -f tests/browser/compose.yaml stop
```

The walkthrough exercises signup, sign-in, mocked DNS consent, isolated availability checks and cancellation, a queued simulation, report and CycloneDX uploads, mocked AI and OSV responses, report downloads, mobile layout, revocation and logout. It writes artifacts/overview.png and artifacts/reports-mobile.png using fixture data. Screenshots remain local and ignored by Git. Never capture a customer session for documentation.

## Limits before public release

The release is a single-host configuration without managed certificates, failover or automated backups. A synthetic walkthrough does not validate actual confirmation email delivery, live model behavior or the accuracy of advisory coverage. No live website vulnerability assessment, crawling or independent certification is provided. See the [deployment runbook](deploy/README.md) for the operator checks.

## Private reports

Run the Compose start command below to apply migration 011. No report credentials, storage service or new settings are required. Open /dashboard/reports, select a completed or partial assessment with its original active grant and choose Create report. Review the saved snapshot before downloading PDF or JSON. You can also start from a record in Overview → History. The dashboard lists the latest 50 accessible reports and selects from the latest 50 workspace assessments.

The API stores a sanitized JSON document and PDF together in PostgreSQL. Only authenticated members of the owning workspace with an active original target grant can retrieve them. Expiry, replacement or revocation hides the report and denies further downloads. Files already downloaded cannot be recalled. Keep downloaded files and database backups private. Production cleanup removes expired reports.

| Authenticated API | Purpose |
| --- | --- |
| POST /api/scans/{id}/reports | Save both formats and return a private report ID |
| GET /api/reports | Accessible history |
| GET /api/reports/{id} | Preview the stored JSON snapshot |
| GET /api/reports/{id}/download/pdf | PDF attachment |
| GET /api/reports/{id}/download/json | JSON attachment |

The assessment date is when ZeroTrace recorded the assessment or import. For owner reports, source observation dates remain in the evidence. Imported coverage is null and shown as Not assessed. Counts include observed findings only. Inventory components and advisory matches remain separate from severity totals. Remediation status reflects the time of generation. A later change requires a new snapshot. AI material is labeled separately, with at most 20 latest-per-slot entries, prioritizing the summary. Missing OSV or AI results are identified explicitly.

No provider calls, website requests, HTML rendering, uploaded code execution or remote assets are required for report generation. PDF creation uses built-in fonts and plain text. Characters outside Windows-1252 are escaped in PDF, while JSON preserves Unicode. Export uses a field allowlist and additional pattern-based redaction. Review untrusted titles and AI prose manually before disclosure because pattern filters cannot detect every sensitive detail.

Limits are 10 attempts per member and 30 per workspace per hour, two concurrent renders per API process, 200 source entries, 1 MiB JSON, 3 MiB PDF, 120 pages and a five-second rendering budget. A failed generation does not save a partial pair. The browser download handler checks the session and requests the file from the API on each download. No public object URLs are created.

## Configure optional providers

Keep the existing root .env and add the settings from .env.example. Do not commit credentials or put them in NEXT_PUBLIC variables. Only the FastAPI service receives these settings. Use a trusted provider with an appropriate data retention policy.

| Variable | Default and meaning |
| --- | --- |
| LLM_ENABLED | false. Set to true to permit user-requested AI reviews. |
| LLM_ENDPOINT | https://api.openai.com/v1/chat/completions. Use an operator-controlled HTTPS endpoint compatible with Chat Completions, strict JSON Schema, store=false and max_completion_tokens. |
| LLM_MODEL | gpt-4o-mini. Select a model supporting [structured outputs](https://platform.openai.com/docs/guides/structured-outputs). |
| LLM_API_KEY | Server-side key for the OpenAI endpoint. Keep it out of templates. |
| GEMINI_API_KEY | Server-side Google key for the Gemini endpoint. Keep it in the ignored .env or a private API service variable. |
| OSV_ENABLED | false. Set to true to allow user-initiated queries to api.osv.dev. No LLM key is needed. |

For Gemini in local Compose or on Railway, set `LLM_ENABLED=true`,
`LLM_ALLOWED_HOST=generativelanguage.googleapis.com`,
`LLM_ENDPOINT=https://generativelanguage.googleapis.com/v1beta/openai/chat/completions`
and `LLM_MODEL=gemini-3.1-flash-lite`. This endpoint uses only `GEMINI_API_KEY`.
The adapter inlines the response schema and uses Google's token parameter.
For free-only operation keep billing disabled in Google AI Studio. Google may use
free-tier inputs and outputs for product improvement. Do not submit sensitive data.

Run docker compose build migrate
docker compose build web
docker compose up --no-build -d --wait --wait-timeout 120 from the repository root. No external provider credentials are required to run ./tests/run.ps1. Provider tests replace HTTP transport with local fixtures.

### AI insights

Open /dashboard/insights. Select a record and choose View record, then request a summary or an explanation of one observation. Check the disclosure before sending. Only source type, local E-number references, predefined categories, outcomes and severities are sent. Imported titles are mapped locally to broad categories. Unsupported topics get generic guidance. Hostnames, member identifiers, free text, files, cookies, package names and evidence payloads are excluded. No tools are offered or executed. Generated text is displayed as plain text. Review citations and proposed changes manually. Structural validation cannot establish the factual accuracy of a model response.

AI hypotheses are separate from suggestions and explanations. No AI output is used for advisory attribution, deterministic checks, severity, coverage, scoring or remediation status. Rejected responses, timeouts and provider outages leave previous saved output available. Hourly AI limits are 15 requests per member and 30 per workspace.

### Dependency findings

Open /dashboard/dependencies and select an imported CycloneDX inventory. Review the package names before approving disclosure. OSV receives only eligible package ecosystems, names and versions. Private package names can be sensitive. No file is sent. No provider requests run automatically on import or page load.

Use an exact versioned purl such as pkg:npm/example-library@1.0.0 alongside matching name and version. The supported profile covers npm, PyPI, Maven, NuGet, Cargo and Go within the existing flat component name limits. Scoped npm names may encode @ as %40. Maven requires a matching group. Qualifiers, fragments, ranges and unmatched coordinates are excluded. Inventories imported before migration 007 lack stored coordinates. Reimport the original inventory with versioned PURLs to make those packages eligible.

The [OSV batch API](https://google.github.io/osv.dev/post-v1-querybatch/) supplies candidates. [OSV version queries](https://google.github.io/osv.dev/post-v1-query/) can be fuzzy. Confirmation requires an advisory entry with the exact ecosystem, name and explicit affected version. Range-only candidates and unavailable details remain uncertain. Withdrawn records are excluded. Unknown means missing or incomplete data. No match returned does not guarantee safety. References link to OSV records and show only CVE aliases received from OSV. A match concerns a package declaration and cannot establish website exploitability.

Each request allows one batch, up to 12 distinct detail requests, an 11-second processing budget and up to 500 candidate entries. Additional detail candidates stay uncertain. Partial lists are labeled. Limits are five requests per member and ten per workspace per hour. The screen shows saved results with their retrieval time. Refresh explicitly to request current data.

### Storage and API

Migration 007 adds append-only, row-secured enrichments with actor, assessment, provider, revision and timestamp. GET /api/scans/{id}/insights reads the latest saved entry per kind and evidence slot. POST to the same path with JSON kind summary, explanation or dependencies. For explanation include slot, a one-based index of an observed check. The API validates current membership and the original exact-host grant before generation and again before storage. A revoked or replaced grant blocks new requests. Existing records remain visible to workspace members. This flow performs no website checks. Provider failures return a generic error without credentials or raw provider content.

## Dashboard and evidence

Run the Compose start command below to apply Alembic revision 011. Sign in at /login and open /dashboard. Overview uses the 50 most recent workspace records, including repeated observations. Select a target or source to scope the counts and severity chart. Search, severity and workflow filters narrow the Findings list. Advisory matches stay separate from the overview counts. No source is independently verified live evidence.

Expand a finding to inspect evidence and provenance. POST /api/scans/{id}/remediation accepts rule and status (open, in_progress, resolved or accepted). It appends a member-attributed decision for one observation. The default is open. Resolution is a human decision and leaves the original result and severity unchanged. History and Inventory show the stored records. Compare aligns matching rule IDs for the same target, source and ruleset in upload order. A missing entry is marked absent. A version change in an inventory appears as an absent component and an added component.

## Import a file

1. Use Targets to verify and authorize a hostname. Open Import on Overview. Download the [report template](apps/web/public/report.example.json) or [inventory template](apps/web/public/inventory.example.json). Replace example content with your own records and remove secrets before uploading.
2. Select the authorized target and choose a UTF-8 .json file. The API accepts the raw document at POST /api/targets/{id}/imports with Content-Type application/json and a valid workspace session. The import checks current membership, stored consent and expiry. It does not resolve DNS, follow file references, run commands, start assessments or send files to other services.
3. Inspect History. Import provenance includes source, format version, upload time, SHA-256 of the original bytes, submitting member, target and authorization reference. The file, filename, raw evidence, metadata and URLs are discarded. Allowlisted identifiers and labels remain visible to workspace members. Sensitive-pattern checks cannot identify every possible secret.

Limits are 256 KiB uncompressed, 1–200 entries, unique keys and 20 parsing attempts per hour per workspace. Invalid input is rejected atomically. There is no automatic deduplication across files.

| Format | Supported fields |
| --- | --- |
| zerotrace-1 | Exact format and hostname, plus findings with a unique id (up to 48 characters), short plain ASCII title, severity (critical, high, medium, low or info), optional cwe (CWE-89 or CWE-79), optional positive integer occurrences and optional evidence text which is discarded. Other fields are rejected. |
| CycloneDX JSON 1.5 or 1.6 | Flat inventory profile with bomFormat CycloneDX, specVersion, positive integer version and components. Each component needs type, name and version with optional group. Supported types are library, application, framework, container, operating-system, firmware and platform. Nested components are rejected. Additional SBOM metadata is ignored. |

This is a restricted [CycloneDX](https://cyclonedx.org/docs/1.6/json/) projection. It does not validate every optional field, process dependency graphs or infer vulnerabilities. SBOM target association is supplied by the uploading member. Uploads have no assessment coverage percentage. The schema refuses a downgrade to revision 005 while imported records exist.

## Review owner records

No new credentials, network permissions or feature flags are required. The live route still rejects every request. Passing tests and recording consent do not activate live collection.

1. Sign in, verify an exact owned hostname and grant permission in Targets.
2. Open /dashboard/assessments and select Enter observations. Use an existing record of one successful HTTPS response from that hostname. Do not submit raw headers, keys, cookies or credentials.
3. Enter the UTC observation date and known metadata. Mark missing information Unknown. Only mark a cookie attribute No if a cookie was actually set without that attribute. Use Unknown for cookie fields when no cookies were observed.
4. Save and expand the Owner report in Review history. For a synthetic check use Run sample separately. The two sources are stored separately in the same workspace history. To test without external DNS or a Supabase account, use ./tests/run.ps1 instead.

POST /api/targets/{id}/owner-reviews accepts hostname and observed (YYYY-MM-DD), optional protocol and certificate dates valid_from and valid_until, and optional boolean trusted, matches, hsts, csp, referrer, nosniff, secure, http_only and same_site. Extra fields are rejected. The server checks current workspace membership, consent and DNS before saving. Owner reviews are synchronous and limited to ten attempts per workspace and five per target per hour. Raw evidence and original request bodies are not saved in assessments.

Source owner uses owner-1.0 and represents unverified human input. Source fixture uses fixture-1.0 and represents synthetic data. The database rejects other source and ruleset pairs. Inconclusive is a check outcome, independent of source. Missing evidence does not count as a pass. Date-only inputs cannot establish certificate validity on the first or final day. Header presence does not evaluate policy strength. No TLS handshake, chain validation, cookie parsing or direct HTTP observation is performed by the owner form. Downgrading migration 005 refuses to relabel or delete existing owner records.

## Offline assessments

Open /dashboard/assessments after sign-in. A verified, explicitly authorized target is required even for a simulation. Starting one revalidates the chosen ownership proof and public addresses using the API. Only file verification contacts the host. Every run evaluates the same bundled sample.invalid response using HTTPX MockTransport. A workspace hostname is an authorization reference only. Results cannot establish that hostname's security posture.

The worker has only an internal Compose network with PostgreSQL and Redis. It checks membership, target, exact stored hostname, grant ID and expiry at execution and publication. It does not resolve website DNS or connect to a site. Cancellation and grant changes prevent subsequent result publication. A replay allows one synthetic GET, no redirects, and two seconds of elapsed time. Celery soft and hard limits are 15 and 20 seconds. Stale jobs become failed on the next history or job access after two minutes. Redis limits attempts to five per workspace and three per target each hour. Only one queued or running job is allowed per target.

Migration 004 stores tenant-scoped runs with versioned JSONB check records. Rules evaluate synthetic TLS protocol, supplied trust and hostname flags and validity dates, four header presence conditions and three cookie directives. They perform no handshake or certificate chain verification. Evidence contains predefined descriptions, normalized dates, protocol names and counts. Coverage is the percentage of nine checks with conclusive sample data. Observations are scoped to those conditions. Missing data is inconclusive and gets no severity.

| API | Behavior |
| --- | --- |
| POST /api/targets/{id}/simulations | Queue local sample replay |
| POST /api/targets/{id}/scans | Always deny live dispatch |
| GET /api/scans | Latest 50 workspace runs |
| GET /api/scans/{id} or /api/scans/{id}/results | Status, provenance, coverage and checks |
| POST /api/scans/{id}/cancel | Cancel a queued or running simulation |

The automated suite runs job bodies inside rollback fixtures and substitutes the broker publish call. It also checks the running worker separately. No credentials or live targets are required for tests.

## Manage targets

### HTTPS file verification for hosted sites

After applying migration 010, open /dashboard/targets and register your exact hostname or use its existing card. Select **Use file verification**. This replaces any previous challenge and resets verification. Revoke an active grant first. The API operation is POST /api/targets/{id}/renew-file. POST /api/targets/{id}/renew switches back to DNS.

Download the file and deploy it as `public/.well-known/zerotrace-verification.txt` in the Next.js project serving the hostname. Check that `https://YOUR-HOST/.well-known/zerotrace-verification.txt` publicly returns the exact line without a redirect, sign-in or HTML. Choose **Verify file**, then grant permission separately. Keep the file available for rechecks at authorization, simulation and owner review. Only deploy challenges issued in your own workspace.

The API needs outbound HTTPS for this method. It validates all DNS addresses and connects to the first public address on port 443 with certificate verification for the original hostname. One request per check, six seconds after DNS, 16 KiB response budget, no redirects, no compression and 30 attempts per hostname per hour. The worker remains isolated. This proves control of the file path only. Do not rely on this proof where untrusted users can publish at that path. Live scanning remains disabled.

### DNS verification

After signing in, open /dashboard/targets. Register a bare ASCII hostname, for example app.example.com. Publish the displayed TXT value at _zerotrace.app.example.com. If your DNS editor automatically appends example.com, enter only _zerotrace.app. Keep the TXT record published. Verification requires the exact record and public A or AAAA answers. A TXT alias is rejected.

Challenges expire after 24 hours. Successful verification lasts 30 days. Confirm permission separately to grant consent for that hostname alone. Authorization expires with verification. Revocation takes effect in the database immediately and a new grant gets a different ID. Revoke before replacing an active challenge. Replacing a challenge clears prior proof and consent. The displayed state reflects stored timestamps and consent. DNS is rechecked at verification, grant and by the future execution guard.

All routes require the Phase 2 session. Membership determines the default workspace. GET /api/targets lists its targets. POST /api/targets accepts a hostname. POST /api/targets/{uuid}/renew, /verify and /revoke accept no required payload. POST /api/targets/{uuid}/authorize requires the exact stored hostname and boolean consent set to true. Activity entries are visible at /dashboard/activity.

Redis applies hourly windows from the first attempt. Registration permits 10 per workspace, replacement permits 5 per target, and verification plus grant share 5 ownership checks per target and 50 per workspace. Revocation remains available when verification limits are exhausted. No new environment variables are needed. The API container needs DNS resolution.

Migration 003 adds row policies and target audit references. Tests substitute synthetic DNS answers and isolated counters. No live website requests are made. Future assessment dispatch and execution must each call app.targets.require_authorization with a trusted actor, workspace, target, exact host and matching grant ID. It rechecks membership, expiry, revocation, the selected proof and all returned addresses. No execution path exists yet. A future HTTPS client must restrict port 443, bind connections to validated addresses, reject redirects and enforce network egress controls independently.

## Configure Supabase

1. Create a dedicated development project. Enable the Email provider, password signups and Confirm Email. Use a minimum password length of at least eight. Set Authentication → URL Configuration → Site URL to http://localhost:3000/login (adjust the port if needed). Use the standard confirmation link template.
2. For a new checkout copy .env.example to .env. Keep existing database settings on upgrades. Add SUPABASE_URL (the HTTPS project URL without /auth/v1) and SUPABASE_PUBLISHABLE_KEY (the project's publishable key) to the ignored root .env. Never use a service-role key or put passwords, tokens or keys in logs. Only the API needs Supabase settings.
3. Leave SECURE_COOKIE=false for local HTTP. Use HTTPS and SECURE_COOKIE=true for a secure host-only cookie outside local development. Recreate the services after configuration changes using the start command below.
4. Visit /login?mode=register, register a development address, follow the confirmation email, then sign in at /login. The first confirmed login creates a workspace. Visit /dashboard/activity, sign out and check that /dashboard redirects to login. A second account should have its own activity.

Missing provider settings disable live sign-in and registration (503). Health checks and offline tests still work. See [Supabase password authentication](https://supabase.com/docs/guides/auth/passwords).

## Session and API contract

Next.js server actions submit email and password to POST /api/register and POST /api/login. Login returns an opaque session and expires_in. Next stores the handle in an HttpOnly SameSite=Lax cookie. FastAPI uses Redis for the associated access token and validates it against the configured Supabase /auth/v1/user endpoint on each protected request. No refresh token is retained. Sign in again after expiry (at most one hour). Keep Redis private and treat its data as sensitive.

GET /api/me and GET /api/workspaces/{uuid} require Authorization: Bearer followed by the ZeroTrace session handle. Both return the current email, authorized workspace and up to 20 recent audit events. Missing or expired credentials return 401 and inaccessible workspaces return 403. POST /api/logout deletes the Redis session before requesting Supabase local sign-out. The browser cookie is cleared even if the provider is unavailable.

Migration 002 reuses tenants as organizations. app_users uses the confirmed Supabase UUID, memberships links users to tenants and audit_events records workspace creation, login and logout. The runtime role cannot directly create memberships or modify past audit rows. The API derives actor scope from the provider and checks membership inside the same transaction as the workspace read.

## Start in PowerShell

Use Docker Desktop with Linux containers and Compose v2 or newer. Run from the repository root.

```powershell
if (!(Test-Path .env)) { Copy-Item .env.example .env }
docker compose build migrate
docker compose build web
docker compose up --no-build -d --wait --wait-timeout 120
docker compose ps -a
Invoke-RestMethod http://localhost:8000/health/live
Invoke-RestMethod http://localhost:8000/health/ready
```

Open http://localhost:3000 once the web server starts. Adjust WEB_PORT or API_PORT in .env if occupied. The example credentials are for disposable local development only. Use distinct URL-safe values before first start. PostgreSQL initializes roles only on an empty volume. Editing .env alone does not rotate existing passwords.

The migrate service builds the shared Python image and runs Alembic once. Exited (0) is expected. API and worker wait for migration success and Redis health. Readiness checks the migrated table and Redis, returning 503 on dependency errors. Liveness only checks the API process.

## Verify and maintain

```powershell
./tests/run.ps1
docker compose logs --tail 50 api worker web migrate
docker compose run --rm migrate alembic current
docker compose down
```

Tests use the running containers. Pytest replaces the provider transport and session store only inside its test process. The authentication and SQL isolation tests roll back their PostgreSQL fixtures. Other checks cover health, Redis failure, worker ping, TypeScript, served pages and protected redirects. No real signup emails are sent. Rebuild after edits with the start command. Stopping keeps PostgreSQL data.

## Layout and trust boundaries

- apps/web contains the Next.js App Router, Tailwind styles, npm lockfile and page test.
- apps/backend contains FastAPI, SQLAlchemy transaction handling, Alembic revisions, Celery and pytest. Python dependencies use requirements.txt constrained by requirements.lock.
- apps/backend/tests/fixtures contains synthetic data for future offline tests. Never fetch fixture hostnames.
- compose.yaml and init.sql define local services and the restricted database role. Only web and API ports bind to loopback.
- tests contains the stack checks and SQL isolation regression.

The runtime role uses transaction-local PostgreSQL row security. The server can set that scope, so this does not authenticate users. Before adding any tenant endpoint, validate identity and membership server-side and derive the authorized UUID there. Never trust a client-supplied tenant ID. Future tenant tables need their own policies and tests. Keep migration credentials outside runtime services. Only the synthetic replay task is registered. Future jobs must require verified ownership and active authorization at dispatch and execution.
