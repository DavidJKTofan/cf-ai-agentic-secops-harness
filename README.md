# Agentic SecOps Blue Team Harness on Cloudflare

An evidence-grounded harness that lets AI models help a security team triage WAF alerts and propose rule changes, without being able to change anything on their own. It runs on Cloudflare Workers, Workflows, Durable Objects, D1, R2, Workers AI and AI Gateway.

This repository is the reference implementation of the article [Defending Against Agentic AI Attacks with Cloudflare](https://davidtofan.com/articles/defending-against-agentic-ai-attacks-cloudflare/) and its [build specification](https://davidtofan.com/docs/agentic-secops-harness-guide.md).

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/DavidJKTofan/cf-ai-agentic-secops-harness)

> [!NOTE]
> A Deploy button deploys one Worker, configured with Wrangler. This project has three Workers configured with the new [`cf` CLI](https://developers.cloudflare.com/cf/) and must deploy them in order, so the button is untested here. The supported path is [Deploy with the cf CLI](#deploy-with-the-cf-cli).

> [!WARNING]
> This harness can change WAF rules on your zones once you turn that on. It ships report-only. Start on a test zone, read [Rollout](#rollout), and keep a person in the loop for every change. It is provided as is, without warranty.

## How it works

[ARCHITECTURE.md](ARCHITECTURE.md) explains the design in depth: why the model never sees a secret, each stage as the code runs it, the rule templates, where the data lives, and a code tour.

```mermaid
---
config:
  flowchart:
    wrappingWidth: 400
---
flowchart TB
    N["Notifications<br/>webhook"]
    Z["Analyst:<br/>Zero Wire form"]
    C["Cron:<br/>weekly review,<br/>daily upkeep"]
    A["Approver<br/>via Access"]

    G["<b>secops-gateway</b><br/>public, behind Access<br/>intake · UI · signs decisions<br/>upkeep · notifications"]
    W["<b>secops-orchestrator</b><br/>private, no secrets<br/><b>the only Worker that calls AI</b><br/>Cases RPC · SecOpsCase Workflow"]
    B["<b>secops-cf-api</b><br/>private, holds the tokens<br/>read · dry run · apply"]
    L[("ZoneChangeLock<br/>Durable Object")]
    Q[["Queue<br/>secops-notifications"]]
    CH["Approvers' chat<br/>webhook"]

    N --> G
    Z --> G
    C --> G
    A --> G
    G -- "open, read, decide,<br/>delete, upkeep (RPC)" --> W
    W -- "reads, dry runs,<br/>signed writes (RPC)" --> B
    B --- L
    B --> API["Cloudflare API"]
    W --> D1[("D1: cases, proposals,<br/>approvals, audit")]
    W --> R2[("R2: evidence,<br/>written once")]
    W -- "evidence facts in,<br/>claims out" --> AI["Workers AI<br/>via AI Gateway"]
    W -- "decision needed,<br/>case failed" --> Q
    Q --> G
    G --> CH
```

Every case is one [Workflow](https://developers.cloudflare.com/workflows/) instance. Alert, Zero Wire and weekly cases run these stages; expiry cases (stage 9) skip the analysis. The numbers match [ARCHITECTURE.md](ARCHITECTURE.md#a-case-stage-by-stage).

1. **Intake.** A Notifications webhook, an analyst's Zero Wire form or the weekly Cron opens a case. Repeated alerts fold into the open case. On the Zero Wire form the analyst picks a briefing from the list the Radar API returns and ticks managed zones: no URL or zone ID to type. Without a search the list shows the briefings updated in the last 7 days, five to a page, and links to [Zero Wire](https://radar.cloudflare.com/zero-wire) for the rest; a search by CVE ID or keywords covers every date.
2. **Collect.** One step per source (security events, traffic baseline, rulesets, IP and ASN intel, Threat Events, the Zero Wire briefing and the CVE's record from the Radar API, the managed rule IDs of the WAF rules the briefing names, and how often each of those rules matched). Each item is redacted, stored once in R2 with its SHA-256, and indexed in D1 with a status: `match`, `no_match`, `absence_supported` or `not_checked`. `not_checked` never counts as "nothing found".
3. **Analyze.** Four specialists (traffic, configuration, intelligence, exposure) run in parallel in the orchestrator, each a single JSON Mode model call with no tools. They see only the case context and evidence facts, delimited as untrusted data: see [What the AI models see](#what-the-ai-models-see).
4. **Validate.** Code, not a model, drops every claim that cites nothing, cites an unknown item, relies on `not_checked` evidence, or claims absence without `absence_supported` evidence. Template parameters must appear in the cited evidence, and those that must hold together (a host, a path and a fingerprint, say) in one row of it. A rate limit or custom rule (T1, T2) is dropped when at least half the security events for its host and path (and JA4) were let through by the zone's own rules (`skip`, `bypass` or `allow`): that traffic is the team's allowlist, not an attack. Synthesis is deterministic.
5. **Propose and dry run.** The model may only pick a [rule template](#rule-templates) (T1–T4) and its parameters; code renders the rule, with a description prefix the broker enforces. T1, T2 and T3 start in Log, which records matches without blocking; T4, a false-positive exception, applies at once and logs what it skips. Templates that start in Log are skipped on zones that are not on an Enterprise plan (see [Requirements](#requirements)). The broker then sends the exact body with `?dry_run=true`. A failure ends the case without asking anyone.
6. **Approve.** A person reviews the evidence, the exact request and a diff in the gateway UI. The gateway signs the decision with `APPROVAL_KEY`, and approvers hear about it in their chat.
7. **Apply in Log.** The broker verifies the signature again, takes the zone's lock, checks for drift and creates the rule.
8. **Observe, then promote or roll back.** After the observation window, both next steps are rendered and dry-run. A second signed decision promotes the rule to Block (Managed Challenge for a T2 bot-score rule) or rolls it back. Timeouts never escalate.
9. **Expire and upkeep.** A daily Cron opens an expiry case for every harness rule past its expiry; disabling it needs a signed approval too. The same run closes open cases whose Workflow ended without closing them, and deletes closed cases past the retention period (180 days by default).

## The privilege split

| Worker | Reachable from | Holds | Can |
|---|---|---|---|
| `secops-gateway` | The internet, through one hostname behind [Access](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/) (only the webhook path is excluded) | `WEBHOOK_SECRET`, `APPROVAL_KEY`, `ADMINS`, `NOTIFY_WEBHOOK_URL` | Open cases, show them, sign decisions, let admins delete closed cases, run the Cron Triggers, and post notifications to the approvers' chat. Binds only to the orchestrator. |
| `secops-orchestrator` | The gateway's service binding only | Nothing secret | **The only Worker that calls AI models, so the only one that decides what data they see.** Run the Workflow, store evidence in R2 and D1, call models through AI Gateway, call the broker, and queue notifications for the gateway. No direct network access. |
| `secops-cf-api` | The orchestrator's service binding only | `CF_READ_TOKEN`, `CF_WRITE_TOKEN`, `APPROVAL_KEY` | Fixed, validated reads. Writes only harness-owned rules (POST or PATCH, never PUT or DELETE), only with a valid signed approval, one at a time per zone, after a matching dry run, within an hourly budget and a cap on active rules. |

`test/architecture` checks this split against the configuration `cf build` produces, so a change that crosses a boundary fails CI.

## What the AI models see

> [!IMPORTANT]
> `secops-orchestrator` is the only Worker that sends data to an AI model. The gateway and the broker have no AI binding and never call one. Inside the orchestrator, one file, [`analyze/model.ts`](workers/orchestrator/src/analyze/model.ts), makes every model call, through AI Gateway, with no tools.

Each specialist call sends:

- **Fixed instructions:** the specialist's role, the rules for claims, the output schema and the templates it may recommend.
- **Lessons:** [`LESSONS.md`](workers/orchestrator/LESSONS.md), up to 8,000 characters.
- **Case context:** the case ID, trigger, zone ID and time window, and the CVE ID (Zero Wire cases) or the alert's name (alert cases).
- **Evidence facts** from that specialist's sources only: each item's ID, source, status and redacted summary. The summaries are your zone's data in compact form: client IP addresses, ASNs and countries, hostnames, request paths, status classes, JA4 fingerprints, WAF rule IDs and descriptions (with the expressions of harness rules and of your managed ruleset deployments), IP and ASN intel, Threat Events, the Zero Wire briefing, and the CVE's record from Radar (severity, CISA KEV, EPSS, SSVC exploitation, affected products and versions).

Never sent: API tokens or any other secret (the orchestrator holds none), `env`, request headers, raw API responses (kept in R2), who opened or decided a case, notes, the alert's free text and data, and the evidence collected after a rule is deployed. Redaction removes credential-shaped values (tokens, JWTs, keys, passwords) before anything is stored or sent; it keeps IP addresses, hostnames and paths, because they are the evidence.

Copies of what the models saw and answered:

- AI Gateway logs every prompt and response. Set its [log retention](https://developers.cloudflare.com/ai-gateway/observability/logging/), or turn logging off.
- The raw answers are stored in R2 under `cases/<caseId>/v1/analyses/`, the validated analyses in D1, and each answer as its Workflow step's output for 30 days. Deleting a case removes the R2 and D1 copies.

`SECOPS_AI_MODEL` picks the model; check that model's data handling on its [Workers AI model page](https://developers.cloudflare.com/workers-ai/models/). [ARCHITECTURE.md](ARCHITECTURE.md#what-the-model-sees) shows each message and how to change what a model sees.

## Safe defaults

A fresh deploy changes nothing:

- **Broker:** `BROKER_MODE=read_only` and no managed zones, so every read is refused and collectors record `not_checked`.
- **Orchestrator:** proposals are off (`report_only`), no templates are allowed, and four-eyes is on.
- **Gateway:** it has no hostname, and with no Access audience configured every UI request is refused. No zones are scheduled.
- **Retention:** the daily upkeep deletes closed cases 180 days after they closed (`SECOPS_RETENTION_DAYS`; `0` keeps them), and nobody can delete cases from the UI until you list admins. Deleting a case never changes a zone.

## Repository layout

```text
ARCHITECTURE.md         how and why the harness works, with a code tour
AGENTS.md               context and rules for coding agents changing this repository
packages/shared/        @secops/shared: types, RPC contracts, the signed approval format, input formats, logger
workers/cf-api/         secops-cf-api: the broker (read.ts, graphql.ts, changes.ts, policy.ts, write.ts, zone-lock.ts)
workers/orchestrator/   secops-orchestrator: workflow.ts, collect/, analyze/ (model.ts is the only model call),
                        validate.ts, propose/ (templates T1–T4), migrations/, LESSONS.md
workers/gateway/        secops-gateway: access.ts, intake/ (webhook, Zero Wire, schedule), ui/ (no JavaScript)
test/architecture/      guardrails on the privilege split, safe defaults and where code may live
scripts/                dev.mjs (three local dev servers), deploy.mjs (ordered deploy, --dry-run)
```

Each Worker has its own `cloudflare.config.ts`, tests and `package.json`, and is tested and deployed on its own. They share code only through `@secops/shared`.

## Requirements

- Node.js 22.23+, 24.22+ or 26.12+, and npm.
- A Cloudflare account, and zones to protect. Check the [Workflows](https://developers.cloudflare.com/workflows/reference/limits/), [Durable Objects](https://developers.cloudflare.com/durable-objects/platform/limits/) and Workers AI limits for your plan.
- **An Enterprise zone to apply changes.** Every change starts in Log, and the [Log action is only available on Enterprise plans](https://developers.cloudflare.com/ruleset-engine/rules-language/actions/). T1, T2 and T3 start in Log, so the harness reads each zone's plan before it proposes and skips them on other plans; the case then closes as `no_action` with the reason, and you act on the findings by hand. T4 (a logged skip of one managed rule) works on any plan with managed rules. On any plan, the harness still collects evidence and reports.
- **URL normalization on** (**Rules → Settings → Normalize incoming URLs** in the dashboard, on by default), so `/%6Cogin` and `/login` reach the rules as the same path. The templates also lower-case paths and accept a trailing slash, which normalization does not do.
- Some inputs and templates use fields that need specific products. JA4 fingerprints and the bot score (T1, and T2's `bot_score_low`) need [Bot Management](https://developers.cloudflare.com/bots/), the WAF attack score class (T2's `waf_attack`, and T4's attack guard) needs a Business plan or higher, and Threat Events needs Cloudforce One. A source you are not entitled to is recorded as `not_checked`, and a rule your zone cannot run fails its dry run.

## Run it locally

```bash
npm ci
```

```bash
npm test
```

Workers AI has no local simulation, so the orchestrator connects to it remotely: sign in first with `npx cf auth login`. To approve proposals locally, copy each `.dev.vars.example` to `.dev.vars` in the same folder (`workers/cf-api`, `workers/gateway`) and fill in values; without them, `cf dev` warns about missing secrets and everything else still works. Then:

```bash
npm run dev
```

This applies the orchestrator's D1 migrations to its local database, then starts the broker (port 5174), the orchestrator (5175) and the gateway (http://localhost:5173), each once the one before it is listening. The gateway simulates Access with the identity `analyst@example.com` (set `SECOPS_DEV_ACCESS_EMAIL` to change it). Wait for "All three Workers are up". The orchestrator takes about 20 seconds to connect to Workers AI. On the first run after an install or a config change, Vite optimizes dependencies, and calls between the Workers fail with "Network connection lost" for up to a minute more; the script waits that out. If you restart one Worker, restart all three.

Open a Zero Wire case from the UI to follow one end to end. The form lists briefings only when the broker has a `CF_READ_TOKEN` with Radar Read in `workers/cf-api/.dev.vars`, and zones only when `SECOPS_MANAGED_ZONES` is set when you run `npm run dev`; otherwise it says what is missing. Without the other read permissions, the broker refuses those reads, so those evidence items are `not_checked`. The specialists then skip the model call, and the case ends as `insufficient_evidence`. [Local Explorer](https://developers.cloudflare.com/workers/local-development/local-explorer/) at http://localhost:5175/cdn-cgi/local/explorer shows the Workflow instance with each step, the local D1 database and the evidence in R2. The broker's (port 5174) shows each zone's lock, and the gateway's (5173) runs the Cron Triggers on demand. [AGENTS.md](AGENTS.md#troubleshooting) lists what each shows, and how to run one test.

## Deploy with the cf CLI

1. Sign in: `npx cf auth login` (or set `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` in CI).
2. Set the [build variables](#configuration) for your account in your shell or CI. They are read when each Worker is built, so nothing account-specific is committed.
3. Check everything without uploading anything:

   ```bash
   npm run deploy:dry-run
   ```

4. Write the secrets for the first deploy. `cf deploy` refuses to create a Worker whose declared secrets have no value, and a secret cannot be set before its Worker exists, so the first deploy uploads them from two dotenv files. Keep the files outside the repository, readable only by you, and delete them after the deploy.

   `~/.secops/cf-api.env` holds `CF_READ_TOKEN=…`, `CF_WRITE_TOKEN=` and `APPROVAL_KEY=…`; `~/.secops/gateway.env` holds `WEBHOOK_SECRET=…`, `APPROVAL_KEY=…`, `ADMINS=` (the emails allowed to delete cases, comma-separated, or empty for nobody) and `NOTIFY_WEBHOOK_URL=` (see [Notifications](#notifications), or empty for none).

   Use the same random `APPROVAL_KEY` (at least 32 characters) in both files, and a `WEBHOOK_SECRET` of at least 16. Create the API tokens yourself in the dashboard, account-owned, scoped to the managed zones, with an expiry. Use two separate tokens, with the permissions in [API tokens](#api-tokens). Leave `CF_WRITE_TOKEN` empty until you move past report-only; an empty token counts as not configured, so the broker refuses every write. An empty `CF_READ_TOKEN` likewise refuses every read.

5. Deploy all three Workers in order (broker, orchestrator with its D1 migrations, gateway). `cf deploy` creates the `secops` D1 database and the `secops-evidence` R2 bucket on the first deploy; the deploy script creates the `secops-notifications` queue and its dead-letter queue, `secops-notifications-dlq`, when they do not exist yet.

   ```bash
   SECOPS_SECRETS_FILE_CF_API=~/.secops/cf-api.env SECOPS_SECRETS_FILE_GATEWAY=~/.secops/gateway.env npm run deploy
   ```

   Later deploys need only `npm run deploy`: each Worker keeps its secrets. To change one, run for example `npx cf workers secrets update CF_READ_TOKEN --worker secops-cf-api`, which prompts for the value.

   If a Worker has a [gradual deployment](https://developers.cloudflare.com/workers/versions-and-deployments/gradual-deployments/) running, or was changed outside this repository, `cf deploy` stops and asks before it replaces it with the new version at 100%. To replace it without asking, as CI must, run `npm run deploy -- --force`; in GitHub, tick **force** when you start the Deploy workflow.

   **Upgrading a deployment from before notifications?** The gateway now declares the `NOTIFY_WEBHOOK_URL` secret. Set it once before you deploy, to a URL or to an empty value: `npx cf workers secrets update NOTIFY_WEBHOOK_URL --worker secops-gateway`.

6. Create an [AI Gateway](https://developers.cloudflare.com/ai-gateway/) named `secops` (or set `SECOPS_AI_GATEWAY_ID`) for logging, rate limiting and caching of model calls.
7. Protect the gateway. Set `SECOPS_GATEWAY_HOSTNAME`, then create an Access application for that hostname, with a policy that allows only your approvers and requires strong MFA. Add a second, more specific application or policy that bypasses Access for `/webhooks/notifications` only. Set `SECOPS_TEAM_DOMAIN` (for example `yourteam.cloudflareaccess.com`) and `SECOPS_ACCESS_AUD` (the application's AUD tag), then deploy again. The gateway verifies the Access token itself, so a missing policy fails closed.
8. Connect alerts. Create a [Notifications webhook](https://developers.cloudflare.com/notifications/get-started/configure-webhooks/) to `https://<your-hostname>/webhooks/notifications` with your `WEBHOOK_SECRET` as the secret, and subscribe the Security Events Alert or Advanced Security Events Alert to it. If an alert type does not name its zone in the payload, add `?zone=<zone ID>` to the URL. For Threat Events, add `&trigger=threat_events`. Cloudflare's test sends ("Save and Test" on the destination, "Test" on a policy) are answered with 202 and open no case.

`.github/workflows/deploy.yml` runs the same deploy by hand from GitHub, in a `production` environment that you can protect with required reviewers. `.github/workflows/ci.yml` type checks, lints, tests and dry-runs every push without credentials. Both workflows pin their actions to commit SHAs, and Dependabot (`.github/dependabot.yml`) proposes updates weekly, a week after each release.

To deploy with [Workers Builds](https://developers.cloudflare.com/workers/ci-cd/builds/) instead, connect each Worker separately, with its folder as the root directory and `packages/shared/**` in its watch paths, and set the build variables on each.

## Rule templates

A **rule template** is one fixed kind of WAF change the harness may propose. There are four. The model never writes a rule or an expression. A specialist may only name a template and give its parameters. Validation checks that every parameter value appears in the evidence the specialist cited, and that the values a template pairs (a host, a path and a fingerprint, say) appear together in one row of it, so the harness never rate-limits a fingerprint on a path it never requested. Code then renders the exact Rulesets API request from the template. You choose which templates a deployment may use with `SECOPS_ALLOWED_TEMPLATES`.

Each template has three names:

- a **short name**, T1 to T4, used in these docs and in conversation;
- a **full ID**, such as `T1_ratelimit_fingerprint_path`, used in `SECOPS_ALLOWED_TEMPLATES`, in the database, in the model's output and on the case page;
- a **title**, such as "Rate limit by JA4 on one path", which the case page shows next to the full ID.

| Short name | Full ID | Title (as on the case page) | Where the rule goes | Parameters (those in one row) | Stages |
|---|---|---|---|---|---|
| **T1** | `T1_ratelimit_fingerprint_path` | Rate limit by JA4 on one path | Rate limiting rules (`http_ratelimit`) | `host`, `path`, `fingerprint` (all three) | Log → Block, or roll back |
| **T2** | `T2_custom_rule_path_signal` | Custom rule for one path and one signal | Custom rules (`http_request_firewall_custom`) | `host`, `path` (both), `signal` | Log → Block or Managed Challenge, or roll back |
| **T3** | `T3_managed_rule_override` | Run one managed rule in Log, then Block | Managed rules (`http_request_firewall_managed`) | `managedRulesetId`, `ruleId` | Log → Block, or roll back |
| **T4** | `T4_false_positive_exception` | Skip one managed rule on one path (false positive) | Managed rules (`http_request_firewall_managed`) | `host`, `path`, `ruleId` (all three), `managedRulesetId` | Applies at once (logged) → roll back |

### Terms

- **Harness rule.** A rule the harness created. Its description starts with `[secops-harness]` and names the case, and its `ref` is `secops-<proposalId>`. The broker changes only harness rules, never yours, and never deletes a rule: rolling back disables it.
- **Log stage.** The first stage of T1, T2 and T3: the rule is live with the Log action, so it records the requests it matches and blocks none. It runs for the observation window (`SECOPS_OBSERVATION_WINDOW`, one hour by default), after which the harness collects what it matched (`ev-impact`).
- **Promotion.** The same rule, changed from Log to Block (or to Managed Challenge, for T2's `bot_score_low`), after a second signed decision. The action is fixed in code per template and signal; nothing else in the rule may change, and the broker refuses any other difference. A new rule can never start out blocking or challenging.
- **Rollback.** The rule is disabled (`enabled: false`), after a signed decision. Rejecting promotion instead keeps the rule in Log until it expires.
- **Expiry.** Every harness rule expires after `SECOPS_RULE_TTL_DAYS` (14 days by default). The daily upkeep then opens an `expiry` case that proposes disabling it, which needs a signed approval like any other change.
- **Host.** Every template but T3 is scoped to one hostname from the evidence (`http.host eq "shop.example.com"`), never to the whole zone.
- **Path.** Taken from the evidence, in one of two forms:
  - **Tight** (T1, T2, which tighten protection): case-insensitive, and with or without a trailing slash, so `/Login` and `/login/` cannot slip past a rule on `/login` (`lower(http.request.uri.path) in {"/login" "/login/"}`). A path ending in `/` is a prefix (`"/api/"` covers `/api/login`). The root, `/`, always means the home page only, never the whole zone.
  - **Exact** (T4, which loosens protection): that one path, as written, and never a prefix (`http.request.uri.path eq "/search"`).
- **Active rule cap.** The broker refuses a new rule while the zone already holds `SECOPS_MAX_ACTIVE_RULES_PER_PHASE` enabled harness rules in that phase (10 by default), so cases cannot exhaust the zone's rule quota. Roll one back to make room.

### T1: Rate limit by JA4 on one path

- **Fits:** many automated requests from one client implementation (one TLS fingerprint, JA4) to one path on one host: credential stuffing on `/login`, scraping one endpoint, a scanner hammering one URL.
- **Rule:** a rate limiting rule matching the host, the path (tight), the fingerprint, and `cf.bot_management.score lt 30 and not cf.bot_management.verified_bot`, counted per fingerprint per Cloudflare data center. A JA4 is shared by every user of the same browser build, so the bot score keeps people who happen to share the attacker's fingerprint out of the count. The thresholds come from configuration, never from a model: by default, more than 30 requests in 60 seconds (`SECOPS_T1_REQUESTS`, `SECOPS_T1_PERIOD`).
- **Log stage:** requests over the threshold are recorded, none blocked. **Block stage:** they are blocked for `SECOPS_T1_TIMEOUT` (10 minutes by default).
- **Needs:** Enterprise (the Log action on rate limiting rules) and Bot Management (the JA4 field and the bot score).
- **Recommended by:** the traffic specialist, from a row of `ev-security-events-joint`.

### T2: Custom rule for one path and one signal

- **Fits:** attack traffic on one path that a Cloudflare detection already scores, where the fingerprint varies (so T1 cannot pin it down).
- **Rule:** a custom rule matching the host, the path (tight) and one of two fixed signals, each written in code with its own promotion:
  - `waf_attack`: `cf.waf.score.class eq "attack"`, the requests WAF attack score rates 1–20. Promotes to **Block**. The `likely_attack` class (21–50) is left out: Cloudflare advises against blocking on it alone.
  - `bot_score_low`: `cf.bot_management.score lt 30 and not cf.bot_management.verified_bot and not cf.bot_management.static_resource`, likely automated clients that are not verified bots such as search engines, on anything but static files. Promotes to **Managed Challenge**, as Cloudflare recommends for this score range; the case page warns that API and mobile clients cannot pass a challenge.
- **Log stage:** matching requests are recorded. **Promotion:** they are blocked or challenged.
- **Needs:** Enterprise (the Log action on custom rules), and the product behind the signal: WAF attack score, or Bot Management for the bot score.
- **Recommended by:** the traffic specialist.

### T3: Run one managed rule in Log, then Block

- **Fits:** a rule of the Cloudflare Managed Ruleset that targets the attack (for example a CVE named in a Zero Wire briefing) does not block on your zone: its default action is Log, your deployment runs the whole ruleset (or a tag) in Log, it is not enabled, or the events show it only logging. Code works out what the rule does on the zone from your deployment's ruleset, tag and rule overrides (`onZone` in `ev-zero-wire-rules`).
- **Rule:** a separate execute rule, owned by the harness, that runs the Cloudflare Managed Ruleset with every rule disabled except that one, with the action Log. It runs exactly where your own deployment runs the ruleset: it copies the expression of your enabled execute rules (joined with `or` when there are several), and runs on all requests only when your own deployment does. Your own deployment is not touched.
- **Log stage:** requests the managed rule matches are recorded. **Block stage:** the same rule blocks them.
- **Refused when:**
  - the ruleset is not the Cloudflare Managed Ruleset. OWASP Core rules only add to an anomaly score, so one of them run alone never acts;
  - the ruleset is not deployed on the zone, or the evidence does not list every rule of the zone's managed rules phase or the expression of your deployment;
  - your deployment's rule override for that rule disables it or sets its action. That is your team's decision about that rule, and the case says to change it there. A ruleset-wide or tag override (the whole ruleset in Log, say) is not: T3 may run the rule, and its expected impact says the rest of your deployment stays as it is;
  - a harness rule already runs that managed rule.

  When the managed rule already blocks on the zone, the specialists report the CVE as covered and recommend nothing. When it only logs, the case page says so first, with how many requests it let through (`ev-zero-wire-rule-matches`), whether or not T3 is allowed.
- **Needs:** Enterprise (the Log action on managed rules), and the Cloudflare Managed Ruleset deployed on the zone.
- **Recommended by:** the configuration and exposure specialists.

### T4: Skip one managed rule on one path (false positive)

- **Fits:** a managed rule blocks legitimate requests to one path on one host, and one row of `ev-security-events-joint` shows that rule acting on that host and path.
- **Rule:** a skip rule for that one managed rule on that host and exact path, placed just before your execute rule for the managed ruleset, with logging on. On Business and Enterprise, requests WAF attack score classifies as attacks are never skipped (`and cf.waf.score.class ne "attack"`). Every other managed rule still applies on that path, and the skipped rule still applies everywhere else.
- **Applies at once.** This is the only template that loosens protection, so it has no Log stage: on approval the exception is live, and each skipped request is logged. After the observation window, the harness collects what it skipped (`ev-impact`) and offers a rollback. There is no Block stage; its next steps are rollback or expiry.
- **Offered only** when the case is classified `false_positive`, and never for an attack.
- **Needs:** managed rules on the zone; it works on any plan that has them (the attack guard needs Business or higher).
- **Recommended by:** the configuration specialist.

### Which template a case gets

1. Each specialist may recommend at most one template, and only those assigned to it: the traffic specialist T1 or T2, the configuration specialist T3 or T4, the exposure specialist T3, and the intelligence specialist none. A recommendation whose parameters fail validation is dropped, and the case page shows why. That includes a T1 or T2 aimed at allowlisted traffic: when at least half the security events for its host and path (and JA4, for T1) have action `skip`, `bypass` or `allow`, the zone's own rules let that traffic through on purpose, so the harness does not rate limit or block it. The case page names the rules that skipped it.
2. A recommendation must fit the case's classification: T1, T2 and T3 only for attacks (`exploit_attempt`, `credential_attack`, `api_abuse`, `automated_scanning`), T4 only for `false_positive`.
3. The remaining recommendations are ordered narrowest first: T4, T3, T1, T2. The first one that `SECOPS_ALLOWED_TEMPLATES` allows and the zone's plan can run becomes the case's one proposal.
4. When none is left, the case closes as `no_action` and says why: no specialist recommended a change, or which recommendation was passed over and why. The findings are still the report.

Start with one template (T1 is the narrowest change for traffic-driven alerts) and add others one at a time, as the [Rollout](#rollout) describes.

## Configuration

Build variables (set when building; unset or empty means the default):

| Variable | Worker | Default | Meaning |
|---|---|---|---|
| `SECOPS_MANAGED_ZONES` | broker | empty | Comma-separated zone IDs the harness may read and change. They are the zones **New Zero Wire case** offers; to add one, add its ID here, give the API tokens access to it, and redeploy |
| `SECOPS_ACCOUNT_ID` | broker, gateway | empty | Needed for Intel and Threat Events reads. The gateway uses it only so dashboard links open this account directly instead of the account picker |
| `SECOPS_BROKER_MODE` | broker | `read_only` | `read_only` → `dry_run` → `apply` |
| `SECOPS_MAX_CHANGES_PER_ZONE_PER_HOUR` | broker | `3` | Change budget per zone (at most 20); rollbacks are always allowed |
| `SECOPS_MAX_ACTIVE_RULES_PER_PHASE` | broker | `10` | The most enabled harness rules one zone may hold in one phase (1–50). A new rule past it is refused until one is rolled back; promotions and rollbacks are always allowed. Keep it under your plan's quota (Business allows 5 rate limiting rules) |
| `SECOPS_AI_GATEWAY_ID` | orchestrator | `secops` | AI Gateway for every model call |
| `SECOPS_AI_MODEL` | orchestrator | `@cf/meta/llama-3.3-70b-instruct-fp8-fast` | Must support [JSON Mode](https://developers.cloudflare.com/workers-ai/features/json-mode/); reasoning models such as `@cf/deepseek-ai/deepseek-v4.1-flash-1017` and `@cf/zai-org/glm-5.3` work too |
| `SECOPS_AI_REASONING_EFFORT` | orchestrator | empty | `reasoning_effort` for reasoning models, for example `low`; empty means the model's default (`high` for DeepSeek V4.1 Flash, `max` for GLM 5.3). Reasoning is spent from the 16,384-token output budget; an analysis rejected with "stopped at its output limit" means the effort is too high |
| `SECOPS_PROPOSALS_ENABLED` | orchestrator | `false` | `false` means report only. `true` needs `SECOPS_APPROVERS` and `SECOPS_ALLOWED_TEMPLATES`: the deploy script refuses without them |
| `SECOPS_ALLOWED_TEMPLATES` | orchestrator | empty | Comma-separated full template IDs, for example `T1_ratelimit_fingerprint_path`; see [Rule templates](#rule-templates). An unknown ID stops the deploy, and every case if it got past it |
| `SECOPS_OBSERVATION_WINDOW` | orchestrator | `1 hour` | How long a rule runs in Log before the next decision. At most 7 days: the broker reads at most 7 days of matches |
| `SECOPS_APPROVAL_TIMEOUT` | orchestrator | `24 hours` | No decision in time means no. At most 7 days: the broker keeps a dry run for 7 days |
| `SECOPS_PROMOTION_TIMEOUT` | orchestrator | `72 hours` | No decision in time leaves the rule in Log. At most 7 days |
| `SECOPS_RULE_TTL_DAYS` | orchestrator | `14` | After this many days (1–90), the daily check proposes disabling the rule |
| `SECOPS_T1_REQUESTS` | orchestrator | `30` | T1's threshold: requests per period, per fingerprint per data center (1–1000000) |
| `SECOPS_T1_PERIOD` | orchestrator | `60` | T1's counting period in seconds; one of the [periods the API accepts](https://developers.cloudflare.com/waf/rate-limiting-rules/parameters/) (10, 15, 20, 30, 40, 45, 60, 90, 120, 180, 240, 300, 480, 600, 900, 1200, 1800, 2400, 3600, 65535, 86400; your plan may allow fewer, and the dry run refuses the rest) |
| `SECOPS_T1_TIMEOUT` | orchestrator | `600` | How long T1 blocks a fingerprint once promoted, in seconds; same values as the period |
| `SECOPS_FOUR_EYES` | orchestrator, gateway | `true` | Whoever opened a case cannot approve it. It covers Zero Wire cases, which a person opens; alert, scheduled and expiry cases are opened by the harness, so one approver suffices for them either way. The gateway reads it only to show the right hint |
| `SECOPS_RETENTION_DAYS` | orchestrator | `180` | Delete closed cases, with their evidence, this many days after they closed (1–3650). `0` means never. See [Retention](#retention) |
| `SECOPS_GATEWAY_HOSTNAME` | gateway | empty | Custom domain for the gateway; empty means no public hostname |
| `SECOPS_TEAM_DOMAIN` | gateway | empty | Access team domain |
| `SECOPS_ACCESS_AUD` | gateway | empty | Access application AUD tag; empty refuses every UI request |
| `SECOPS_SCHEDULED_ZONES` | gateway | empty | Zones for the weekly review (Mondays 06:00 UTC) |
| `SECOPS_APPROVERS` | gateway | empty | Comma-separated emails allowed to decide; empty means anyone Access admits. Others see the case but no decision forms |
| `SECOPS_NOTIFY_FORMAT` | gateway | `text` | `text` posts `{"text": …}` for Slack, Google Chat or Mattermost; `json` adds the structured fields. A Discord webhook URL always gets Discord's format. See [Notifications](#notifications) |

### API tokens

The broker holds two account-owned tokens (**Manage Account → Account API Tokens**). Keep them separate: the read token is used on every case, the write token only to dry-run and apply an approved rule. Scope both to the managed zones only, and give both an expiry.

**`CF_READ_TOKEN`**: reads only.

| Scope | Permission | Used for |
|---|---|---|
| Zone | Zone WAF: Read | `ev-rules-*`: the custom, managed and rate limiting rules (Rulesets API) |
| Zone | Analytics: Read, or *Zone Observability: Read* where the dashboard lists that instead | `ev-security-events`, `ev-security-events-joint`, `ev-traffic-baseline`, `ev-impact` (GraphQL Analytics) |
| Zone | Zone: Read | The zone's plan, so templates the plan cannot run are skipped. Without it the plan reads as unknown and the dry run refuses them instead. Also the zone names on **New Zero Wire case**; without it the form lists zone IDs only |
| Account | Account Analytics: Read | GraphQL Analytics |
| Account | Intel: Read | `ev-intel-ip-*`, `ev-intel-asn-*` |
| Account | Cloudforce One: Read | `ev-threat-events` |
| Account | Radar: Read | `ev-zero-wire`, `ev-cve`, and the briefing list on **New Zero Wire case** (Radar API: `/radar/zero_wire/briefings`, `/radar/cves`) |

The Radar API reference lists *User Details: Read* for these endpoints. That is a user-level permission, which an account-owned token cannot hold; use Account › Radar: Read, as [Radar's guide](https://developers.cloudflare.com/radar/get-started/first-request/) says. If the token lacks it, the form shows the API's error instead of the briefings. The broker uses no Logs permission. A permission that is missing shows on the case page as `not_checked` with the API's error, never as a failed case.

**`CF_WRITE_TOKEN`**: one permission, Zone → **Zone WAF: Edit** (with Read), on the managed zones. It covers custom rules, managed rule overrides and rate limiting rules. The broker uses it only for the `?dry_run=true` request and the write of an approved rule, never for reads. Leave it empty while `SECOPS_BROKER_MODE` is `read_only`.

Editing a token's permissions or expiry in the dashboard keeps its value, so no secret needs updating. After you roll a token (a new value), store it again with `npx cf workers secrets update CF_READ_TOKEN --worker secops-cf-api` (or `CF_WRITE_TOKEN`).

### Secrets

Secrets: `CF_READ_TOKEN`, `CF_WRITE_TOKEN` and `APPROVAL_KEY` on the broker; `WEBHOOK_SECRET`, `APPROVAL_KEY`, `ADMINS` and `NOTIFY_WEBHOOK_URL` on the gateway. `ADMINS` lists the emails allowed to delete cases from the UI, comma-separated; missing or empty means nobody. The orchestrator has none.

### Notifications

A case that waits for a person says so. The orchestrator, which holds no secrets, puts a short message on the `secops-notifications` queue; the gateway consumes it and posts it to the `NOTIFY_WEBHOOK_URL` secret, an https incoming-webhook URL:

- **Discord**: a channel webhook URL (`https://discord.com/api/webhooks/<id>/<token>`). The gateway recognizes it and sends Discord's format, with mentions disabled. To create one: in a private channel only approvers can read, open **Edit Channel → Integrations → Webhooks → New Webhook**, name it, then **Copy Webhook URL**. Creating it needs the Manage Webhooks permission on that channel.
- **Slack, Google Chat or Mattermost**: an incoming-webhook URL. The gateway sends `{"text": …}`.
- **Anything else**: set `SECOPS_NOTIFY_FORMAT=json` to add the structured fields.

Treat the URL as a password: anyone who has it can post to the channel. Store it with `npx cf workers secrets update NOTIFY_WEBHOOK_URL --worker secops-gateway`. Messages carry the event, the case and zone IDs, the trigger, the decision asked for, its deadline and a link to the case page (with `SECOPS_GATEWAY_HOSTNAME` set). They never carry evidence, model output, notes or anyone's email. Events:

- `decision_needed`: a Log proposal, a Block or Roll back choice, or an expired rule waits for approval, with the time after which no decision counts as no.
- `case_failed`: a case closed as `deploy_failed`, `proposal_invalid` or `error`, with the reason.
- `rehearsed`: an approval was verified in `dry_run` mode and nothing was written.
- `upkeep_failed`: the daily or weekly Cron run failed.

Delivery is retried for about an hour on network errors, 429 and 5xx (after 1, 2, 4, 8, 16 and 30 minutes), then moved to `secops-notifications-dlq`. A webhook that answers 4xx drops the message (it is logged). With the secret empty, nothing is sent. Notifications are best effort: a case never waits on one.

## Rollout

Move one stage at a time, and only when the reports match what your team would have concluded:

1. **Report only** (the default). Set `SECOPS_MANAGED_ZONES` and `CF_READ_TOKEN`. Cases collect, analyze and report; nothing is proposed.
2. **Proposals with dry runs.** Set `SECOPS_PROPOSALS_ENABLED=true`, allow one template (`SECOPS_ALLOWED_TEMPLATES`), list the approvers (`SECOPS_APPROVERS`), set `SECOPS_BROKER_MODE=dry_run` and add `CF_WRITE_TOKEN`. Set `NOTIFY_WEBHOOK_URL` so approvers hear about proposals. Dry runs use the write token but change nothing. An approval is *rehearsed*: the broker verifies its signature, the request it covers, its expiry and the dry run, checks the live rule for drift, writes nothing, and the case closes as `no_action` with "the broker is in dry_run mode". A few clean rehearsals prove that `APPROVAL_KEY` matches across the Workers before anything can change.
3. **Apply in Log.** Set `SECOPS_BROKER_MODE=apply`. Approved rules are created in Log only.
4. **Promotion.** After observation, a second signed decision promotes a rule to Block (or Managed Challenge) or rolls it back. Enable more templates one at a time.

After each closed case, a person may add a short lesson to `workers/orchestrator/LESSONS.md`; the analysis reads it as context on the next deploy.

## Signed approvals

The gateway signs each decision; the broker verifies it before any write, and the orchestrator only passes it along. Fields: `caseId`, `proposalId`, `stage`, `decision`, `requestSha256`, `approver` (from Access, never from a form), `expiresAt` (one hour) and `sig` (HMAC-SHA256 with `APPROVAL_KEY`, via Web Crypto).

One deliberate difference from the build specification: the request hash is SHA-256 over the JSON array `[zoneId, rulesetId, ruleId or "new", baseVersion, body]` (so the version the drift check compares against is signed too), and the signature is computed over a JSON array of the approval fields in a fixed order, instead of fields joined by newlines. A JSON array is unambiguous, so no field can smuggle a separator into the next one. See `packages/shared/src/approval.ts`.

## Testing

```bash
npm run typecheck
```

```bash
npm run lint
```

```bash
npm test
```

Tests run offline with the [Workers Vitest integration](https://developers.cloudflare.com/workers/testing/vitest-integration/): each Worker runs in workerd with its real `cloudflare.config.ts`. The broker's Cloudflare API is mocked with MSW. The orchestrator talks to a fake broker over its real service binding, and its Workflow is driven with `introspectWorkflow`. The gateway verifies real RS256 Access tokens against a key generated in the test. `npm run lint` runs type-aware oxlint on each Worker and fails on a promise nobody awaits.

| Acceptance criterion (spec section 8) | Evidence |
|---|---|
| Only the broker has Cloudflare API tokens; the orchestrator has no secret bindings | `test/architecture`: "puts Cloudflare API tokens in the broker only…", "keeps tokens out of the gateway and the orchestrator" |
| Orchestrator and broker have no routes; `workersDev` and `previewUrls` are false | `test/architecture`: "keeps the broker and the orchestrator private…" |
| Exactly one file calls a model, with no `tools` | `test/architecture`: "calls a model in exactly one place…"; `orchestrator/test/model.test.ts`: "uses JSON Mode through AI Gateway, with no tools" |
| The broker refuses any write without a valid signed approval for that request, stage and proposal | `cf-api/test/apply.test.ts`: "refuses without a matching signed approval, and writes nothing" (bad signature, expired, rejected, wrong stage, wrong proposal, changed body…) |
| Every write is preceded by a successful dry run of the identical body | `cf-api/test/apply.test.ts`: "dry-runs, then applies the identical body once…", "refuses a request that has not passed a dry run" |
| Prompts and logs never contain token values or Access JWTs | `orchestrator/test/evidence.test.ts`: "removes credential-shaped values…"; `model.test.ts`: "sends only facts…"; `shared/test/log.test.ts`; `gateway/test/access.test.ts`: "never writes the Access token to the logs…" |
| Uncited claims are dropped; a case without valid claims ends as `insufficient_evidence` | `orchestrator/test/validate.test.ts`; `workflow.test.ts`: "closes as insufficient_evidence when no claim survives validation…" |
| `not_checked` items never support an absence claim | `orchestrator/test/validate.test.ts`: "accepts absence only from absence_supported evidence" and the `not_checked` cases |
| A second case on the same zone waits for the lock | `cf-api/test/apply.test.ts`: "throws busy while another case holds the zone's lock…"; `zone-lock.test.ts` |
| Drift between the baseline and the live version aborts the deploy | `cf-api/test/apply.test.ts`: "aborts on drift…"; `workflow.test.ts`: "fails the deploy, without writing, when the ruleset drifted…" |
| Rollback only disables the harness rule, and keeps the rule as it was in `previous_json` | `cf-api/test/apply.test.ts`: "promotes a harness rule to Block, then a rollback disables exactly that rule"; `orchestrator/test/propose.test.ts`: "rolls back by disabling the rule and keeping it as previous_json" |
| Approval timeouts leave the zone unchanged; promotion timeouts leave the rule in Log | `workflow.test.ts`: "treats an approval timeout as no…", "keeps the rule in Log when nobody promotes it in time" |
| Approvals without a valid Access identity are rejected; a retried `apply()` never writes twice | `gateway/test/access.test.ts`, `decide.test.ts`: "signs the stored request as the Access user, never as a form field says"; `cf-api/test/apply.test.ts`: "returns the recorded result for a retried apply…" |

## Not verified yet

These depend on a real account and were not exercised by the offline tests. The dry run catches most of them before anything changes.

- The GraphQL dimension names used for JA4 in security events, and the joint groupings (host, path, JA4 and action; host, path, rule and action) behind `ev-security-events-joint`.
- `lower()` with an `in {…}` set and `starts_with()` in rate limiting rule expressions, and a rate limiting rule promoted from Log to `managed_challenge` keeping its `mitigation_timeout`.
- T3's `ev-impact` filters on the managed rule ID, so it counts that rule's matches from your own deployment as well as the harness rule's. The case page says so.
- Where each Notifications alert type puts the zone in `data`. The gateway reads `zone_tag` or `zone_id` and falls back to `?zone=` on the webhook URL.
- The zone plan comes from `plan.legacy_id` in `GET /zones/{zone_id}`, which the API marks as deprecated. If it disappears, the plan reads as unknown and no template is skipped; the dry run still refuses Log on other plans.
- The Deploy button with this three-Worker `cf` project.

## Operate

- Follow one case across all three Workers in [Workers Logs](https://developers.cloudflare.com/workers/observability/logs/workers-logs/) by filtering on `caseId`. Each Workflow step's output is in the dashboard's Workflows view; every case page links to its instance.
- The UI runs no JavaScript. The case list is searchable and filterable through its query string (bookmark a view such as `/cases?status=awaiting_decision`), and reloads every 10 seconds while cases are in progress, unless you pause it. A case page reloads itself every few seconds while the Workflow collects or analyzes, or applies a decision just recorded, once a minute while its rule runs in Log, and never while it waits for a decision. `/glossary` defines every evidence ID and status.
- Ship each Worker on its own with [gradual deployments](https://developers.cloudflare.com/workers/versions-and-deployments/gradual-deployments/). A later `npm run deploy` stops at a Worker that is mid-rollout rather than override the split; finish or roll back the rollout first, or pass `--force` to replace it.
- Rotate the API tokens and `APPROVAL_KEY` before they expire, and review token permissions whenever the scope changes.
- Whoever can deploy the broker controls what it does: deploy through reviewed CI with a token scoped to these Workers.
- Watch `secops-notifications-dlq` in the dashboard's Queues view: messages there are notifications nobody received.
- Two Cron Triggers run on the gateway: the weekly review (Mondays 06:00 UTC) and the daily upkeep (05:00 UTC), which opens expiry cases, closes open cases whose Workflow ended without closing them (for example an instance you terminated by hand), and deletes closed cases older than `SECOPS_RETENTION_DAYS` (180 days by default). A failed run fails the invocation, so it shows in the dashboard's Cron events, and sends an `upkeep_failed` notification.
- Alerts and Threat Events open at most three cases per zone at a time. Further alerts for that zone are answered with 202 and logged in the gateway's logs (`alert not opened`), so an alert storm cannot flood the case list or the model.

### Retention

Evidence in R2, and the cases, approvals and audit trail in D1, are what each approval was based on, so how long to keep them is your decision. By default the harness keeps a closed case for 180 days. There are two ways to delete, and both remove the same data:

- **One case, from the UI.** List the people who may delete, comma-separated, in the gateway's `ADMINS` secret: `npx cf workers secrets update ADMINS --worker secops-gateway`. They see **Delete case** on every closed case. The delete page shows what will be removed, and the admin types the case's short ID to confirm.
- **Everything older than N days.** The daily upkeep deletes closed cases that closed more than `SECOPS_RETENTION_DAYS` days ago (180 by default), up to 25 per run. Set it to as long as your audit policy requires, and at least `SECOPS_RULE_TTL_DAYS`; set `0` to keep every case.

  **Upgrading a deployment that left `SECOPS_RETENTION_DAYS` empty?** Empty used to mean never; it now means 180 days, so the first daily upkeep after the deploy deletes closed cases older than that. Set `SECOPS_RETENTION_DAYS=0` before you deploy to keep them.

Deleting a case removes the case, its evidence items and every object under `cases/<caseId>/` in `secops-evidence`, its analyses, proposals, decisions and audit events. One audit record remains: the case ID, zone, trigger, outcome and dates, who deleted it (or `retention`) and when, and how much was removed. It holds nothing the case collected and no one's notes. Unless `SECOPS_RETENTION_DAYS` is `0`, these records are themselves deleted once they are older than the retention period.

Deleting a case never changes a zone. To keep the harness from losing track of a rule, a case is kept, both from the UI and from the daily purge, while:

- it is not closed;
- a Log rule it applied is still live (roll it back first; the daily check proposes that once the rule expires);
- an open expiry case is rolling back one of its rules;
- it holds the rollback of a rule that another case created, and that case still exists (delete that one first).

The delete page names the reason. The daily purge retries such cases on every run.

Some copies live outside D1 and R2 and expire on their own schedule:

- Each Workflow instance keeps its step outputs for 30 days (`defaultRetention` in `workers/orchestrator/cloudflare.config.ts`).
- AI Gateway logs the prompts it relays, which contain evidence facts. Set its [log retention](https://developers.cloudflare.com/ai-gateway/observability/logging/) or turn logging off.
- Workers Logs keeps each Worker's logs, which carry case IDs and Access emails, for its retention period.
- The broker's per-zone lock holds case and proposal IDs, never evidence: its change log and dry runs for 7 days, and its record of applied writes, so a retried write is never applied twice, without expiry.

### Backup and restore

The audit trail lives in D1, and the evidence each decision was based on in R2. Back them up as your audit policy requires; the harness does not do it for you.

- **D1, point in time.** [Time Travel](https://developers.cloudflare.com/d1/reference/time-travel/) is always on: you can restore the `secops` database to any minute of the last 30 days (7 on the Workers Free plan). A restore overwrites the database in place and cancels queries in flight, so run it while no case is running, and note the bookmark it prints so you can undo it. Find the database ID with `npx cf d1 list`, then:

  ```bash
  npx cf d1 time-travel restore <database-id> --timestamp=2026-12-01T08:00:00Z
  ```

- **D1, longer than 30 days.** Export to a SQL file. `cf` has no D1 export yet, so use Wrangler, which signs in separately (`npx wrangler login`, or a `CLOUDFLARE_API_TOKEN` with D1 Edit) and needs the account ID when it can see more than one account. An export blocks every other query on the database until it finishes, so run it off-peak. The file holds approvers' emails and the full audit trail: store it like the database.

  ```bash
  CLOUDFLARE_ACCOUNT_ID=<account ID> npx wrangler d1 export secops --remote --output=secops-$(date +%F).sql
  ```

- **R2.** Evidence objects are written once under `cases/<caseId>/` and never changed, and each case's sealed manifest records their SHA-256, so a copy can be checked against it. To keep a copy outside the bucket, copy `cases/` with any tool that speaks R2's [S3-compatible API](https://developers.cloudflare.com/r2/api/s3/api/), using a read-only R2 token.
- **The broker's lock.** Each zone's `ZoneChangeLock` holds the change log and the record of applied writes that stops a retried write from applying twice. To keep a copy, export it without waking the object:

  ```bash
  npx cf durable-objects export --worker secops-cf-api --class ZoneChangeLock --name zone:<zone ID> --output=lock-<zone ID>.sqlite
  ```

## Disclaimer

This project is for educational and demonstration purposes only. It is a personal project, not an official Cloudflare product, and it is not supported or endorsed by Cloudflare.

It is provided "as is", without warranty of any kind. The author accepts no responsibility or liability for any damage, data loss, outage, blocked traffic, security incident, cost or other consequence of using it, including changes it makes to your zones' WAF rules. AI models can be wrong; every finding and proposal needs review by a qualified person before anyone acts on it.

Use it responsibly and at your own risk: test it on zones you own or are authorized to manage, review the code and configuration before you deploy it, and follow your organization's change management and security policies, as well as Cloudflare's terms of service.

## License

Released under the [MIT License](LICENSE).
