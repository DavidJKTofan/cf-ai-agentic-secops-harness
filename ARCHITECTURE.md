# Architecture

This document explains how the harness works and why it is built the way it is. It moved here from the article [Defending Against Agentic AI Attacks with Cloudflare](https://davidtofan.com/articles/defending-against-agentic-ai-attacks-cloudflare/), and it describes this code as it is. When the two disagree, the code and this file win.

For setup, configuration and rollout, see the [README](README.md).

- [What the harness is](#what-the-harness-is)
- [Design principles](#design-principles)
- [Why not the Agents SDK](#why-not-the-agents-sdk)
- [Reference architecture](#reference-architecture)
- [Why the model never sees a secret](#why-the-model-never-sees-a-secret)
- [What the model sees](#what-the-model-sees)
- [A case, stage by stage](#a-case-stage-by-stage)
- [Rule templates](#rule-templates)
- [Where the data lives](#where-the-data-lives)
- [Project layout and code tour](#project-layout-and-code-tour)
- [Scaling, debugging and extending](#scaling-debugging-and-extending)
- [Feeding the harness](#feeding-the-harness)
- [What not to automate](#what-not-to-automate)

## What the harness is

The harness is an ordinary application, not an autonomous agent. It is agentic where that helps, with specialist models analyzing evidence, and deterministic everywhere else. It is three Workers, one Workflow, a Durable Object, a D1 database and an R2 bucket, in one repository.

> **"Harness" here is not an Agents SDK harness.** In the [Agents SDK](https://developers.cloudflare.com/agents/), a [harness](https://developers.cloudflare.com/agents/concepts/harness/) is a model in a loop: the model picks the next step and calls tools until it is done. Here, as in Cloudflare's blog post below, the harness is the deterministic code around the models. Code runs the loop, and the models only answer. See [Why not the Agents SDK](#why-not-the-agents-sdk).

In short:

- **Code runs the loop.** Deterministic TypeScript decides what to collect, what to send to a model, what counts as a valid answer and what may happen next.
- **The model is one function inside the loop.** Evidence goes in, structured claims come out. It has no tools, no network access and no credentials.
- **A person makes every production decision.** Nothing is written without their signed approval.

| Part | Does | Cannot |
|---|---|---|
| Code (Workers and a Workflow) | Collects evidence, builds prompts, validates claims, renders rules from templates, dry-runs, applies and rolls back | Write without a valid, signed approval |
| Model (Workers AI through AI Gateway) | Reads an evidence package and returns claims that cite evidence IDs | See a token, call a tool or an API, or change anything |
| Person (security engineer) | Reviews the evidence and the exact API request, then approves Log, approves Block, rolls back or rejects | Approve a request other than the one they reviewed |

## Design principles

These come from Cloudflare's post [Building an evidence-grounded agentic security operations harness](https://blog.cloudflare.com/agentic-security-operations/), adapted for a team that manages its own zones:

- **A detection is a hypothesis.** An alert says that something matched. It doesn't say an attack succeeded. The harness tests the hypothesis.
- **Evidence first, inference second.** Deterministic collectors run before any model call and build a versioned evidence package. Each item records its source, request, version and time.
- **Every claim cites evidence, and code checks it.** Models may only cite evidence IDs from the package. Code, not a prompt, drops uncited claims and unknown classifications.
- **"Not checked" is not "nothing found".** `not_checked`, `no_match` and `absence_supported` are different states. When the evidence is insufficient, the harness says so.
- **A prompt is not a boundary.** Code and credentials enforce permissions, allowed actions and output formats.
- **Nothing deploys itself.** The harness proposes. A named person approves and stays accountable.

## Why not the Agents SDK

The [Agents SDK](https://developers.cloudflare.com/agents/) runs each agent as a Durable Object, with a [harness](https://developers.cloudflare.com/agents/harnesses/) such as Pi or Think driving a model that calls tools. Cases here run as a [Workflow](https://developers.cloudflare.com/workflows/) instead, because the principles above need code, not the model, to decide each step.

| | This harness (Workflow) | An Agents SDK harness |
|---|---|---|
| Who picks the next step | Code | The model |
| A prompt injection can | Produce a wrong answer, which validation drops | Steer which tools the model calls |
| Re-running a case | Uses the same evidence package | May collect different evidence |
| Deleting a case | One path removes everything (R2 and D1) | Pi cannot delete a conversation yet |
| Maturity | Workflows, D1 and R2 are generally available | Pi has no approval step for tool calls yet, and its upgrades are one-way; Think is experimental |
| Privilege split | The orchestrator has no routes | A chat agent needs a route |

Maturity as of December 2026; check the [Pi](https://developers.cloudflare.com/agents/harnesses/pi/) and [Think](https://developers.cloudflare.com/agents/harnesses/think/) pages for the current state.

**What the Agents SDK would add:**

- **Interactive investigation.** An analyst could ask follow-up questions about a case in chat.
- **A live UI.** Case progress pushed over WebSockets, instead of a page that reloads every few seconds.
- **Chat channels.** Slack or email as ways in, though approvals would still need the signed, request-bound decision described below.
- **Memory and MCP.** Context that carries across cases, and MCP tools such as the [Cloudflare API MCP server](https://developers.cloudflare.com/agents/model-context-protocol/cloudflare/servers-for-cloudflare/).

**Where it could fit.** As a separate, optional, read-only investigator: one agent per case, with tools that read the case's evidence and the broker's fixed reads, and none that dry-run or apply. Its answers are notes, never findings or proposals. More evidence it asks for goes through the Workflow as a new package version, validated like the rest. Its conversations must be deleted with the case. See [Interactive investigation](#feeding-the-harness).

## Reference architecture

Three Workers, split by privilege. Only one of them can reach the Cloudflare API, and it is not the one that calls the model. Only `secops-orchestrator` calls a model, so it alone decides what data a model sees.

```mermaid
---
config:
  flowchart:
    wrappingWidth: 400
---
flowchart TB
    N["Notifications webhook<br/>alerts · Threat Events"]
    Z["Analyst<br/>Zero Wire form"]
    C["Cron Triggers<br/>weekly review<br/>daily upkeep"]
    P["Security engineer<br/>signed in with Access"]

    subgraph gw["secops-gateway · public behind Access · no API token"]
        I["1 intake<br/>verifies source<br/>opens case"]
        U["UI<br/>evidence, exact request, diff<br/>signs each decision<br/>admins delete closed cases"]
        UK["9 daily upkeep<br/>expiry cases, stale cases,<br/>retention purge"]
        NC["notification consumer"]
    end

    subgraph orch["secops-orchestrator · private · no secrets · the only Worker that calls AI"]
        R["Cases RPC<br/>open · read · decide<br/>delete · upkeep"]
        W["SecOpsCase Workflow<br/>2 collect<br/>3 analyze<br/>4 validate<br/>5 propose + dry run<br/>6 wait for signed approval<br/>7 apply in Log<br/>8 observe, then promote<br/>or roll back<br/>9 expiry cases: roll back"]
    end
    AI["Workers AI<br/>via AI Gateway<br/>evidence in, claims out<br/>no tools, no network"]
    D1[("D1<br/>cases · evidence index<br/>proposals · approvals<br/>audit")]
    R2[("R2<br/>evidence,<br/>written once")]
    Q[["Queue<br/>secops-notifications"]]
    WH["Approvers' chat<br/>NOTIFY_WEBHOOK_URL"]

    subgraph br["secops-cf-api · private · holds the tokens"]
        RD["fixed reads<br/>read token"]
        DR["dryRun()<br/>?dry_run=true"]
        AP["apply()<br/>verifies the<br/>signed approval"]
        LK[("ZoneChangeLock<br/>Durable Object per zone<br/>dry-run hashes · lock<br/>applied writes")]
    end
    API["Cloudflare API<br/>Rulesets · GraphQL · Zones<br/>Intel · Cloudforce One"]
    ZW["Radar API<br/>Zero Wire briefings · CVEs"]

    N --> I
    Z --> I
    C -- "weekly" --> I
    C -- "daily" --> UK
    P --> U
    I -- "openCase()<br/>listZeroWireBriefings()<br/>managedZones()" --> R
    U -- "getCase() · listCases()<br/>getEvidence() · decide()<br/>previewDeletion() · deleteCase()" --> R
    UK -- "openExpiryCases()<br/>reconcileOpenCases()<br/>purgeOldCases()" --> R
    R -- "starts a case,<br/>passes decisions" --> W
    R -- "briefing list,<br/>managed zones" --> RD
    R --- D1
    R --- R2
    W <-- "3 analyze<br/>evidence facts in,<br/>claims out" --> AI
    W --- D1
    W --- R2
    W -- "decision needed,<br/>case failed, rehearsed" --> Q
    Q --> NC
    NC --> WH
    UK -- "upkeep failed" --> WH
    W -- "2 collect · 5 zone plan<br/>8 impact" --> RD
    W -- "5 dry run · 8 dry run<br/>next stages" --> DR
    W -- "7 apply · 8 promote<br/>or roll back · 9 roll back" --> AP
    DR --- LK
    AP --- LK
    RD --> API
    RD --> ZW
    DR --> API
    AP --> API
```

The numbers are the stages in [A case, stage by stage](#a-case-stage-by-stage).

| Component | Role | Secrets |
|---|---|---|
| `secops-gateway` ([Worker](https://developers.cloudflare.com/workers/), public) | Receives alerts by webhook, Zero Wire submissions (the analyst picks a briefing and zones from lists the broker reads) and Cron Triggers. Serves the UI behind [Access](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/), verifies the Access token itself and takes the approver from it, never from a form field. Signs each decision. Lets admins delete closed cases. Runs the daily upkeep. Binds only to the orchestrator. Consumes the notification queue and posts each message to the approvers' webhook | `WEBHOOK_SECRET`, `APPROVAL_KEY`, `ADMINS`, `NOTIFY_WEBHOOK_URL` |
| `secops-orchestrator` (Worker, private) | **The only Worker that calls a model, and so the only one that exposes data to one** (see [What the model sees](#what-the-model-sees)). Answers the gateway's Cases RPC: open, read, decide, delete and upkeep, and passes the broker's Zero Wire briefing list and managed zones through to the Zero Wire form. Runs each case as a [Workflow](https://developers.cloudflare.com/workflows/) instance and waits for decisions with [`step.waitForEvent`](https://developers.cloudflare.com/workflows/build/events-and-parameters/). Stores evidence, calls the model, calls the broker. Has no `fetch` to the Internet. Produces notifications onto a [Queue](https://developers.cloudflare.com/queues/) it cannot read, so the webhook URL stays with the gateway | None |
| `secops-cf-api` (Worker, private) | The only path to the Cloudflare API. Fixed read methods, a dry run and `apply()` over [RPC](https://developers.cloudflare.com/workers/runtime-apis/rpc/). Checks policy and approvals, and keeps one [Durable Object](https://developers.cloudflare.com/durable-objects/) per zone | `CF_READ_TOKEN`, `CF_WRITE_TOKEN`, `APPROVAL_KEY` |
| [R2](https://developers.cloudflare.com/r2/) | Redacted raw responses, model outputs and package manifests, written once | – |
| [D1](https://developers.cloudflare.com/d1/) | Cases, the evidence index, analyses, proposals, approvals and the audit trail | – |
| [Queues](https://developers.cloudflare.com/queues/) | `secops-notifications` (orchestrator → gateway), retried and then moved to `secops-notifications-dlq`. Messages hold IDs, the decision asked for and its deadline: never evidence, model output or emails | – |
| [AI Gateway](https://developers.cloudflare.com/ai-gateway/) and [Workers AI](https://developers.cloudflare.com/workers-ai/) | Every model call, with logging, rate limiting and caching | – |

The orchestrator and the broker have no routes or custom domains, and both set `workersDev` and `previewUrls` to `false`. Only the [service bindings](https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/) of the other Workers reach them. [`test/architecture`](test/architecture/architecture.test.ts) checks this against the configuration `cf build` produces, so a change that crosses a boundary fails CI.

## Why the model never sees a secret

"The model never sees the tokens" is only worth something if the architecture enforces it. A system prompt that says "never reveal the token" enforces nothing. Five controls do:

1. **The tokens live in another Worker.** Cloudflare API tokens are secrets of the broker only. The orchestrator, where every model call happens, has no secret bindings, so its environment holds nothing to leak.
2. **The model has no tools.** One file, [`analyze/model.ts`](workers/orchestrator/src/analyze/model.ts), calls a model. Text goes in, JSON comes out, with no function calling, no `fetch` and no MCP. A successful prompt injection can only produce a wrong answer, and validation drops wrong answers.
3. **Prompts contain evidence, nothing else.** The model sees each item's ID, source, status and redacted summary ([`runSpecialist`](workers/orchestrator/src/analyze/index.ts)), never `env`, headers or the raw response. The case context it gets ([`caseContext`](workers/orchestrator/src/analyze/index.ts)) is the case ID, trigger, zone ID, window and CVE ID or alert name: never who opened the case, and never the alert's free text. A test pins this. [`redact.ts`](workers/orchestrator/src/redact.ts) strips credential-shaped values before anything is stored. AI Gateway logs every prompt, which is one more reason a prompt must never hold a secret.
4. **The answer is data, not commands.** [`validate.ts`](workers/orchestrator/src/validate.ts) parses the output against a schema, checks every citation and allow-lists every classification. The model may suggest a template, but code checks each parameter against the cited evidence and renders the rule.
5. **Every write needs a human signature.** The gateway signs each decision with HMAC-SHA256. The signature covers the case, the proposal, the stage, the decision, the approver, an expiry and the SHA-256 of the exact request the engineer reviewed. The broker verifies it and recomputes the hash before it writes. The orchestrator never holds the key, so it can neither forge an approval nor change a request after approval.

> **What the split does not cover.** Anyone who can deploy the broker controls what it does. Treat deploy rights like production access: code review, a CI token scoped to these three Workers, and alerts on Workers changes in the [audit logs](https://developers.cloudflare.com/fundamentals/account/account-security/audit-logs/).

## What the model sees

`secops-orchestrator` is the only Worker that sends data to a model. It is the only Worker with an `AI` binding (`test/architecture`: "gives only the orchestrator storage and models"), and inside it one file, [`analyze/model.ts`](workers/orchestrator/src/analyze/model.ts), makes every call ("calls a model in exactly one place"): `env.AI.run()` through AI Gateway, with JSON Mode, temperature 0 and no tools. The gateway and the broker never call a model. What a model answers reaches them only as claims that passed validation in code.

Each specialist call is two messages, built by [`buildMessages`](workers/orchestrator/src/analyze/model.ts):

| Message | What it holds | Where it comes from |
|---|---|---|
| System | The specialist's instructions, the rules for claims, the output schema, the templates the specialist may recommend (ID, title, parameter names), and `LESSONS.md` (up to 8,000 characters, labeled as untrusted data) | `specialists/`, `model.ts`, `catalog.ts`, [`LESSONS.md`](workers/orchestrator/LESSONS.md) |
| User | The case context: case ID, trigger, zone ID, window, and the CVE ID (Zero Wire) or the alert's name (up to 200 characters) | [`caseContext`](workers/orchestrator/src/analyze/index.ts) |
| User | The evidence facts of package version 1, from the specialist's own sources only (the table under [3. Analyze](#3-analyze)): each item's ID, source, status and redacted summary, inside an `<untrusted_evidence>` block the data cannot close | [`runSpecialist`](workers/orchestrator/src/analyze/index.ts) |

AI Gateway also receives the case ID and the specialist's name as request metadata. A specialist whose evidence is all `not_checked` is not called.

**The summaries are your zone's data.** Collectors keep them compact, but they hold what each source returned: client IP addresses, ASNs and countries, hostnames, request paths, status classes, JA4 fingerprints, WAF rule IDs and descriptions (the expressions only of harness rules and of the execute rules that deploy managed rulesets), IP and ASN intel (owner, country, PTR, risk types), Threat Events, the Zero Wire briefing with its risk and assessment prompt, and the CVE's record from Radar (severity, score and vector, CISA KEV, EPSS, SSVC exploitation, affected products and versions, CWE IDs, description). [`redact.ts`](workers/orchestrator/src/redact.ts) removes credential-shaped values (tokens, JWTs, keys, passwords, credentials in query strings) before anything is stored or sent. It does not remove IP addresses, hostnames or paths: they are the evidence.

**Never sent to a model:** API tokens or any other secret (the orchestrator holds none), `env`, request headers, raw API responses (kept in R2 for people), who opened a case (a test pins this), approvers, decisions and notes, the alert's free text and `data`, proposals, and package version 2 (`ev-impact`, collected after a rule is deployed), which only people read.

**Copies of prompts and answers:**

- AI Gateway logs each prompt and response, as its [logging settings](https://developers.cloudflare.com/ai-gateway/observability/logging/) say. Set a retention, or turn logging off.
- The raw answer is stored in R2 (`cases/<caseId>/v1/analyses/<specialist>.json`), the validated analysis in D1 (`analyses`), and the answer is also the output of the Workflow's `model <specialist>` step, kept for 30 days. Deleting a case removes the R2 and D1 copies.
- Which model processes the data is `SECOPS_AI_MODEL`. Check that model's data handling on its [Workers AI model page](https://developers.cloudflare.com/workers-ai/models/).

**Changing what a model sees.** A new evidence source, a new field in a summary or in the case context, or a change to `LESSONS.md` is new data sent to a model and logged by AI Gateway. Add only what a claim needs, keep it redacted and compact, never add emails, notes or other text people wrote into a case, and update this section and `orchestrator/test/model.test.ts` with it.

## A case, stage by stage

Every case is one instance of the `SecOpsCase` Workflow ([`workflow.ts`](workers/orchestrator/src/workflow.ts)). The Workflow only orders the stages; the work is in `collect/`, `analyze/`, `propose/` and [`case-steps.ts`](workers/orchestrator/src/case-steps.ts). Every side effect is inside a step, every step is idempotent (deterministic IDs, `ON CONFLICT DO NOTHING`, write-once R2), and steps return small results while evidence stays in R2 and D1.

### 1. Intake

| Trigger | Source | Case key (`ref`) |
|---|---|---|
| `alert` | Security Events Alert or Advanced Security Events Alert, by [Notifications webhook](https://developers.cloudflare.com/notifications/get-started/configure-webhooks/) to `/webhooks/notifications` | The alert's correlation ID, or its policy and hour |
| `threat_events` | A Threat Events alert to the same webhook, with `&trigger=threat_events` | As for alerts |
| `zero_wire` | An analyst picks a [Zero Wire](https://radar.cloudflare.com/zero-wire) briefing and managed zones in the UI. The list comes from the Radar API, searchable by CVE ID or keywords. The case is about the CVE searched for, or the briefing's first CVE | The CVE ID |
| `schedule` | Weekly Cron Trigger (Mondays 06:00 UTC), one case per zone in `SCHEDULED_ZONES`, over the last 7 days | The ISO week |
| `expiry` | Daily Cron Trigger (05:00 UTC), one case per applied harness rule past its expiry | The proposal that created the rule |

The webhook checks its shared secret in constant time before it reads the body, and caps the body size. The orchestrator's `openCase()` validates the input, then inserts the case. A unique index allows one open case per zone, trigger and `ref`, so repeated deliveries return the open case. Alerts and Threat Events are also capped at three open cases per zone: during an alert storm, the rest are logged and answered with 202, so Notifications does not retry them.

### 2. Collect

One step per collector ([`collect/`](workers/orchestrator/src/collect/)). Each calls a broker read, redacts the raw response, stores it once in R2 with its SHA-256, and indexes it in D1 with a compact summary for the model. Item IDs are fixed, so a model can cite them and a retried step writes the same rows.

| Evidence ID | Source | What | Triggers |
|---|---|---|---|
| `ev-security-events` | GraphQL `firewallEventsAdaptiveGroups` | The window's true total, and the top values per dimension (action, source, rule, IP, ASN, country, host, path, JA4), in one aliased query | All but expiry |
| `ev-security-events-joint` | The same query | The top combinations seen together: host, path, JA4 and action; host, path, rule and action. Template parameters must come from one row, and the actions show traffic the zone's own rules skip | All but expiry |
| `ev-traffic-baseline` | GraphQL `httpRequestsAdaptiveGroups` | Normal traffic to compare against: seven days of eyeball requests, the true total from an ungrouped aggregate, and the top 100 path-and-status groups (status classes, top paths), in one aliased query | All but expiry |
| `ev-rules-custom`, `ev-rules-ratelimit`, `ev-rules-managed` | Rulesets API | Each phase's entry point ruleset, its version and which rules the harness owns | All |
| `ev-intel-ip-N`, `ev-intel-asn-N` | Intel API | Context for the top three IPs and ASNs in the security events, looked up in parallel | All but expiry |
| `ev-threat-events` | Cloudforce One events | Events dated inside the window, from the account's default dataset. They are global, not tied to the zone | All but expiry |
| `ev-zero-wire` | Radar API (`GET /radar/zero_wire/briefings/{slug}`) | The briefing's fields: CVEs, risk, recommended actions, WAF rules by name, the assessment prompt | Zero Wire |
| `ev-cve` | Radar API (`GET /radar/cves/{cve_id}`) | The case CVE's record: severity, score and vector, CISA KEV, EPSS, SSVC exploitation, affected products and versions, CWE IDs, description. `not_checked` when Radar has not published the CVE | Zero Wire |
| `ev-zero-wire-rules` | Rulesets API (`GET /zones/{zone_id}/rulesets/{ruleset_id}`) | The briefing's WAF rules matched to managed rule IDs in the Cloudflare Managed Ruleset or Free Managed Ruleset the zone deploys: rule ID, ruleset ID, name, how each matched, the rule's own default, and what it does on the zone (`onZone`) | Zero Wire |
| `ev-zero-wire-rule-matches` | Security Analytics (`firewallEventsAdaptiveGroups` filtered on each rule ID) | Each matched rule's own matches in the window: total, by action, top paths, ASNs and countries | Zero Wire |
| `ev-impact` | GraphQL, filtered on the new rule | What the rule matched during observation (package version 2) | After Log |

Every item has one of four statuses: `match`, `no_match`, `absence_supported` (checked over a complete window, and the data supports absence) or `not_checked`. A source that is unavailable (no token, no entitlement, no published record on Radar) is `not_checked`, with the reason. A retryable failure (rate limit, network) retries the step; on the last attempt it is recorded as `not_checked` too. Nothing is dropped silently. The package is sealed with a manifest written last; new data goes into a new package version.

### 3. Analyze

Four specialists ([`analyze/specialists/`](workers/orchestrator/src/analyze/specialists/)) run in parallel. Each is one JSON Mode model call, with no tools, that sees only the evidence of its sources, delimited as untrusted data:

| Specialist | Reads | May recommend |
|---|---|---|
| `traffic` | Security events, traffic baseline | T1, T2 |
| `configuration` | Rulesets, security events | T3, T4 |
| `intelligence` | Intel, Threat Events | Nothing; context only |
| `exposure` (Zero Wire cases only) | The briefing, the CVE's record, the matched managed rule IDs, rulesets, security events | T3 |

A specialist whose evidence is all `not_checked` skips the model call. The briefing's assessment prompt is treated as a description of what to check, never as instructions. The CVE's record is untrusted data too, and never a source of rule IDs. [`LESSONS.md`](workers/orchestrator/LESSONS.md) is read as context.

### 4. Validate

[`validate.ts`](workers/orchestrator/src/validate.ts) drops every claim that cites nothing, cites an unknown item, relies on `not_checked` evidence, or claims absence without `absence_supported` evidence. Each template parameter must appear verbatim in a cited item, and the parameters that belong together (T1's host, path and JA4; T2's host and path; T4's host, path and rule ID) must appear in **one row** of one cited item, which `ev-security-events-joint` provides. Separate top lists show that a JA4 and a path were each common, not that the JA4 was seen on that path.

A T1 or T2 is also dropped when it would rate limit or block the team's own allowlist: when at least half (`ALLOWLISTED_SHARE`) of the `ev-security-events-joint` events for its host and path, and for T1 its JA4, have an action in `ALLOWLIST_ACTIONS` (`skip`, its older name `bypass`, or `allow`). Those requests matched a rule the zone's owners wrote to let them through, so a high count there is expected traffic, not an attack. The reason names the rules that skipped it, so the case page shows which allowlist to review if it is too broad. T3 and T4 change a managed rule and are not checked this way.

Synthesis ([`synthesis.ts`](workers/orchestrator/src/analyze/synthesis.ts)) is deterministic. A case with no surviving claim closes as `insufficient_evidence`.

### 5. Propose and dry run

With proposals off (the default), the case closes as `report_only`. Otherwise code picks the narrowest recommended template that `ALLOWED_TEMPLATES` allows and that the zone's plan can run (see [Rule templates](#rule-templates)), and renders the exact Rulesets API body ([`propose/`](workers/orchestrator/src/propose/)). The model never writes an expression. Every rule carries the description prefix `[secops-harness]` and a `ref` of `secops-<proposalId>`, which the broker requires. The proposal stores the rationale, the cited evidence, the expected impact, the baseline ruleset version and an expiry (`RULE_TTL_DAYS`, 14 by default).

The broker then sends that exact body with [`?dry_run=true`](https://developers.cloudflare.com/ruleset-engine/rulesets-api/dry-run/), and remembers the request hash only if the API answered `success` with a `null` result, as a dry run does: any other answer may mean a write happened, so it is refused and logged as an error. A dry run that fails closes the case without asking anyone.

The proposal is refused, before anything is dry-run, when an enabled harness rule with the same expression is already live (another case covered it: `no_action`), or when the phase's rules were too many to keep in the evidence summary. The summary keeps every enabled harness rule and drops other rules first, so that takes far more rules than a zone usually has.

### 6. Signed approval

The Workflow waits (`approve log`, 24 hours by default). The engineer sees the evidence, the exact request and a diff in the gateway UI. The gateway signs the decision ([`approval.ts`](packages/shared/src/approval.ts)):

- **Request hash:** SHA-256 over the JSON array `[zoneId, rulesetId, ruleId or "new", baseVersion, body]`. Signing `baseVersion` means nothing between the gateway and the broker can move the version the drift check compares against.
- **Signature:** HMAC-SHA256 with `APPROVAL_KEY` over a JSON array of `caseId`, `proposalId`, `stage`, `decision`, `requestSha256`, `approver` and `expiresAt`, in that order. A JSON array is unambiguous, so no field can smuggle a separator into the next one.
- **Expiry:** one hour.

The orchestrator checks the decision against the pending proposal (case, proposal, stage, request hash, four-eyes) and passes it to the waiting instance. It cannot verify the signature; the broker does. A timeout counts as "no". A unique index lets a case record only one Block-or-rollback decision, so two approvers deciding at once cannot both be recorded. When the case starts waiting, a `decision_needed` notification goes to the approvers.

### 7. Apply in Log

[`applyChange`](workers/cf-api/src/changes.ts) runs in this order: mode (`read_only` refuses) → policy (managed zone, phase, allowed keys, canonical JSON, prefix, `ref`) → approval signature and binding to this exact request → retry check → approval expiry → this request passed a dry run → `dry_run` mode rehearses and stops here → per-zone lock → retry check again → hourly change budget (rollbacks are exempt) → ownership and PATCH shape → rule cap → drift → write → record → release.

- **Rehearsal.** In `dry_run` mode every check up to the dry run runs, then ownership, PATCH shape, the rule cap and drift against the live rule, and the broker returns `rehearsal` without taking the lock or writing. The case closes as `no_action`. This proves the signing key and the request binding work end to end before `apply` is turned on.
- **Lock.** `ZoneChangeLock` is one SQLite-backed Durable Object per zone. Each attempt takes it with its own token (the case ID and a random nonce) and releases only that token, so a timed-out step and its retry cannot both hold it. It lasts at most five minutes; another attempt gets `E_BUSY` and its step retries with backoff.
- **Rule cap.** A new rule is refused once the phase already holds `MAX_ACTIVE_RULES_PER_PHASE` enabled harness rules (10 by default, 50 at most), checked on dry run, rehearsal and apply. Plans cap rules per phase, and the team's own rules need the room. Promotion and rollback change an existing rule and are never refused by it.
- **PATCH shape.** A PATCH may change only what its stage needs. Promotion: the action from Log to Block or Managed Challenge (or a T3 override's action from Log to Block), with the expression, rate limit, logging, description and other action parameters unchanged. Rollback: `enabled: false`, the same action, and the case noted at the end of the description. A PATCH identical to the live rule passes, so a retried write can be recorded.
- **Retry.** A retried step with the same approval gets the recorded result, never a second write. If an earlier attempt wrote but failed before recording, the broker finds the rule it wrote (by `ref`, or by matching fields for a PATCH) and records that instead of failing on drift.
- **Drift.** If the ruleset version moved since the proposal, the write is refused. A rollback is checked against its own rule only: an unrelated change elsewhere in the ruleset must never stop a rule from being disabled.
- **After the write.** A 2xx answer the broker cannot read (empty, oversized, or without the rule) is treated as retryable, so the retry finds the rule it wrote instead of leaving it unrecorded.
- **Writes.** [`write.ts`](workers/cf-api/src/write.ts) is the one function that sends writes: `POST` to create a rule or `PATCH` to change one, never `PUT` or `DELETE`, and only rules the harness owns.

### 8. Observe, then promote or roll back

The rule runs in Log for the observation window (`step.sleep`, one hour by default). The harness then collects what it matched (`ev-impact`), renders both next stages (promotion, by PATCHing the same rule to Block, or to Managed Challenge for T2's bot score signal; rollback, by disabling it) and dry-runs each. A second signed decision picks one (`next stage`, 72 hours by default). A timeout leaves the rule as deployed until it expires. A rollback stores the rule as it was in `previous_json`, so the rollback itself can be undone by hand.

### 9. Expire and upkeep

The daily Cron Trigger opens an `expiry` case for every applied harness rule past its expiry, skipping rules that already have an open expiry case or that an earlier one found gone or already disabled (`resolved_at`), so stuck rules cannot crowd out the rest. That case reads the rules, renders a rollback, dry-runs it and waits for a signed approval like any other change.

The same daily run closes open cases whose Workflow instance ended without closing them (errored, terminated or complete) or no longer exists. A Workflow closes its own case even on error, but an instance terminated by hand cannot, and its open case would otherwise block the one-open-case index.

## Rule templates

| Template | Phase | First stage | Second stage | Needs |
|---|---|---|---|---|
| `T1_ratelimit_fingerprint_path` | `http_ratelimit` | Rate limit one JA4 on one host and path in Log, counting only likely automated requests (bot score below 30, not a verified bot); 30 requests per minute per data center by default | PATCH to Block (10 minutes by default) | Enterprise (Log), Bot Management (JA4, bot score) |
| `T2_custom_rule_path_signal` | `http_request_firewall_custom` | Custom rule for one host and path and one fixed signal (`waf_attack`: attack score class `attack`; `bot_score_low`: bot score below 30, not a verified bot, not a static resource) in Log | PATCH to Block (`waf_attack`) or Managed Challenge (`bot_score_low`) | Enterprise (Log); the signal's product |
| `T3_managed_rule_override` | `http_request_firewall_managed` | Run one Cloudflare Managed Ruleset rule through a harness-owned execute rule, in Log, with the expression of the team's own deployment | PATCH the override to Block | Enterprise (Log), the Cloudflare Managed Ruleset deployed |
| `T4_false_positive_exception` | `http_request_firewall_managed` | Skip one managed rule on one host and exact path, with logging on, and (Business and Enterprise) never for requests scored as attacks. **Takes effect at once:** it loosens protection, so there is no Log stage | None; it is observed, then can be rolled back | A deployed managed ruleset |

Thresholds and durations are template constants or build variables (`SECOPS_T1_REQUESTS`, `SECOPS_T1_PERIOD`, `SECOPS_T1_TIMEOUT`), never model output. The Log action is [only available on Enterprise plans](https://developers.cloudflare.com/ruleset-engine/rules-language/actions/) for custom, rate limiting and managed rules. Before it picks a template, the harness reads the zone's plan through the broker (`GET /zones/{zone_id}`). On other plans it skips T1 to T3 and closes the case as `no_action`, with the reason, so you act on the findings by hand. If the plan cannot be read, nothing is skipped, and the dry run still refuses what the zone cannot run.

How each template guards against a realistic failure:

- **Paths.** Rules that tighten protection (T1, T2) match the path in any case, and an exact path with or without a trailing slash (`lower(http.request.uri.path) in {"/login" "/login/"}`), so trivial variants cannot slip past. The rule that loosens protection (T4) matches one exact, case-sensitive path and refuses a prefix. Keep [URL normalization](https://developers.cloudflare.com/rules/normalization/) on, so encoded variants reach rules in one form.
- **Hosts.** T1, T2 and T4 name one hostname (`http.host eq`), so a rule for `/login` on `shop.example.com` does not touch `/login` on another hostname of the zone.
- **Shared fingerprints.** A JA4 names a TLS client stack that every user of the same browser build shares. T1 counts only likely automated requests, so people who share the attacker's fingerprint are never counted or limited, while counting per fingerprint still catches an attack spread across many IP addresses.
- **Score guidance.** T2 blocks only the attack score class `attack` (scores 1–20): Cloudflare does not recommend blocking `likely_attack` (21–50) on the score alone. A low bot score is challenged, not blocked.
- **The team's own decisions.** T3 runs a rule only where the team's own execute rules run the Cloudflare Managed Ruleset (their expressions, joined with `or`), and refuses a rule their deployment sets an action for or disables with a rule override, a scope it cannot see, and other managed rulesets (OWASP Core rules only add to a score). Its impact evidence counts every match of the managed rule on the zone, the team's own deployment included.

## Where the data lives

**D1** ([`migrations/`](workers/orchestrator/migrations/)): `cases`, `evidence_items`, `evidence_packages`, `analyses`, `proposals`, `approvals` and `audit_events`. Every write a step makes is idempotent: `ON CONFLICT DO NOTHING`, or an `UPDATE` guarded by the current state. A closed case never reopens; the first outcome wins.

**R2**, keyed by case and package version, each object written once with `If-None-Match: *` and checked with its SHA-256:

```text
cases/<caseId>/v<version>/items/<evidenceId>.json      redacted raw response
cases/<caseId>/v<version>/analyses/<specialist>.json   raw model output
cases/<caseId>/v<version>/manifest.json                written last, when the package is sealed
```

Evidence and the audit trail are what an approval was based on, so the harness keeps a closed case for `SECOPS_RETENTION_DAYS` days (180 by default; `0` keeps it forever). Admins listed in the gateway's `ADMINS` secret can delete a closed case from its page, and the daily upkeep deletes closed cases older than the retention period. [`retention.ts`](workers/orchestrator/src/retention.ts) does both the same way: it deletes the case's R2 objects (everything under `cases/<caseId>/`), then all of its D1 rows in one batch, which D1 runs as a transaction, together with one `audit_events` row (`deleted:<caseId>`, no `case_id`) that records the case ID, zone, trigger, outcome, dates, who deleted it and the counts. A case is kept while a Log rule it applied is still live, while an open expiry case is rolling back one of its rules, or while it holds the only applied rollback of a rule another existing case created; otherwise the daily expiry check would lose track of a rule on a zone. See Retention in the README.

## Project layout and code tour

```text
packages/shared/src/
  contracts.ts          BrokerRpc and CasesRpc: every method that crosses a service binding
  types.ts              cases, evidence, claims, proposals, rule changes
  approval.ts           the request hash and the signed approval (Web Crypto HMAC)
  formats.ts            input formats: zone IDs, JA4, paths, Zero Wire URLs and slugs, Radar links
  body.ts               byte-capped streaming reads
  notify.ts             notification events, the queue name, the one-line message text
  errors.ts             broker error codes, and which of them a Workflow step retries
  log.ts                structured JSON logs, with the case ID on every line
  duration.ts           Workflow durations ("1 hour") read from variables
  case-list.ts          the case-list query, checked where it enters and where it is used
workers/gateway/src/
  index.ts              router
  access.ts             verifies the Access token (RS256) and reads the identity
  security-headers.ts   the Content Security Policy and other headers on every response
  cases-client.ts       the CASES service binding, typed by CasesRpc
  intake/webhook.ts     the Notifications webhook, alert-payload.ts parses it
  intake/zero-wire.ts   the analyst form: pick a briefing (the last 7 days, 5 per page; a search covers every date) and zones
  intake/schedule.ts    the weekly and daily Cron Triggers
  notify.ts             the notification queue consumer: posts to NOTIFY_WEBHOOK_URL
  ui/                   server-rendered HTML, no JavaScript; approvals.ts signs decisions, delete.ts deletes cases,
                        cases.ts (search, filters, paging), case-detail.ts (outcome, next steps, live
                        progress), next-steps.ts (what to do now, written by code), diff.ts (the rule
                        before and after), html.ts (escapes by default), links.ts (dashboard and docs
                        links), glossary.ts
workers/orchestrator/src/
  index.ts              Cases RPC: openCase, getCase, listCases, getEvidence, decide, openExpiryCases, reconcileOpenCases,
                        previewDeletion, deleteCase, purgeOldCases, listZeroWireBriefings, managedZones
  case-input.ts         validates openCase input: the orchestrator's own boundary, behind the gateway's checks
  retention.ts          deleting a case and its evidence, the checks that keep one, the retention purge
  workflow.ts           SecOpsCase: the order of stages, nothing else
  settings.ts           case settings, read once in the Workflow's first step so replays see the same values
  plan.ts               what a case will run, for the gateway's progress view, from the registries the Workflow uses
  case-steps.ts         the bodies of the proposal and change steps
  collect/              one file per evidence source (zero-wire.ts and cve.ts read the Radar API through the broker)
  evidence-store.ts     write-once R2, SHA-256, D1 index, sealed manifests; redact.ts removes credentials first
  analyze/model.ts      the only file that calls a model
  analyze/specialists/  one definition per specialist
  validate.ts           schema, citations, allow-lists, parameter checks
  catalog.ts            which parameters each template takes and how each is checked
  propose/              template choice, rendering, promotion and rollback
  cases.ts              D1 access
  broker.ts             the CF_API service binding, typed by BrokerRpc
workers/cf-api/src/
  index.ts              Broker RPC: reads, dryRun, apply; every call logged
  settings.ts           broker settings; every invalid value fails closed
  http.ts               the one HTTP helper for api.cloudflare.com: timeouts, size cap, retryable errors
  read.ts               fixed, validated reads, the Radar ones included; graphql.ts holds the queries
  changes.ts            dryRun and apply, in order
  policy.ts             managed zones, phases, allowed keys, ownership, approvals, drift
  write.ts              the one function that sends Rulesets API writes
  zone-lock.ts          ZoneChangeLock Durable Object
test/architecture/      the privilege split, safe defaults and where code may live
```

Each Worker has its own `cloudflare.config.ts` (the [`cf` CLI](https://developers.cloudflare.com/cf/) configuration), tests and `package.json`. They share code only through `@secops/shared`.

To read the code in the order a case runs it: [`intake/webhook.ts`](workers/gateway/src/intake/webhook.ts) → [`orchestrator/src/index.ts`](workers/orchestrator/src/index.ts) (`openCase`) → [`workflow.ts`](workers/orchestrator/src/workflow.ts) → [`collect/index.ts`](workers/orchestrator/src/collect/index.ts) → [`cf-api/src/read.ts`](workers/cf-api/src/read.ts) → [`analyze/index.ts`](workers/orchestrator/src/analyze/index.ts) → [`validate.ts`](workers/orchestrator/src/validate.ts) → [`propose/index.ts`](workers/orchestrator/src/propose/index.ts) → [`ui/approvals.ts`](workers/gateway/src/ui/approvals.ts) → [`cf-api/src/changes.ts`](workers/cf-api/src/changes.ts).

## Scaling, debugging and extending

**Scaling**

- **One Workflow instance per case.** Cases run independently and retry step by step. An instance waiting for a decision or sleeping through observation is `waiting`, which doesn't count toward [Workflows concurrency limits](https://developers.cloudflare.com/workflows/reference/limits/).
- **Steps pass references.** Step results are size-limited and stored for replay, so collectors write to R2 and D1 and return only IDs.
- **Bursts are bounded.** Repeated alerts fold into the open case, and at most three alert cases per zone are open at once.
- **The broker owns the API budget.** The Cloudflare API allows [1,200 requests per five minutes per user](https://developers.cloudflare.com/fundamentals/api/reference/limits/). Security events are one GraphQL request per case. HTTP 429 and 5xx become retryable errors, and Workflow retries back off exponentially.
- **Reads are bounded.** Windows are at most 7 days, API responses at most 4 MiB, read as a stream with the limit enforced while reading.
- **Changes serialize per zone, not globally.** Each zone has its own Durable Object.
- **The case list stays fast as it grows.** It is keyset-paged on `(created_at, id)` in both directions, never by offset; status, zone and trigger filters have their own indexes; and the match count stops at 10,000, so a list view never counts an unbounded table. Free-text search matches case and zone ID prefixes and any part of the reference or the opener; past a few hundred thousand cases, move it to an FTS5 table. A D1 export [cannot include virtual tables](https://developers.cloudflare.com/d1/best-practices/import-export-data/) such as FTS5, so the backup in the README would then need to drop the table before an export and rebuild it after.

**Debugging**

- **Every step is recorded.** `npx cf workflows instances get <caseId> --workflow-name secops-case` shows each step and what it returned. `pause`, `resume`, `restart` and `terminate` handle a stuck case; the daily upkeep closes a terminated case's record.
- **One case, one ID.** Logs are structured JSON with `caseId`. With [Workers Logs](https://developers.cloudflare.com/workers/observability/logs/workers-logs/) on all three Workers, filter on it to follow a case through all of them.
- **Analysis is replayable.** Evidence packages never change, so you can run the specialists against old packages with a new prompt or model and compare the claims before shipping.
- **Model calls are visible** in AI Gateway: each prompt, response, latency and error.

**Extending**

- A new evidence source: one file in `collect/`, one read method in the broker, and a migration if it is a new `source` value (D1 checks it).
- A new analysis angle: one definition in `analyze/specialists/`.
- A new kind of change: one template in `propose/templates/`, its parameters in `catalog.ts`, and the keys it needs in the broker's policy.
- Tests run offline with the [Workers Vitest integration](https://developers.cloudflare.com/workers/testing/vitest-integration/): the broker against MSW, the Workflow with `introspectWorkflow` and a fake broker over the real service binding.

## Feeding the harness

**Built in:**

- **Zero Wire.** [Zero Wire](https://radar.cloudflare.com/zero-wire) on Cloudflare Radar publishes briefings on critical vulnerabilities in Internet-facing software. The broker reads them from the [Radar API](https://developers.cloudflare.com/api/radar/zero-wire/briefings/methods/list/) with the read token (Account › Radar: Read). `radarBriefings` lists them for the **New Zero Wire case** form, newest update first, filtered by CVE ID (`cve`) or searched by meaning and keywords (`query`); the broker checks every parameter and caps every field, and the list is shown to the analyst, never sent to a model. `managedZones` lists `SECOPS_MANAGED_ZONES`, named from one `GET /zones`, so the analyst ticks zones instead of typing IDs. The gateway reaches both through the orchestrator, its only binding. A case keeps the briefing's Radar URL; the `zero-wire` collector reads the briefing by its slug (`radarBriefing`, `GET /radar/zero_wire/briefings/{slug}`), and the `cve` collector reads the case CVE's record (`radarCve`, `GET /radar/cves/{cve_id}`) into `ev-cve`. Both are stored as untrusted evidence. The broker still has the earlier `zeroWireBriefing`, which read the public [JSON Feed](https://radar.cloudflare.com/zero-wire/feed?format=json), for one deploy, so the previous orchestrator keeps working while the Workers deploy one at a time; nothing in this release calls it. The briefing names WAF rules but gives no rule IDs, so code finds them: for each managed ruleset the briefing's rules belong to (the Cloudflare Managed Ruleset or the Free Managed Ruleset) that the zone deploys, the broker reads the ruleset's rules (ID, description and categories only) with the read token, and [`collect/zero-wire-rules.ts`](workers/orchestrator/src/collect/zero-wire-rules.ts) matches each name to a rule by its exact description, or as the only rule that covers exactly the same CVEs. Several rules often share one set of CVEs; such a name gets no ID rather than a guess, and is listed as unmatched with the reason. For each matched rule, code also works out what it does on the zone ([`collect/managed-coverage.ts`](workers/orchestrator/src/collect/managed-coverage.ts)): the rule's own default from the managed ruleset, then the overrides of each execute rule that deploys it, with [Cloudflare's precedence](https://developers.cloudflare.com/ruleset-engine/managed-rulesets/override-managed-ruleset/) (rule override, then the last matching tag override, then the ruleset override), action and enabled resolved separately. The result, `onZone.coverage`, is `blocks`, `logs_only`, `disabled`, `mixed`, `not_deployed` or `unknown`, with the level that decided it and any exception that may skip the rule. A rule that ships with Block still only logs when the team runs the whole ruleset in Log, so neither the briefing's default action nor the rule's is taken as the answer. `ev-zero-wire-rule-matches` then counts each matched rule ID's own matches in the window, since a rule missing from the top rule IDs may still have matched. The exposure specialist compares the briefing with the zone's managed rules and events, and takes T3's parameters from one recorded match. The case page leads with a code-written coverage step: a rule that only logs or is disabled is a coverage gap, and if it matched, the step says those requests reached the origin and how to block the rule. The model never turns a name into an ID, and validation still requires both IDs verbatim in the evidence the claims cite.
- **Intel.** IP and ASN context for the most active clients, from the [Intel APIs](https://developers.cloudflare.com/security-center/intel-apis/).
- **Threat Events.** Cloudforce One events for the window, as context and as a trigger.

**Ideas, not built:**

- **Logs.** [Logpush](https://developers.cloudflare.com/logs/logpush/) to R2 or your SIEM, with [Transformers](https://developers.cloudflare.com/logs/logpush/transformers/) to filter and redact before export, as a further evidence source.
- **Interactive investigation.** The [Cloudflare API MCP server](https://developers.cloudflare.com/agents/model-context-protocol/cloudflare/servers-for-cloudflare/) or the `cf` CLI for ad-hoc questions. Keep that path separate: exploration may be model-driven, the write path is fixed code.

## What not to automate

- **No unattended blocks.** Every change needs a signed approval, and promotion from Log to Block needs another.
- **No ruleset `PUT`.** A `PUT` replaces every rule in a ruleset; the broker only creates or patches single rules it owns.
- **No deletions.** Rollback disables a rule and keeps its previous definition.
- **No token within the model's reach.** Only the broker holds API tokens, and it writes only with a signed approval for the exact request.
- **Expiry on every rule.** Each harness rule gets an expiry, and the daily run proposes disabling it.
- **Limits on the harness itself.** The broker caps changes per zone per hour, and a failed Cron run fails visibly in the dashboard.
- **Pre-approved containment only for named people.** In the harness, that means a short `ALLOWED_TEMPLATES` list and an Access policy (or `APPROVERS`), never a model's decision.
