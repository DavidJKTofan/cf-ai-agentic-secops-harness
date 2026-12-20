# Agentic SecOps Blue Team Harness on Cloudflare

An evidence-grounded harness that lets AI models help a security team triage WAF alerts and propose rule changes, without being able to change anything on their own. It runs on Cloudflare Workers, Workflows, Durable Objects, D1, R2, Workers AI and AI Gateway.

This repository is the reference implementation of the article [Defending Against Agentic AI Attacks with Cloudflare](https://davidtofan.com/articles/defending-against-agentic-ai-attacks-cloudflare/) and its [build specification](https://davidtofan.com/docs/agentic-secops-harness-guide.md).

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/DavidJKTofan/cf-ai-agentic-secops-harness)

> [!NOTE]
> A Deploy button deploys one Worker, configured with Wrangler. This project has three Workers configured with the new [`cf` CLI](https://developers.cloudflare.com/cf/) and must deploy them in order, so the button is untested here. The supported path is [Deploy with the cf CLI](DEPLOYMENT.md#deploy-with-the-cf-cli).

> [!WARNING]
> This harness can change WAF rules on your zones once you turn that on. It ships report-only. Start on a test zone, read [Rollout](DEPLOYMENT.md#rollout), and keep a person in the loop for every change. It is provided as is, without warranty.

## Documentation

| File | Read it to |
|---|---|
| README.md (this file) | Learn what the harness does, what it needs, and run it locally |
| [`.env.deploy.example`](.env.deploy.example) | Copy it to `.env.deploy` and fill in your settings: every variable with its default |
| [DEPLOYMENT.md](DEPLOYMENT.md) | Deploy it, configure it (every `SECOPS_*` setting, API tokens, secrets, notifications), roll it out, and operate it (retention, backup) |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Understand the design: what the model sees, each stage, the rule templates, where the data lives, the [repository layout and a code tour](ARCHITECTURE.md#repository-layout-and-code-tour), and the test behind each guarantee |
| [AGENTS.md](AGENTS.md) | Change the code: commands, invariants, Cloudflare best practices, troubleshooting |
| [`LESSONS.md`](workers/orchestrator/LESSONS.md) | Record what your team learned from closed cases; the analysis reads it |

## How it works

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

1. **Intake.** A Notifications webhook, an analyst's Zero Wire form or the weekly Cron opens a case. Repeated alerts fold into the open case. On the Zero Wire form the analyst picks a briefing from the list the Radar API returns and ticks managed zones: no URL or zone ID to type.
2. **Collect.** One step per source: security events, what Bot Management and WAF attack score say about their clients, the case window's request rates against a 7-day baseline, rulesets, IP and ASN intel, Threat Events, what people decided in earlier cases on the zone, and for Zero Wire cases the briefing, the CVE's record and the managed rules the briefing names. Each item is redacted, stored once in R2 with its SHA-256, and indexed in D1 with a status: `match`, `no_match`, `absence_supported` or `not_checked`. `not_checked` never counts as "nothing found". Code works out the rates, coverage and matches; no model does.
3. **Analyze.** Four specialists (traffic, configuration, intelligence, exposure) run in parallel in the orchestrator, each a single JSON Mode model call with no tools. They see only the case context and evidence facts, delimited as untrusted data: see [What the AI models see](#what-the-ai-models-see).
4. **Validate.** Code, not a model, drops every claim that cites nothing, cites an unknown item, relies on `not_checked` evidence, or claims absence without `absence_supported` evidence. Template parameters that belong together (a host, a path and a fingerprint, say) must appear in one row of the cited evidence of this case, never of an earlier one, and a rate limit or block aimed at traffic the zone's own rules let through is dropped. Synthesis is deterministic. Optionally, a second model then compares each claim with the evidence it cites and marks the ones it doubts ([the claim check](ARCHITECTURE.md#the-claim-check), off by default). It only advises the reader.
5. **Propose and dry run.** The model may only pick a [rule template](#rule-templates) and its parameters; code renders the rule. T1, T2 and T3 start in Log, which records matches without blocking, so they are skipped on zones that are not on an Enterprise plan. The broker then sends the exact body with `?dry_run=true`. A failure ends the case without asking anyone.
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

Each Worker has its own folder under `workers/`, with its own `cloudflare.config.ts`, tests and `package.json`. They share code only through `packages/shared`. `test/architecture` checks this split against the configuration `cf build` produces, so a change that crosses a boundary fails CI.

## What the AI models see

> [!IMPORTANT]
> `secops-orchestrator` is the only Worker that sends data to an AI model. The gateway and the broker have no AI binding and never call one. Inside the orchestrator, one file, [`analyze/model.ts`](workers/orchestrator/src/analyze/model.ts), makes every model call, through AI Gateway, with no tools.

Each specialist call sends:

- **Fixed instructions:** the specialist's role, the rules for claims, the output schema and the templates it may recommend.
- **Lessons:** [`LESSONS.md`](workers/orchestrator/LESSONS.md), up to 8,000 characters.
- **Case context:** the case ID, trigger, zone ID and time window, and the CVE ID (Zero Wire cases) or the alert's name (alert cases).
- **Evidence facts** from that specialist's sources only: each item's ID, source, status and redacted summary. The summaries are your zone's data in compact form: client IP addresses, ASNs and countries, hostnames, request paths, status classes, JA4 fingerprints, verified bot categories, bot score and WAF attack score counts, request rates, WAF rule IDs and descriptions (with the expressions of harness rules and of your managed ruleset deployments), IP and ASN intel, Threat Events, the Zero Wire briefing, and the CVE's record from Radar (severity, CISA KEV, EPSS, SSVC exploitation, affected products and versions), and for earlier cases on the zone the outcome, the proposed template and parameters, and whether it was approved.

With the claim check on (`SECOPS_AI_CLAIM_CHECK_MODEL`, off by default), a second Workers AI model, Cloudflare's [Clef](https://developers.cloudflare.com/workers-ai/concepts/decision-models/), also gets each specialist's validated claims and the same evidence facts those claims cite. It answers with a probability per claim, never with text.

Never sent: API tokens or any other secret (the orchestrator holds none), `env`, request headers, raw API responses (kept in R2), who opened or decided a case, notes, the classification and claims of earlier cases, the alert's free text and data, and the evidence collected after a rule is deployed. Redaction removes credential-shaped values (tokens, JWTs, keys, passwords) before anything is stored or sent; it keeps IP addresses, hostnames and paths, because they are the evidence.

AI Gateway logs every prompt and response: set its [log retention](https://developers.cloudflare.com/ai-gateway/observability/logging/), or turn logging off. The raw answers are also stored in R2, the validated analyses in D1, and each answer as its Workflow step's output for 30 days; deleting a case removes the R2 and D1 copies. `SECOPS_AI_MODEL` picks the model; check its data handling on its [Workers AI model page](https://developers.cloudflare.com/workers-ai/models/). [ARCHITECTURE.md](ARCHITECTURE.md#what-the-model-sees) shows each message and how to change what a model sees.

## Rule templates

The model never writes a rule or an expression. It may only name one of four fixed templates and give its parameters. Code checks every parameter against the evidence the specialist cited, then renders the exact Rulesets API request. You choose which templates a deployment may use with `SECOPS_ALLOWED_TEMPLATES`.

| Short name | Full ID | Title (as on the case page) | Stages |
|---|---|---|---|
| **T1** | `T1_ratelimit_fingerprint_path` | Rate limit by JA4 on one path | Log → Block, or roll back |
| **T2** | `T2_custom_rule_path_signal` | Custom rule for one path and one signal | Log → Block or Managed Challenge, or roll back |
| **T3** | `T3_managed_rule_override` | Run one managed rule in Log, then Block | Log → Block, or roll back |
| **T4** | `T4_false_positive_exception` | Skip one managed rule on one path (false positive) | Applies at once (logged) → roll back |

[ARCHITECTURE.md](ARCHITECTURE.md#rule-templates) explains each template: the rule it renders, what it needs, when it is refused, and which one a case gets.

## Safe defaults

A fresh deploy changes nothing:

- **Broker:** `BROKER_MODE=read_only` and no managed zones, so every read is refused and collectors record `not_checked`.
- **Orchestrator:** proposals are off (`report_only`), no templates are allowed, four-eyes is on, and the claim check is off, so only one model sees your data.
- **Gateway:** it has no hostname, and with no Access audience configured every UI request is refused. No zones are scheduled.
- **Retention:** the daily upkeep deletes closed cases 180 days after they closed (`SECOPS_RETENTION_DAYS`; `0` keeps them), and nobody can delete cases from the UI until you list admins. Deleting a case never changes a zone.

## Requirements

- Node.js 22.23+, 24.22+ or 26.12+, and npm.
- A Cloudflare account, and zones to protect. Check the [Workflows](https://developers.cloudflare.com/workflows/reference/limits/), [Durable Objects](https://developers.cloudflare.com/durable-objects/platform/limits/) and Workers AI limits for your plan.
- **An Enterprise zone to apply changes.** Every change starts in Log, and the [Log action is only available on Enterprise plans](https://developers.cloudflare.com/ruleset-engine/rules-language/actions/). T1, T2 and T3 start in Log, so the harness reads each zone's plan before it proposes and skips them on other plans; the case then closes as `no_action` with the reason, and you act on the findings by hand. T4 (a logged skip of one managed rule) works on any plan with managed rules. On any plan, the harness still collects evidence and reports.
- **URL normalization on** (**Rules → Settings → Normalize incoming URLs** in the dashboard, on by default), so `/%6Cogin` and `/login` reach the rules as the same path. The templates also lower-case paths and accept a trailing slash, which normalization does not do.
- Some inputs and templates use fields that need specific products. JA4 fingerprints, the bot score and verified bots (T1, T2's `bot_score_low` and `ev-client-bots`) need [Bot Management](https://developers.cloudflare.com/bots/), the WAF attack score class (T2's `waf_attack`, T4's attack guard and `ev-waf-attack-score`) needs a Business plan or higher, and Threat Events needs Cloudforce One. A source you are not entitled to is recorded as `not_checked`, and a rule your zone cannot run fails its dry run.

## Run it locally

```bash
npm ci
```

```bash
npm test
```

Workers AI has no local simulation, so the orchestrator connects to it remotely: sign in first with `npx cf auth login`, and set `CLOUDFLARE_ACCOUNT_ID` if your login can see more than one account. Local model calls run on that account and need its AI Gateway: `secops`, or the one `SECOPS_AI_GATEWAY_ID` names when you run `npm run dev`.

Local model calls also have to pass that account's WAF. The dev tooling sends them through a preview on the account's workers.dev subdomain, with no `User-Agent` header, and an account-level WAF deployment that covers every hostname covers that one too. If a rule blocks them, every specialist fails with `model call failed: <!DOCTYPE html>…` (Cloudflare's block page), whatever the evidence says, and the case ends as `insufficient_evidence`. [AGENTS.md](AGENTS.md#troubleshooting) says how to find the rule. Deployed Workers do not use this preview.

To approve proposals locally, copy each `.dev.vars.example` to `.dev.vars` in the same folder (`workers/cf-api`, `workers/gateway`) and fill in values; without them, `cf dev` warns about missing secrets and everything else still works. Then:

```bash
npm run dev
```

This applies the orchestrator's D1 migrations to its local database, then starts the broker (port 5174), the orchestrator (5175) and the gateway (http://localhost:5173), each once the one before it is listening. Wait for "All three Workers are up": the orchestrator takes about 20 seconds to connect to Workers AI. On the first run after an install or a config change, Vite optimizes dependencies, and calls between the Workers fail with "Network connection lost" for up to a minute more; the script waits that out. The gateway simulates Access with the identity `analyst@example.com` (set `SECOPS_DEV_ACCESS_EMAIL` to change it). If you restart one Worker, restart all three.

Open a Zero Wire case from the UI to follow one end to end. The form lists briefings only when the broker has a `CF_READ_TOKEN` with Radar Read in `workers/cf-api/.dev.vars`, and zones only when `SECOPS_MANAGED_ZONES` is set when you run `npm run dev`; otherwise it says what is missing. Reads the token is not allowed to make are recorded as `not_checked`; when a specialist has nothing else, it skips the model call, and a case with no valid claim ends as `insufficient_evidence`. Each Worker's [Local Explorer](https://developers.cloudflare.com/workers/local-development/local-explorer/) shows its local Workflow instances, D1, R2, Durable Objects or Cron Triggers: [AGENTS.md](AGENTS.md#troubleshooting) lists what each shows, and how to run one test.

## Testing

```bash
npm run check
```

This type checks, lints (type-aware oxlint, which fails on a promise nobody awaits) and runs every test offline with the [Workers Vitest integration](https://developers.cloudflare.com/workers/testing/vitest-integration/), each Worker in workerd with its real `cloudflare.config.ts`. `npm run deploy:dry-run` also builds and checks every Worker without uploading anything. [ARCHITECTURE.md](ARCHITECTURE.md#how-the-guarantees-are-tested) maps each guarantee to the test that proves it.

## Disclaimer

This project is for educational and demonstration purposes only. It is a personal project, not an official Cloudflare product, and it is not supported or endorsed by Cloudflare.

It is provided "as is", without warranty of any kind. The author accepts no responsibility or liability for any damage, data loss, outage, blocked traffic, security incident, cost or other consequence of using it, including changes it makes to your zones' WAF rules. AI models can be wrong; every finding and proposal needs review by a qualified person before anyone acts on it.

Use it responsibly and at your own risk: test it on zones you own or are authorized to manage, review the code and configuration before you deploy it, and follow your organization's change management and security policies, as well as Cloudflare's terms of service.

## License

Released under the [MIT License](LICENSE).
