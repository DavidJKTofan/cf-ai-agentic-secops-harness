# AGENTS.md

Context for coding agents working on this repository. Read [ARCHITECTURE.md](ARCHITECTURE.md) for the design and a code tour, the [README](README.md) for an overview, and [DEPLOYMENT.md](DEPLOYMENT.md) for setup, configuration and rollout. When code and docs disagree, the code wins: fix the docs in the same change.

## What this is

A harness that lets AI models help a security team triage WAF alerts and propose rule changes, without being able to change anything on its own. Three Workers split by privilege, in one npm workspace:

- `workers/gateway` (`secops-gateway`): public behind Access. Intake, UI, signs decisions, Cron Triggers, notification consumer.
- `workers/orchestrator` (`secops-orchestrator`): private, no secrets. **The only Worker that calls AI models, so the only one that exposes data to them.** Cases RPC, the `SecOpsCase` Workflow, D1, R2, Workers AI.
- `workers/cf-api` (`secops-cf-api`): private broker. The only Worker with Cloudflare API tokens, and the `ZoneChangeLock` Durable Object.
- `packages/shared` (`@secops/shared`): types, RPC contracts, the signed approval format. The only code the Workers share.

## Commands

```bash
npm ci
npm run check          # typecheck, lint (type-aware oxlint), tests: run before you finish
npm run dev            # all three Workers locally; gateway on http://localhost:5173
npm run deploy:dry-run # builds and checks every Worker; uploads nothing
npm run eval:claims    # by hand only: measures the claim check on labeled examples (calls Workers AI)
```

The project uses the [`cf` CLI](https://developers.cloudflare.com/cf/) and a `cloudflare.config.ts` per Worker, not Wrangler. `npm run types` generates each Worker's `Env` (`cf workers types`): never write `Env` by hand. Wrangler is used only where `cf` has no command yet (D1 export).

## Invariants

`test/architecture` enforces most of these against the built configuration. Never weaken a test to make a change pass.

- **The privilege split.** Only the broker holds API tokens. The orchestrator has no secrets, no routes and no direct network access. The gateway binds only to the orchestrator, the orchestrator only to the broker. No Worker imports another Worker's code.
- **Only the orchestrator talks to AI.** It alone has the `AI` binding, and [`analyze/model.ts`](workers/orchestrator/src/analyze/model.ts) makes every model call, through AI Gateway and with no tools: the specialists (JSON Mode), and the optional claim check (Clef, typed yes/no questions). Never give the gateway or the broker an `AI` binding.
- **Prompts hold the case context and evidence facts only** (ID, source, status, redacted summary), never `env`, tokens, emails, notes or raw responses. A new evidence source, summary field or context field is new data sent to a model and logged by AI Gateway: add only what a claim needs, and update [What the model sees](ARCHITECTURE.md#what-the-model-sees) and `orchestrator/test/model.test.ts` with it.
- **Facts before models.** Code collects and computes; a model only reads. Anything that is a count, a rate, a comparison or a lookup is worked out in a collector and put in the summary, never left for a prompt to ask for.
- **An earlier case is context, never proof.** `ev-case-history` holds outcomes and people's decisions: no earlier classification, claim, note, reason or identity. `validate.ts` drops a claim that rests on it alone and takes no template parameter from it.
- **The claim check only advises.** It may mark a claim for the reader. It never drops one, never touches the classification, a candidate, a proposal or the outcome, and never fails a case. Do not build a gate on its probabilities: they are not calibrated on this harness's cases. Run `npm run eval:claims` before you change its model, questions or definitions, and never tune against the `cms` set.
- **Models never write rules.** A new kind of change is a template in `propose/templates/`, its parameters in `catalog.ts`, and the keys it needs in the broker's `policy.ts`. Code renders every expression.
- **One write path.** [`write.ts`](workers/cf-api/src/write.ts) sends every write: POST or PATCH, never PUT or DELETE, only harness rules, only with a valid signed approval for the exact request, after a matching dry run.
- **`not_checked` is not `no_match`.** A source that could not be read is recorded as `not_checked` with the reason, never dropped.
- **Defaults fail closed.** A new setting defaults to the safe value, is read from a `SECOPS_*` build variable, and is documented everywhere [Settings](#settings) lists (tests check it).
- **RPC contracts stay compatible.** [`contracts.ts`](packages/shared/src/contracts.ts) crosses service bindings, and the Workers deploy one at a time (broker, orchestrator, gateway). Add optional fields; never rename or remove one in the same deploy.
- **No secrets in the repository.** Secrets go in with `npx cf workers secrets update`. `.env*` and `.dev.vars` stay untracked; only the `.example` files are committed.

## Settings

Every setting is a build variable named `SECOPS_*`. It takes this path:

1. The shell, from the untracked `.env.deploy` (template: [`.env.deploy.example`](.env.deploy.example)), or GitHub variables in the Deploy workflow.
2. The Worker's `cloudflare.config.ts`: `NAME: bindings.text(setting("SECOPS_NAME", "<default>"))`. Unset and empty both mean the default.
3. The deployed Worker, as a variable **without** the `SECOPS_` prefix: `SECOPS_AI_CLAIM_CHECK_MODEL` is `AI_CLAIM_CHECK_MODEL` on `secops-orchestrator`.
4. Code that validates it once: `settings.ts` in the orchestrator and the broker, `env` in the gateway. The Workflow reads its settings in its first step, so a running case never sees a change.

| Variable | Default | Sets |
|---|---|---|
| `SECOPS_MANAGED_ZONES` | empty | Zones the broker may read and change |
| `SECOPS_ACCOUNT_ID` | empty | Account for Intel, Threat Events and dashboard links |
| `SECOPS_BROKER_MODE` | `read_only` | `read_only`, `dry_run` or `apply` |
| `SECOPS_MAX_CHANGES_PER_ZONE_PER_HOUR` | `3` | Change budget per zone |
| `SECOPS_MAX_ACTIVE_RULES_PER_PHASE` | `10` | Cap on enabled harness rules |
| `SECOPS_AI_GATEWAY_ID` | `secops` | AI Gateway for every model call |
| `SECOPS_AI_MODEL` | `@cf/meta/llama-3.3-70b-instruct-fp8-fast` | The specialists' model |
| `SECOPS_AI_REASONING_EFFORT` | empty | Reasoning effort; empty is the model's own default |
| `SECOPS_AI_CLAIM_CHECK_MODEL` | empty | The [claim check](ARCHITECTURE.md#the-claim-check)'s model; empty is **off** |
| `SECOPS_PROPOSALS_ENABLED` | `false` | Whether cases may propose changes |
| `SECOPS_ALLOWED_TEMPLATES` | empty | Templates a case may propose |
| `SECOPS_APPROVERS` | empty | Who may decide; empty is anyone Access admits |
| `SECOPS_FOUR_EYES` | `true` | Whoever opened a case cannot approve it |
| `SECOPS_APPROVAL_TIMEOUT` | `24 hours` | Wait for the first decision |
| `SECOPS_OBSERVATION_WINDOW` | `1 hour` | Time a rule runs in Log |
| `SECOPS_PROMOTION_TIMEOUT` | `72 hours` | Wait for Block or roll back |
| `SECOPS_RULE_TTL_DAYS` | `14` | Days until a rule's expiry case |
| `SECOPS_T1_REQUESTS` | `30` | T1: requests per period |
| `SECOPS_T1_PERIOD` | `60` | T1: period, in seconds |
| `SECOPS_T1_TIMEOUT` | `600` | T1: block time, in seconds |
| `SECOPS_GATEWAY_HOSTNAME` | empty | The gateway's custom domain |
| `SECOPS_TEAM_DOMAIN` | empty | Access team domain |
| `SECOPS_ACCESS_AUD` | empty | Access application AUD; empty refuses every UI request |
| `SECOPS_SCHEDULED_ZONES` | empty | Zones for the weekly review |
| `SECOPS_NOTIFY_FORMAT` | `text` | Notification format |
| `SECOPS_RETENTION_DAYS` | `180` | Days closed cases are kept; `0` is forever |

[DEPLOYMENT.md](DEPLOYMENT.md#configuration) has the accepted values and what each one changes. To add a setting: add it to the Worker's config with a safe default, validate it where it is read, and add it to DEPLOYMENT.md, this table, `.env.deploy.example` and `deploy.yml`. `test/architecture` fails when one of them is missing or names another default.

**The claim check is off by default, and on in production.** The maintainer's deployment sets `SECOPS_AI_CLAIM_CHECK_MODEL=@cf/cloudflare/clef-2` in its own `.env.deploy`. Keep the default off in code: turning it on sends claims and evidence to a second model, which is each deployment's choice. To deploy production, load `.env.deploy` first. The GitHub Deploy workflow would use the defaults, because the repository sets no `SECOPS_*` variables.

## Cloudflare best practices, as they apply here

**[Workers](https://developers.cloudflare.com/workers/best-practices/)**

- Talk between Workers over service-binding RPC, never public HTTP.
- Await every promise, or hand it to `ctx.waitUntil()`. Lint fails on floating promises.
- Cap every body before reading it (`readTextCapped` in `@secops/shared`), and give every `fetch` a timeout.
- Keep no request state in module globals: isolates are reused across requests.
- Use `crypto.randomUUID()` for IDs, and compare secrets with `crypto.subtle.timingSafeEqual()` over SHA-256 hashes (see `secretMatches` in `intake/webhook.ts`).
- Log with `log` from `@secops/shared`: structured JSON with `caseId`, never a token, Access JWT or webhook URL.

**[Workflows](https://developers.cloudflare.com/workflows/build/rules-of-workflows/)** ([`workflow.ts`](workers/orchestrator/src/workflow.ts) orders the stages; the work is in `case-steps.ts`, `collect/`, `analyze/` and `propose/`)

- Put every side effect inside `step.do`. Code outside steps can run more than once.
- Make every step idempotent: deterministic IDs, `ON CONFLICT DO NOTHING`, write-once R2 (`If-None-Match: *`).
- Name steps deterministically: no `Date.now()` or random values in names. Read the clock inside a step.
- Build state only from step return values; never mutate `event.payload`. Settings are read once, in the first step.
- Keep step results small (1 MiB at most): store evidence in R2 and D1 and return references.
- Never nest `step.sleep` or `step.waitForEvent` inside `step.do`. Keep step timeouts at 30 minutes or less; wait longer with `waitForEvent`.
- The instance ID is the case ID, and D1 records it.

**Durable Objects** ([rules](https://developers.cloudflare.com/durable-objects/best-practices/rules-of-durable-objects/), [architecture guidance](https://developers.cloudflare.com/durable-objects/best-practices/architecture-guidance/); [`zone-lock.ts`](workers/cf-api/src/zone-lock.ts))

- One object per zone, the atom of coordination, addressed with `getByName("zone:<zoneId>")`. Never route all zones through one object.
- SQLite storage. Schema migrations run in the constructor inside `blockConcurrencyWhile()` and are tracked in `_schema_migrations` (`PRAGMA user_version` is not supported). Never call `blockConcurrencyWhile()` per request.
- Keep methods synchronous over `ctx.storage.sql`, so each call is one atomic turn; group related writes with `transactionSync()`. The object never calls out: the broker Worker does the `fetch`.
- The zone lock is a lease with a TTL and a per-call token: a timed-out attempt and its retry can never both hold it. Keep it that way.
- A new or renamed class needs an `exports` entry; deleting a class deletes its data.

**[D1](https://developers.cloudflare.com/d1/best-practices/import-export-data/)**

- Change the schema only with a new numbered file in `workers/orchestrator/migrations/` (`NNNN_name.sql`); never edit one that has shipped. `scripts/d1-migrate.mjs` applies them locally and on deploy.
- Writes that must land together go in one `db.batch()`, which D1 runs as a transaction.
- `cf` has no D1 export: use `wrangler d1 export --remote`. A running export blocks other queries, and virtual tables (FTS5) cannot be exported.
- To restore an export, remove `BEGIN TRANSACTION` and `COMMIT`, keep each statement under 100,000 bytes, and import in foreign-key order (or set `PRAGMA defer_foreign_keys = true`).

## Tests

Tests run offline in workerd through the [Workers Vitest integration](https://developers.cloudflare.com/workers/testing/vitest-integration/), with each Worker's real `cloudflare.config.ts`: the broker against MSW, the orchestrator against a fake broker over its real service binding, the Workflow through `introspectWorkflow`. Add or update a test with every behavior change. ARCHITECTURE.md's table under [How the guarantees are tested](ARCHITECTURE.md#how-the-guarantees-are-tested) cites tests by name: keep the names in step.

## Troubleshooting

**A failing test.** Run one file, or one test by name, from the Worker's folder. It runs in workerd with that Worker's real configuration, the same as `npm test`:

```bash
cd workers/gateway
npx vitest run test/ui.test.ts -t "Zero Wire form"
```

- `console.log` in a test or in Worker code prints to the terminal. Remove it before you finish; Worker code logs with `log` from `@secops/shared`.
- Lines such as `uncaught exception … Error: broker unreachable` come from tests that make a fake fail on purpose (`__fail`). Only a failed test counts.
- To see what a Worker sent, read its fake's calls: `fake().__calls()` in the gateway (`test/fake-orchestrator.js`), `fakeBroker().__calls(…)` in the orchestrator (`test/fake-broker.js`). The broker's tests answer the Cloudflare API with MSW (`test/fake-cloudflare.ts`).
- A type error about `Env` after a binding change means `npm run types` has not run.

**A running Worker.** Start all three with `npm run dev`. Each Worker's logs appear in that terminal, prefixed `[gateway]`, `[orchestrator]` or `[cf-api]`, as JSON lines: search for the `caseId`. Each dev server also serves [Local Explorer](https://developers.cloudflare.com/workers/local-development/local-explorer/) at `/cdn-cgi/local/explorer`, for that Worker's local bindings. It is on by default with the Vite plugin. It is a dev-server feature: tests do not use it.

| Worker | Local Explorer | What to look at |
|---|---|---|
| orchestrator | http://localhost:5175/cdn-cgi/local/explorer | `SecOpsCase` Workflow instances with their status and step history, and a retry for a failed one. The local D1 database (binding `DB`), with a SQL console. The `secops-evidence` R2 objects under `cases/<caseId>/` |
| broker | http://localhost:5174/cdn-cgi/local/explorer | Each zone's `ZoneChangeLock` Durable Object and its SQLite tables: `lock`, `applied`, `change_log`, `dry_runs` |
| gateway | http://localhost:5173/cdn-cgi/local/explorer | Cron Triggers: run the weekly review (`0 6 * * MON`) or the daily upkeep (`0 5 * * *`) on demand. Local Cron Triggers never fire on their own |

Its JSON API, for scripts and agents, is at `/cdn-cgi/local/explorer/api`. Edits there change only local data, never your account.

**Every specialist fails locally.** The case page shows the reason after `model call failed:`.

- `Binding AI needs to be run remotely`: the `AI` binding in `workers/orchestrator/cloudflare.config.ts` has lost `dev: { remote: true }`. The dev server prints "Establishing remote connection" either way, so that line proves nothing.
- `2001: Please configure AI Gateway`: the account has no AI Gateway with the name in `SECOPS_AI_GATEWAY_ID` (`secops` by default). Set the variable when you run `npm run dev`.
- `<!DOCTYPE html>…`, a Cloudflare block page for `<subdomain>.workers.dev`: the account's own WAF blocked the dev tooling's preview, `secops-orchestrator.<subdomain>.workers.dev`. The prompt is not the cause when a one-line prompt is blocked too. Find the rule by that host in the account's security events (`firewallEventsAdaptive` in the GraphQL API, at account level). Two rules of the Cloudflare Managed Ruleset, both off by default, have blocked every call so far: `Anomaly:Header:User-Agent - Missing` (`7deac62381044a1a91c2dd4a4d048ece`), because the tooling sends no such header, and then `XSS, HTML Injection` (`882b37d6bd5f4bf2a3cdb374d503ded0`), which matches the request body of every specialist. With an exception for both, the calls pass, attack paths in the evidence included. A block hides the rules after it, so look again after each exception. Only the account's owner can decide on an exception for that host. Never reword a prompt or patch the tooling to get past the block.

## Writing docs

Short, plain sentences. Name the file, setting or evidence ID exactly. Say what the harness does, not what it might do. Keep every Markdown file accurate (README.md, DEPLOYMENT.md, ARCHITECTURE.md and this file): update them in the same change as the code they describe, and check them before you finish.
