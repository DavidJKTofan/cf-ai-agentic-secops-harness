# Deploy and operate

How to deploy the harness to your account, configure it, roll it out one stage at a time, and run it. For what the harness is and how to try it locally, see the [README](README.md). For how it works, see [ARCHITECTURE.md](ARCHITECTURE.md).

- [Deploy with the cf CLI](#deploy-with-the-cf-cli)
- [Configuration](#configuration)
  - [API tokens](#api-tokens)
  - [Secrets](#secrets)
  - [Notifications](#notifications)
- [Rollout](#rollout)
- [Operate](#operate)
  - [Claim check](#claim-check)
  - [Retention](#retention)
  - [Backup and restore](#backup-and-restore)

## Deploy with the cf CLI

Check the [Requirements](README.md#requirements) first.

1. Sign in: `npx cf auth login` (or set `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` in CI). If your login can see more than one account, set `CLOUDFLARE_ACCOUNT_ID` too.
2. Set the [build variables](#configuration) for your account: copy [`.env.deploy.example`](.env.deploy.example) to `.env.deploy`, which Git ignores, fill it in and load it. They are read when each Worker is built, so nothing account-specific is committed.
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
8. Connect alerts. Create a [Notifications webhook](https://developers.cloudflare.com/notifications/get-started/configure-webhooks/) to `https://<your-hostname>/webhooks/notifications` with your `WEBHOOK_SECRET` as the secret, and subscribe the Security Events Alert or Advanced Security Events Alert to it. The gateway reads the zone from the alert's `data` (`zone_tag`, `zone_id`, `zoneTag` or `zoneId`), then from `?zone=<zone ID>` on the URL: add that parameter for an alert type that names its zone elsewhere or not at all. An alert with no zone is answered with 202 and opens no case. For Threat Events, add `&trigger=threat_events`. Cloudflare's test sends ("Save and Test" on the destination, "Test" on a policy) are answered with 202 and open no case.

**From GitHub.** `.github/workflows/deploy.yml` runs the same deploy by hand, in a `production` environment that you can protect with required reviewers. It reads the `SECOPS_*` build variables from GitHub variables, and `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` from the environment's secrets. Give that token, for this account only: Workers Scripts Edit, D1 Edit, R2 Edit and Queues Edit, and Zone › Workers Routes Edit on the zone of `SECOPS_GATEWAY_HOSTNAME`, which [a custom domain needs](https://developers.cloudflare.com/workers/authorization/workers/#routes-and-custom-domains). The workflow sets no Worker secrets, so make the first deploy by hand (step 5). `.github/workflows/ci.yml` type checks, lints, tests and dry-runs every pull request and every push to `main`, without credentials. Both workflows pin their actions to commit SHAs, and Dependabot (`.github/dependabot.yml`) proposes updates weekly, a week after each release.

**With Workers Builds.** To deploy with [Workers Builds](https://developers.cloudflare.com/workers/ci-cd/builds/) instead, connect each Worker separately, with its folder as the root directory and `packages/shared/**` in its watch paths, and set the build variables on each.

## Configuration

Every setting is a **build variable** whose name starts with `SECOPS_`. `npm run deploy` reads it from your shell when it builds the Workers, and bakes the value into the version it uploads. An unset or empty variable means the default, and every default is the safe choice: a fresh deploy changes nothing.

**Where to set them.** Keep them in `.env.deploy`, which Git ignores. Start from the template, which lists every variable:

```bash
cp .env.deploy.example .env.deploy
```

Then load the file and deploy:

```bash
set -a; source .env.deploy; set +a; npm run deploy
```

The GitHub workflow does not read that file. It takes the same names from the repository's GitHub variables.

**Where to see them.** On the deployed Worker the name has no `SECOPS_` prefix: `SECOPS_AI_CLAIM_CHECK_MODEL` becomes the variable `AI_CLAIM_CHECK_MODEL` of `secops-orchestrator`, in the dashboard under the Worker's **Settings › Variables and Secrets**. `SECOPS_GATEWAY_HOSTNAME` is the exception: it becomes the gateway's custom domain. Do not change a value in the dashboard: the next deploy replaces it. A running case keeps the settings it started with.

Secrets are not in this list. See [Secrets](#secrets).

#### Zones and changes

| Variable | Worker | Default | Meaning |
|---|---|---|---|
| `SECOPS_MANAGED_ZONES` | broker | empty | Comma-separated zone IDs the harness may read and change. They are the zones **New Zero Wire case** offers; to add one, add its ID here, give the API tokens access to it, and redeploy |
| `SECOPS_ACCOUNT_ID` | broker, gateway | empty | Needed for Intel and Threat Events reads. The gateway uses it only so dashboard links open this account directly instead of the account picker |
| `SECOPS_BROKER_MODE` | broker | `read_only` | What the broker may do. `read_only` refuses every dry run and write. `dry_run` also dry-runs proposals and rehearses approvals, and writes nothing. `apply` writes approved rules. Any other value means `read_only`. See [Rollout](#rollout) |
| `SECOPS_MAX_CHANGES_PER_ZONE_PER_HOUR` | broker | `3` | Change budget per zone (at most 20); rollbacks are always allowed |
| `SECOPS_MAX_ACTIVE_RULES_PER_PHASE` | broker | `10` | The most enabled harness rules one zone may hold in one phase (at most 50; `0` allows no new rule). A new rule past it is refused until one is rolled back; promotions and rollbacks are always allowed. Keep it under your plan's quota (Business allows 5 rate limiting rules) |

#### AI models

| Variable | Worker | Default | Meaning |
|---|---|---|---|
| `SECOPS_AI_GATEWAY_ID` | orchestrator | `secops` | The name of the AI Gateway every model call goes through. It must exist in the account |
| `SECOPS_AI_MODEL` | orchestrator | `@cf/meta/llama-3.3-70b-instruct-fp8-fast` | The model the specialists use. It must support [JSON Mode](https://developers.cloudflare.com/workers-ai/features/json-mode/); reasoning models such as `@cf/deepseek-ai/deepseek-v4.1-flash-1017` and `@cf/zai-org/glm-5.3` work too. A decision model such as Clef does not: it answers with probabilities and cannot write claims |
| `SECOPS_AI_REASONING_EFFORT` | orchestrator | empty | `reasoning_effort` for reasoning models; empty means the model's default (`high` for DeepSeek V4.1 Flash, `max` for GLM 5.3). Set `low` for DeepSeek V4.1 Flash: it uses roughly half the tokens. Reasoning is spent from the 16,384-token output budget, and at `high` a specialist can use all of it on a question its evidence leaves open. `none` is faster, but validation drops more of its claims. An analysis rejected with "stopped at its 16384-token output limit" means the effort is too high |
| `SECOPS_AI_CLAIM_CHECK_MODEL` | orchestrator | empty | Turns on the [claim check](#claim-check): a second model compares each validated claim with the evidence it cites, and the case page marks the ones it doubts. It only advises. Empty: off, and no second model sees anything. `@cf/cloudflare/clef-2` or `@cf/cloudflare/clef`: on, with that model. Any other value stops the deploy, and every case if it got past it |

#### Proposals and approvals

| Variable | Worker | Default | Meaning |
|---|---|---|---|
| `SECOPS_PROPOSALS_ENABLED` | orchestrator | `false` | `false` means report only. `true` needs `SECOPS_APPROVERS` and `SECOPS_ALLOWED_TEMPLATES`: the deploy script refuses without them |
| `SECOPS_ALLOWED_TEMPLATES` | orchestrator | empty | Comma-separated full template IDs, for example `T1_ratelimit_fingerprint_path`; see [Rule templates](ARCHITECTURE.md#rule-templates). An unknown ID stops the deploy, and every case if it got past it |
| `SECOPS_APPROVERS` | gateway | empty | Comma-separated emails allowed to decide; empty means anyone Access admits. Others see the case but no decision forms |
| `SECOPS_FOUR_EYES` | orchestrator, gateway | `true` | Whoever opened a case cannot approve it. It covers Zero Wire cases, which a person opens; alert, scheduled and expiry cases are opened by the harness, so one approver suffices for them either way. The gateway reads it only to show the right hint |
| `SECOPS_APPROVAL_TIMEOUT` | orchestrator | `24 hours` | No decision in time means no. At most 7 days: the broker keeps a dry run for 7 days |
| `SECOPS_OBSERVATION_WINDOW` | orchestrator | `1 hour` | How long a rule runs in Log before the next decision. At most 7 days: the broker reads at most 7 days of matches |
| `SECOPS_PROMOTION_TIMEOUT` | orchestrator | `72 hours` | No decision in time leaves the rule in Log. At most 7 days |
| `SECOPS_RULE_TTL_DAYS` | orchestrator | `14` | After this many days (1–90), the daily check proposes disabling the rule |
| `SECOPS_T1_REQUESTS` | orchestrator | `30` | T1's threshold: requests per period, per fingerprint per data center (1–1000000) |
| `SECOPS_T1_PERIOD` | orchestrator | `60` | T1's counting period in seconds; one of the [periods the API accepts](https://developers.cloudflare.com/waf/rate-limiting-rules/parameters/) (10, 15, 20, 30, 40, 45, 60, 90, 120, 180, 240, 300, 480, 600, 900, 1200, 1800, 2400, 3600, 65535, 86400; your plan may allow fewer, and the dry run refuses the rest) |
| `SECOPS_T1_TIMEOUT` | orchestrator | `600` | How long T1 blocks a fingerprint once promoted, in seconds; same values as the period |

#### Gateway, schedule and retention

| Variable | Worker | Default | Meaning |
|---|---|---|---|
| `SECOPS_GATEWAY_HOSTNAME` | gateway | empty | Custom domain for the gateway; empty means no public hostname |
| `SECOPS_TEAM_DOMAIN` | gateway | empty | Your Access team domain, for example `yourteam.cloudflareaccess.com`. Empty refuses every UI request |
| `SECOPS_ACCESS_AUD` | gateway | empty | Access application AUD tag; empty refuses every UI request |
| `SECOPS_SCHEDULED_ZONES` | gateway | empty | Zones for the weekly review (Mondays 06:00 UTC) |
| `SECOPS_NOTIFY_FORMAT` | gateway | `text` | `text` posts `{"text": …}` for Slack, Google Chat or Mattermost; `json` adds the structured fields. A Discord webhook URL always gets Discord's format. See [Notifications](#notifications) |
| `SECOPS_RETENTION_DAYS` | orchestrator | `180` | Delete closed cases, with their evidence, this many days after they closed (1–3650). `0` means never. See [Retention](#retention) |

#### Read by scripts only

These never reach a Worker.

| Variable | Read by | Meaning |
|---|---|---|
| `CLOUDFLARE_ACCOUNT_ID` | `cf`, so every deploy, `npm run dev` and `npm run eval:claims` | The account to use. Needed when your login can see more than one |
| `CLOUDFLARE_API_TOKEN` | `cf` | Signs in without a browser, as CI does. Leave it unset when you use `npx cf auth login` |
| `SECOPS_SECRETS_FILE_CF_API`, `SECOPS_SECRETS_FILE_GATEWAY` | `npm run deploy` | Paths of the two dotenv files that hold the secrets of the first deploy (step 4 above) |
| `SECOPS_DEV_ACCESS_EMAIL` | `npm run dev` | The simulated Access identity, `analyst@example.com` by default. The deploy script refuses to run while it is set |

### API tokens

The broker holds two account-owned tokens (**Manage Account → Account API Tokens**). Keep them separate: the read token is used on every case, the write token only to dry-run and apply an approved rule. Scope both to the managed zones only, and give both an expiry.

**`CF_READ_TOKEN`**: reads only.

| Scope | Permission | Used for |
|---|---|---|
| Zone | Zone WAF: Read | `ev-rules-*`: the custom, managed and rate limiting rules (Rulesets API) |
| Zone | Analytics: Read, or *Zone Observability: Read* where the dashboard lists that instead | `ev-security-events`, `ev-security-events-joint`, `ev-client-bots`, `ev-waf-attack-score`, `ev-traffic-baseline`, `ev-impact` (GraphQL Analytics) |
| Zone | Zone: Read | The zone's plan, so templates the plan cannot run are skipped. The plan is `plan.legacy_id` from `GET /zones/{zone_id}`, a field the API marks deprecated. Without the permission, or without that field, the plan reads as unknown and the dry run refuses them instead. Also the zone names on **New Zero Wire case**; without it the form lists zone IDs only |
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
2. **Proposals with dry runs.** Set `SECOPS_PROPOSALS_ENABLED=true`, allow one template (`SECOPS_ALLOWED_TEMPLATES`; T1 is the narrowest change for traffic-driven alerts), list the approvers (`SECOPS_APPROVERS`), set `SECOPS_BROKER_MODE=dry_run` and add `CF_WRITE_TOKEN`. Set `NOTIFY_WEBHOOK_URL` so approvers hear about proposals. Dry runs use the write token but change nothing. An approval is *rehearsed*: the broker verifies its signature, the request it covers, its expiry and the dry run, checks the live rule for drift, writes nothing, and the case closes as `no_action` with "the broker is in dry_run mode". A few clean rehearsals prove that `APPROVAL_KEY` matches across the Workers before anything can change.
3. **Apply in Log.** Set `SECOPS_BROKER_MODE=apply`. Approved rules are created in Log only.
4. **Promotion.** After observation, a second signed decision promotes a rule to Block (or Managed Challenge) or rolls it back. Enable more [templates](ARCHITECTURE.md#rule-templates) one at a time.

After each closed case, a person may add a short lesson to `workers/orchestrator/LESSONS.md`; the analysis reads it as context on the next deploy.

## Operate

- Follow one case across all three Workers in [Workers Logs](https://developers.cloudflare.com/workers/observability/logs/workers-logs/) by filtering on `caseId`. Each Workflow step's output is in the dashboard's Workflows view; every case page links to its instance.
- The UI runs no JavaScript. The case list is searchable and filterable through its query string (bookmark a view such as `/cases?status=awaiting_decision`), and reloads every 10 seconds while cases are in progress, unless you pause it. A case page reloads itself every few seconds while the Workflow collects or analyzes, or applies a decision just recorded, once a minute while its rule runs in Log, and never while it waits for a decision. `/glossary` defines every evidence ID and status.
- Ship each Worker on its own with [gradual deployments](https://developers.cloudflare.com/workers/versions-and-deployments/gradual-deployments/). A later `npm run deploy` stops at a Worker that is mid-rollout rather than override the split; finish or roll back the rollout first, or pass `--force` to replace it.
- Rotate the API tokens and `APPROVAL_KEY` before they expire, and review token permissions whenever the scope changes.
- Whoever can deploy the broker controls what it does: deploy through reviewed CI with a token scoped to these Workers.
- Watch `secops-notifications-dlq` in the dashboard's Queues view: messages there are notifications nobody received.
- Two Cron Triggers run on the gateway: the weekly review (Mondays 06:00 UTC) and the daily upkeep (05:00 UTC), which opens expiry cases, closes open cases whose Workflow ended without closing them (for example an instance you terminated by hand), and deletes closed cases older than `SECOPS_RETENTION_DAYS` (180 days by default). A failed run fails the invocation, so it shows in the dashboard's Cron events, and sends an `upkeep_failed` notification.
- Alerts and Threat Events each open at most three cases per zone at a time. Further ones for that zone are answered with 202 and logged in the gateway's logs (`alert not opened`), so an alert storm cannot flood the case list or the model.

### Claim check

The claim check is an optional second look at what the specialists say, for the people who read it ([how it works](ARCHITECTURE.md#the-claim-check)). It is off by default, and whether it helps on your cases is for you to find out:

1. Measure the models on the labeled examples in [`workers/orchestrator/eval/claims.json`](workers/orchestrator/eval/claims.json). This calls Workers AI with your `cf` login and sends only invented data. Set `CLOUDFLARE_ACCOUNT_ID` if your login can see more than one account.

   ```bash
   npm run eval:claims
   ```

2. Set `SECOPS_AI_CLAIM_CHECK_MODEL=@cf/cloudflare/clef-2` in `.env.deploy` and [deploy](#configuration). The case page of the next case then says "Claim check" under its claims. Your AI Gateway's rules, such as DLP, apply to these requests too. A check that is refused shows as "not reviewed", with the reason, and the case goes on.
3. After about 10 cases (some 300 claims), read every marked claim and 50 unmarked ones against their evidence. Keep the check if at least half of the marks are right and they point at mistakes you would have missed. Otherwise set the variable empty again.

Do not use its probabilities to decide anything automatically. They are not calibrated on your cases, and the check is sometimes confidently wrong.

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

Later cases on the same zone keep one line about a deleted case in their own `ev-case-history`: its date, trigger, outcome, the proposed template and parameters, whether it was approved, and how much the rule matched. It names nobody, and it goes when that later case is deleted.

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
