// secops-gateway: the only public Worker. It takes alerts (webhook), Zero Wire cases
// (form), two Cron Triggers and approval decisions. It holds no Cloudflare API token
// and has no binding to the broker: it can only open cases and pass signed decisions to
// the orchestrator.
//
// Everything except /webhooks/ must sit behind a Cloudflare Access application. The
// gateway also verifies the Access token itself, so a missing Access policy fails closed.
//
// Safe defaults: no hostname (nothing is reachable until you set SECOPS_GATEWAY_HOSTNAME),
// no scheduled zones, any Access-authenticated user may decide unless APPROVERS is set.
import { bindings, defineConfig, triggers } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

const buildEnv = (globalThis as { process?: { env: Record<string, string | undefined> } }).process?.env ?? {};
/** A build-time variable; unset and empty both mean "use the default" (CI passes unset variables as ""). */
const setting = (name: string, fallback: string): string => buildEnv[name]?.trim() || fallback;

const hostname = setting("SECOPS_GATEWAY_HOSTNAME", "");
// Local development only: simulates Access in `cf dev` with this identity. Ignored in
// production, and scripts/deploy.mjs refuses to deploy while it is set.
const devEmail = setting("SECOPS_DEV_ACCESS_EMAIL", "");
const DEV_AUD = "secops-local-dev";

export default defineConfig({
	worker: {
		name: "secops-gateway",
		compatibilityDate: "2026-12-07",
		compatibilityFlags: ["nodejs_compat"],
		entrypoint,
		workersDev: false,
		previewUrls: false,
		...(hostname ? { domains: [hostname] } : {}),
		// Weekly: a review of every zone in SCHEDULED_ZONES. Daily: rollback cases for
		// expired harness rules, and stale cases closed. Must match the *_CRON constants in
		// src/intake/schedule.ts.
		triggers: [
			triggers.scheduled({ schedule: "0 6 * * MON" }),
			triggers.scheduled({ schedule: "0 5 * * *" }),
			// Notifications the orchestrator queues (NOTIFY_QUEUE in @secops/shared). A message
			// that still fails after its retries goes to the dead letter queue, kept for review.
			triggers.queue({ name: "secops-notifications", deadLetterQueue: "secops-notifications-dlq", maxRetries: 5, maxBatchSize: 10 }),
		],
		...(devEmail ? { access: { dev: { aud: DEV_AUD, identity: { email: devEmail, name: "Local developer" } } } } : {}),
		observability: {
			enabled: true,
			logs: { enabled: true, invocationLogs: true },
			traces: { enabled: true },
		},
		env: {
			CASES: bindings.worker({ worker: "secops-orchestrator" }),
			// Your Access team domain, for example "yourteam.cloudflareaccess.com".
			TEAM_DOMAIN: bindings.text(setting("SECOPS_TEAM_DOMAIN", "")),
			// The Access application's audience (AUD) tag. Empty: every UI request is refused.
			ACCESS_AUD: bindings.text(setting("SECOPS_ACCESS_AUD", devEmail ? DEV_AUD : "")),
			// Comma-separated zone IDs for the weekly review. Empty: no scheduled cases.
			SCHEDULED_ZONES: bindings.text(setting("SECOPS_SCHEDULED_ZONES", "")),
			// Comma-separated emails allowed to approve or reject. Empty: anyone Access lets in.
			APPROVERS: bindings.text(setting("SECOPS_APPROVERS", "")),
			// Display only: the orchestrator enforces four-eyes. Same setting, same default.
			FOUR_EYES: bindings.text(setting("SECOPS_FOUR_EYES", "true")),
			// Display only: the account ID, so dashboard links open the right account directly.
			// Empty: links use the dashboard's account picker. The broker reads the same variable.
			ACCOUNT_ID: bindings.text(setting("SECOPS_ACCOUNT_ID", "")),
			// The gateway's hostname, for links in notifications. Empty: notifications carry no link.
			PUBLIC_HOSTNAME: bindings.text(hostname),
			// "text" (default): {"text": …} for Slack, Google Chat or Mattermost. "json": the structured message too.
			NOTIFY_FORMAT: bindings.text(setting("SECOPS_NOTIFY_FORMAT", "text")),
			WEBHOOK_SECRET: bindings.secret(),
			APPROVAL_KEY: bindings.secret(),
			// Comma-separated emails allowed to delete cases and their evidence. A secret, so the
			// list is not shown in plain text in the dashboard. Missing or empty: nobody.
			ADMINS: bindings.secret(),
			// Incoming webhook (https) for approver notifications: a decision is needed, a case
			// failed, a scheduled run failed. Empty: nothing is sent.
			NOTIFY_WEBHOOK_URL: bindings.secret(),
		},
	},
});
