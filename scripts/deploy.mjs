#!/usr/bin/env node
// Deploys the three Workers in the order their bindings need:
//   1. secops-cf-api        the broker; the orchestrator binds to it
//   2. secops-orchestrator  with its D1 migrations (cf deploy creates the D1 database and
//                           R2 bucket on the first deploy)
//   3. secops-gateway       binds to the orchestrator
//
//   npm run deploy             deploy all three (needs `npx cf auth login` or CLOUDFLARE_API_TOKEN)
//   npm run deploy:dry-run     build and check each Worker; uploads nothing, needs no credentials
//   npm run deploy -- --force  pass --force to each `cf deploy`: replace an active gradual
//                              (traffic-split) deployment with this version at 100%, and
//                              upload from CI even when the remote Worker changed outside
//                              this repository. Without it, `cf deploy` stops and asks.
//
// Account-specific settings come from SECOPS_* environment variables at build time; see
// DEPLOYMENT.md. Secrets are never read here. `cf deploy` refuses to create a Worker whose
// declared secrets have no value, and secrets cannot be set before the Worker exists, so
// for the first deploy point SECOPS_SECRETS_FILE_CF_API and SECOPS_SECRETS_FILE_GATEWAY at
// dotenv files outside the repository: `cf deploy --secrets-file` uploads them with the
// version. Later deploys keep the secrets; change them with `cf workers secrets update`.
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const dryRun = process.argv.includes("--dry-run");
const force = process.argv.includes("--force");

if (process.env.SECOPS_DEV_ACCESS_EMAIL) {
	console.error("SECOPS_DEV_ACCESS_EMAIL is set. It simulates Access for local development only; unset it before deploying.");
	process.exit(1);
}

// Fail closed on settings the Workers would otherwise read as "anyone" or "nothing".
// Kept in step with TEMPLATE_IDS in packages/shared/src/types.ts (the architecture test checks).
const TEMPLATE_IDS = ["T1_ratelimit_fingerprint_path", "T2_custom_rule_path_signal", "T3_managed_rule_override", "T4_false_positive_exception"];
const env = (name) => process.env[name]?.trim() ?? "";
const problems = [];
const templates = env("SECOPS_ALLOWED_TEMPLATES").split(",").map((t) => t.trim()).filter(Boolean);
const unknown = templates.filter((t) => !TEMPLATE_IDS.includes(t));
if (unknown.length > 0) problems.push(`SECOPS_ALLOWED_TEMPLATES has unknown template IDs: ${unknown.join(", ")} (known: ${TEMPLATE_IDS.join(", ")}).`);
// Kept in step with CLAIM_CHECK_MODELS in workers/orchestrator/src/analyze/claim-check.ts (the architecture test checks).
const CLAIM_CHECK_MODELS = ["@cf/cloudflare/clef-2", "@cf/cloudflare/clef"];
const claimCheck = env("SECOPS_AI_CLAIM_CHECK_MODEL");
if (claimCheck && !CLAIM_CHECK_MODELS.includes(claimCheck)) problems.push(`SECOPS_AI_CLAIM_CHECK_MODEL must be empty (off) or one of: ${CLAIM_CHECK_MODELS.join(", ")}. Any other value fails every case.`);
if (env("SECOPS_PROPOSALS_ENABLED") === "true") {
	if (!env("SECOPS_APPROVERS")) problems.push("SECOPS_PROPOSALS_ENABLED is true but SECOPS_APPROVERS is empty: every Access user could approve WAF changes. List the approvers' emails.");
	if (templates.length === 0) problems.push("SECOPS_PROPOSALS_ENABLED is true but SECOPS_ALLOWED_TEMPLATES is empty: no case could ever propose a rule.");
}
if (problems.length > 0) {
	for (const p of problems) console.error(p);
	process.exit(1);
}

function run(command, args, dir) {
	const cwd = join(root, dir);
	console.log(`\n▸ ${relative(root, cwd) || "."}: ${[command, ...args].join(" ")}`);
	execFileSync(command, args, { cwd, stdio: "inherit" });
}

const deploy = ["cf", "deploy", ...(dryRun ? ["--dry-run"] : []), ...(force ? ["--force"] : [])];

/** `cf deploy`, with `--secrets-file` when the named variable points at one (not in a dry run). */
function deployArgs(variable) {
	const file = process.env[variable]?.trim();
	if (!file || dryRun) return deploy;
	const path = resolve(file);
	if (!existsSync(path)) {
		console.error(`${variable} points at ${path}, which does not exist.`);
		process.exit(1);
	}
	return [...deploy, "--secrets-file", path];
}

/**
 * The notification queue and its dead-letter queue. `cf deploy` provisions D1 and R2 but
 * not queues, and refuses a binding to a queue that does not exist. Kept in step with
 * NOTIFY_QUEUE and NOTIFY_DEAD_LETTER_QUEUE in packages/shared/src/notify.ts.
 */
const QUEUES = ["secops-notifications", "secops-notifications-dlq"];
function ensureQueues() {
	for (const name of QUEUES) {
		if (dryRun) {
			console.log(`\n▸ would create queue ${name} if it does not exist`);
			continue;
		}
		try {
			execFileSync("npx", ["cf", "queues", "create", "--queue-name", name], { cwd: root, stdio: "pipe" });
			console.log(`\n▸ created queue ${name}`);
		} catch (err) {
			const output = `${err.stdout ?? ""}${err.stderr ?? ""}`;
			if (!/already (exists|taken)|11009/i.test(output)) {
				console.error(output);
				throw err;
			}
		}
	}
}

ensureQueues();
run("npx", deployArgs("SECOPS_SECRETS_FILE_CF_API"), "workers/cf-api");
if (!dryRun) run("node", ["scripts/d1-migrate.mjs", "--if-exists"], "workers/orchestrator"); // schema before code
run("npx", deploy, "workers/orchestrator");
if (dryRun) console.log("\n▸ workers/orchestrator: would apply D1 migrations (node scripts/d1-migrate.mjs)");
else run("node", ["scripts/d1-migrate.mjs"], "workers/orchestrator"); // first deploy: the database exists only now
run("npx", deployArgs("SECOPS_SECRETS_FILE_GATEWAY"), "workers/gateway");

if (dryRun) {
	console.log("\nDry run complete: all three Workers built and passed checks. Nothing was uploaded.");
} else {
	console.log(`
Deployed. The Workers keep their secrets across deploys; delete any secrets files you used.
To change a secret (you are prompted for the value):
  npx cf workers secrets update CF_READ_TOKEN  --worker secops-cf-api
  npx cf workers secrets update APPROVAL_KEY   --worker secops-cf-api   (and secops-gateway: same value)
  npx cf workers secrets update WEBHOOK_SECRET --worker secops-gateway
  npx cf workers secrets update ADMINS         --worker secops-gateway   (emails allowed to delete cases)
  npx cf workers secrets update NOTIFY_WEBHOOK_URL --worker secops-gateway (approver notifications; empty sends none)
CF_WRITE_TOKEN may stay empty until BROKER_MODE moves beyond read_only.`);
}
