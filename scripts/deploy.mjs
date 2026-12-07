#!/usr/bin/env node
// Deploys the three Workers in the order their bindings need:
//   1. secops-cf-api        the broker; the orchestrator binds to it
//   2. secops-orchestrator  with its D1 migrations (cf deploy creates the D1 database and
//                           R2 bucket on the first deploy)
//   3. secops-gateway       binds to the orchestrator
//
//   npm run deploy           deploy all three (needs `npx cf auth login` or CLOUDFLARE_API_TOKEN)
//   npm run deploy:dry-run   build and check each Worker; uploads nothing, needs no credentials
//
// Account-specific settings come from SECOPS_* environment variables at build time; see
// the README. Secrets are never read here. `cf deploy` refuses to create a Worker whose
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

if (process.env.SECOPS_DEV_ACCESS_EMAIL) {
	console.error("SECOPS_DEV_ACCESS_EMAIL is set. It simulates Access for local development only; unset it before deploying.");
	process.exit(1);
}

function run(command, args, dir) {
	const cwd = join(root, dir);
	console.log(`\n▸ ${relative(root, cwd) || "."}: ${[command, ...args].join(" ")}`);
	execFileSync(command, args, { cwd, stdio: "inherit" });
}

const deploy = ["cf", "deploy", ...(dryRun ? ["--dry-run"] : [])];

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
CF_WRITE_TOKEN may stay empty until BROKER_MODE moves beyond read_only.`);
}
