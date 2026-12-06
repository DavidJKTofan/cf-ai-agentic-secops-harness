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
// the README. Secrets are never read or set here: set them with `cf workers secrets update`.
import { execFileSync } from "node:child_process";
import { dirname, join, relative } from "node:path";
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

run("npx", deploy, "workers/cf-api");
if (!dryRun) run("node", ["scripts/d1-migrate.mjs", "--if-exists"], "workers/orchestrator"); // schema before code
run("npx", deploy, "workers/orchestrator");
if (dryRun) console.log("\n▸ workers/orchestrator: would apply D1 migrations (node scripts/d1-migrate.mjs)");
else run("node", ["scripts/d1-migrate.mjs"], "workers/orchestrator"); // first deploy: the database exists only now
run("npx", deploy, "workers/gateway");

if (dryRun) {
	console.log("\nDry run complete: all three Workers built and passed checks. Nothing was uploaded.");
} else {
	console.log(`
Deployed. If you have not yet, set the secrets (you are prompted for each value):
  npx cf workers secrets update CF_READ_TOKEN  --worker secops-cf-api
  npx cf workers secrets update APPROVAL_KEY   --worker secops-cf-api
  npx cf workers secrets update APPROVAL_KEY   --worker secops-gateway
  npx cf workers secrets update WEBHOOK_SECRET --worker secops-gateway
CF_WRITE_TOKEN is needed only once BROKER_MODE moves beyond read_only.`);
}
