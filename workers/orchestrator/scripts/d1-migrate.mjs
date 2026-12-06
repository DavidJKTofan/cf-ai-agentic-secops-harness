#!/usr/bin/env node
// Applies the orchestrator's D1 migrations. `cf d1 migrations apply` takes a database
// ID, not a name, so this resolves the ID of the "secops" database first.
//
//   node scripts/d1-migrate.mjs              remote database (after `cf deploy` created it)
//   node scripts/d1-migrate.mjs --local      the local database used by `cf dev`
//   node scripts/d1-migrate.mjs --if-exists  do nothing (exit 0) if the database does not exist yet
//   node scripts/d1-migrate.mjs --dry-run    print what would run
import { execFileSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const DATABASE_NAME = "secops";
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const local = process.argv.includes("--local");
const dryRun = process.argv.includes("--dry-run");
const ifExists = process.argv.includes("--if-exists");

function cf(args) {
	return execFileSync("npx", ["cf", ...args], { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] });
}

/** `cf d1 list` prints a JSON array, possibly after a `result_info:` line. */
function parseList(output) {
	const start = output.indexOf("[");
	if (start === -1) throw new Error(`unexpected output from cf d1 list:\n${output}`);
	return JSON.parse(output.slice(start));
}

const scope = local ? ["--local"] : [];
const databases = parseList(cf(["d1", "list", "--name", DATABASE_NAME, ...scope]));
const database = databases.find((d) => d.name === DATABASE_NAME);
const id = database?.uuid ?? database?.id;
if (!id && ifExists) {
	console.log(`No D1 database named "${DATABASE_NAME}" yet; skipping migrations.`);
	process.exit(0);
}
if (!id) {
	console.error(
		local
			? `No local D1 database named "${DATABASE_NAME}". Start the orchestrator once with \`npm run dev\` so it exists, then rerun.`
			: `No D1 database named "${DATABASE_NAME}". Run \`cf deploy\` in workers/orchestrator first; it creates the database.`,
	);
	process.exit(1);
}

const args = ["d1", "migrations", "apply", id, "--dir", "migrations", ...scope];
if (dryRun) {
	console.log(`would run: cf ${args.join(" ")}`);
} else {
	process.stdout.write(cf(args));
}
