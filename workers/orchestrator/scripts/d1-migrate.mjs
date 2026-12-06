#!/usr/bin/env node
// Applies the orchestrator's D1 migrations.
//
//   node scripts/d1-migrate.mjs              remote database (after `cf deploy` created it)
//   node scripts/d1-migrate.mjs --local      the local database used by `cf dev`
//   node scripts/d1-migrate.mjs --if-exists  do nothing (exit 0) if the remote database does not exist yet
//   node scripts/d1-migrate.mjs --dry-run    print what would run
//
// Remote: `cf d1 migrations apply` takes a database UUID, so the ID of the "secops"
// database is looked up by name first.
//
// Local: `cf dev` simulates a name-only D1 binding under the ID "<binding>-<worker name>"
// (Local Explorer lists it), which `cf d1 migrations apply` refuses because it is not a
// UUID. So local migrations go through `cf d1 raw` and are recorded in the same
// d1_migrations table that `cf d1 migrations apply` uses. Run it while the orchestrator's
// dev server is stopped (scripts/dev.mjs does this before starting the Workers).
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const DATABASE_NAME = "secops";
// Keep in step with the DB binding and the Worker name in cloudflare.config.ts.
const LOCAL_DATABASE_ID = "DB-secops-orchestrator";
const MIGRATIONS = "migrations";
const MIGRATION_FILE = /^\d{4}_[a-z0-9_]+\.sql$/;

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const local = process.argv.includes("--local");
const dryRun = process.argv.includes("--dry-run");
const ifExists = process.argv.includes("--if-exists");

function cf(args) {
	return execFileSync("npx", ["cf", ...args], { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] });
}

/** `cf` prints JSON, possibly after a status line. */
function parseJson(output, command) {
	const start = output.indexOf("[");
	if (start === -1) throw new Error(`unexpected output from cf ${command}:\n${output}`);
	return JSON.parse(output.slice(start));
}

/** Removes `--` and block comments outside string literals, so a semicolon in a comment cannot split a statement. */
function stripComments(sql) {
	let out = "";
	for (let i = 0; i < sql.length; i++) {
		const c = sql[i];
		if (c === "'" || c === '"') {
			const end = sql.indexOf(c, i + 1);
			const stop = end === -1 ? sql.length : end + 1;
			out += sql.slice(i, stop);
			i = stop - 1;
		} else if (c === "-" && sql[i + 1] === "-") {
			const end = sql.indexOf("\n", i);
			if (end === -1) break;
			i = end - 1;
		} else if (c === "/" && sql[i + 1] === "*") {
			const end = sql.indexOf("*/", i + 2);
			if (end === -1) break;
			i = end + 1;
		} else {
			out += c;
		}
	}
	return out;
}

function migrateRemote() {
	const databases = parseJson(cf(["d1", "list", "--name", DATABASE_NAME]), "d1 list");
	const database = databases.find((d) => d.name === DATABASE_NAME);
	const id = database?.uuid ?? database?.id;
	if (!id && ifExists) {
		console.log(`No D1 database named "${DATABASE_NAME}" yet; skipping migrations.`);
		return;
	}
	if (!id) {
		console.error(`No D1 database named "${DATABASE_NAME}". Run \`cf deploy\` in workers/orchestrator first; it creates the database.`);
		process.exit(1);
	}
	const args = ["d1", "migrations", "apply", id, "--dir", MIGRATIONS];
	if (dryRun) console.log(`would run: cf ${args.join(" ")}`);
	else process.stdout.write(cf(args));
}

function rawLocal(sql) {
	const results = parseJson(cf(["d1", "raw", LOCAL_DATABASE_ID, "--local", "--sql", sql]), "d1 raw");
	const failed = results.find((r) => !r.success);
	if (failed) throw new Error(`local D1 query failed: ${JSON.stringify(failed.errors ?? failed)}`);
	return results;
}

function migrateLocal() {
	const files = readdirSync(join(root, MIGRATIONS))
		.filter((f) => f.endsWith(".sql"))
		.sort();
	for (const file of files) if (!MIGRATION_FILE.test(file)) throw new Error(`unexpected migration file name: ${file}`);
	if (dryRun) {
		console.log(`would apply to local D1 ${LOCAL_DATABASE_ID} (if not yet applied): ${files.join(", ")}`);
		return;
	}
	// Same schema as the table `cf d1 migrations apply` keeps.
	rawLocal("CREATE TABLE IF NOT EXISTS d1_migrations (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL)");
	const applied = new Set(rawLocal("SELECT name FROM d1_migrations").flatMap((r) => r.results.rows.map((row) => row[0])));
	const pending = files.filter((f) => !applied.has(f));
	if (pending.length === 0) {
		console.log(`Local D1 ${LOCAL_DATABASE_ID}: no migrations to apply.`);
		return;
	}
	for (const file of pending) {
		const sql = stripComments(readFileSync(join(root, MIGRATIONS, file), "utf8")).trim().replace(/;*$/, ";");
		// One batch: the migration and its record. The file name is checked above, so it is safe to inline.
		rawLocal(`${sql}\nINSERT INTO d1_migrations (name) VALUES ('${file}');`);
		console.log(`Local D1 ${LOCAL_DATABASE_ID}: applied ${file}`);
	}
}

if (local) migrateLocal();
else migrateRemote();
