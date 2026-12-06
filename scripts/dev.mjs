#!/usr/bin/env node
// Runs the three Workers locally with `cf dev`, each on its own port. Their service
// bindings resolve through the local dev registry, the same names as in production.
//
//   npm run dev     gateway on http://localhost:5173, broker on 5174, orchestrator on 5175
//
// The gateway gets a simulated Access identity (SECOPS_DEV_ACCESS_EMAIL, default
// analyst@example.com), so the UI works without an Access application. The orchestrator's
// local D1 database is migrated once its dev server is up. Without tokens, the broker's
// reads fail, so collectors record not_checked: enough to follow a case end to end.
import { execFileSync, spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const devEmail = process.env.SECOPS_DEV_ACCESS_EMAIL || "analyst@example.com";

const migrateLocal = () => {
	try {
		execFileSync("node", ["scripts/d1-migrate.mjs", "--local"], { cwd: join(root, "workers/orchestrator"), stdio: "inherit" });
	} catch {
		console.error("[orchestrator] local D1 migrations failed; run `node scripts/d1-migrate.mjs --local` in workers/orchestrator");
	}
};

const workers = [
	{ name: "cf-api", dir: "workers/cf-api", port: 5174 },
	{ name: "orchestrator", dir: "workers/orchestrator", port: 5175, onReady: migrateLocal },
	{ name: "gateway", dir: "workers/gateway", port: 5173, env: { SECOPS_DEV_ACCESS_EMAIL: devEmail } },
];

const children = [];

for (const w of workers) {
	const child = spawn("npx", ["cf", "dev", "--", "--port", String(w.port), "--strictPort"], {
		cwd: join(root, w.dir),
		env: { ...process.env, ...w.env },
		stdio: ["ignore", "pipe", "pipe"],
	});
	children.push(child);
	let ready = false;
	const forward = (stream, out) => {
		let buffer = "";
		stream.on("data", (chunk) => {
			buffer += chunk.toString();
			const lines = buffer.split("\n");
			buffer = lines.pop() ?? "";
			for (const line of lines) {
				out.write(`[${w.name}] ${line}\n`);
				if (!ready && /Local:|localhost:\d+/.test(line)) {
					ready = true;
					w.onReady?.();
				}
			}
		});
	};
	forward(child.stdout, process.stdout);
	forward(child.stderr, process.stderr);
	child.on("exit", (code) => {
		console.log(`[${w.name}] exited with ${code}`);
		shutdown(code ?? 0);
	});
}

console.log(`Gateway: http://localhost:5173 (signed in as ${devEmail} through simulated Access)`);

let stopping = false;
function shutdown(code) {
	if (stopping) return;
	stopping = true;
	for (const child of children) child.kill("SIGTERM");
	process.exitCode = code;
}
process.on("SIGINT", () => shutdown(0));
process.on("SIGTERM", () => shutdown(0));
