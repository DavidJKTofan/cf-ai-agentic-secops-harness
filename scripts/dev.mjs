#!/usr/bin/env node
// Runs the three Workers locally with `cf dev`, each on its own port. Their service
// bindings resolve through the local dev registry, the same names as in production.
//
//   npm run dev     gateway on http://localhost:5173, broker on 5174, orchestrator on 5175
//
// The gateway gets a simulated Access identity (SECOPS_DEV_ACCESS_EMAIL, default
// analyst@example.com), so the UI works without an Access application. The orchestrator's
// local D1 database is migrated before the Workers start. Without tokens, the broker's
// reads fail, so collectors record not_checked: enough to follow a case end to end.
//
// The Workers start in dependency order (broker, orchestrator, gateway), each once the one
// before it is listening: a Worker that calls a service binding before its target is up
// keeps failing with "Network connection lost" until it restarts.
import { execFileSync, spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const devEmail = process.env.SECOPS_DEV_ACCESS_EMAIL || "analyst@example.com";

const workers = [
	{ name: "cf-api", dir: "workers/cf-api", port: 5174 },
	{ name: "orchestrator", dir: "workers/orchestrator", port: 5175 },
	{ name: "gateway", dir: "workers/gateway", port: 5173, env: { SECOPS_DEV_ACCESS_EMAIL: devEmail } },
];

// Vite colours its output; strip the escape codes before looking for the "Local:" line.
const ANSI = /\x1b\[[0-9;]*[A-Za-z]/g;
const children = [];
let stopping = false;

function shutdown(code) {
	if (stopping) return;
	stopping = true;
	for (const child of children) child.kill("SIGTERM");
	process.exitCode = code;
}
process.on("SIGINT", () => shutdown(0));
process.on("SIGTERM", () => shutdown(0));

/** Starts one Worker's dev server; resolves once it is listening. */
function start(w) {
	return new Promise((resolve) => {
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
					if (!ready && /Local:\s+http/.test(line.replace(ANSI, ""))) {
						ready = true;
						resolve();
					}
				}
			});
		};
		forward(child.stdout, process.stdout);
		forward(child.stderr, process.stderr);
		child.on("exit", (code) => {
			console.log(`[${w.name}] exited with ${code}`);
			shutdown(code ?? 1);
			resolve();
		});
	});
}

// Migrate before the orchestrator's dev server opens the database file.
try {
	execFileSync("node", ["scripts/d1-migrate.mjs", "--local"], { cwd: join(root, "workers/orchestrator"), stdio: "inherit" });
} catch {
	console.error("[orchestrator] local D1 migrations failed; fix the error above, or run `node scripts/d1-migrate.mjs --local` in workers/orchestrator");
	process.exit(1);
}

for (const w of workers) {
	if (stopping) break;
	if (w.name === "orchestrator") console.log("[orchestrator] starting; it connects to Workers AI first, which takes a few seconds");
	await start(w);
}

// Listening is not the same as reachable: while Vite optimizes dependencies (the first run,
// or after an install or config change), calls between the Workers fail with "Network
// connection lost" for up to a minute, then recover. Wait until the gateway can list cases.
async function gatewayReachesOrchestrator() {
	const deadline = Date.now() + 120_000;
	while (!stopping && Date.now() < deadline) {
		try {
			if ((await fetch("http://localhost:5173/cases", { redirect: "manual" })).status === 200) return true;
		} catch {
			// not listening yet
		}
		await new Promise((resolve) => setTimeout(resolve, 3000));
	}
	return false;
}

if (!stopping) {
	console.log("\nWaiting for the gateway to reach the orchestrator; until then the gateway may log \"Network connection lost\".");
	const reachable = await gatewayReachesOrchestrator();
	if (!stopping) {
		console.log(
			reachable
				? `\nAll three Workers are up. Gateway: http://localhost:5173 (signed in as ${devEmail} through simulated Access)`
				: "\nThe gateway still cannot reach the orchestrator after two minutes; restart with Ctrl+C and npm run dev.",
		);
		console.log("If you restart one Worker, restart all of them (Ctrl+C, then npm run dev).\n");
	}
}
