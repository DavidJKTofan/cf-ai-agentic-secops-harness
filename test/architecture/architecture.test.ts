// The privilege split and the safe defaults, checked against what `cf build` actually
// produces (built with no SECOPS_* variables, as a fresh clone would be), plus rules on
// where code may live. If one of these fails, a change crossed a boundary the design
// depends on; fix the change, not the test.
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { HARNESS_PREFIX } from "../../packages/shared/src/formats.ts";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const WORKERS = { broker: "workers/cf-api", orchestrator: "workers/orchestrator", gateway: "workers/gateway" } as const;
type WorkerKey = keyof typeof WORKERS;

interface Binding {
	type: string;
	value?: string;
	worker?: string;
	[key: string]: unknown;
}

interface WorkerConfig {
	name: string;
	workersDev?: boolean;
	previewUrls?: boolean;
	domains?: unknown[];
	routes?: unknown[];
	triggers?: Array<{ type: string; schedule?: string; [key: string]: unknown }>;
	access?: unknown;
	env: Record<string, Binding>;
}

const configs = {} as Record<WorkerKey, WorkerConfig>;

/** The environment of a fresh clone: no account-specific build variables. */
function cleanEnv(): NodeJS.ProcessEnv {
	return Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith("SECOPS_")));
}

beforeAll(() => {
	for (const [key, dir] of Object.entries(WORKERS) as Array<[WorkerKey, string]>) {
		const cwd = join(root, dir);
		execFileSync("npx", ["cf", "build"], { cwd, env: cleanEnv(), stdio: "pipe" });
		configs[key] = JSON.parse(readFileSync(join(cwd, ".cloudflare/output/v1/workers/default/worker.config.json"), "utf8"));
	}
});

const bindingsOfType = (c: WorkerConfig, type: string) => Object.entries(c.env).filter(([, b]) => b.type === type).map(([name]) => name).sort();
const text = (c: WorkerConfig, name: string) => c.env[name]?.value;

/** Module specifiers in static, side-effect, re-export, dynamic and require imports. */
function importSpecs(source: string): string[] {
	const pattern = /\bfrom\s+["']([^"']+)["']|\bimport\s+["']([^"']+)["']|\bimport\s*\(\s*["']([^"']+)["']\s*\)|\brequire\s*\(\s*["']([^"']+)["']\s*\)/g;
	return [...source.matchAll(pattern)].map((m) => m[1] ?? m[2] ?? m[3] ?? m[4]!);
}

describe("privilege split (resolved build configuration)", () => {
	it("keeps the broker and the orchestrator private: no workers.dev, Preview URLs, routes, domains or fetch triggers", () => {
		for (const key of ["broker", "orchestrator"] as const) {
			const c = configs[key];
			expect(c.workersDev, key).toBe(false);
			expect(c.previewUrls, key).toBe(false);
			expect(c.domains ?? [], key).toEqual([]);
			expect(c.routes ?? [], key).toEqual([]);
			expect((c.triggers ?? []).filter((t) => t.type !== "scheduled"), key).toEqual([]);
		}
	});

	it("gives the gateway no hostname until one is configured, and no workers.dev or Preview URLs", () => {
		const c = configs.gateway;
		expect(c.workersDev).toBe(false);
		expect(c.previewUrls).toBe(false);
		expect(c.domains ?? []).toEqual([]);
		expect(c.routes ?? []).toEqual([]);
	});

	it("puts Cloudflare API tokens in the broker only, and no secrets at all in the orchestrator", () => {
		expect(bindingsOfType(configs.broker, "secret")).toEqual(["APPROVAL_KEY", "CF_READ_TOKEN", "CF_WRITE_TOKEN"]);
		expect(bindingsOfType(configs.orchestrator, "secret")).toEqual([]);
		expect(bindingsOfType(configs.gateway, "secret")).toEqual(["ADMINS", "APPROVAL_KEY", "NOTIFY_WEBHOOK_URL", "WEBHOOK_SECRET"]);
	});

	it("lets only the orchestrator reach the broker, and the gateway only the orchestrator, through any binding", () => {
		// Service, Durable Object and Workflow bindings all name a Worker; each one reaches into it.
		const reaches = (c: WorkerConfig) => [...new Set(Object.values(c.env).flatMap((b) => (b.worker && b.worker !== c.name ? [b.worker] : [])))].sort();
		expect(reaches(configs.gateway)).toEqual(["secops-orchestrator"]);
		expect(reaches(configs.orchestrator)).toEqual(["secops-cf-api"]);
		expect(reaches(configs.broker)).toEqual([]);
	});

	it("gives each Worker only the kinds of binding its role needs", () => {
		const ALLOWED: Record<WorkerKey, string[]> = {
			broker: ["durable-object", "secret", "text"],
			orchestrator: ["ai", "d1", "queue", "r2", "text", "worker", "workflow"],
			gateway: ["secret", "text", "worker"],
		};
		for (const key of Object.keys(WORKERS) as WorkerKey[]) {
			const extra = Object.entries(configs[key].env).filter(([, b]) => !ALLOWED[key].includes(b.type));
			expect(extra.map(([name, b]) => `${name}: ${b.type}`), key).toEqual([]);
		}
	});

	it("gives only the orchestrator storage and models", () => {
		for (const type of ["d1", "r2", "ai", "workflow"]) {
			expect(bindingsOfType(configs.gateway, type), type).toEqual([]);
			expect(bindingsOfType(configs.broker, type), type).toEqual([]);
			expect(bindingsOfType(configs.orchestrator, type).length, type).toBe(1);
		}
	});

	it("connects the AI binding to Workers AI in local development, which has no simulation of it", () => {
		expect(configs.orchestrator.env.AI).toMatchObject({ type: "ai", dev: { remote: true } });
	});

	it("uses the same harness prefix in the broker as in @secops/shared", () => {
		expect(text(configs.broker, "HARNESS_PREFIX")).toBe(HARNESS_PREFIX);
	});

	it("runs exactly the schedules the gateway handles", () => {
		// Read from source: the gateway module needs Workers types, this suite runs in Node.
		const source = readFileSync(join(root, "workers/gateway/src/intake/schedule.ts"), "utf8");
		const handled = [...source.matchAll(/export const [A-Z_]+_CRON = "([^"]+)"/g)].map((m) => m[1]);
		expect(handled).toEqual(["0 6 * * MON", "0 5 * * *"]);
		expect(configs.gateway.triggers?.filter((t) => t.type === "scheduled")).toEqual(handled.map((schedule) => ({ type: "scheduled", schedule })));
	});

	it("sends notifications from the orchestrator to the gateway on one queue, and nowhere else", () => {
		const shared = readFileSync(join(root, "packages/shared/src/notify.ts"), "utf8");
		const queue = /export const NOTIFY_QUEUE = "([^"]+)"/.exec(shared)?.[1];
		const deadLetter = /export const NOTIFY_DEAD_LETTER_QUEUE = "([^"]+)"/.exec(shared)?.[1];
		expect(queue).toBeDefined();
		// The orchestrator only produces; the gateway, which holds the webhook secret, only consumes.
		expect(Object.entries(configs.orchestrator.env).filter(([, b]) => b.type === "queue")).toEqual([["NOTIFY", { type: "queue", name: queue }]]);
		expect(bindingsOfType(configs.gateway, "queue")).toEqual([]);
		expect(bindingsOfType(configs.broker, "queue")).toEqual([]);
		expect(configs.gateway.triggers?.filter((t) => t.type === "queue")).toEqual([
			expect.objectContaining({ type: "queue", name: queue, deadLetterQueue: deadLetter }),
		]);
		// scripts/deploy.mjs creates both queues: cf deploy does not.
		const deploy = readFileSync(join(root, "scripts/deploy.mjs"), "utf8");
		expect(/const QUEUES = \[([^\]]+)\]/.exec(deploy)?.[1]).toBe(`"${queue}", "${deadLetter}"`);
	});
});

describe("safe defaults (a fresh clone changes nothing)", () => {
	it("starts the broker read-only with no managed zones", () => {
		expect(text(configs.broker, "BROKER_MODE")).toBe("read_only");
		expect(text(configs.broker, "MANAGED_ZONES")).toBe("");
	});

	it("starts the orchestrator in report-only mode with four-eyes on", () => {
		expect(text(configs.orchestrator, "PROPOSALS_ENABLED")).toBe("false");
		expect(text(configs.orchestrator, "ALLOWED_TEMPLATES")).toBe("");
		expect(text(configs.orchestrator, "FOUR_EYES")).toBe("true");
	});

	it("refuses every UI request until Access is configured, and simulates no identity", () => {
		expect(text(configs.gateway, "ACCESS_AUD")).toBe("");
		expect(text(configs.gateway, "TEAM_DOMAIN")).toBe("");
		expect(configs.gateway.access).toBeUndefined();
	});

	it("keeps closed cases for 180 days, and lets nobody delete cases from the UI", () => {
		// A zone never changes when a case is deleted; the daily upkeep deletes closed cases 180 days after they closed.
		expect(text(configs.orchestrator, "RETENTION_DAYS")).toBe("180");
		// ADMINS is a secret with no default: unset, nobody can delete.
		expect(configs.gateway.env.ADMINS?.type).toBe("secret");
	});

	it("will not deploy with the local development identity set", () => {
		let failure: { status: number; stderr: string } | null = null;
		try {
			execFileSync("node", ["scripts/deploy.mjs", "--dry-run"], { cwd: root, env: { ...cleanEnv(), SECOPS_DEV_ACCESS_EMAIL: "dev@example.com" }, stdio: "pipe" });
		} catch (err) {
			const e = err as { status: number; stderr: Buffer };
			failure = { status: e.status, stderr: e.stderr.toString() };
		}
		expect(failure?.status).toBe(1);
		expect(failure?.stderr).toContain("unset it before deploying");
	});

	it("will not deploy proposals without approvers, or with a misspelled template", () => {
		const attempt = (extra: Record<string, string>) => {
			try {
				execFileSync("node", ["scripts/deploy.mjs", "--dry-run"], { cwd: root, env: { ...cleanEnv(), ...extra }, stdio: "pipe" });
				return null;
			} catch (err) {
				return (err as { stderr: Buffer }).stderr.toString();
			}
		};
		expect(attempt({ SECOPS_PROPOSALS_ENABLED: "true", SECOPS_ALLOWED_TEMPLATES: "T1_ratelimit_fingerprint_path" })).toContain("SECOPS_APPROVERS is empty");
		expect(attempt({ SECOPS_ALLOWED_TEMPLATES: "T1_ratelimit" })).toContain("unknown template IDs: T1_ratelimit");
		expect(attempt({ SECOPS_PROPOSALS_ENABLED: "true", SECOPS_APPROVERS: "a@example.com" })).toContain("SECOPS_ALLOWED_TEMPLATES is empty");
	});

	it("checks template IDs against the list in @secops/shared", () => {
		const shared = /export const TEMPLATE_IDS = \[([^\]]+)\]/.exec(readFileSync(join(root, "packages/shared/src/types.ts"), "utf8"))?.[1];
		const deploy = /const TEMPLATE_IDS = \[([^\]]+)\]/.exec(readFileSync(join(root, "scripts/deploy.mjs"), "utf8"))?.[1];
		const ids = (list: string | undefined) => [...(list ?? "").matchAll(/"([^"]+)"/g)].map((m) => m[1]);
		expect(ids(deploy)).toEqual(ids(shared));
		expect(ids(deploy).length).toBe(4);
	});

	it("leaves the claim check off, and will not deploy a model it does not know", () => {
		expect(text(configs.orchestrator, "AI_CLAIM_CHECK_MODEL")).toBe("");
		const list = (file: string) => /const CLAIM_CHECK_MODELS = \[([^\]]+)\]/.exec(readFileSync(join(root, file), "utf8"))?.[1];
		expect(list("scripts/deploy.mjs")).toBeDefined();
		expect(list("scripts/deploy.mjs")).toBe(list("workers/orchestrator/src/analyze/claim-check.ts"));
		let stderr = "";
		try {
			execFileSync("node", ["scripts/deploy.mjs", "--dry-run"], { cwd: root, env: { ...cleanEnv(), SECOPS_AI_CLAIM_CHECK_MODEL: "@cf/cloudflare/clef-3" }, stdio: "pipe" });
		} catch (err) {
			stderr = (err as { stderr: Buffer }).stderr.toString();
		}
		expect(stderr).toContain("SECOPS_AI_CLAIM_CHECK_MODEL must be empty (off) or one of");
	});

	it("passes every build setting through the GitHub deploy, and documents it with its real default", () => {
		const defaults = new Map<string, string>();
		for (const dir of Object.values(WORKERS)) {
			const config = readFileSync(join(root, dir, "cloudflare.config.ts"), "utf8");
			for (const m of config.matchAll(/setting\("(SECOPS_[A-Z0-9_]+)",\s*(?:"([^"]*)")?/g)) {
				// A default that is not a literal (ACCESS_AUD, simulated in development) is empty in a deployment.
				const value = m[2] ?? "";
				if (defaults.has(m[1]!)) expect(value, `${m[1]} has one default in every Worker`).toBe(defaults.get(m[1]!));
				defaults.set(m[1]!, value);
			}
		}
		// Local development only: the deploy script refuses to run with it set.
		defaults.delete("SECOPS_DEV_ACCESS_EMAIL");
		expect(defaults.size).toBeGreaterThan(20);

		const read = (file: string) => readFileSync(join(root, file), "utf8");
		const workflow = read(".github/workflows/deploy.yml");
		/** The table rows of one Markdown file: variable to its cells. */
		const rows = (file: string) => new Map([...read(file).matchAll(/^\| `(SECOPS_[A-Z0-9_]+)` \| (.*) \|$/gm)].map((m) => [m[1]!, m[2]!.split(" | ")]));
		const deployment = rows("DEPLOYMENT.md");
		const agents = rows("AGENTS.md");
		for (const [name, value] of defaults) {
			const shown = value === "" ? "empty" : `\`${value}\``;
			expect(workflow, `${name} in deploy.yml`).toContain(`${name}: \${{ vars.${name} }}`);
			expect(deployment.get(name)?.[1], `${name}'s default in DEPLOYMENT.md`).toBe(shown);
			expect(agents.get(name)?.[0], `${name}'s default in AGENTS.md`).toBe(shown);
		}
		expect([...agents.keys()].sort(), "AGENTS.md documents no setting that does not exist").toEqual([...defaults.keys()].sort());

		// The template lists every setting once, and sets none: an account's values never land here.
		const template = [...read(".env.deploy.example").matchAll(/^([A-Z][A-Z0-9_]*)=(.*)$/gm)].map((m) => [m[1]!, m[2]!]);
		expect(template.map(([name]) => name).sort()).toEqual(["CLOUDFLARE_ACCOUNT_ID", ...defaults.keys()].sort());
		expect(template.filter(([, value]) => value !== "")).toEqual([]);
	});

	it("retries notifications for the hour DEPLOYMENT.md promises", () => {
		// notify.ts backs off 1, 2, 4, 8, 16, then 30 minutes: six retries make about an hour.
		expect(readFileSync(join(root, WORKERS.gateway, "cloudflare.config.ts"), "utf8")).toMatch(/deadLetterQueue: "secops-notifications-dlq", maxRetries: 6,/);
	});
});

// ── Source rules ──────────────────────────────────────────────────────────

function sourceFiles(dir: string): string[] {
	const out: string[] = [];
	for (const entry of readdirSync(dir)) {
		const full = join(dir, entry);
		if (statSync(full).isDirectory()) out.push(...sourceFiles(full));
		else if (/\.(ts|js|mjs)$/.test(entry)) out.push(full);
	}
	return out;
}

/** Source without comments, so a comment that mentions a rule does not trip it. */
function code(file: string): string {
	return readFileSync(file, "utf8")
		.replace(/\/\*[\s\S]*?\*\//g, "")
		.replace(/(^|[^:"'`])\/\/.*$/gm, "$1");
}

const src = (key: WorkerKey) => sourceFiles(join(root, WORKERS[key], "src"));
const rel = (file: string) => relative(root, file);

describe("source rules", () => {
	it("calls a model in exactly one place, analyze/model.ts, and never offers it tools", () => {
		const callers = (Object.keys(WORKERS) as WorkerKey[]).flatMap(src).filter((f) => /\b(ai|AI)\.run\s*\(/.test(code(f)));
		expect(callers.map(rel)).toEqual(["workers/orchestrator/src/analyze/model.ts"]);
		expect(code(join(root, "workers/orchestrator/src/analyze/model.ts"))).not.toMatch(/\btools\s*:/);
		// The AI binding is read in one place and handed to the analysis as a narrow runner.
		const readers = src("orchestrator").filter((f) => /\benv\.AI\b(?!_)/.test(code(f)));
		expect(readers.map(rel)).toEqual(["workers/orchestrator/src/workflow.ts"]);
	});

	it("gives the orchestrator no direct network access: everything goes through the broker", () => {
		for (const file of src("orchestrator")) {
			const body = code(file).replace(/^\s*(override\s+)?(async\s+)?fetch\s*\(\)/gm, "");
			expect(body, rel(file)).not.toMatch(/(?<![\w.])fetch\s*\(|\b(globalThis|self)\.fetch\b/);
			expect(body, rel(file)).not.toMatch(/cloudflare:sockets|\bconnect\s*\(/);
		}
	});

	it("finds every kind of import it checks", () => {
		const sample = `import a from "./a"; export * from "./b"; import "./c"; const d = await import("./d"); const e = require("./e");`;
		expect(importSpecs(sample)).toEqual(["./a", "./b", "./c", "./d", "./e"]);
	});

	it("never imports code across Worker folders; @secops/shared is the only shared code", () => {
		for (const key of Object.keys(WORKERS) as WorkerKey[]) {
			const base = join(root, WORKERS[key]);
			for (const file of src(key)) {
				const body = code(file);
				// A computed specifier cannot be checked, so it is not allowed.
				expect(body, `${rel(file)} has a dynamic import of a computed specifier`).not.toMatch(/\bimport\s*\(\s*[^"'\s]/);
				for (const spec of importSpecs(body)) {
					expect(spec, `${rel(file)} imports ${spec}`).not.toMatch(/^secops-(cf-api|orchestrator|gateway)/);
					if (spec.startsWith(".")) expect(resolve(dirname(file), spec).startsWith(`${base}/`), `${rel(file)} imports ${spec}`).toBe(true);
				}
			}
		}
	});

	it("keeps tokens out of the gateway and the orchestrator", () => {
		for (const file of [...src("gateway"), ...src("orchestrator")]) {
			expect(code(file), rel(file)).not.toMatch(/CF_(READ|WRITE)_TOKEN|CLOUDFLARE_API_TOKEN|api\.cloudflare\.com/);
		}
		for (const file of src("gateway")) expect(code(file), rel(file)).not.toMatch(/\bCF_API\b/);
	});

	it("lets the broker send only GET, POST and PATCH to the Cloudflare API", () => {
		expect(code(join(root, "workers/cf-api/src/http.ts"))).toMatch(/export type Method = "GET" \| "POST" \| "PATCH";/);
		for (const file of src("broker")) expect(code(file), rel(file)).not.toMatch(/method:\s*["'](PUT|DELETE)["']/);
	});

	it("links the UI to the Workflow the orchestrator declares", () => {
		const linked = /export const WORKFLOW_NAME = "([^"]+)"/.exec(code(join(root, "workers/gateway/src/ui/links.ts")))?.[1];
		const declared = /exports\.workflow\(\{\s*name:\s*"([^"]+)"/.exec(code(join(root, "workers/orchestrator/cloudflare.config.ts")))?.[1];
		expect(linked).toBeDefined();
		expect(linked).toBe(declared);
	});

	it("ships an example for every secret, and commits no real .dev.vars", () => {
		for (const [key, secrets] of [
			["broker", ["CF_READ_TOKEN", "CF_WRITE_TOKEN", "APPROVAL_KEY"]],
			["gateway", ["WEBHOOK_SECRET", "APPROVAL_KEY", "ADMINS", "NOTIFY_WEBHOOK_URL"]],
		] as const) {
			const example = readFileSync(join(root, WORKERS[key], ".dev.vars.example"), "utf8");
			for (const name of secrets) expect(example, `${key} ${name}`).toMatch(new RegExp(`^${name}=$`, "m"));
		}
		const ignore = readFileSync(join(root, ".gitignore"), "utf8");
		expect(ignore).toMatch(/^\.dev\.vars\*$/m);
		expect(existsSync(join(root, "workers/orchestrator/.dev.vars.example"))).toBe(false);
	});
});
