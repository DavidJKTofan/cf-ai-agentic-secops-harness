// apply() and dryRun() through the real RPC entrypoint, against a fake Rulesets API.
// The core promise: no write without a dry run of the identical request and a valid
// signed approval for that request, stage and proposal; and never a second write.
import { env, exports } from "cloudflare:workers";
import { setupNetwork } from "@msw/cloudflare";
import { requestDigest, type Approval, type BrokerRpc, type RuleChange } from "@secops/shared";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vite-plus/test";
import { applyChange, dryRunChange, zoneLock, type ChangeDeps } from "../src/changes.ts";
import { readSettings } from "../src/settings.ts";
import type { ZoneChangeLock } from "../src/zone-lock.ts";
import { UNMANAGED_ZONE, ZONES } from "./bindings.ts";
import { FakeCloudflare } from "./fake-cloudflare.ts";
import { RULESET_CUSTOM, RULESET_RL, approve, createChange, rateLimitBody, uuid } from "./fixtures.ts";
import { rpc } from "./rpc.ts";

// Typed by the shared contract, so the tests also pin the RPC surface the orchestrator relies on.
const broker = rpc<BrokerRpc>(exports.default);
const network = setupNetwork();
let api: FakeCloudflare;

beforeAll(() => network.enable());
afterAll(() => network.disable());
beforeEach(() => {
	api = new FakeCloudflare();
	for (const zone of [...ZONES, UNMANAGED_ZONE]) {
		api.addRuleset(zone, "http_ratelimit", { id: RULESET_RL });
		api.addRuleset(zone, "http_request_firewall_custom", { id: RULESET_CUSTOM });
	}
	network.use(...api.handlers());
});
afterEach(() => {
	expect(api.violations, "the broker must never send PUT or DELETE").toEqual([]);
	network.resetHandlers();
});

const lockFor = (zoneId: string) => zoneLock(env.ZONE_LOCK as DurableObjectNamespace<ZoneChangeLock>, zoneId);

async function dryRunAndApprove(change: RuleChange, overrides: Parameters<typeof approve>[1] = {}): Promise<Approval> {
	await broker.dryRun(change);
	return approve(change, overrides);
}

describe("happy path", () => {
	it("dry-runs, then applies the identical body once and returns the new rule", async () => {
		const change = createChange(ZONES[0]!);
		const dry = await broker.dryRun(change);
		expect(dry).toEqual({ dryRun: true });

		const result = await broker.apply(change, await approve(change));
		expect(result.dryRun).toBe(false);
		expect(result.version).toBe("8");
		expect(result.ruleId).toMatch(/^[0-9a-f]{32}$/);

		expect(api.writes.map((w) => [w.method, w.dryRun])).toEqual([
			["POST", true],
			["POST", false],
		]);
		expect(api.writes[0]!.body).toBe(change.body);
		expect(api.writes[1]!.body).toBe(change.body);
		expect(api.writes.every((w) => w.token === env.CF_WRITE_TOKEN)).toBe(true);
	});

	it("returns the recorded result for a retried apply with the same approval, without writing again", async () => {
		const change = createChange(ZONES[0]!);
		const approval = await dryRunAndApprove(change);
		const first = await broker.apply(change, approval);
		const second = await broker.apply(change, approval);
		expect(second).toEqual(first);
		expect(api.persistedWrites).toHaveLength(1);
	});

	it("does not write twice when an earlier attempt wrote the rule but failed before recording it", async () => {
		const change = createChange(ZONES[0]!);
		const approval = await dryRunAndApprove(change);
		// Simulate the lost response: the rule exists, but the Durable Object never recorded the approval.
		const ruleset = api.rulesets.get(`${ZONES[0]}:http_ratelimit`)!;
		ruleset.rules.push({ ...JSON.parse(change.body), id: "9".repeat(32) });
		ruleset.version = "8";

		const result = await broker.apply(change, approval);
		expect(result).toEqual({ dryRun: false, version: "8", ruleId: "9".repeat(32) });
		expect(api.persistedWrites).toHaveLength(0);
	});
});

describe("refuses without a matching signed approval, and writes nothing", () => {
	const cases: Array<[string, (c: RuleChange) => Promise<[RuleChange, Approval]>, RegExp]> = [
		["a bad signature", async (c) => [c, { ...(await approve(c)), sig: "0".repeat(64) }], /invalid signature/],
		["a different signing key", async (c) => [c, await approve(c, { key: "another-key-0123456789abcdef0123456789" })], /invalid signature/],
		["an expired approval", async (c) => [c, await approve(c, { expiresAt: new Date(Date.now() - 1000).toISOString() })], /expired/],
		["a rejection", async (c) => [c, await approve(c, { decision: "reject" })], /not approve/],
		["the wrong stage", async (c) => [c, await approve(c, { stage: "block" })], /another stage/],
		["the wrong proposal", async (c) => [c, await approve(c, { proposalId: uuid() })], /another proposal/],
		["the wrong case", async (c) => [c, await approve(c, { caseId: uuid() })], /another case/],
		[
			"a changed body",
			async (c) => {
				const approval = await approve(c);
				const widened = { ...JSON.parse(c.body), expression: 'starts_with(http.request.uri.path, "/")' };
				const changed = { ...c, body: JSON.stringify(widened) };
				return [changed, approval];
			},
			/differs from the approved request/,
		],
		[
			"a changed target ruleset",
			async (c) => [{ ...c, rulesetId: RULESET_CUSTOM }, await approve(c)],
			/differs from the approved request/,
		],
	];

	it.each(cases)("with %s", async (_label, build, message) => {
		const change = createChange(ZONES[1]!);
		await broker.dryRun(change);
		const [sent, approval] = await build(change);
		await expect(broker.apply(sent, approval)).rejects.toThrow(/\[E_APPROVAL\]/);
		await expect(broker.apply(sent, approval)).rejects.toThrow(message);
		expect(api.persistedWrites).toHaveLength(0);
	});

	it("with no approval at all", async () => {
		const change = createChange(ZONES[1]!);
		await broker.dryRun(change);
		await expect(broker.apply(change, null as unknown as Approval)).rejects.toThrow(/\[E_APPROVAL\] approval is missing/);
		expect(api.persistedWrites).toHaveLength(0);
	});
});

describe("policy", () => {
	it("refuses a request that has not passed a dry run", async () => {
		const change = createChange(ZONES[1]!);
		await expect(broker.apply(change, await approve(change))).rejects.toThrow(/has not passed a dry run/);
		expect(api.writes).toHaveLength(0);
	});

	it("refuses unmanaged zones before any API call", async () => {
		const change = createChange(UNMANAGED_ZONE);
		await expect(broker.dryRun(change)).rejects.toThrow(/\[E_POLICY\].*not in MANAGED_ZONES/);
		await expect(broker.apply(change, await approve(change))).rejects.toThrow(/\[E_POLICY\]/);
		expect(api.writes).toHaveLength(0);
	});

	it("refuses phases outside the allow-list", async () => {
		const change = createChange(ZONES[1]!, { phase: "http_request_transform" as never });
		await expect(broker.dryRun(change)).rejects.toThrow(/phase http_request_transform is not allowed/);
		expect(api.writes).toHaveLength(0);
	});

	it("refuses to create a blocking rule in the log stage", async () => {
		const base = createChange(ZONES[1]!);
		const change = { ...base, body: rateLimitBody(base.caseId, base.proposalId, "block") };
		await expect(broker.dryRun(change)).rejects.toThrow(/must not block/);
		expect(api.writes).toHaveLength(0);
	});

	it("refuses to PATCH a rule the harness did not create", async () => {
		const ruleset = api.rulesets.get(`${ZONES[1]}:http_ratelimit`)!;
		ruleset.rules.push({ id: "d".repeat(32), ref: "team-rule", description: "Team rate limit", action: "block" });
		const base = createChange(ZONES[1]!, { stage: "block", ruleId: "d".repeat(32) });
		const change = { ...base, body: rateLimitBody(base.caseId, base.proposalId, "block") };
		await expect(broker.dryRun(change)).rejects.toThrow(/not created by the harness/);
		expect(api.writes).toHaveLength(0);
	});

	it("refuses a dry run built on an outdated ruleset version", async () => {
		const change = createChange(ZONES[1]!, { baseVersion: "6" });
		await expect(broker.dryRun(change)).rejects.toThrow(/\[E_DRIFT\]/);
		expect(api.writes).toHaveLength(0);
	});

	it("reports a failed dry run with the API's error, and the request stays unapprovable", async () => {
		api.failWrites = { status: 400, errors: [{ code: 20021, message: "invalid ratelimit characteristics" }] };
		const change = createChange(ZONES[1]!);
		await expect(broker.dryRun(change)).rejects.toThrow(/\[E_UPSTREAM\].*invalid ratelimit characteristics/);
		api.failWrites = null;
		await expect(broker.apply(change, await approve(change))).rejects.toThrow(/has not passed a dry run/);
		expect(api.persistedWrites).toHaveLength(0);
	});

	it("marks a rate-limited write as retryable", async () => {
		const change = createChange(ZONES[1]!);
		const approval = await dryRunAndApprove(change);
		api.failWrites = { status: 429, errors: [{ code: 10429, message: "rate limited" }] };
		await expect(broker.apply(change, approval)).rejects.toThrow(/\[E_RETRYABLE\]/);
	});
});

describe("zone lock, drift and budget", () => {
	it("throws busy while another case holds the zone's lock, then succeeds once it is released", async () => {
		const zone = ZONES[2]!;
		const change = createChange(zone);
		const approval = await dryRunAndApprove(change);
		const other = uuid();
		expect(await lockFor(zone).acquire(other, 60_000)).toBe(true);

		await expect(broker.apply(change, approval)).rejects.toThrow(/\[E_BUSY\].*busy with another change/);
		expect(api.persistedWrites).toHaveLength(0);

		expect(await lockFor(zone).release(other)).toBe(true);
		await expect(broker.apply(change, approval)).resolves.toMatchObject({ dryRun: false });
		expect(await lockFor(zone).holder()).toBeNull();
	});

	it("aborts on drift: someone changed the ruleset after the proposal", async () => {
		const zone = ZONES[3]!;
		const change = createChange(zone);
		const approval = await dryRunAndApprove(change);
		api.rulesets.get(`${zone}:http_ratelimit`)!.version = "8";

		await expect(broker.apply(change, approval)).rejects.toThrow(/\[E_DRIFT\] ruleset version is 8, proposal was built on 7/);
		expect(api.persistedWrites).toHaveLength(0);
		expect(await lockFor(zone).holder(), "the lock is released on errors").toBeNull();
	});

	it("enforces the hourly change budget per zone, but always allows rollbacks", async () => {
		const zone = ZONES[4]!;
		let version = 7;
		const created: Array<{ change: RuleChange; ruleId: string }> = [];
		for (let i = 0; i < 3; i++) {
			const change = createChange(zone, { baseVersion: String(version) });
			const result = await broker.apply(change, await dryRunAndApprove(change));
			created.push({ change, ruleId: result.ruleId! });
			version++;
		}
		const fourth = createChange(zone, { baseVersion: String(version) });
		await expect(broker.apply(fourth, await dryRunAndApprove(fourth))).rejects.toThrow(/change budget/);
		expect(api.persistedWrites).toHaveLength(3);

		const { change: first, ruleId } = created[0]!;
		const rollback: RuleChange = {
			...first,
			proposalId: uuid(),
			stage: "rollback",
			ruleId,
			baseVersion: String(version),
			body: JSON.stringify({ ...JSON.parse(first.body), enabled: false }),
		};
		await expect(broker.apply(rollback, await dryRunAndApprove(rollback))).resolves.toMatchObject({ dryRun: false });
	});
});

describe("promotion and rollback", () => {
	it("promotes a harness rule to Block, then a rollback disables exactly that rule", async () => {
		const zone = ZONES[5]!;
		const create = createChange(zone);
		const created = await broker.apply(create, await dryRunAndApprove(create));
		const ruleset = api.rulesets.get(`${zone}:http_ratelimit`)!;

		const promote: RuleChange = {
			...create,
			proposalId: uuid(),
			stage: "block",
			ruleId: created.ruleId,
			baseVersion: created.version!,
			body: rateLimitBody(create.caseId, create.proposalId, "block"),
		};
		const promoted = await broker.apply(promote, await dryRunAndApprove(promote));
		expect(ruleset.rules.find((r) => r.id === created.ruleId)!.action).toBe("block");

		const { id: _id, ...promotedRule } = ruleset.rules.find((r) => r.id === created.ruleId)!;
		const rollback: RuleChange = {
			...promote,
			proposalId: uuid(),
			stage: "rollback",
			baseVersion: promoted.version!,
			body: JSON.stringify({ ...JSON.parse(promote.body), enabled: false }),
		};
		await broker.apply(rollback, await dryRunAndApprove(rollback));

		const { id: _after, ...disabled } = ruleset.rules.find((r) => r.id === created.ruleId)!;
		expect(disabled).toEqual({ ...promotedRule, enabled: false });
		expect(api.writes.filter((w) => w.method === "PATCH" && !w.dryRun).map((w) => w.body)).toEqual([promote.body, rollback.body]);
	});

	it("promotes a Log rule to Managed Challenge, and nothing else", async () => {
		const zone = ZONES[10]!;
		const create = createChange(zone);
		const created = await broker.apply(create, await dryRunAndApprove(create));
		const ruleset = api.rulesets.get(`${zone}:http_ratelimit`)!;
		const promote: RuleChange = {
			...create,
			proposalId: uuid(),
			stage: "block",
			ruleId: created.ruleId,
			baseVersion: created.version!,
			body: rateLimitBody(create.caseId, create.proposalId, "managed_challenge"),
		};
		await broker.apply(promote, await dryRunAndApprove(promote));
		expect(ruleset.rules.find((r) => r.id === created.ruleId)!.action).toBe("managed_challenge");
		// Any other target action is refused, even with a valid approval.
		const other = { ...promote, proposalId: uuid(), body: rateLimitBody(create.caseId, create.proposalId, "js_challenge" as never) };
		await expect(broker.dryRun(other)).rejects.toThrow(/action js_challenge is not allowed/);
	});

	it("refuses to create a rule that starts with Managed Challenge", async () => {
		const base = createChange(ZONES[10]!);
		await expect(broker.dryRun({ ...base, body: rateLimitBody(base.caseId, base.proposalId, "managed_challenge") })).rejects.toThrow(/must not block or challenge/);
	});

	it("does not fail on drift when an earlier attempt PATCHed the rule but failed before recording it", async () => {
		const zone = ZONES[7]!;
		const create = createChange(zone);
		const created = await broker.apply(create, await dryRunAndApprove(create));
		const ruleset = api.rulesets.get(`${zone}:http_ratelimit`)!;
		const promote: RuleChange = {
			...create,
			proposalId: uuid(),
			stage: "block",
			ruleId: created.ruleId,
			baseVersion: created.version!,
			body: rateLimitBody(create.caseId, create.proposalId, "block"),
		};
		const approval = await dryRunAndApprove(promote);
		// Simulate the lost response: the PATCH landed (new version), but nothing was recorded.
		const rule = ruleset.rules.find((r) => r.id === created.ruleId)!;
		Object.assign(rule, JSON.parse(promote.body), { last_updated: new Date().toISOString() });
		ruleset.version = String(Number(created.version) + 1);

		const result = await broker.apply(promote, approval);
		expect(result).toEqual({ dryRun: false, version: ruleset.version, ruleId: created.ruleId });
		expect(api.persistedWrites.filter((w) => w.method === "PATCH")).toHaveLength(0);
	});

	it("refuses a promotion after unrelated drift, but still lets a rollback disable the rule", async () => {
		const zone = ZONES[8]!;
		const create = createChange(zone);
		const created = await broker.apply(create, await dryRunAndApprove(create));
		const ruleset = api.rulesets.get(`${zone}:http_ratelimit`)!;
		const next = { ...create, ruleId: created.ruleId, baseVersion: created.version! };
		const promote: RuleChange = { ...next, proposalId: uuid(), stage: "block", body: rateLimitBody(create.caseId, create.proposalId, "block") };
		const rollback: RuleChange = { ...next, proposalId: uuid(), stage: "rollback", body: rateLimitBody(create.caseId, create.proposalId, "log", { enabled: false }) };
		const promoteApproval = await dryRunAndApprove(promote);
		const rollbackApproval = await dryRunAndApprove(rollback);
		// Someone edits another rule in the same ruleset while the case waits for a decision.
		ruleset.rules.push({ id: "f".repeat(32), ref: "team-rule", description: "Team rule", action: "block" });
		ruleset.version = String(Number(ruleset.version) + 1);

		await expect(broker.apply(promote, promoteApproval)).rejects.toThrow(/\[E_DRIFT\]/);
		await expect(broker.apply(rollback, rollbackApproval)).resolves.toMatchObject({ dryRun: false });
		expect(ruleset.rules.find((r) => r.id === created.ruleId)!.enabled).toBe(false);
	});

	it.each([
		["widens the expression", { expression: 'starts_with(http.request.uri.path, "/")' }, /keep the rule's expression/],
		["changes the rate limit", { ratelimit: { characteristics: ["cf.colo.id", "cf.bot_management.ja4"], period: 60, requests_per_period: 1, mitigation_timeout: 600 } }, /keep the rule's rate limit/],
		["rewrites the description", { description: "[secops-harness] something else" }, /description|case ID/],
	])("refuses a promotion that %s", async (_label, patch, message) => {
		const zone = ZONES[9]!;
		const create = createChange(zone);
		const created = await broker.apply(create, await dryRunAndApprove(create));
		const body = JSON.stringify({ ...JSON.parse(rateLimitBody(create.caseId, create.proposalId, "block")), ...patch });
		const promote: RuleChange = { ...create, proposalId: uuid(), stage: "block", ruleId: created.ruleId, baseVersion: created.version!, body };
		await expect(broker.dryRun(promote)).rejects.toThrow(message);
		expect(api.persistedWrites.filter((w) => w.method === "PATCH")).toHaveLength(0);
	});

	it("refuses a rollback that changes more than disabling the rule", async () => {
		const zone = ZONES[8]!;
		const create = createChange(zone);
		const created = await broker.apply(create, await dryRunAndApprove(create));
		const body = JSON.stringify({ ...JSON.parse(create.body), expression: "true", enabled: false });
		const rollback: RuleChange = { ...create, proposalId: uuid(), stage: "rollback", ruleId: created.ruleId, baseVersion: created.version!, body };
		await expect(broker.dryRun(rollback)).rejects.toThrow(/keep the rule's expression/);
	});

	it("refuses a rollback body that would block", async () => {
		const zone = ZONES[5]!;
		const ruleset = api.rulesets.get(`${zone}:http_ratelimit`)!;
		const base = createChange(zone);
		ruleset.rules.push({ ...JSON.parse(base.body), id: "e".repeat(32) });
		const rollback = { ...base, stage: "rollback" as const, ruleId: "e".repeat(32), body: rateLimitBody(base.caseId, base.proposalId, "block") };
		await expect(broker.dryRun(rollback)).rejects.toThrow(/a rollback must not block/);
	});
});

describe("active rule cap", () => {
	it("refuses a new rule once the phase holds MAX_ACTIVE_RULES_PER_PHASE enabled harness rules", async () => {
		const zone = ZONES[11]!;
		const ruleset = api.rulesets.get(`${zone}:http_ratelimit`)!;
		for (let i = 0; i < 10; i++) {
			ruleset.rules.push({ id: i.toString(16).padStart(32, "f"), ref: `secops-${uuid()}`, description: "[secops-harness] case x – rule", action: "log", enabled: true });
		}
		// The team's own rules and disabled harness rules do not count.
		ruleset.rules.push({ id: "e".repeat(32), ref: "team", description: "Team rule", action: "block", enabled: true });
		const change = createChange(zone);
		await expect(broker.dryRun(change)).rejects.toThrow(/already holds 10 enabled harness rules \(MAX_ACTIVE_RULES_PER_PHASE is 10\)/);
		expect(api.writes).toHaveLength(0);
		ruleset.rules[0]!.enabled = false;
		await expect(broker.dryRun(change)).resolves.toEqual({ dryRun: true });
	});
});

describe("broker modes", () => {
	const deps = (mode: "read_only" | "dry_run" | "apply"): ChangeDeps => ({
		settings: { ...readSettings(env), mode },
		readToken: env.CF_READ_TOKEN,
		writeToken: env.CF_WRITE_TOKEN,
		approvalKey: env.APPROVAL_KEY,
		lock: lockFor,
		now: Date.now,
	});

	it("read_only refuses dry runs and writes", async () => {
		const change = createChange(ZONES[6]!);
		await expect(dryRunChange(deps("read_only"), change)).rejects.toThrow(/read_only mode/);
		await expect(applyChange(deps("read_only"), change, await approve(change))).rejects.toThrow(/read_only mode/);
		expect(api.writes).toHaveLength(0);
	});

	it("dry_run allows dry runs, and apply() rehearses: every check, no write", async () => {
		const change = createChange(ZONES[6]!);
		await expect(dryRunChange(deps("dry_run"), change)).resolves.toEqual({ dryRun: true });
		await expect(applyChange(deps("dry_run"), change, await approve(change))).resolves.toEqual({ dryRun: true, rehearsal: true });
		expect(api.persistedWrites).toHaveLength(0);
		expect(await lockFor(ZONES[6]!).hasDryRun(await requestDigest(change))).toBe(true);
		expect(await lockFor(ZONES[6]!).holder(), "a rehearsal takes no lock").toBeNull();
	});

	it("a rehearsal still refuses a bad signature, a changed request and a request without a dry run", async () => {
		const change = createChange(ZONES[6]!);
		await dryRunChange(deps("dry_run"), change);
		await expect(applyChange(deps("dry_run"), change, { ...(await approve(change)), sig: "0".repeat(64) })).rejects.toThrow(/invalid signature/);
		await expect(applyChange(deps("dry_run"), change, await approve(change, { key: "another-key-0123456789abcdef0123456789" }))).rejects.toThrow(
			/invalid signature/,
		);
		const moved = { ...change, baseVersion: "8" };
		await expect(applyChange(deps("dry_run"), moved, await approve(change))).rejects.toThrow(/differs from the approved request/);
		const fresh = createChange(ZONES[6]!);
		await expect(applyChange(deps("dry_run"), fresh, await approve(fresh))).rejects.toThrow(/has not passed a dry run/);
		expect(api.persistedWrites).toHaveLength(0);
	});

	it("refuses a dry run that returned a result instead of null", async () => {
		api.dryRunReturnsResult = true;
		const change = createChange(ZONES[6]!);
		await expect(dryRunChange(deps("dry_run"), change)).rejects.toThrow(/\[E_UPSTREAM\].*returned a result instead of null/);
		expect(await lockFor(ZONES[6]!).hasDryRun(await requestDigest(change))).toBe(false);
	});

	it("falls back to read_only for an unknown mode", () => {
		expect(readSettings({ ...env, BROKER_MODE: "yolo" }).mode).toBe("read_only");
	});

	it("refuses writes without a write token", async () => {
		const change = createChange(ZONES[6]!);
		await expect(dryRunChange({ ...deps("apply"), writeToken: undefined }, change)).rejects.toThrow(/CF_WRITE_TOKEN is not configured/);
	});
});
