// Pure policy checks: what a harness rule may look like before it gets near the API.
import { describe, expect, it } from "vite-plus/test";
import { assertAllowed, assertOwnership, assertRuleCap, isEnforcing, parseBody } from "../src/policy.ts";
import type { LiveRuleset } from "../src/read.ts";
import { readSettings } from "../src/settings.ts";
import { TEST_BINDINGS, ZONES } from "./bindings.ts";
import { CLOUDFLARE_MANAGED_RULESET, MANAGED_RULE, RULESET_MANAGED, createChange, rateLimitBody, uuid } from "./fixtures.ts";

const settings = readSettings(TEST_BINDINGS);
const zone = ZONES[0]!;

function managedChange(actionParameters: unknown, action = "execute", extra: Record<string, unknown> = {}) {
	const base = createChange(zone, { phase: "http_request_firewall_managed", rulesetId: RULESET_MANAGED });
	return {
		...base,
		body: JSON.stringify({
			description: `[secops-harness] case ${base.caseId} – managed rule override`,
			ref: `secops-${base.proposalId}`,
			expression: "true",
			action,
			action_parameters: actionParameters,
			...extra,
		}),
	};
}

const override = (action: string, more: Record<string, unknown> = {}) => ({
	id: CLOUDFLARE_MANAGED_RULESET,
	overrides: { enabled: false, rules: [{ id: MANAGED_RULE, enabled: true, action, ...more }] },
});

describe("rule body shape", () => {
	it("accepts the T1 rate limiting rule as rendered", () => {
		expect(() => assertAllowed(createChange(zone), settings)).not.toThrow();
	});

	it.each([
		["a key outside the allow-list", { id: "x" }, /body key id is not allowed/],
		["a missing prefix", { description: "case 1" }, /harness prefix/],
		["a foreign ref", { ref: "team-rule" }, /ref must be/],
	])("rejects %s", (_label, patch, message) => {
		const base = createChange(zone);
		const body = JSON.stringify({ ...JSON.parse(base.body), ...patch });
		expect(() => assertAllowed({ ...base, body }, settings)).toThrow(message);
	});

	it("requires the case ID in the description", () => {
		const base = createChange(zone);
		expect(() => assertAllowed({ ...base, caseId: uuid() }, settings)).toThrow(/case ID/);
	});

	it("rejects non-JSON and non-object bodies", () => {
		expect(() => parseBody("not json")).toThrow(/valid JSON/);
		expect(() => parseBody("[]")).toThrow(/JSON object/);
	});

	it("rejects duplicate keys and any non-canonical JSON", () => {
		const base = createChange(zone);
		const duplicate = base.body.replace(/}$/, ',"action":"block"}');
		expect(() => parseBody(duplicate)).toThrow(/canonical JSON/);
		expect(() => parseBody(JSON.stringify(JSON.parse(base.body), null, 1))).toThrow(/canonical JSON/);
		expect(() => parseBody(base.body)).not.toThrow();
	});

	it("keeps ratelimit out of other phases", () => {
		const base = createChange(zone, { phase: "http_request_firewall_custom" });
		expect(() => assertAllowed(base, settings)).toThrow(/ratelimit is only allowed/);
	});
});

describe("T3 managed rule override", () => {
	it("accepts one managed rule in Log", () => {
		expect(() => assertAllowed(managedChange(override("log")), settings)).not.toThrow();
	});

	it("refuses to create it already blocking", () => {
		expect(() => assertAllowed(managedChange(override("block")), settings)).toThrow(/must not block/);
	});

	it.each([
		["enabling the whole ruleset", { id: CLOUDFLARE_MANAGED_RULESET, overrides: { enabled: true, rules: [] } }],
		["two rule overrides", { id: CLOUDFLARE_MANAGED_RULESET, overrides: { enabled: false, rules: [{ id: MANAGED_RULE, enabled: true, action: "log" }, { id: MANAGED_RULE, enabled: true, action: "log" }] } }],
		["a sensitivity change", override("log", { sensitivity_level: "low" })],
		["a category override", { id: CLOUDFLARE_MANAGED_RULESET, overrides: { enabled: false, categories: [] } }],
	])("rejects %s", (_label, actionParameters) => {
		expect(() => assertAllowed(managedChange(actionParameters), settings)).toThrow(/E_POLICY/);
	});

	it("knows when the override blocks", () => {
		const body = parseBody(managedChange(override("block")).body);
		expect(isEnforcing("http_request_firewall_managed", body)).toBe(true);
		expect(isEnforcing("http_request_firewall_managed", { ...body, enabled: false })).toBe(false);
	});
});

describe("T4 false-positive exception", () => {
	it("accepts a skip of exactly one managed rule, logged", () => {
		const change = managedChange({ rules: { [CLOUDFLARE_MANAGED_RULESET]: [MANAGED_RULE] } }, "skip", { logging: { enabled: true } });
		expect(() => assertAllowed(change, settings)).not.toThrow();
	});

	it.each([
		["skipping the whole ruleset", { ruleset: "current" }],
		["skipping two rules", { rules: { [CLOUDFLARE_MANAGED_RULESET]: [MANAGED_RULE, MANAGED_RULE] } }],
		["skipping phases", { phases: ["http_ratelimit"] }],
	])("rejects %s", (_label, actionParameters) => {
		expect(() => assertAllowed(managedChange(actionParameters, "skip"), settings)).toThrow(/E_POLICY/);
	});
});

describe("stages", () => {
	it("creates rules only in the log stage, and patches only in later stages", () => {
		expect(() => assertAllowed(createChange(zone, { stage: "block" }), settings)).toThrow(/only created in the log stage/);
		expect(() => assertAllowed(createChange(zone, { ruleId: "a".repeat(32) }), settings)).toThrow(/only creates rules/);
	});

	it("allows promotion to block on an existing rule", () => {
		const base = createChange(zone, { stage: "block", ruleId: "a".repeat(32) });
		expect(() => assertAllowed({ ...base, body: rateLimitBody(base.caseId, uuid(), "block") }, settings)).not.toThrow();
	});
});

describe("ownership against the live ruleset", () => {
	const live = (rules: LiveRuleset["rules"]): LiveRuleset => ({ id: "1".repeat(32), version: "7", phase: "http_ratelimit", rules });

	it("requires the change to target the phase's entry point", () => {
		const change = createChange(zone);
		const body = parseBody(change.body);
		expect(() => assertOwnership(change, body, { ...live([]), id: "9".repeat(32) }, settings)).toThrow(/not the http_ratelimit entry point/);
	});

	it("lets a T3 promotion change only the override action from log to block", () => {
		const log = managedChange(override("log"));
		const liveRule = { ...JSON.parse(log.body), id: "a".repeat(32) };
		const managedLive: LiveRuleset = { id: RULESET_MANAGED, version: "7", phase: "http_request_firewall_managed", rules: [liveRule] };
		const promote = { ...log, stage: "block" as const, ruleId: "a".repeat(32), body: JSON.stringify({ ...JSON.parse(log.body), action_parameters: override("block") }) };
		expect(() => assertOwnership(promote, parseBody(promote.body), managedLive, settings)).not.toThrow();
		const otherRule = { ...promote, body: JSON.stringify({ ...JSON.parse(log.body), action_parameters: { ...override("block"), id: "9".repeat(32) } }) };
		expect(() => assertOwnership(otherRule, parseBody(otherRule.body), managedLive, settings)).toThrow(/action parameters/);
	});

	it("requires a PATCH to keep the rule's ref", () => {
		const change = createChange(zone, { stage: "block", ruleId: "a".repeat(32) });
		const body = parseBody(change.body);
		const rule = { id: "a".repeat(32), ref: `secops-${uuid()}`, description: "[secops-harness] case x", action: "log" };
		expect(() => assertOwnership(change, body, live([rule]), settings)).toThrow(/keep the rule's ref/);
	});
});

describe("active rule cap", () => {
	const harnessRule = (i: number, enabled = true) => ({ id: i.toString(16).padStart(32, "f"), ref: `secops-${i}`, description: "[secops-harness] case x", action: "log", enabled });
	const live = (n: number, extra: LiveRuleset["rules"] = []): LiveRuleset => ({
		id: "1".repeat(32),
		version: "7",
		phase: "http_ratelimit",
		rules: [...Array.from({ length: n }, (_, i) => harnessRule(i)), ...extra],
	});
	const capped = { ...settings, maxActiveRulesPerPhase: 2 };

	it("counts only enabled harness rules, and never refuses a change to an existing rule", () => {
		const create = createChange(zone);
		expect(() => assertRuleCap(create, live(1, [harnessRule(9, false), { id: "e".repeat(32), ref: "team", description: "Team", action: "block" }]), capped)).not.toThrow();
		expect(() => assertRuleCap(create, live(2), capped)).toThrow(/already holds 2 enabled harness rules/);
		expect(() => assertRuleCap({ ...create, stage: "rollback", ruleId: "f".repeat(32) }, live(5), capped)).not.toThrow();
	});

	it("reads the cap from MAX_ACTIVE_RULES_PER_PHASE, fails closed and stays under its ceiling", () => {
		expect(readSettings({ ...TEST_BINDINGS, MAX_ACTIVE_RULES_PER_PHASE: "4" }).maxActiveRulesPerPhase).toBe(4);
		expect(readSettings({ ...TEST_BINDINGS, MAX_ACTIVE_RULES_PER_PHASE: "500" }).maxActiveRulesPerPhase).toBe(50);
		expect(readSettings({ ...TEST_BINDINGS, MAX_ACTIVE_RULES_PER_PHASE: "lots" }).maxActiveRulesPerPhase).toBe(0);
		expect(readSettings({ ...TEST_BINDINGS, MAX_ACTIVE_RULES_PER_PHASE: undefined }).maxActiveRulesPerPhase).toBe(0);
	});
});
