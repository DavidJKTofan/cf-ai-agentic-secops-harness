// Rendering: model picks a template and parameters, code renders the exact request.
// The last block runs every rendered request through the broker's own static policy,
// so the two Workers cannot drift apart on what a harness rule looks like.
import { describe, expect, it } from "vitest";
import { HARNESS_PREFIX, requestDigest, type Finding, type Proposal, type TemplateCandidate } from "@secops/shared";
import { assertAllowed } from "../../cf-api/src/policy.ts";
import { RULES_SUMMARY_BUDGET, summarizeRuleset, type RulesSummary } from "../src/collect/rules.ts";
import { exactPathExpr, hostExpr, quote, tightPathExpr } from "../src/propose/expression.ts";
import { ProposalError, buildProposal, chooseCandidate, promotionOf, proposalIdFor, rollbackOf, toChange } from "../src/propose/index.ts";
import { T1_AUTOMATED } from "../src/propose/templates/t1.ts";
import { T4_ATTACK_GUARD } from "../src/propose/templates/t4.ts";
import type { RateLimitSettings } from "../src/propose/templates/types.ts";
import type { ZonePlanBody } from "@secops/shared";
import { CLOUDFLARE_MANAGED_RULESET, HOST, JA4, MANAGED_EXECUTE_RULE, MANAGED_RULE, PATH, RULESET_CUSTOM, RULESET_MANAGED, RULESET_RL, newZone } from "./helpers.ts";

const CASE = "6f1c2c1e-6a4b-4c1e-9d55-0b9a4c1d2e3f";
const NOW = Date.parse("2026-12-01T12:00:00Z");
const SAFE = { /** JA4 from a different client */ ja4: "t13d1517h2_8daaf6152771_b0da82dd1658" };

const rules = (phase: RulesSummary["phase"], rulesetId: string, extra: RulesSummary["rules"] = []): RulesSummary => ({
	phase,
	exists: true,
	rulesetId,
	version: "7",
	ruleCount: extra.length,
	harnessRuleCount: extra.filter((r) => r.harness).length,
	rules: extra,
});
const MANAGED_RULES = rules("http_request_firewall_managed", RULESET_MANAGED, [
	{ id: MANAGED_EXECUTE_RULE, ref: null, action: "execute", enabled: true, description: "Cloudflare Managed Ruleset", harness: false, expression: "true", executes: CLOUDFLARE_MANAGED_RULESET, overriddenRuleIds: [] },
]);
const OWASP = "4814384a9e5d4991b9815dcfc25d2f1f";
/** The managed phase with the team's own execute rules replaced. */
const managedWith = (...deployments: Array<Partial<NonNullable<RulesSummary["rules"]>[number]>>) =>
	rules(
		"http_request_firewall_managed",
		RULESET_MANAGED,
		deployments.map((d, i) => ({ ...MANAGED_RULES.rules![0]!, id: String(i + 1).padStart(32, "d"), ...d })),
	);
/** The path as T1 and T2 match it: case-insensitive, with or without a trailing slash. */
const TIGHT = `lower(http.request.uri.path) in {"${PATH}" "${PATH}/"}`;

const finding = (candidate: TemplateCandidate): Finding => ({
	classification: "credential_attack",
	claims: [{ text: "One JA4 dominates /api/login.", assertion: "present", evidence_ids: ["ev-security-events"], confidence: "high", specialist: "traffic" }],
	evidenceIds: ["ev-security-events"],
	template: candidate.template,
	parameters: candidate.parameters,
	recommendedBy: candidate.specialist,
	candidates: [candidate],
});

const T1: TemplateCandidate = { template: "T1_ratelimit_fingerprint_path", parameters: { host: HOST, path: PATH, fingerprint: JA4 }, specialist: "traffic" };
const T2: TemplateCandidate = { template: "T2_custom_rule_path_signal", parameters: { host: HOST, path: "/api/", signal: "waf_attack" }, specialist: "traffic" };
const T3: TemplateCandidate = { template: "T3_managed_rule_override", parameters: { managedRulesetId: CLOUDFLARE_MANAGED_RULESET, ruleId: MANAGED_RULE }, specialist: "exposure" };
const T4: TemplateCandidate = {
	template: "T4_false_positive_exception",
	parameters: { host: HOST, path: PATH, managedRulesetId: CLOUDFLARE_MANAGED_RULESET, ruleId: MANAGED_RULE },
	specialist: "configuration",
};

function build(
	candidate: TemplateCandidate,
	summary: RulesSummary | null,
	zoneId = newZone(),
	extra: { plan?: ZonePlanBody | null; t1?: RateLimitSettings } = {},
) {
	return buildProposal({ caseId: CASE, zoneId, candidate, finding: finding(candidate), rules: summary, now: NOW, ttlDays: 14, prefix: HARNESS_PREFIX, ...extra });
}

/** The proposal as the broker would see it after the Log rule was applied. */
const applied = (p: Proposal, ruleId = "e".repeat(32)): Proposal => ({ ...p, appliedRuleId: ruleId, appliedVersion: "8" });
const liveWith = (summary: RulesSummary, p: Proposal, overrides: Partial<NonNullable<RulesSummary["rules"]>[number]> = {}): RulesSummary => ({
	...summary,
	version: "8",
	rules: [
		...(summary.rules ?? []),
		{ id: p.appliedRuleId!, ref: `secops-${p.id}`, action: JSON.parse(p.body).action, enabled: true, description: "", harness: true, ...overrides },
	],
});

describe("expression building", () => {
	it("matches paths broadly for rules that tighten protection: any case, with or without a trailing slash", () => {
		expect(tightPathExpr("/api/")).toBe('starts_with(lower(http.request.uri.path), "/api/")');
		expect(tightPathExpr("/API/Login")).toBe('lower(http.request.uri.path) in {"/api/login" "/api/login/"}');
	});

	it("matches one exact path for rules that loosen protection, and refuses a prefix", () => {
		expect(exactPathExpr("/API/Login")).toBe('http.request.uri.path eq "/API/Login"');
		expect(exactPathExpr("/")).toBe('http.request.uri.path eq "/"');
		expect(() => exactPathExpr("/api/")).toThrow(/is a prefix/);
		expect(() => exactPathExpr("/a//b")).toThrow(/not allowed/);
	});

	it("scopes rules to one lowercase hostname", () => {
		expect(hostExpr(HOST)).toBe(`http.host eq "${HOST}"`);
		for (const bad of ["WWW.example.com", "example", 'a.com" or true', "*.example.com"]) expect(() => hostExpr(bad)).toThrow(/not allowed/);
	});

	it("matches the root path exactly, never as a prefix of every path on the zone", async () => {
		expect(tightPathExpr("/")).toBe('http.request.uri.path eq "/"');
		const root = await build({ ...T1, parameters: { host: HOST, path: "/", fingerprint: JA4 } }, rules("http_ratelimit", RULESET_RL));
		expect(JSON.parse(root.body).expression).toBe(`(http.host eq "${HOST}" and http.request.uri.path eq "/" and cf.bot_management.ja4 eq "${JA4}" and ${T1_AUTOMATED})`);
	});

	it.each(['/x" or true or "', "/x\\", "/a b", "/a\nb", "api", "/a?x=1", "/a)"])("refuses %j", (value) => {
		expect(() => tightPathExpr(value)).toThrow(/not allowed in an expression/);
		expect(() => exactPathExpr(value)).toThrow(/not allowed in an expression/);
	});

	it("refuses a value that fails its format even if quotable", () => {
		expect(() => quote("not-a-ja4", /^t13/)).toThrow();
	});
});

describe("buildProposal", () => {
	it("renders T1 as a new rate limiting rule in Log, with template thresholds", async () => {
		const zoneId = newZone();
		const p = await build(T1, rules("http_ratelimit", RULESET_RL), zoneId);
		expect(p).toMatchObject({
			id: await proposalIdFor(CASE, "log"),
			caseId: CASE,
			zoneId,
			phase: "http_ratelimit",
			rulesetId: RULESET_RL,
			ruleId: null,
			stage: "log",
			operation: "create_rule",
			baselineVersion: "7",
			previousJson: null,
			expiresAt: "2026-12-15T12:00:00.000Z",
		});
		expect(JSON.parse(p.body)).toEqual({
			description: `${HARNESS_PREFIX} case ${CASE} – rate limit JA4 ${JA4} on ${HOST}${PATH}`,
			ref: `secops-${p.id}`,
			// Only likely automated requests are counted: people who share the JA4 never are.
			expression: `(http.host eq "${HOST}" and ${TIGHT} and cf.bot_management.ja4 eq "${JA4}" and cf.bot_management.score lt 30 and not cf.bot_management.verified_bot)`,
			action: "log",
			ratelimit: { characteristics: ["cf.colo.id", "cf.bot_management.ja4"], period: 60, requests_per_period: 30, mitigation_timeout: 600 },
		});
		expect(p.requestSha256).toBe(await requestDigest(toChange(p)));
		expect(p.rationale).toContain("credential_attack");
	});

	it("takes T1's thresholds from settings", async () => {
		const p = await build(T1, rules("http_ratelimit", RULESET_RL), newZone(), { t1: { requestsPerPeriod: 100, period: 120, mitigationTimeout: 3600 } });
		expect(JSON.parse(p.body).ratelimit).toEqual({ characteristics: ["cf.colo.id", "cf.bot_management.ja4"], period: 120, requests_per_period: 100, mitigation_timeout: 3600 });
		expect(p.expectedImpact).toContain("100 per 2 minutes");
	});

	it("renders T2 with a fixed fragment for each signal", async () => {
		const attack = JSON.parse((await build(T2, rules("http_request_firewall_custom", RULESET_CUSTOM))).body);
		// Only the "attack" class: blocking likely_attack (21–50) on the score alone is not recommended.
		expect(attack.expression).toBe(`(http.host eq "${HOST}" and starts_with(lower(http.request.uri.path), "/api/") and cf.waf.score.class eq "attack")`);
		const bots = JSON.parse((await build({ ...T2, parameters: { host: HOST, path: "/api/", signal: "bot_score_low" } }, rules("http_request_firewall_custom", RULESET_CUSTOM))).body);
		expect(bots.expression).toBe(
			`(http.host eq "${HOST}" and starts_with(lower(http.request.uri.path), "/api/") and cf.bot_management.score lt 30 and not cf.bot_management.verified_bot and not cf.bot_management.static_resource)`,
		);
		await expect(build({ ...T2, parameters: { host: HOST, path: "/api/", signal: "always" } }, rules("http_request_firewall_custom", RULESET_CUSTOM))).rejects.toThrow(ProposalError);
	});

	it("renders T3 as a harness execute rule that runs one managed rule in Log", async () => {
		const body = JSON.parse((await build(T3, MANAGED_RULES)).body);
		expect(body).toMatchObject({
			expression: "true",
			action: "execute",
			action_parameters: { id: CLOUDFLARE_MANAGED_RULESET, overrides: { enabled: false, rules: [{ id: MANAGED_RULE, enabled: true, action: "log" }] } },
		});
	});

	it("runs T3 exactly where the team's own deployments run the ruleset", async () => {
		const one = JSON.parse((await build(T3, managedWith({ expression: 'http.host ne "legacy.example.com"' }))).body);
		expect(one.expression).toBe('http.host ne "legacy.example.com"');
		const two = managedWith({ expression: 'http.host eq "a.example.com"' }, { expression: 'http.host eq "b.example.com"' }, { expression: "true", enabled: false });
		expect(JSON.parse((await build(T3, two)).body).expression).toBe('(http.host eq "a.example.com") or (http.host eq "b.example.com")');
	});

	it("refuses T3 for another managed ruleset, an overridden rule, or a scope it cannot see", async () => {
		await expect(build({ ...T3, parameters: { managedRulesetId: OWASP, ruleId: MANAGED_RULE } }, managedWith({ executes: OWASP }))).rejects.toThrow(/Cloudflare Managed Ruleset/);
		// Evidence without the override's fields: assume the team decided.
		await expect(build(T3, managedWith({ overriddenRuleIds: [MANAGED_RULE] }))).rejects.toThrow(/already sets the action of managed rule/);
		await expect(build(T3, managedWith({ overriddenRuleIds: [MANAGED_RULE], overrides: { rules: [{ id: MANAGED_RULE, action: "log" }] } }))).rejects.toThrow(
			/already sets the action of managed rule/,
		);
		await expect(build(T3, managedWith({ overriddenRuleIds: [MANAGED_RULE], overrides: { rules: [{ id: MANAGED_RULE, enabled: false }] } }))).rejects.toThrow(/or disables it/);
		await expect(build(T3, managedWith({ expression: undefined, expressionOmitted: true }))).rejects.toThrow(/scope of your deployment/);
		await expect(build(T3, managedWith({ expression: 'http.request.uri.query contains "token=[redacted]"' }))).rejects.toThrow(/scope of your deployment/);
		await expect(build(T3, { ...MANAGED_RULES, ruleCount: 41 })).rejects.toThrow(/does not list every/);
	});

	it("runs T3 for a rule that logs because of a ruleset or tag override, or a rule override that only enables it", async () => {
		const rulesetLog = await build(T3, managedWith({ overriddenRuleIds: [], overrides: { action: "log" } }));
		expect(JSON.parse(rulesetLog.body).action_parameters.overrides.rules).toEqual([{ id: MANAGED_RULE, enabled: true, action: "log" }]);
		expect(rulesetLog.expectedImpact).toContain("runs the whole ruleset in log, a ruleset override) stays as it is");
		const enabledOnly = await build(T3, managedWith({ overriddenRuleIds: [MANAGED_RULE], overrides: { action: "log", rules: [{ id: MANAGED_RULE, enabled: true }] } }));
		expect(enabledOnly.template).toBe("T3_managed_rule_override");
		const tag = await build(T3, managedWith({ overrides: { categories: [{ category: "php", action: "log" }] } }));
		expect(tag.expectedImpact).not.toContain("ruleset override");
	});

	it("refuses T3 when the managed ruleset is not deployed, or a harness rule already covers it", async () => {
		await expect(build(T3, rules("http_request_firewall_managed", RULESET_MANAGED))).rejects.toThrow(/is not deployed/);
		const covered = rules("http_request_firewall_managed", RULESET_MANAGED, [
			...MANAGED_RULES.rules!,
			{ id: "c".repeat(32), ref: "secops-x", action: "execute", enabled: true, description: "", harness: true, executes: CLOUDFLARE_MANAGED_RULESET, overriddenRuleIds: [MANAGED_RULE] },
		]);
		await expect(build(T3, covered)).rejects.toThrow(/already covered/);
	});

	it("renders T4 as a logged skip placed before the managed ruleset's execute rule", async () => {
		const body = JSON.parse((await build(T4, MANAGED_RULES)).body);
		expect(body).toMatchObject({
			expression: `(http.host eq "${HOST}" and http.request.uri.path eq "${PATH}")`,
			action: "skip",
			action_parameters: { rules: { [CLOUDFLARE_MANAGED_RULESET]: [MANAGED_RULE] } },
			logging: { enabled: true },
			position: { before: MANAGED_EXECUTE_RULE },
		});
	});

	it("keeps the managed rule for attacks where the plan has WAF attack score, and refuses a prefix path", async () => {
		const expression = async (plan: ZonePlanBody | null) => JSON.parse((await build(T4, MANAGED_RULES, newZone(), { plan })).body).expression;
		const guarded = `(http.host eq "${HOST}" and http.request.uri.path eq "${PATH}" and ${T4_ATTACK_GUARD})`;
		expect(await expression({ plan: "enterprise", enterprise: true })).toBe(guarded);
		expect(await expression({ plan: "business", enterprise: false })).toBe(guarded);
		expect(await expression({ plan: "pro", enterprise: false })).not.toContain("cf.waf.score");
		expect(await expression(null)).not.toContain("cf.waf.score");
		await expect(build({ ...T4, parameters: { ...T4.parameters, path: "/api/" } }, MANAGED_RULES)).rejects.toThrow(/is a prefix/);
	});

	it("refuses to build without a checked entry point ruleset", async () => {
		await expect(build(T1, null)).rejects.toThrow(/was not checked/);
		await expect(build(T1, { phase: "http_ratelimit", exists: false })).rejects.toThrow(/never creates rulesets/);
	});

	it("re-checks parameter formats at render time", async () => {
		await expect(build({ ...T1, parameters: { host: HOST, path: PATH, fingerprint: `${JA4}" or true` } }, rules("http_ratelimit", RULESET_RL))).rejects.toThrow(ProposalError);
		await expect(build({ ...T1, parameters: { host: `${HOST}" or true`, path: PATH, fingerprint: JA4 } }, rules("http_ratelimit", RULESET_RL))).rejects.toThrow(ProposalError);
		await expect(build({ ...T1, parameters: { host: HOST, path: PATH, fingerprint: SAFE.ja4 } }, rules("http_ratelimit", RULESET_RL))).resolves.toBeTruthy();
	});
});

describe("chooseCandidate and proposal IDs", () => {
	it("picks the narrowest allowed candidate", () => {
		const f = { ...finding(T3), candidates: [T3, T1, T2] };
		expect(chooseCandidate(f, ["T2_custom_rule_path_signal", "T1_ratelimit_fingerprint_path"])).toEqual({ candidate: T1, skipped: [] });
		expect(chooseCandidate(f, [])).toEqual({ candidate: null, skipped: [] });
	});

	it("skips templates that start in Log on zones without an Enterprise plan", () => {
		const all = ["T1_ratelimit_fingerprint_path", "T2_custom_rule_path_signal", "T3_managed_rule_override", "T4_false_positive_exception"] as const;
		const f = { ...finding(T1), candidates: [T1, T2, T4] };
		const pro = chooseCandidate(f, all, { plan: "pro", enterprise: false });
		expect(pro.candidate).toBe(T4);
		expect(pro.skipped).toEqual([
			expect.stringMatching(/^T1_ratelimit_fingerprint_path .*Enterprise plan \(zone plan: pro\)$/),
			expect.stringMatching(/^T2_custom_rule_path_signal starts as a custom rule in Log/),
		]);
		expect(chooseCandidate({ ...f, candidates: [T3] }, all, { plan: "business", enterprise: false })).toMatchObject({ candidate: null, skipped: [expect.stringMatching(/^T3/)] });
		expect(chooseCandidate(f, all, { plan: "enterprise", enterprise: true })).toEqual({ candidate: T1, skipped: [] });
		// Plan unknown: nothing is skipped; the dry run is still the check.
		expect(chooseCandidate(f, all, null)).toEqual({ candidate: T1, skipped: [] });
	});

	it("derives stable, UUID-shaped proposal IDs per case and stage", async () => {
		const a = await proposalIdFor(CASE, "log");
		expect(a).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
		expect(await proposalIdFor(CASE, "log")).toBe(a);
		expect(await proposalIdFor(CASE, "block")).not.toBe(a);
	});
});

describe("promotionOf and rollbackOf", () => {
	it("promotes T1 by PATCHing the same rule to block, keeping the Log body as previous_json", async () => {
		const log = applied(await build(T1, rules("http_ratelimit", RULESET_RL)));
		const block = (await promotionOf(log, { rules: liveWith(rules("http_ratelimit", RULESET_RL), log), now: NOW }))!;
		expect(block).toMatchObject({ stage: "block", operation: "patch_rule", ruleId: log.appliedRuleId, baselineVersion: "8", expiresAt: log.expiresAt });
		expect(JSON.parse(block.body)).toEqual({ ...JSON.parse(log.body), action: "block" });
		expect(block.previousJson).toBe(log.body);
		expect(block.requestSha256).toBe(await requestDigest(toChange(block)));
	});

	it("promotes T2's bot score signal to Managed Challenge, and its attack signal to Block", async () => {
		const custom = () => rules("http_request_firewall_custom", RULESET_CUSTOM);
		const promote = async (signal: string) => {
			const log = applied(await build({ ...T2, parameters: { host: HOST, path: "/api/", signal } }, custom()));
			return (await promotionOf(log, { rules: liveWith(custom(), log), now: NOW }))!;
		};
		const bots = await promote("bot_score_low");
		expect(JSON.parse(bots.body).action).toBe("managed_challenge");
		expect(bots.expectedImpact).toMatch(/Managed Challenge.*API clients/);
		expect(JSON.parse((await promote("waf_attack")).body).action).toBe("block");
	});

	it("promotes a Log rule from before the signals were renamed to Block, as before", async () => {
		const log = applied(await build(T2, rules("http_request_firewall_custom", RULESET_CUSTOM)));
		const legacy = { ...log, parameters: { ...log.parameters, signal: "waf_attack_score" } };
		const block = (await promotionOf(legacy, { rules: liveWith(rules("http_request_firewall_custom", RULESET_CUSTOM), legacy), now: NOW }))!;
		expect(JSON.parse(block.body).action).toBe("block");
	});

	it("promotes T3 by changing only the override action", async () => {
		const log = applied(await build(T3, MANAGED_RULES));
		const block = (await promotionOf(log, { rules: liveWith(MANAGED_RULES, log), now: NOW }))!;
		expect(JSON.parse(block.body).action_parameters.overrides.rules).toEqual([{ id: MANAGED_RULE, enabled: true, action: "block" }]);
	});

	it("has no Block stage for T4, and drops position on rollback", async () => {
		const log = applied(await build(T4, MANAGED_RULES));
		expect(await promotionOf(log, { rules: liveWith(MANAGED_RULES, log), now: NOW })).toBeNull();
		const back = await rollbackOf(log, { caseId: CASE, currentBody: log.body, rules: liveWith(MANAGED_RULES, log), now: NOW });
		const body = JSON.parse(back.body);
		expect(body.position).toBeUndefined();
		expect(body.enabled).toBe(false);
	});

	it("rolls back by disabling the rule and keeping it as previous_json", async () => {
		const log = applied(await build(T1, rules("http_ratelimit", RULESET_RL)));
		const back = await rollbackOf(log, { caseId: CASE, currentBody: log.body, rules: liveWith(rules("http_ratelimit", RULESET_RL), log), now: NOW });
		expect(back).toMatchObject({ stage: "rollback", operation: "patch_rule", ruleId: log.appliedRuleId, expiresAt: null });
		expect(JSON.parse(back.body)).toEqual({ ...JSON.parse(log.body), enabled: false });
		expect(JSON.parse(back.previousJson!)).toEqual(JSON.parse(log.body));
	});

	it("reports nothing to do when the rule is gone or already disabled", async () => {
		const log = applied(await build(T1, rules("http_ratelimit", RULESET_RL)));
		const gone = rollbackOf(log, { caseId: CASE, currentBody: log.body, rules: rules("http_ratelimit", RULESET_RL), now: NOW });
		await expect(gone).rejects.toMatchObject({ kind: "nothing_to_do" });
		const disabled = rollbackOf(log, {
			caseId: CASE,
			currentBody: log.body,
			rules: liveWith(rules("http_ratelimit", RULESET_RL), log, { enabled: false }),
			now: NOW,
		});
		await expect(disabled).rejects.toMatchObject({ kind: "nothing_to_do" });
	});

	it("refuses to promote a rule that was never applied or is no longer the harness's", async () => {
		const log = await build(T1, rules("http_ratelimit", RULESET_RL));
		await expect(promotionOf(log, { rules: rules("http_ratelimit", RULESET_RL), now: NOW })).rejects.toThrow(/not applied/);
		const done = applied(log);
		await expect(promotionOf(done, { rules: liveWith(rules("http_ratelimit", RULESET_RL), done, { harness: false }), now: NOW })).rejects.toThrow(/no longer a harness rule/);
	});
});

describe("broker contract: every rendered request passes the broker's static policy", () => {
	const settings = (zoneId: string) => ({ managedZones: new Set([zoneId]), accountId: null, prefix: HARNESS_PREFIX, maxChangesPerHour: 3, maxActiveRulesPerPhase: 10, mode: "apply" as const });

	it.each([
		["T1", T1, () => rules("http_ratelimit", RULESET_RL)],
		["T2", T2, () => rules("http_request_firewall_custom", RULESET_CUSTOM)],
		["T2 bot score", { ...T2, parameters: { ...T2.parameters, signal: "bot_score_low" } }, () => rules("http_request_firewall_custom", RULESET_CUSTOM)],
		["T3", T3, () => MANAGED_RULES],
		["T4", T4, () => MANAGED_RULES],
	] as const)("%s: Log, Block and Rollback", async (_name, candidate, summary) => {
		const zoneId = newZone();
		const log = await build(candidate, summary(), zoneId);
		expect(() => assertAllowed(toChange(log), settings(zoneId))).not.toThrow();
		const done = applied(log);
		const live = liveWith(summary(), done);
		const block = await promotionOf(done, { rules: live, now: NOW });
		if (block) expect(() => assertAllowed(toChange(block), settings(zoneId))).not.toThrow();
		const back = await rollbackOf(done, { caseId: CASE, currentBody: done.body, rules: live, now: NOW });
		expect(() => assertAllowed(toChange(back), settings(zoneId))).not.toThrow();
		// An expiry case rolls back under its own case ID; the broker requires it in the description.
		const expiryCase = crypto.randomUUID();
		const expiry = await rollbackOf(done, { caseId: expiryCase, currentBody: block?.body ?? done.body, rules: live, now: NOW });
		expect(() => assertAllowed(toChange(expiry), settings(zoneId))).not.toThrow();
	});
});

describe("existing rules and large rulesets", () => {
	it("proposes nothing when an enabled harness rule with the same expression is already live", async () => {
		const first = await build(T1, rules("http_ratelimit", RULESET_RL));
		const expression = JSON.parse(first.body).expression as string;
		const live = (enabled: boolean) =>
			rules("http_ratelimit", RULESET_RL, [{ id: "e".repeat(32), ref: "secops-other", action: "log", enabled, description: "", harness: true, expression }]);
		await expect(build(T1, live(true))).rejects.toMatchObject({ kind: "nothing_to_do", message: expect.stringContaining("e".repeat(32)) });
		await expect(build(T1, live(false))).resolves.toBeTruthy();
	});

	it("refuses to build against a summary that was dropped for its size", async () => {
		const dropped = { truncated: true, note: "summary exceeded 16 KiB and was dropped; see the raw item" } as unknown as RulesSummary;
		await expect(build(T1, dropped)).rejects.toThrow(/too large to keep in the evidence summary/);
	});

	it("keeps a ruleset summary within its budget, and never drops an enabled harness rule", () => {
		const context = Array.from({ length: 40 }, (_, i) => ({ id: i.toString(16).padStart(32, "a"), action: "block", description: "x".repeat(120), expression: "true" }));
		const harness = Array.from({ length: 60 }, (_, i) => ({
			id: i.toString(16).padStart(32, "b"),
			ref: `secops-${i}`,
			action: "log",
			enabled: i % 2 === 0,
			description: `${HARNESS_PREFIX} case ${"c".repeat(36)} – ${"y".repeat(60)}`,
			expression: `(http.request.uri.path eq "/p${i}" and cf.bot_management.ja4 eq "${JA4}")`,
		}));
		const summary = summarizeRuleset("http_ratelimit", { id: RULESET_RL, version: 9, rules: [...context, ...harness] });
		expect(new TextEncoder().encode(JSON.stringify(summary)).length).toBeLessThanOrEqual(RULES_SUMMARY_BUDGET);
		expect(summary.omittedRules).toBeGreaterThan(0);
		const kept = new Set(summary.rules!.map((r) => r.id));
		for (const r of harness.filter((h) => h.enabled)) expect(kept.has(r.id)).toBe(true);
		expect(summary).toMatchObject({ exists: true, rulesetId: RULESET_RL, version: "9", ruleCount: 100, harnessRuleCount: 60 });
	});
});
