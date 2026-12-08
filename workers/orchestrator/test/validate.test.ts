// Validation in code (build spec 5.3) and deterministic synthesis.
import { describe, expect, it } from "vitest";
import type { ValidatedAnalysis } from "@secops/shared";
import { noCandidateReason, synthesize } from "../src/analyze/synthesis.ts";
import { traffic } from "../src/analyze/specialists/traffic.ts";
import { configuration } from "../src/analyze/specialists/configuration.ts";
import { exposure } from "../src/analyze/specialists/exposure.ts";
import { validateOutput, type ManifestEntry } from "../src/validate.ts";
import { CLOUDFLARE_MANAGED_RULESET, JA4, MANAGED_RULE, PATH, output } from "./helpers.ts";

const ITEMS: ManifestEntry[] = [
	{ id: "ev-security-events", status: "match", summary: { topPaths: [{ value: PATH, count: 900 }], topJa4: [{ value: JA4, count: 1150 }] } },
	{ id: "ev-traffic-baseline", status: "no_match", summary: { totalRequests: 0 } },
	{ id: "ev-impact", status: "absence_supported", summary: { totalMatches: 0 } },
	{ id: "ev-threat-events", status: "not_checked", summary: { status: "not_checked", reason: "not entitled" } },
	{ id: "ev-other", status: "match", summary: { topPaths: [{ value: "/admin", count: 3 }] } },
];

const META = { promptVersion: "traffic-v1", model: "@cf/test", packageVersion: 1 };
const claim = (evidence_ids: string[], assertion: "present" | "absent" = "present") => ({
	text: "One JA4 dominates /api/login.",
	assertion,
	evidence_ids,
	confidence: "high" as const,
});
const run = (raw: string | null, specialist: { name: string; templates: readonly string[] } = traffic) =>
	validateOutput({ raw, items: ITEMS, specialist: specialist as typeof traffic, meta: META });

describe("validateOutput", () => {
	it("keeps a claim that cites a match item and accepts parameters found in it", () => {
		const result = run(
			output({
				claims: [claim(["ev-security-events"])],
				classification: "credential_attack",
				recommended_template: "T1_ratelimit_fingerprint_path",
				parameters: { path: PATH, fingerprint: JA4 },
			}),
		);
		expect(result.rejected).toBeUndefined();
		expect(result.claims).toHaveLength(1);
		expect(result.recommendedTemplate).toBe("T1_ratelimit_fingerprint_path");
		expect(result.parameters).toEqual({ path: PATH, fingerprint: JA4 });
	});

	it.each([
		[[], "cites no evidence"],
		[["ev-made-up"], "cites unknown evidence ID ev-made-up"],
		[["ev-security-events", "ev-threat-events"], "relies on not_checked evidence ev-threat-events"],
		[["ev-traffic-baseline"], "a presence claim needs at least one match item"],
	])("drops a claim citing %j: %s", (ids, reason) => {
		const result = run(output({ claims: [claim(ids)], classification: "credential_attack" }));
		expect(result.claims).toEqual([]);
		expect(result.dropped[0]?.reason).toBe(reason);
		// No surviving claim: the specialist reports insufficient evidence.
		expect(result.classification).toBe("insufficient_evidence");
	});

	it("accepts absence only from absence_supported evidence", () => {
		const fromNoMatch = run(output({ claims: [claim(["ev-traffic-baseline"], "absent")], classification: "benign_automation" }));
		expect(fromNoMatch.dropped[0]?.reason).toBe("an absence claim may cite only absence_supported evidence");
		const fromAbsence = run(output({ claims: [claim(["ev-impact"], "absent")], classification: "benign_automation" }));
		expect(fromAbsence.claims).toHaveLength(1);
	});

	it("drops bad claims one by one and keeps the rest", () => {
		const result = run(output({ claims: [claim(["ev-security-events"]), claim(["ev-threat-events"]), { text: 42 } as never] }));
		expect(result.claims).toHaveLength(1);
		expect(result.dropped.map((d) => d.reason)).toEqual(["relies on not_checked evidence ev-threat-events", "malformed claim"]);
	});

	it.each([
		["not JSON", "output is not valid JSON"],
		["  ", "the model returned an empty answer"],
		[JSON.stringify({ claims: [], classification: "credential_attack", recommended_template: null, parameters: {}, tools: ["fetch"] }), "output does not match the schema"],
		[JSON.stringify({ claims: [], classification: "make_it_block", recommended_template: null, parameters: {} }), "output does not match the schema: classification"],
		[JSON.stringify({ claims: [], classification: "api_abuse", recommended_template: "T9_delete_zone", parameters: {} }), "output does not match the schema: recommended_template"],
	])("rejects the whole output for %s", (raw, reason) => {
		const result = run(raw);
		expect(result.rejected).toContain(reason);
		expect(result.recommendedTemplate).toBeNull();
	});

	it("records a failed model call as rejected", () => {
		expect(validateOutput({ raw: null, failure: "model call failed: 503", items: ITEMS, specialist: traffic, meta: META }).rejected).toBe(
			"model call failed: 503",
		);
	});

	it("refuses a template outside the specialist's allow-list", () => {
		const result = run(
			output({
				claims: [claim(["ev-security-events"])],
				classification: "exploit_attempt",
				recommended_template: "T3_managed_rule_override",
				parameters: { managedRulesetId: "a".repeat(32), ruleId: "b".repeat(32) },
			}),
		);
		expect(result.claims).toHaveLength(1);
		expect(result.recommendedTemplate).toBeNull();
		expect(result.dropped.at(-1)?.reason).toBe("specialist traffic may not recommend T3_managed_rule_override");
	});

	it("refuses parameters with a bad format, including expression injection", () => {
		const injected = run(
			output({
				claims: [claim(["ev-security-events"])],
				classification: "credential_attack",
				recommended_template: "T1_ratelimit_fingerprint_path",
				parameters: { path: '/x" or true or "', fingerprint: JA4 },
			}),
		);
		expect(injected.recommendedTemplate).toBeNull();
		expect(injected.dropped.at(-1)?.reason).toBe("T1_ratelimit_fingerprint_path parameter path has an invalid format");
		const extra = run(
			output({
				claims: [claim(["ev-security-events"])],
				classification: "credential_attack",
				recommended_template: "T1_ratelimit_fingerprint_path",
				parameters: { path: PATH, fingerprint: JA4, requests_per_period: "1" },
			}),
		);
		expect(extra.dropped.at(-1)?.reason).toContain("expects parameters fingerprint, path");
	});

	it("refuses a parameter value that is not in the evidence the claims cite", () => {
		// "/admin" exists, but only in an item no valid claim cites.
		const result = run(
			output({
				claims: [claim(["ev-security-events"])],
				classification: "credential_attack",
				recommended_template: "T1_ratelimit_fingerprint_path",
				parameters: { path: "/admin", fingerprint: JA4 },
			}),
		);
		expect(result.recommendedTemplate).toBeNull();
		expect(result.dropped.at(-1)?.reason).toBe("parameter path does not appear in the cited evidence");
	});

	it("takes a Zero Wire T3 rule ID only from the matched-rules item, never from the rule's name in the briefing", () => {
		const items: ManifestEntry[] = [
			{ id: "ev-zero-wire", status: "match", summary: { wafRules: [{ name: "Example - CVE:CVE-2026-0001", cves: ["CVE-2026-0001"], defaultAction: "log" }], ruleIdsMentioned: [] } },
			{
				id: "ev-zero-wire-rules",
				status: "match",
				summary: { matches: [{ name: "Example - CVE:CVE-2026-0001", managedRulesetId: CLOUDFLARE_MANAGED_RULESET, ruleId: MANAGED_RULE, matchedBy: "description" }] },
			},
		];
		const t3 = (evidence_ids: string[]) =>
			validateOutput({
				raw: output({
					claims: [claim(evidence_ids)],
					classification: "exploit_attempt",
					recommended_template: "T3_managed_rule_override",
					parameters: { managedRulesetId: CLOUDFLARE_MANAGED_RULESET, ruleId: MANAGED_RULE },
				}),
				items,
				specialist: exposure,
				meta: { ...META, promptVersion: exposure.promptVersion },
			});
		const fromName = t3(["ev-zero-wire"]);
		expect(fromName.recommendedTemplate).toBeNull();
		expect(fromName.dropped.at(-1)?.reason).toBe("parameter managedRulesetId does not appear in the cited evidence");
		expect(t3(["ev-zero-wire", "ev-zero-wire-rules"])).toMatchObject({
			recommendedTemplate: "T3_managed_rule_override",
			parameters: { managedRulesetId: CLOUDFLARE_MANAGED_RULESET, ruleId: MANAGED_RULE },
		});
	});

	it("accepts choice parameters from the catalog without evidence", () => {
		const result = run(
			output({
				claims: [claim(["ev-security-events"])],
				classification: "automated_scanning",
				recommended_template: "T2_custom_rule_path_signal",
				parameters: { path: PATH, signal: "bot_score_low" },
			}),
		);
		expect(result.recommendedTemplate).toBe("T2_custom_rule_path_signal");
	});
});

const analysis = (o: Partial<ValidatedAnalysis>): ValidatedAnalysis => ({
	specialist: "traffic",
	promptVersion: "v1",
	model: "m",
	packageVersion: 1,
	claims: [claim(["ev-security-events"])],
	dropped: [],
	classification: "automated_scanning",
	recommendedTemplate: null,
	parameters: {},
	...o,
});

describe("synthesize", () => {
	it("picks the most serious classification and orders candidates narrowest first", () => {
		const finding = synthesize([
			analysis({ classification: "automated_scanning", recommendedTemplate: "T2_custom_rule_path_signal", parameters: { path: PATH, signal: "bot_score_low" } }),
			analysis({
				specialist: "configuration",
				classification: "exploit_attempt",
				recommendedTemplate: "T3_managed_rule_override",
				parameters: { managedRulesetId: "a".repeat(32), ruleId: "b".repeat(32) },
			}),
			analysis({ specialist: "intelligence", classification: "benign_automation" }),
		]);
		expect(finding.classification).toBe("exploit_attempt");
		expect(finding.candidates.map((c) => c.template)).toEqual(["T3_managed_rule_override", "T2_custom_rule_path_signal"]);
		expect(finding.template).toBe("T3_managed_rule_override");
		expect(finding.recommendedBy).toBe("configuration");
		expect(finding.claims.map((c) => c.specialist)).toEqual(["traffic", "configuration", "intelligence"]);
	});

	it("offers an exception (T4) only for false positives, and controls only for attacks", () => {
		const t4 = analysis({
			specialist: "configuration",
			classification: "false_positive",
			recommendedTemplate: "T4_false_positive_exception",
			parameters: { path: PATH, managedRulesetId: "a".repeat(32), ruleId: "b".repeat(32) },
		});
		expect(synthesize([t4]).template).toBe("T4_false_positive_exception");
		const withAttack = synthesize([t4, analysis({ classification: "credential_attack" })]);
		expect(withAttack.classification).toBe("credential_attack");
		expect(withAttack.candidates).toEqual([]);
		const benign = synthesize([analysis({ classification: "benign_automation", recommendedTemplate: "T2_custom_rule_path_signal", parameters: { path: PATH, signal: "bot_score_low" } })]);
		expect(benign.candidates).toEqual([]);
	});

	it("says why nothing can be proposed: no recommendation, or each one passed over and why", () => {
		const none = synthesize([analysis({}), analysis({ specialist: "configuration", classification: "insufficient_evidence" })]);
		expect(none.passedOver).toBeUndefined();
		expect(noCandidateReason(none)).toBe("no specialist recommended a rule change; the findings are the report");

		const dropped = synthesize([
			analysis({
				dropped: [{ claim: { recommended_template: "T1_ratelimit_fingerprint_path", parameters: { path: PATH, fingerprint: JA4 } }, reason: "parameter fingerprint does not appear in the cited evidence" }],
			}),
			analysis({ specialist: "configuration", classification: "automated_scanning", recommendedTemplate: "T4_false_positive_exception", parameters: { path: PATH, managedRulesetId: "a".repeat(32), ruleId: "b".repeat(32) } }),
		]);
		expect(dropped.candidates).toEqual([]);
		expect(noCandidateReason(dropped)).toBe(
			"no recommended rule change could be used: traffic recommended T1_ratelimit_fingerprint_path, dropped by validation: parameter fingerprint does not appear in the cited evidence; " +
				"configuration recommended T4_false_positive_exception, which does not fit the classification automated_scanning",
		);
		// A dropped claim that is not a recommendation is not a passed-over recommendation.
		expect(synthesize([analysis({ dropped: [{ claim: { text: "x" }, reason: "cites unknown evidence" }] })]).passedOver).toBeUndefined();
		expect(noCandidateReason({ passedOver: Array(20).fill("x".repeat(60)) }).length).toBe(500);
	});

	it("ignores rejected analyses and reports insufficient evidence when nothing is left", () => {
		const finding = synthesize([analysis({ rejected: "output is not valid JSON" }), analysis({ claims: [] })]);
		expect(finding).toMatchObject({ classification: "insufficient_evidence", claims: [], template: null, candidates: [] });
	});

	it("deduplicates identical recommendations and unions the evidence", () => {
		const rec = { classification: "credential_attack" as const, recommendedTemplate: "T1_ratelimit_fingerprint_path" as const, parameters: { path: PATH, fingerprint: JA4 } };
		const finding = synthesize([analysis(rec), analysis({ ...rec, specialist: "configuration", claims: [claim(["ev-rules-ratelimit", "ev-security-events"])] })]);
		expect(finding.candidates).toHaveLength(1);
		expect(finding.evidenceIds).toEqual(["ev-rules-ratelimit", "ev-security-events"]);
	});

	it("uses the configuration specialist's allow-list too", () => {
		expect(configuration.templates).toEqual(["T3_managed_rule_override", "T4_false_positive_exception"]);
	});
});
