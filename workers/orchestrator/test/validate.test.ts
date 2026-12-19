// Validation in code (build spec 5.3) and deterministic synthesis.
import { describe, expect, it } from "vitest";
import type { ValidatedAnalysis } from "@secops/shared";
import { noCandidateReason, synthesize } from "../src/analyze/synthesis.ts";
import { traffic } from "../src/analyze/specialists/traffic.ts";
import { configuration } from "../src/analyze/specialists/configuration.ts";
import { exposure } from "../src/analyze/specialists/exposure.ts";
import { allowlistedTraffic, ruleSources, validateOutput, type ManifestEntry } from "../src/validate.ts";
import { CLOUDFLARE_MANAGED_RULESET, HOST, JA4, MANAGED_RULE, PATH, output } from "./helpers.ts";

const OTHER_JA4 = "t13d1517h2_8daaf6152771_b0da82dd1658";
const ITEMS: ManifestEntry[] = [
	{
		id: "ev-security-events",
		status: "match",
		summary: { topPaths: [{ value: PATH, count: 900 }], topJa4: [{ value: JA4, count: 1150 }], topHosts: [{ value: HOST, count: 1200 }] },
	},
	{
		id: "ev-security-events-joint",
		status: "match",
		summary: {
			hostPathJa4: [
				{ host: HOST, path: PATH, ja4: JA4, action: "log", count: 880, share: 0.73 },
				{ host: HOST, path: "/search", ja4: OTHER_JA4, action: "log", count: 40, share: 0.03 },
			],
			hostPathRule: [{ host: HOST, path: "/upload", ruleId: MANAGED_RULE, action: "block", count: 12, share: 0.01 }],
		},
	},
	{
		id: "ev-split",
		status: "match",
		// PATH and JA4 both appear, but never in the same row.
		summary: { hostPathJa4: [{ host: HOST, path: PATH, ja4: OTHER_JA4, count: 5 }, { host: HOST, path: "/search", ja4: JA4, count: 5 }] },
	},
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
				claims: [claim(["ev-security-events", "ev-security-events-joint"])],
				classification: "credential_attack",
				recommended_template: "T1_ratelimit_fingerprint_path",
				parameters: { host: HOST, path: PATH, fingerprint: JA4 },
			}),
		);
		expect(result.rejected).toBeUndefined();
		expect(result.claims).toHaveLength(1);
		expect(result.recommendedTemplate).toBe("T1_ratelimit_fingerprint_path");
		expect(result.parameters).toEqual({ host: HOST, path: PATH, fingerprint: JA4 });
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
				parameters: { host: HOST, path: '/x" or true or "', fingerprint: JA4 },
			}),
		);
		expect(injected.recommendedTemplate).toBeNull();
		expect(injected.dropped.at(-1)?.reason).toBe("T1_ratelimit_fingerprint_path parameter path has an invalid format");
		const extra = run(
			output({
				claims: [claim(["ev-security-events"])],
				classification: "credential_attack",
				recommended_template: "T1_ratelimit_fingerprint_path",
				parameters: { host: HOST, path: PATH, fingerprint: JA4, requests_per_period: "1" },
			}),
		);
		expect(extra.dropped.at(-1)?.reason).toContain("expects parameters fingerprint, host, path");
	});

	it("refuses a parameter value that is not in the evidence the claims cite", () => {
		// "/admin" exists, but only in an item no valid claim cites.
		const result = run(
			output({
				claims: [claim(["ev-security-events"])],
				classification: "credential_attack",
				recommended_template: "T1_ratelimit_fingerprint_path",
				parameters: { host: HOST, path: "/admin", fingerprint: JA4 },
			}),
		);
		expect(result.recommendedTemplate).toBeNull();
		expect(result.dropped.at(-1)?.reason).toBe("parameter path does not appear in the cited evidence");
	});

	it.each([
		[["ev-security-events"], "separate top lists"],
		[["ev-split"], "different rows of the joint item"],
	])("refuses parameters that only appear in %j (%s), never together", (ids) => {
		const result = run(
			output({
				claims: [claim(ids)],
				classification: "credential_attack",
				recommended_template: "T1_ratelimit_fingerprint_path",
				parameters: { host: HOST, path: PATH, fingerprint: JA4 },
			}),
		);
		expect(result.recommendedTemplate).toBeNull();
		expect(result.dropped.at(-1)?.reason).toBe("parameters host, path, fingerprint do not occur together in one row of the cited evidence");
	});

	it("takes a T4 exception's host, exact path and rule from one row", () => {
		const t4 = (path: string) =>
			validateOutput({
				raw: output({
					claims: [claim(["ev-security-events-joint", "ev-rules-managed"])],
					classification: "false_positive",
					recommended_template: "T4_false_positive_exception",
					parameters: { host: HOST, path, managedRulesetId: CLOUDFLARE_MANAGED_RULESET, ruleId: MANAGED_RULE },
				}),
				items: [...ITEMS, { id: "ev-rules-managed", status: "match", summary: { rules: [{ executes: CLOUDFLARE_MANAGED_RULESET }] } }],
				specialist: configuration,
				meta: META,
			});
		expect(t4("/upload").recommendedTemplate).toBe("T4_false_positive_exception");
		expect(t4(PATH).dropped.at(-1)?.reason).toBe("parameters host, path, ruleId do not occur together in one row of the cited evidence");
		expect(t4("/upload/").dropped.at(-1)?.reason).toBe(
			"T4_false_positive_exception parameter path has an invalid format (expected one exact path, without a trailing slash)",
		);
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

	describe("T2's signal", () => {
		const BOTS: ManifestEntry = {
			id: "ev-client-bots",
			status: "match",
			summary: {
				lowScore: [{ host: HOST, path: PATH, ja4: JA4, action: "log", count: 700 }],
				verifiedBots: [{ host: HOST, path: "/search", verifiedBotCategory: "Search Engine Crawler", action: "log", count: 90 }],
			},
		};
		const ATTACKS: ManifestEntry = { id: "ev-waf-attack-score", status: "match", summary: { attackScore: [{ host: HOST, path: "/upload", action: "block", count: 12 }] } };
		const t2 = (signal: string, path: string, cites: string[]) =>
			validateOutput({
				raw: output({
					claims: [claim(["ev-security-events-joint", ...cites])],
					classification: "automated_scanning",
					recommended_template: "T2_custom_rule_path_signal",
					parameters: { host: HOST, path, signal },
				}),
				items: [...ITEMS, BOTS, ATTACKS],
				specialist: traffic,
				meta: META,
			});

		it("accepts a signal the cited evidence shows on that host and path", () => {
			expect(t2("bot_score_low", PATH, ["ev-client-bots"]).recommendedTemplate).toBe("T2_custom_rule_path_signal");
			expect(t2("waf_attack", "/upload", ["ev-waf-attack-score"]).recommendedTemplate).toBe("T2_custom_rule_path_signal");
		});

		it("refuses a signal nothing shows: another path, the other signal, verified bots only, or not cited", () => {
			for (const [signal, path, cites, item] of [
				["waf_attack", PATH, ["ev-waf-attack-score", "ev-client-bots"], "ev-waf-attack-score"],
				["bot_score_low", "/upload", ["ev-client-bots", "ev-waf-attack-score"], "ev-client-bots"],
				// /search has only verified bots, which the rule's expression leaves out.
				["bot_score_low", "/search", ["ev-client-bots"], "ev-client-bots"],
				["bot_score_low", PATH, [], "ev-client-bots"],
			] as const) {
				const result = t2(signal, path, [...cites]);
				expect(result.recommendedTemplate, `${signal} ${path}`).toBeNull();
				expect(result.dropped.at(-1)?.reason).toBe(`signal ${signal} is not shown for host ${HOST} and path ${path} in a cited ${item}`);
			}
		});
	});

	describe("earlier cases (ev-case-history)", () => {
		const OLD_PATH = "/old-login";
		const HISTORY: ManifestEntry = {
			id: "ev-case-history",
			status: "match",
			summary: { cases: [{ outcome: "not_approved", proposed: { template: "T1_ratelimit_fingerprint_path", parameters: { host: HOST, path: OLD_PATH, fingerprint: JA4 }, decision: "rejected" } }] },
		};
		const withHistory = (raw: string) => validateOutput({ raw, items: [...ITEMS, HISTORY], specialist: traffic, meta: META });

		it("never takes template parameters from an earlier case, even when one row holds them all", () => {
			const result = withHistory(
				output({
					claims: [claim(["ev-case-history", "ev-security-events-joint"])],
					classification: "credential_attack",
					recommended_template: "T1_ratelimit_fingerprint_path",
					parameters: { host: HOST, path: OLD_PATH, fingerprint: JA4 },
				}),
			);
			expect(result.claims).toHaveLength(1);
			expect(result.recommendedTemplate).toBeNull();
			expect(result.dropped.at(-1)?.reason).toBe("parameter path does not appear in the cited evidence");
		});

		it("drops a claim that rests on earlier cases alone", () => {
			const result = withHistory(output({ claims: [claim(["ev-case-history"]), claim(["ev-case-history", "ev-traffic-baseline"])], classification: "credential_attack" }));
			expect(result.claims).toEqual([]);
			expect(result.classification).toBe("insufficient_evidence");
			expect(result.dropped.map((d) => d.reason)).toEqual([
				"cites only ev-case-history, which says nothing about this case's window",
				// The other item is no_match: a match in an earlier case does not stand in for one here.
				"a presence claim needs at least one match item",
			]);
		});
	});
});

describe("rules that are not managed rules", () => {
	const ACCOUNT_RULE = "8".repeat(32);
	const items = (source: string | null, where: "top" | "joint" = "top"): ManifestEntry[] => {
		const rule = source === null ? {} : { source };
		return [
			{ id: "ev-rules-managed", status: "match", summary: { rules: [{ id: "4".repeat(32), action: "execute", executes: CLOUDFLARE_MANAGED_RULESET }] } },
			{ id: "ev-security-events", status: "match", summary: { topRuleIds: [{ value: ACCOUNT_RULE, ...(where === "top" ? rule : {}), count: 9419, share: 0.23 }] } },
			{
				id: "ev-security-events-joint",
				status: "match",
				summary: { hostPathRule: [{ host: HOST, path: "/upload", ruleId: ACCOUNT_RULE, ...(where === "joint" ? rule : {}), action: "block", count: 84, share: 0.002 }] },
			},
		];
	};
	const recommend = (list: ManifestEntry[], template: "T3_managed_rule_override" | "T4_false_positive_exception", cites = list.map((i) => i.id), specialist = configuration) =>
		validateOutput({
			raw: output({
				claims: [claim(cites)],
				classification: template === "T4_false_positive_exception" ? "false_positive" : "exploit_attempt",
				recommended_template: template,
				parameters: { ...(template === "T4_false_positive_exception" ? { host: HOST, path: "/upload" } : {}), managedRulesetId: CLOUDFLARE_MANAGED_RULESET, ruleId: ACCOUNT_RULE },
			}),
			items: list,
			specialist,
			meta: META,
		});

	it("drops a T3 or T4 on a rule whose events have another source, and keeps the claims", () => {
		for (const where of ["top", "joint"] as const) {
			for (const template of ["T3_managed_rule_override", "T4_false_positive_exception"] as const) {
				const result = recommend(items("firewallCustom", where), template);
				expect(result.recommendedTemplate).toBeNull();
				expect(result.claims).toHaveLength(1);
				expect(result.dropped[0]!.reason).toBe(`${template} changes a managed rule, but the security events show rule ${ACCOUNT_RULE} with source firewallCustom, not firewallManaged`);
			}
		}
		expect(recommend(items("ratelimit"), "T3_managed_rule_override", undefined, exposure).dropped[0]!.reason).toContain("with source ratelimit");
	});

	it("reads the source from every item shown, cited or not", () => {
		const list = items("firewallCustom");
		// Cites only the joint item, which has the rule ID but no source here.
		const result = recommend(list, "T3_managed_rule_override", ["ev-rules-managed", "ev-security-events-joint"]);
		expect(result).toMatchObject({ recommendedTemplate: null, dropped: [{ reason: expect.stringContaining("with source firewallCustom") }] });
	});

	it("accepts a managed rule, and a rule whose source the evidence does not give", () => {
		for (const source of ["firewallManaged", null]) {
			expect(recommend(items(source), "T3_managed_rule_override").recommendedTemplate).toBe("T3_managed_rule_override");
			expect(recommend(items(source, "joint"), "T4_false_positive_exception").recommendedTemplate).toBe("T4_false_positive_exception");
		}
		expect(ruleSources(items(null), ACCOUNT_RULE)).toEqual([]);
		expect(ruleSources(items("firewallCustom"), MANAGED_RULE)).toEqual([]);
	});
});

describe("traffic the zone's own rules let through", () => {
	// The shape of case 0cadc68e: custom rules skip one host and path, and nearly every
	// event there is a skip from one JA4.
	const LIVE_HOST = "httpbin.automatic-demo.com";
	const LIVE_JA4 = "t13d1311h2_a44d0ee8b3cc_485d6013ba69";
	const SKIP_RULE_A = "fdc9bb77" + "0".repeat(24);
	const SKIP_RULE_B = "7f763196" + "0".repeat(24);
	const joint = (hostPathJa4: Array<Record<string, unknown>>, hostPathRule: Array<Record<string, unknown>> = []): ManifestEntry => ({
		id: "ev-security-events-joint",
		status: "match",
		summary: { totalEvents: 17_300, hostPathJa4, hostPathRule },
	});
	const t1 = (items: ManifestEntry[], parameters = { host: LIVE_HOST, path: "/", fingerprint: LIVE_JA4 }) =>
		validateOutput({
			raw: output({
				claims: [claim(["ev-security-events-joint"])],
				classification: "automated_scanning",
				recommended_template: "T1_ratelimit_fingerprint_path",
				parameters,
			}),
			items,
			specialist: traffic,
			meta: META,
		});

	it("drops a T1 whose host, path and JA4 events are all skips, naming the rules", () => {
		const items = [
			joint(
				[{ host: LIVE_HOST, path: "/", ja4: LIVE_JA4, action: "skip", count: 17_181, share: 0.993 }],
				[
					{ host: LIVE_HOST, path: "/", ruleId: SKIP_RULE_A, action: "skip", count: 9_000, share: 0.52 },
					{ host: LIVE_HOST, path: "/", ruleId: SKIP_RULE_B, action: "skip", count: 8_181, share: 0.47 },
				],
			),
		];
		const result = t1(items);
		expect(result.claims).toHaveLength(1);
		expect(result.recommendedTemplate).toBeNull();
		expect(result.parameters).toEqual({});
		expect(result.dropped.at(-1)).toEqual({
			claim: { recommended_template: "T1_ratelimit_fingerprint_path", parameters: { host: LIVE_HOST, path: "/", fingerprint: LIVE_JA4 } },
			reason:
				`T1_ratelimit_fingerprint_path targets traffic the zone's own rules let through: 17181 of 17181 events (100%) for host ${LIVE_HOST}, path /, JA4 ${LIVE_JA4} ` +
				`have action skip by rules ${SKIP_RULE_A}, ${SKIP_RULE_B}. That traffic is the team's allowlist, not an attack`,
		});
	});

	it("drops a T1 on mostly skipped traffic, and keeps one where skips are a minority", () => {
		const rows = (skip: number, log: number) => [
			{ host: LIVE_HOST, path: "/", ja4: LIVE_JA4, action: "skip", count: skip },
			{ host: LIVE_HOST, path: "/", ja4: LIVE_JA4, action: "log", count: log },
		];
		expect(t1([joint(rows(600, 400))]).dropped.at(-1)?.reason).toMatch(/600 of 1000 events \(60%\) .* have action skip\./);
		expect(t1([joint(rows(300, 700))]).recommendedTemplate).toBe("T1_ratelimit_fingerprint_path");
	});

	it("judges a T1 by its own JA4: another client's skips on the same path do not stop it", () => {
		const items = [
			joint([
				{ host: LIVE_HOST, path: "/", ja4: OTHER_JA4, action: "skip", count: 5_000 },
				{ host: LIVE_HOST, path: "/", ja4: LIVE_JA4, action: "log", count: 900 },
			]),
		];
		expect(t1(items).recommendedTemplate).toBe("T1_ratelimit_fingerprint_path");
	});

	it("treats allow like skip", () => {
		const items = [joint([{ host: LIVE_HOST, path: "/", ja4: LIVE_JA4, action: "allow", count: 50 }])];
		expect(t1(items).dropped.at(-1)?.reason).toContain("have action allow.");
	});

	it("drops a T2 on skipped host and path even when the claim does not cite the joint item", () => {
		const items: ManifestEntry[] = [
			...ITEMS.filter((i) => i.id !== "ev-security-events-joint"),
			joint(
				[{ host: HOST, path: PATH, ja4: JA4, action: "skip", count: 800 }],
				[
					{ host: HOST, path: PATH, ruleId: SKIP_RULE_A, action: "skip", count: 800 },
					{ host: HOST, path: PATH, ruleId: MANAGED_RULE, action: "block", count: 100 },
				],
			),
		];
		const result = validateOutput({
			raw: output({
				// ev-split shows HOST and PATH in one row, so the parameters pass on their own.
				claims: [claim(["ev-split"])],
				classification: "automated_scanning",
				recommended_template: "T2_custom_rule_path_signal",
				parameters: { host: HOST, path: PATH, signal: "bot_score_low" },
			}),
			items,
			specialist: traffic,
			meta: META,
		});
		expect(result.recommendedTemplate).toBeNull();
		expect(result.dropped.at(-1)?.reason).toBe(
			`T2_custom_rule_path_signal targets traffic the zone's own rules let through: 800 of 900 events (88.9%) for host ${HOST}, path ${PATH} ` +
				`have action skip by rule ${SKIP_RULE_A}. That traffic is the team's allowlist, not an attack`,
		);
	});

	it("never adds two groupings of the same events together", () => {
		const items = [
			joint(
				[{ host: HOST, path: PATH, ja4: JA4, action: "skip", count: 10 }, { host: HOST, path: PATH, ja4: OTHER_JA4, action: "log", count: 30 }],
				[{ host: HOST, path: PATH, ruleId: SKIP_RULE_A, action: "skip", count: 10 }, { host: HOST, path: PATH, ruleId: MANAGED_RULE, action: "log", count: 25 }],
			),
		];
		expect(allowlistedTraffic(items, { host: HOST, path: PATH })).toEqual({ total: 40, allowlisted: 10, actions: ["skip"], ruleIds: [SKIP_RULE_A] });
		// Rows without an action (older evidence) say nothing either way.
		expect(allowlistedTraffic(ITEMS.filter((i) => i.id === "ev-split"), { host: HOST, path: PATH })).toBeNull();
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
