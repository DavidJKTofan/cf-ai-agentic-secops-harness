// How often each managed rule matched to the briefing's CVE actually matched in the case
// window, and with which action. A rule missing from the zone's top rule IDs says nothing
// about whether it matched; this asks Security Analytics for each rule ID on its own, so a
// rule that only logs can be shown with the requests it let through.
import type { CaseWindow } from "@secops/shared";
import type { EvidenceDraft } from "../evidence-store.ts";
import { getItem } from "../evidence-store.ts";
import { asGroupRows, isWindowComplete, notChecked, summarizeRuleMatches, type Collector } from "./common.ts";
import { ZERO_WIRE_RULES_ID } from "./zero-wire-rules.ts";

export const ZERO_WIRE_RULE_MATCHES_ID = "ev-zero-wire-rule-matches";

/** Rule IDs queried per case, one broker call each. Briefings rarely name more. */
export const MAX_RULES = 5;

interface StoredMatch {
	name?: unknown;
	ruleId?: unknown;
}

/** The distinct (rule ID, name) pairs of ev-zero-wire-rules' matches, in order. */
export function matchedRules(value: unknown): Array<{ ruleId: string; name: string }> {
	if (!Array.isArray(value)) return [];
	const seen = new Set<string>();
	return (value as StoredMatch[]).flatMap((m) => {
		if (typeof m?.ruleId !== "string" || !/^[0-9a-f]{32}$/.test(m.ruleId) || seen.has(m.ruleId)) return [];
		seen.add(m.ruleId);
		return [{ ruleId: m.ruleId, name: typeof m.name === "string" ? m.name : "" }];
	});
}

export const zeroWireRuleMatches: Collector = {
	name: "zero-wire-rule-matches",
	fallbackIds: [ZERO_WIRE_RULE_MATCHES_ID],
	source: "security_analytics",
	appliesTo: (params) => params.trigger === "zero_wire" && params.zeroWire !== undefined,
	async collect(ctx) {
		const { caseId, zoneId, window } = ctx.params;
		const now = ctx.now;
		const skip = (reason: string) => [notChecked(ZERO_WIRE_RULE_MATCHES_ID, "security_analytics", "-", reason, now)];

		const rules = await getItem(ctx.db, caseId, ctx.packageVersion, ZERO_WIRE_RULES_ID);
		if (!rules || rules.status === "not_checked") return skip("the briefing's managed rules were not matched to rule IDs");
		const wanted = matchedRules(rules.summary.matches).slice(0, MAX_RULES);
		if (wanted.length === 0) return skip("no managed rule ID was matched to the briefing");

		const reads = [];
		for (const w of wanted) reads.push({ ...w, result: await ctx.broker.ruleMatches({ zoneId, ruleId: w.ruleId, window }) });
		const read = reads.filter((r) => r.result.available && r.result.body !== null);
		const missing = reads.filter((r) => !r.result.available || r.result.body === null);
		const request = reads.map((r) => r.result.request).join("; ");
		if (read.length === 0) {
			const reason = missing.map((m) => `${m.ruleId}: ${m.result.reason ?? "source unavailable"}`).join("; ");
			return [{ ...notChecked(ZERO_WIRE_RULE_MATCHES_ID, "security_analytics", request, reason, now), collectedAt: reads[0]!.result.collectedAt }];
		}

		const complete = isWindowComplete(window.end, now);
		const perRule = read.map((r) => ({ ruleId: r.ruleId, name: r.name.slice(0, 200), ...summarizeRuleMatches(asGroupRows(r.result.body)) }));
		const any = perRule.some((r) => r.totalMatches > 0);
		// Absence is supported only when every rule was read over a complete window.
		const status = any ? "match" : complete && missing.length === 0 ? "absence_supported" : "no_match";
		const draft: EvidenceDraft = {
			id: ZERO_WIRE_RULE_MATCHES_ID,
			source: "security_analytics",
			request,
			sourceVersion: null,
			collectedAt: reads[0]!.result.collectedAt,
			status,
			summary: {
				window: window satisfies CaseWindow,
				windowComplete: complete,
				rules: perRule,
				...(missing.length > 0 ? { notChecked: missing.map((m) => ({ ruleId: m.ruleId, reason: (m.result.reason ?? "source unavailable").slice(0, 200) })) } : {}),
			},
			raw: { rules: read.map((r) => ({ ruleId: r.ruleId, rows: r.result.body })) },
		};
		return [draft];
	},
};
