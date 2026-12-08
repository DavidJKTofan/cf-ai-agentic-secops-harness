// Current configuration: the entry point ruleset and its version for each phase the
// harness may change. propose/ builds rules against exactly these versions.
import { HARNESS_PREFIX, RULESET_PHASES, utf8Length, type RulesetPhase } from "@secops/shared";
import type { EvidenceDraft } from "../evidence-store.ts";
import { fromRead, truncate, type Collector } from "./common.ts";

export const RULES_IDS: Record<RulesetPhase, string> = {
	http_request_firewall_custom: "ev-rules-custom",
	http_ratelimit: "ev-rules-ratelimit",
	http_request_firewall_managed: "ev-rules-managed",
};

const NO_ENTRYPOINT = "no entry point ruleset exists for this phase";

interface LiveRule {
	id?: string;
	ref?: string;
	description?: string;
	action?: string;
	enabled?: boolean;
	expression?: string;
	action_parameters?: { id?: string; overrides?: { rules?: Array<{ id?: string; action?: string; enabled?: boolean }> }; rules?: Record<string, string[]> };
}

export interface RulesSummary {
	phase: RulesetPhase;
	exists: boolean;
	rulesetId?: string;
	version?: string;
	ruleCount?: number;
	harnessRuleCount?: number;
	/** Rules left out of `rules` to keep the summary within its size limit. Enabled harness rules are never left out. */
	omittedRules?: number;
	rules?: Array<{
		id: string;
		ref: string | null;
		action: string;
		enabled: boolean;
		description: string;
		harness: boolean;
		/**
		 * Harness rules: the rule's expression, so an identical rule is not proposed twice.
		 * Execute rules: their expression, so T3 runs a managed rule exactly where the team's
		 * own deployment does. Left out when longer than EXECUTE_EXPRESSION_MAX.
		 */
		expression?: string;
		/** An execute rule's expression was too long to keep, so its scope is unknown. */
		expressionOmitted?: true;
		/** For execute rules: the managed ruleset they run. */
		executes?: string;
		/** For execute rules: rule IDs with an override. */
		overriddenRuleIds?: string[];
		/** For skip rules: the rule IDs they skip. */
		skipsRuleIds?: string[];
	}>;
}

/** Longest execute-rule expression kept in the summary; longer ones are marked omitted, never cut. */
export const EXECUTE_EXPRESSION_MAX = 1024;

const isHarnessRule = (r: LiveRule) => (r.description ?? "").startsWith(HARNESS_PREFIX) && (r.ref ?? "").startsWith("secops-");

/**
 * The summary must fit in an evidence item (16 KiB, see evidence-store.ts); a larger one
 * would be dropped whole. A little headroom is left for redaction.
 */
export const RULES_SUMMARY_BUDGET = 15 * 1024;

type SummaryRule = NonNullable<RulesSummary["rules"]>[number];

export function summarizeRuleset(phase: RulesetPhase, ruleset: { id?: string; version?: string | number; rules?: LiveRule[] }): RulesSummary {
	// The first 40 rules for context, plus every harness rule wherever it sits, so
	// promotion, rollback and expiry can always find the rule they change.
	const all = (ruleset.rules ?? []).filter((r, i) => i < 40 || isHarnessRule(r)).map((r): SummaryRule => {
		const ap = r.action_parameters;
		const harness = isHarnessRule(r);
		return {
			id: String(r.id ?? ""),
			ref: r.ref ?? null,
			action: String(r.action ?? ""),
			enabled: r.enabled !== false,
			description: String(truncate(r.description ?? "", 120)),
			harness,
			...(harness && r.expression ? { expression: String(truncate(r.expression, 1024)) } : {}),
			...(!harness && r.action === "execute" && typeof r.expression === "string"
				? r.expression.length <= EXECUTE_EXPRESSION_MAX
					? { expression: r.expression }
					: { expressionOmitted: true as const }
				: {}),
			...(r.action === "execute" && ap?.id ? { executes: ap.id, overriddenRuleIds: (ap.overrides?.rules ?? []).map((o) => String(o.id ?? "")) } : {}),
			...(r.action === "skip" && ap?.rules ? { skipsRuleIds: Object.values(ap.rules).flat().map(String) } : {}),
		};
	});
	const summary = (rules: SummaryRule[]): RulesSummary => ({
		phase,
		exists: true,
		rulesetId: ruleset.id,
		version: String(ruleset.version),
		ruleCount: ruleset.rules?.length ?? 0,
		harnessRuleCount: all.filter((r) => r.harness).length,
		...(rules.length < all.length ? { omittedRules: all.length - rules.length } : {}),
		rules,
	});
	const fits = (rules: SummaryRule[]) => utf8Length(JSON.stringify(summary(rules))) <= RULES_SUMMARY_BUDGET;

	// Too large: leave out context rules from the end, then disabled harness rules, and
	// keep every enabled harness rule, which promotion, rollback and expiry act on.
	let kept = all;
	for (const droppable of [(r: SummaryRule) => !r.harness, (r: SummaryRule) => r.harness && !r.enabled]) {
		while (!fits(kept)) {
			const index = kept.findLastIndex(droppable);
			if (index < 0) break;
			kept = kept.filter((_, i) => i !== index);
		}
	}
	if (!fits(kept)) kept = kept.map(({ description, ...r }) => ({ ...r, description: description.slice(0, 40) }));
	return summary(kept);
}

export const rules: Collector = {
	name: "rules",
	// A failure must not hide the other phases: each one is recorded as not checked.
	fallbackIds: Object.values(RULES_IDS),
	source: "rulesets_api",
	appliesTo: () => true,
	async collect(ctx) {
		const drafts: EvidenceDraft[] = [];
		for (const phase of RULESET_PHASES) {
			const result = await ctx.broker.getPhaseEntrypoint(ctx.params.zoneId, phase);
			if (!result.available && result.reason === NO_ENTRYPOINT) {
				// Checked: the phase has no rules at all. That is a finding, not a gap.
				drafts.push({
					id: RULES_IDS[phase],
					source: "rulesets_api",
					request: result.request,
					sourceVersion: null,
					collectedAt: result.collectedAt,
					status: "no_match",
					summary: { phase, exists: false } satisfies RulesSummary,
					raw: null,
				});
				continue;
			}
			drafts.push(
				fromRead(RULES_IDS[phase], "rulesets_api", result, (body) => ({
					status: "match",
					summary: { ...summarizeRuleset(phase, body as Parameters<typeof summarizeRuleset>[1]) },
				})),
			);
		}
		return drafts;
	},
};
