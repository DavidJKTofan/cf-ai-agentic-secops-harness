// Managed rule IDs for the WAF rules a Zero Wire briefing names. The briefing lists rules by
// name only, so this collector reads the managed rulesets the zone deploys (through the
// broker, from the Rulesets API) and matches each name to a rule in code: by exact
// description, or as the only rule that covers exactly the same CVEs. The model never
// turns a name into an ID; it can only copy an ID recorded here.
import type { ManagedRuleInfo, ManagedRulesBody, ReadResult } from "@secops/shared";
import type { EvidenceDraft } from "../evidence-store.ts";
import { getItem } from "../evidence-store.ts";
import { notChecked, type Collector } from "./common.ts";
import { effectiveOnZone } from "./managed-coverage.ts";
import { RULES_IDS, type RulesSummary } from "./rules.ts";
import { ZERO_WIRE_ID } from "./zero-wire.ts";

export const ZERO_WIRE_RULES_ID = "ev-zero-wire-rules";

/**
 * The managed rulesets the briefing's `plans` refer to: paid is the Cloudflare Managed
 * Ruleset, free the Cloudflare Free Managed Ruleset. Their IDs are fixed
 * (https://developers.cloudflare.com/waf/managed-rules/#available-managed-rulesets).
 */
export const FEED_RULESETS: Readonly<Record<string, { plan: string; name: string }>> = {
	efb7b8c949ac4650a09736fc376e9aee: { plan: "paid", name: "Cloudflare Managed Ruleset" },
	"77454fe2d30c4220b5701f6fdfb893ba": { plan: "free", name: "Cloudflare Free Managed Ruleset" },
};

/** A rule as the briefing names it (summarizeBriefing's `wafRules`). */
export interface BriefingRule {
	name: string;
	cves: string[];
	defaultAction: string | null;
}

export interface RuleMatch {
	/** The rule's name in the briefing. */
	name: string;
	managedRulesetId: string;
	ruleId: string;
	/** description: the rule's description equals the name. cves: the only rule in the ruleset that covers exactly the name's CVEs. */
	matchedBy: "description" | "cves";
	/** For a CVE match: the rule's description, which differs from the name. */
	description?: string;
	/** What the briefing says Cloudflare ships the rule with (block or log): neither the rule's live default nor what this zone runs. */
	briefingDefaultAction: string | null;
}

export interface RuleMiss {
	name: string;
	reason: string;
}

const CVE_IN_TEXT = /\bCVE-\d{4}-\d{4,7}\b/gi;

/** The CVE IDs in a text, upper case, sorted and unique. */
export function cvesIn(text: string): string[] {
	return [...new Set((text.match(CVE_IN_TEXT) ?? []).map((c) => c.toUpperCase()))].sort();
}

/** Reads the briefing's rules back from its stored summary, checking every field. */
export function briefingRules(value: unknown): BriefingRule[] {
	if (!Array.isArray(value)) return [];
	return value.flatMap((v) => {
		const rule = (typeof v === "object" && v !== null ? v : {}) as { name?: unknown; cves?: unknown; defaultAction?: unknown };
		if (typeof rule.name !== "string" || rule.name.trim() === "") return [];
		const cves = Array.isArray(rule.cves) ? rule.cves.filter((c): c is string => typeof c === "string") : [];
		return [{ name: rule.name.trim(), cves, defaultAction: typeof rule.defaultAction === "string" ? rule.defaultAction : null }];
	});
}

/**
 * Matches each briefing rule to at most one rule per managed ruleset. An exact
 * description wins. Otherwise the CVEs the briefing gives for the rule (its `cves` and any
 * in its name) must equal the CVEs in exactly one rule's description. Several rules can
 * cover the same CVEs (for example "… #2" to "… #7"); such a name gets no ID rather than
 * a guess.
 */
export function matchBriefingRules(wanted: BriefingRule[], rulesets: ManagedRulesBody[]): { matches: RuleMatch[]; unmatched: RuleMiss[] } {
	const indexed = rulesets.map((ruleset) => ({
		ruleset,
		label: FEED_RULESETS[ruleset.rulesetId]?.name ?? (ruleset.name || ruleset.rulesetId),
		rules: ruleset.rules.map((rule) => ({ rule, description: rule.description.trim(), cves: cvesIn(rule.description).join(",") })),
	}));
	const matches: RuleMatch[] = [];
	const unmatched: RuleMiss[] = [];
	for (const want of wanted) {
		const cves = cvesIn([...want.cves, want.name].join(" ")).join(",");
		const found: RuleMatch[] = [];
		const ambiguous: string[] = [];
		const match = (ruleset: ManagedRulesBody, rule: ManagedRuleInfo, matchedBy: RuleMatch["matchedBy"]): RuleMatch => ({
			name: want.name,
			managedRulesetId: ruleset.rulesetId,
			ruleId: rule.id,
			matchedBy,
			...(matchedBy === "cves" ? { description: rule.description.slice(0, 200) } : {}),
			briefingDefaultAction: want.defaultAction,
		});
		for (const { ruleset, label, rules } of indexed) {
			const byName = rules.filter((r) => r.description === want.name);
			if (byName.length === 1) {
				found.push(match(ruleset, byName[0]!.rule, "description"));
				continue;
			}
			if (byName.length > 1) {
				ambiguous.push(`${byName.length} rules in the ${label} have this description`);
				continue;
			}
			if (!cves) continue;
			const byCves = rules.filter((r) => r.cves === cves);
			if (byCves.length === 1) found.push(match(ruleset, byCves[0]!.rule, "cves"));
			else if (byCves.length > 1) ambiguous.push(`${byCves.length} rules in the ${label} cover exactly these CVEs, none with this description`);
		}
		if (found.length > 0) matches.push(...found);
		else if (ambiguous.length > 0) unmatched.push({ name: want.name, reason: ambiguous.join("; ") });
		else unmatched.push({ name: want.name, reason: cves ? "no rule has this description or covers exactly these CVEs" : "no rule has this description, and the briefing gives no CVE for it" });
	}
	return { matches, unmatched };
}

type PhaseRule = NonNullable<RulesSummary["rules"]>[number];

/** Execute rules the zone runs itself: enabled, not created by the harness. */
const zoneExecutes = (rules: PhaseRule[], rulesetId: string) => rules.filter((r) => !r.harness && r.enabled && r.executes === rulesetId);

/** The briefing's managed rulesets that the zone deploys, from the managed phase's entry point. */
export function deployedFeedRulesets(phase: Partial<RulesSummary>): string[] {
	const rules = phase.rules ?? [];
	return Object.keys(FEED_RULESETS).filter((id) => zoneExecutes(rules, id).length > 0);
}

export const zeroWireRules: Collector = {
	name: "zero-wire-rules",
	fallbackIds: [ZERO_WIRE_RULES_ID],
	source: "rulesets_api",
	appliesTo: (params) => params.trigger === "zero_wire" && params.zeroWire !== undefined,
	async collect(ctx) {
		const { caseId, zoneId } = ctx.params;
		const now = ctx.now;
		const skip = (reason: string) => [notChecked(ZERO_WIRE_RULES_ID, "rulesets_api", "-", reason, now)];

		const briefing = await getItem(ctx.db, caseId, ctx.packageVersion, ZERO_WIRE_ID);
		if (!briefing || briefing.status === "not_checked") return skip("the briefing was not read");
		const wanted = briefingRules(briefing.summary.wafRules);
		if (wanted.length === 0) return skip("the briefing names no WAF managed rules");
		const managed = await getItem(ctx.db, caseId, ctx.packageVersion, RULES_IDS.http_request_firewall_managed);
		if (!managed || managed.status === "not_checked") return skip("the zone's managed rules were not read");
		const phase = managed.summary as Partial<RulesSummary>;

		const deployed = deployedFeedRulesets(phase);
		if (deployed.length === 0) {
			// Checked: the zone runs neither ruleset, so none of the named rules is deployed.
			const reason = "the zone deploys neither the Cloudflare Managed Ruleset nor the Cloudflare Free Managed Ruleset";
			return [
				{
					id: ZERO_WIRE_RULES_ID,
					source: "rulesets_api",
					request: "-",
					sourceVersion: null,
					collectedAt: new Date(now).toISOString(),
					status: "no_match",
					summary: { briefingRules: wanted.length, rulesets: [], matches: [], unmatched: wanted.map((w) => ({ name: w.name, reason })) },
					raw: null,
				},
			];
		}

		const reads: Array<{ rulesetId: string; result: ReadResult<ManagedRulesBody> }> = [];
		for (const rulesetId of deployed) reads.push({ rulesetId, result: await ctx.broker.managedRules(zoneId, rulesetId) });
		const read = reads.flatMap((r) => (r.result.available && r.result.body ? [r.result.body] : []));
		const missing = reads
			.filter((r) => !r.result.available || !r.result.body)
			.map((r) => ({ managedRulesetId: r.rulesetId, reason: (r.result.reason ?? "source unavailable").slice(0, 200) }));

		const { matches, unmatched } = matchBriefingRules(wanted, read);
		// What each matched rule does on this zone: its live default, then the team's overrides.
		const coverage = (m: RuleMatch) => {
			const rule = read.find((b) => b.rulesetId === m.managedRulesetId)?.rules.find((r) => r.id === m.ruleId);
			if (!rule) return {};
			return { ruleDefault: { action: rule.action || null, enabled: rule.enabled }, onZone: effectiveOnZone(rule, m.managedRulesetId, phase) };
		};
		// A match stands on its own; without one, a ruleset that could not be read leaves the question open.
		const status = matches.length > 0 ? "match" : missing.length > 0 ? "not_checked" : "no_match";
		const draft: EvidenceDraft = {
			id: ZERO_WIRE_RULES_ID,
			source: "rulesets_api",
			request: reads.map((r) => r.result.request).join("; "),
			sourceVersion: read.map((b) => `${b.rulesetId}@${b.version}`).join(",") || null,
			collectedAt: reads[0]!.result.collectedAt,
			status,
			summary: {
				briefingRules: wanted.length,
				rulesets: read.map((b) => ({ managedRulesetId: b.rulesetId, name: FEED_RULESETS[b.rulesetId]!.name, version: b.version, ruleCount: b.rules.length })),
				...(missing.length > 0 ? { notChecked: missing } : {}),
				// onZone.coverage is what the rule does here; briefingDefaultAction and ruleDefault are only where it starts.
				matches: matches.slice(0, 20).map((m) => ({ ...m, ...coverage(m) })),
				unmatched,
			},
			raw: { rulesets: read, notChecked: missing },
		};
		if (status === "not_checked") draft.reason = missing.map((m) => `${m.managedRulesetId}: ${m.reason}`).join("; ").slice(0, 500);
		return [draft];
	},
};
