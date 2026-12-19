// The template catalog as data: which parameters each template takes and how each is
// checked. Validation (does every value come from cited evidence?) and rendering both
// read it, so the two can never disagree about a parameter.
import { EXACT_PATH, HEX32, HOSTNAME, JA4, SAFE_PATH, type RulesetPhase, type TemplateId } from "@secops/shared";

export const T2_SIGNALS = ["waf_attack", "bot_score_low"] as const;
export type T2Signal = (typeof T2_SIGNALS)[number];

/**
 * Where the evidence shows each signal on a host and path: the item, and its list of rows.
 * The expressions in templates/t2.ts match the same events these rows count.
 */
export const T2_SIGNAL_EVIDENCE: Record<T2Signal, { item: string; rows: string }> = {
	waf_attack: { item: "ev-waf-attack-score", rows: "attackScore" },
	bot_score_low: { item: "ev-client-bots", rows: "lowScore" },
};

/**
 * The Cloudflare Managed Ruleset: the only managed ruleset T3 runs a rule from. Its rules
 * act on their own; the OWASP Core Ruleset's rules only add to an anomaly score, so running
 * one of them alone would never log or block anything.
 */
export const CLOUDFLARE_MANAGED_RULESET_ID = "efb7b8c949ac4650a09736fc376e9aee";

export interface ParameterSpec {
	/** "evidence": the value must appear verbatim in a cited evidence item. "choice": one of `choices`. */
	kind: "evidence" | "choice";
	format?: RegExp;
	/** Says what `format` requires, in the reason when a value fails it. */
	formatHint?: string;
	choices?: readonly string[];
}

const HOST: ParameterSpec = { kind: "evidence", format: HOSTNAME, formatHint: "a lowercase hostname" };
const PATH: ParameterSpec = { kind: "evidence", format: SAFE_PATH };

export interface TemplateSpec {
	id: TemplateId;
	label: string;
	phase: RulesetPhase;
	parameters: Record<string, ParameterSpec>;
	/** Whether a Log rule can be promoted to Block. T4 is an exception and has no second stage. */
	promotable: boolean;
	/**
	 * Evidence parameters that must occur together, in one row of one cited evidence item
	 * (for example a row of ev-security-events-joint). Separate top lists cannot show that a
	 * JA4 was seen on a path, only that each was common.
	 */
	together?: readonly string[];
}

export const CATALOG: Record<TemplateId, TemplateSpec> = {
	T1_ratelimit_fingerprint_path: {
		id: "T1_ratelimit_fingerprint_path",
		label: "Rate limit by JA4 on one path",
		phase: "http_ratelimit",
		parameters: {
			host: HOST,
			path: PATH,
			fingerprint: { kind: "evidence", format: JA4 },
		},
		promotable: true,
		together: ["host", "path", "fingerprint"],
	},
	T2_custom_rule_path_signal: {
		id: "T2_custom_rule_path_signal",
		label: "Custom rule for one path and one signal",
		phase: "http_request_firewall_custom",
		parameters: {
			host: HOST,
			path: PATH,
			signal: { kind: "choice", choices: T2_SIGNALS },
		},
		promotable: true,
		together: ["host", "path"],
	},
	T3_managed_rule_override: {
		id: "T3_managed_rule_override",
		label: "Run one managed rule in Log, then Block",
		phase: "http_request_firewall_managed",
		parameters: {
			managedRulesetId: { kind: "evidence", format: HEX32 },
			ruleId: { kind: "evidence", format: HEX32 },
		},
		promotable: true,
	},
	T4_false_positive_exception: {
		id: "T4_false_positive_exception",
		label: "Skip one managed rule on one path (false positive)",
		phase: "http_request_firewall_managed",
		parameters: {
			host: HOST,
			// An exception names one path exactly: a prefix would skip the rule on every path below it.
			path: { kind: "evidence", format: EXACT_PATH, formatHint: "one exact path, without a trailing slash" },
			managedRulesetId: { kind: "evidence", format: HEX32 },
			ruleId: { kind: "evidence", format: HEX32 },
		},
		promotable: false,
		together: ["host", "path", "ruleId"],
	},
};

/** Narrowest first: one managed rule, then path + fingerprint, then path + signal. T4 only for false positives. */
export const NARROWEST_FIRST: readonly TemplateId[] = [
	"T4_false_positive_exception",
	"T3_managed_rule_override",
	"T1_ratelimit_fingerprint_path",
	"T2_custom_rule_path_signal",
];

/** Checks parameter names and formats. Returns an error message, or null when valid. */
export function checkParameterFormats(template: TemplateId, parameters: Record<string, string>): string | null {
	const spec = CATALOG[template];
	const expected = Object.keys(spec.parameters).sort();
	const given = Object.keys(parameters).sort();
	if (expected.join(",") !== given.join(",")) return `expects parameters ${expected.join(", ")}, got ${given.join(", ") || "none"}`;
	for (const [name, p] of Object.entries(spec.parameters)) {
		const value = parameters[name] ?? "";
		if (p.format && !p.format.test(value)) return `parameter ${name} has an invalid format${p.formatHint ? ` (expected ${p.formatHint})` : ""}`;
		if (p.choices && !p.choices.includes(value)) return `parameter ${name} must be one of ${p.choices.join(", ")}`;
	}
	return null;
}
