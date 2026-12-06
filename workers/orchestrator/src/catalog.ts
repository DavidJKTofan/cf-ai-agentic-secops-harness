// The template catalog as data: which parameters each template takes and how each is
// checked. Validation (does every value come from cited evidence?) and rendering both
// read it, so the two can never disagree about a parameter.
import { HEX32, JA4, SAFE_PATH, type RulesetPhase, type TemplateId } from "@secops/shared";

export const T2_SIGNALS = ["waf_attack_score", "bot_score_low"] as const;
export type T2Signal = (typeof T2_SIGNALS)[number];

export interface ParameterSpec {
	/** "evidence": the value must appear verbatim in a cited evidence item. "choice": one of `choices`. */
	kind: "evidence" | "choice";
	format?: RegExp;
	choices?: readonly string[];
}

export interface TemplateSpec {
	id: TemplateId;
	label: string;
	phase: RulesetPhase;
	parameters: Record<string, ParameterSpec>;
	/** Whether a Log rule can be promoted to Block. T4 is an exception and has no second stage. */
	promotable: boolean;
}

export const CATALOG: Record<TemplateId, TemplateSpec> = {
	T1_ratelimit_fingerprint_path: {
		id: "T1_ratelimit_fingerprint_path",
		label: "Rate limit by JA4 on one path",
		phase: "http_ratelimit",
		parameters: {
			path: { kind: "evidence", format: SAFE_PATH },
			fingerprint: { kind: "evidence", format: JA4 },
		},
		promotable: true,
	},
	T2_custom_rule_path_signal: {
		id: "T2_custom_rule_path_signal",
		label: "Custom rule for one path and one signal",
		phase: "http_request_firewall_custom",
		parameters: {
			path: { kind: "evidence", format: SAFE_PATH },
			signal: { kind: "choice", choices: T2_SIGNALS },
		},
		promotable: true,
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
			path: { kind: "evidence", format: SAFE_PATH },
			managedRulesetId: { kind: "evidence", format: HEX32 },
			ruleId: { kind: "evidence", format: HEX32 },
		},
		promotable: false,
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
		if (p.format && !p.format.test(value)) return `parameter ${name} has an invalid format`;
		if (p.choices && !p.choices.includes(value)) return `parameter ${name} must be one of ${p.choices.join(", ")}`;
	}
	return null;
}
