import type { SpecialistDefinition } from "./types.ts";

export const configuration: SpecialistDefinition = {
	name: "configuration",
	promptVersion: "configuration-v2",
	sources: ["rulesets_api", "security_analytics"],
	templates: ["T3_managed_rule_override", "T4_false_positive_exception"],
	appliesTo: (trigger) => trigger !== "expiry",
	instructions: `You are the configuration specialist.
Look at: which rules matched and which did not, rules in Log versus Block, disabled rules,
existing harness rules (description starts with [secops-harness]), and which managed
rulesets each execute rule runs.
If events show one managed rule ID matching attacks while it only logs or is not enabled,
you may recommend T3_managed_rule_override with {"managedRulesetId", "ruleId"} copied from
the evidence. Recommend T4_false_positive_exception with {"path", "managedRulesetId",
"ruleId"} only when the evidence shows legitimate traffic blocked by one managed rule on
one path, and classify the case as false_positive.`,
};
