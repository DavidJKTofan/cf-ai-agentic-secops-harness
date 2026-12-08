import type { SpecialistDefinition } from "./types.ts";

export const configuration: SpecialistDefinition = {
	name: "configuration",
	promptVersion: "configuration-v3",
	sources: ["rulesets_api", "security_analytics"],
	templates: ["T3_managed_rule_override", "T4_false_positive_exception"],
	appliesTo: (trigger) => trigger !== "expiry",
	instructions: `You are the configuration specialist.
Look at: which rules matched and which did not, rules in Log versus Block, disabled rules,
existing harness rules (description starts with [secops-harness]), and which managed
rulesets each execute rule runs.
If events show one managed rule ID matching attacks while it only logs or is not enabled,
you may recommend T3_managed_rule_override with {"managedRulesetId", "ruleId"} copied from
the evidence. T3 only runs rules of the Cloudflare Managed Ruleset
(efb7b8c949ac4650a09736fc376e9aee), and never a rule the zone's own execute rule already
overrides (overriddenRuleIds): that is the team's decision, so report it instead.
Recommend T4_false_positive_exception with {"host", "path", "managedRulesetId", "ruleId"}
only when the evidence shows legitimate traffic blocked by one managed rule on one exact
path, and classify the case as false_positive. Copy host, path and ruleId from one
hostPathRule row of ev-security-events-joint and cite it; the path must be exact, without a
trailing slash. managedRulesetId comes from the execute rule in ev-rules-managed.`,
};
