// T4: a narrow false-positive exception – skip one managed rule on one path, with
// logging on. It goes right before the execute rule that deploys the managed ruleset.
// It has no Block stage: it loosens protection, so it only ever goes back (rollback).
import { HEX32 } from "@secops/shared";
import { pathExpr, quote } from "../expression.ts";
import { TemplateError, describe, ref, type TemplateRenderer } from "./types.ts";

export const t4: TemplateRenderer = {
	id: "T4_false_positive_exception",
	phase: "http_request_firewall_managed",
	render({ caseId, proposalId, parameters, rules, prefix }) {
		const { path = "", managedRulesetId = "", ruleId = "" } = parameters;
		quote(managedRulesetId, HEX32);
		quote(ruleId, HEX32);
		const execute = rules.rules?.find((r) => !r.harness && r.executes === managedRulesetId && r.enabled);
		if (!execute) throw new TemplateError(`managed ruleset ${managedRulesetId} is not deployed on this zone`);
		const label = `skip managed rule ${ruleId} on ${path} (false positive)`;
		return {
			label,
			body: {
				description: describe(prefix, caseId, label),
				ref: ref(proposalId),
				expression: `(${pathExpr(path)})`,
				action: "skip",
				action_parameters: { rules: { [managedRulesetId]: [ruleId] } },
				logging: { enabled: true },
				position: { before: execute.id },
			},
			expectedImpact: `Managed rule ${ruleId} no longer runs on ${path}; skipped requests are still logged. Every other rule still applies.`,
		};
	},
};
