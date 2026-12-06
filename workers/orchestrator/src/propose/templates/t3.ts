// T3: run one managed rule through a harness-owned execute rule – first with action
// Log, then Block. The zone must already deploy that managed ruleset (the evidence
// shows an execute rule for it), and no harness rule may already cover the rule.
import { HEX32 } from "@secops/shared";
import { quote } from "../expression.ts";
import { TemplateError, describe, ref, type TemplateRenderer } from "./types.ts";

type ExecuteBody = Record<string, unknown> & {
	action_parameters: { id: string; overrides: { enabled: false; rules: Array<{ id: string; enabled: true; action: string }> } };
};

export const t3: TemplateRenderer = {
	id: "T3_managed_rule_override",
	phase: "http_request_firewall_managed",
	needsEnterprise: "starts the managed rule in Log",
	render({ caseId, proposalId, parameters, rules, prefix }) {
		const { managedRulesetId = "", ruleId = "" } = parameters;
		// Same checks as quote(), for IDs that never enter an expression.
		quote(managedRulesetId, HEX32);
		quote(ruleId, HEX32);
		const deployed = rules.rules?.some((r) => !r.harness && r.executes === managedRulesetId && r.enabled);
		if (!deployed) throw new TemplateError(`managed ruleset ${managedRulesetId} is not deployed on this zone`);
		const covered = rules.rules?.some((r) => r.harness && r.enabled && r.executes === managedRulesetId && r.overriddenRuleIds?.includes(ruleId));
		if (covered) throw new TemplateError(`managed rule ${ruleId} is already covered by a harness rule`);
		const label = `managed rule ${ruleId} (ruleset ${managedRulesetId})`;
		return {
			label,
			body: {
				description: describe(prefix, caseId, label),
				ref: ref(proposalId),
				expression: "true",
				action: "execute",
				action_parameters: {
					id: managedRulesetId,
					overrides: { enabled: false, rules: [{ id: ruleId, enabled: true, action: "log" }] },
				},
			},
			expectedImpact: `Log only: runs managed rule ${ruleId} on all requests and records matches; nothing else in the managed ruleset changes.`,
		};
	},
	promote(body) {
		const b = body as ExecuteBody;
		const [rule] = b.action_parameters.overrides.rules;
		return {
			...b,
			action_parameters: { ...b.action_parameters, overrides: { ...b.action_parameters.overrides, rules: [{ ...rule!, action: "block" }] } },
		};
	},
	promotedImpact: "Blocks requests that match the managed rule.",
};
