// T4: a narrow false-positive exception – skip one managed rule on one host and one exact
// path, with logging on. It goes right before the execute rule that deploys the managed
// ruleset. It has no Block stage: it loosens protection, so it only ever goes back
// (rollback). Where the plan has WAF attack score (Business and Enterprise), requests
// scored as attacks are never skipped.
import { HEX32 } from "@secops/shared";
import { exactPathExpr, hostExpr, quote } from "../expression.ts";
import { TemplateError, describe, ref, type TemplateRenderer } from "./types.ts";

/** Keeps the managed rule for requests WAF attack score classifies as attacks. Business plan or above. */
export const T4_ATTACK_GUARD = `cf.waf.score.class ne "attack"`;

const ATTACK_SCORE_PLANS = new Set(["business", "enterprise"]);

export const t4: TemplateRenderer = {
	id: "T4_false_positive_exception",
	phase: "http_request_firewall_managed",
	render({ caseId, proposalId, parameters, rules, prefix, plan }) {
		const { host = "", path = "", managedRulesetId = "", ruleId = "" } = parameters;
		quote(managedRulesetId, HEX32);
		quote(ruleId, HEX32);
		const execute = rules.rules?.find((r) => !r.harness && r.executes === managedRulesetId && r.enabled);
		if (!execute) throw new TemplateError(`managed ruleset ${managedRulesetId} is not deployed on this zone`);
		const guarded = plan !== null && (plan.enterprise || ATTACK_SCORE_PLANS.has(plan.plan));
		const label = `skip managed rule ${ruleId} on ${host}${path} (false positive)`;
		return {
			label,
			body: {
				description: describe(prefix, caseId, label),
				ref: ref(proposalId),
				expression: `(${hostExpr(host)} and ${exactPathExpr(path)}${guarded ? ` and ${T4_ATTACK_GUARD}` : ""})`,
				action: "skip",
				action_parameters: { rules: { [managedRulesetId]: [ruleId] } },
				logging: { enabled: true },
				position: { before: execute.id },
			},
			expectedImpact:
				`Managed rule ${ruleId} no longer runs on ${host}${path} (this exact path only)` +
				(guarded ? ", except for requests WAF attack score classifies as attacks" : "") +
				"; skipped requests are still logged. Every other rule still applies.",
		};
	},
};
