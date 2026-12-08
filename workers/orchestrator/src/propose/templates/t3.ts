// T3: run one managed rule through a harness-owned execute rule – first with action
// Log, then Block. It only ever adds to what the team already deployed:
// - Only rules of the Cloudflare Managed Ruleset. OWASP Core rules only add to an anomaly
//   score, so one of them run alone would never act.
// - Exactly where the team's own deployment runs the ruleset: the execute rule copies the
//   expression of every enabled execute rule that deploys it, never "true".
// - Never over a decision the team made about this rule: if their deployment's rule override
//   disables it or sets its action, T3 refuses and says to change it there. A ruleset or tag
//   override (the whole ruleset in Log, say) is not a decision about this rule, so T3 may
//   run it, and its expected impact says the rest of the deployment stays as it is.
// - Never twice: no harness rule may already cover the rule.
import { HEX32 } from "@secops/shared";
import { CLOUDFLARE_MANAGED_RULESET_ID } from "../../catalog.ts";
import { quote } from "../expression.ts";
import { TemplateError, describe, ref, type TemplateRenderer } from "./types.ts";

type ExecuteBody = Record<string, unknown> & {
	action_parameters: { id: string; overrides: { enabled: false; rules: Array<{ id: string; enabled: true; action: string }> } };
};

/** The broker's limit on an expression's length. */
const MAX_EXPRESSION = 4096;

export const t3: TemplateRenderer = {
	id: "T3_managed_rule_override",
	phase: "http_request_firewall_managed",
	needsEnterprise: "starts the managed rule in Log",
	render({ caseId, proposalId, parameters, rules, prefix }) {
		const { managedRulesetId = "", ruleId = "" } = parameters;
		// Same checks as quote(), for IDs that never enter an expression.
		quote(managedRulesetId, HEX32);
		quote(ruleId, HEX32);
		if (managedRulesetId !== CLOUDFLARE_MANAGED_RULESET_ID) {
			throw new TemplateError(
				`T3 runs rules of the Cloudflare Managed Ruleset (${CLOUDFLARE_MANAGED_RULESET_ID}) only; ruleset ${managedRulesetId} is another one, and OWASP Core rules only add to a score`,
			);
		}
		const listed = rules.rules ?? [];
		if ((rules.omittedRules ?? 0) > 0 || (rules.ruleCount ?? 0) > listed.length) {
			throw new TemplateError("the evidence does not list every managed rule deployment on this zone, so where the ruleset runs is not known");
		}
		const deployments = listed.filter((r) => !r.harness && r.executes === managedRulesetId && r.enabled);
		if (deployments.length === 0) throw new TemplateError(`managed ruleset ${managedRulesetId} is not deployed on this zone`);
		// A rule override that sets the action or disables the rule is the team's decision about
		// this rule. One that only enables it, and ruleset or tag overrides, are not.
		const overriding = deployments.find((r) => {
			if (!r.overriddenRuleIds?.includes(ruleId)) return false;
			// Evidence without the override's fields: assume the team decided.
			if (!r.overrides?.rules) return true;
			return r.overrides.rules.some((o) => o.id === ruleId && (o.action !== undefined || o.enabled === false));
		});
		if (overriding) {
			throw new TemplateError(
				`your own deployment (rule ${overriding.id}) already sets the action of managed rule ${ruleId} or disables it; that is a decision your team made, so change it there`,
			);
		}
		const rulesetWide = deployments.filter((d) => d.overrides?.action).map((d) => `rule ${d.id} runs the whole ruleset in ${d.overrides!.action}`);
		const scopes: string[] = [];
		for (const d of deployments) {
			if (d.expressionOmitted || typeof d.expression !== "string" || d.expression.trim() === "" || d.expression.includes("[redacted")) {
				throw new TemplateError(`the scope of your deployment (rule ${d.id}) is not in the evidence, so the rule cannot run exactly where it does`);
			}
			scopes.push(d.expression.trim());
		}
		const expression = scopes.length === 1 ? scopes[0]! : scopes.map((e) => `(${e})`).join(" or ");
		if (expression.length > MAX_EXPRESSION) throw new TemplateError("the managed ruleset's deployments are too long to copy into one rule");
		const covered = listed.some((r) => r.harness && r.enabled && r.executes === managedRulesetId && r.overriddenRuleIds?.includes(ruleId));
		if (covered) throw new TemplateError(`managed rule ${ruleId} is already covered by a harness rule`);
		const label = `managed rule ${ruleId} (ruleset ${managedRulesetId})`;
		return {
			label,
			body: {
				description: describe(prefix, caseId, label),
				ref: ref(proposalId),
				expression,
				action: "execute",
				action_parameters: {
					id: managedRulesetId,
					overrides: { enabled: false, rules: [{ id: ruleId, enabled: true, action: "log" }] },
				},
			},
			expectedImpact: [
				`Log only: runs managed rule ${ruleId} where your own deployment runs the ruleset (${expression === "true" ? "all requests" : "same expression"}) and records matches; nothing else in the managed ruleset changes.`,
				rulesetWide.length > 0
					? `Your own deployment (${rulesetWide.join("; ")}, a ruleset override) stays as it is: once promoted, only this rule blocks.`
					: "",
			]
				.filter(Boolean)
				.join(" "),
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
	promotedImpact: () =>
		"Blocks requests that match the managed rule, where your own deployment runs the ruleset. The rest of the managed ruleset stays as your own deployment sets it.",
};
