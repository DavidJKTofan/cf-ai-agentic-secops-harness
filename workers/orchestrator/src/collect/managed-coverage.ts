// What one managed rule actually does on the zone, worked out in code from the rule's own
// defaults and the overrides of every execute rule that deploys its ruleset. A rule that
// ships with Block still only logs when the team runs the whole ruleset in Log, so neither
// the briefing's default action nor the rule's default is ever the answer on its own.
//
// Precedence (https://developers.cloudflare.com/ruleset-engine/managed-rulesets/override-managed-ruleset/):
// a rule override wins over tag (category) overrides, which win over the ruleset override,
// which wins over the rule's default. Among tag overrides, the last one that matches wins.
// Action and enabled are resolved separately: a rule override that only sets enabled still
// takes its action from a tag or ruleset override.
import type { ManagedRuleInfo } from "@secops/shared";
import type { ExecuteOverrides, OverrideFields, RulesSummary } from "./rules.ts";

/** Actions that stop a matching request from reaching the origin. */
export const BLOCKING_ACTIONS: readonly string[] = ["block", "managed_challenge", "js_challenge", "challenge"];

/**
 * blocks: every deployment blocks or challenges. logs_only: every deployment only logs, so
 * matching requests reach the origin. disabled: the rule runs nowhere. mixed: deployments
 * differ. not_deployed: no enabled execute rule runs the ruleset. unknown: the evidence does
 * not say enough.
 */
export type Coverage = "blocks" | "logs_only" | "disabled" | "mixed" | "not_deployed" | "unknown";

/** Which level decided a field: rule_override, tag_override:<tag>, ruleset_override or rule_default. */
export type DecidedBy = "rule_override" | `tag_override:${string}` | "ruleset_override" | "rule_default";

export interface DeploymentEffect {
	/** The team's execute rule that runs the ruleset (its scope is in ev-rules-managed). */
	executeRuleId: string;
	action: string;
	actionDecidedBy: DecidedBy;
	enabled: boolean;
	enabledDecidedBy: DecidedBy;
}

export interface OnZone {
	coverage: Coverage;
	/** One entry per enabled execute rule of the team that runs the ruleset. */
	deployments: DeploymentEffect[];
	/** Why coverage is unknown. */
	unknownReason?: string;
	/** Enabled skip rules (exceptions) that may skip this rule; each is scoped by its own expression. */
	exceptions: string[];
	/** An enabled harness rule (T3) that already runs this rule, and in which action. */
	harness?: { ruleId: string; action: string };
}

type PhaseRule = NonNullable<RulesSummary["rules"]>[number];

function resolve<K extends keyof OverrideFields>(
	field: K,
	rule: ManagedRuleInfo,
	overrides: ExecuteOverrides | undefined,
): { value: NonNullable<OverrideFields[K]> | ManagedRuleInfo[K]; decidedBy: DecidedBy } {
	const byRule = overrides?.rules?.find((o) => o.id === rule.id && o[field] !== undefined);
	if (byRule) return { value: byRule[field]!, decidedBy: "rule_override" };
	const byTag = (overrides?.categories ?? []).filter((c) => rule.categories.includes(c.category) && c[field] !== undefined).at(-1);
	if (byTag) return { value: byTag[field]!, decidedBy: `tag_override:${byTag.category}` };
	if (overrides?.[field] !== undefined) return { value: overrides[field]!, decidedBy: "ruleset_override" };
	return { value: rule[field], decidedBy: "rule_default" };
}

function coverageOf(d: Pick<DeploymentEffect, "action" | "enabled">): Coverage {
	if (!d.enabled) return "disabled";
	if (BLOCKING_ACTIONS.includes(d.action)) return "blocks";
	if (d.action === "log") return "logs_only";
	return "unknown";
}

/** What `rule`, from managed ruleset `rulesetId`, does on the zone whose managed phase is `phase`. */
export function effectiveOnZone(rule: ManagedRuleInfo, rulesetId: string, phase: Partial<RulesSummary>): OnZone {
	const rules: PhaseRule[] = phase.rules ?? [];
	const incomplete = (phase.omittedRules ?? 0) > 0 || (phase.ruleCount ?? 0) > rules.length;
	const exceptions = rules
		.filter((r) => !r.harness && r.enabled && r.action === "skip")
		.filter((r) => r.skipsRemaining || r.skipsRulesets?.includes(rulesetId) || r.skipsRuleIds?.includes(rule.id))
		.map((r) => r.id);
	const harnessRule = rules.find((r) => r.harness && r.enabled && r.executes === rulesetId && r.overriddenRuleIds?.includes(rule.id));
	const harnessOverride = harnessRule?.overrides?.rules?.find((o) => o.id === rule.id);
	const harness = harnessRule ? { harness: { ruleId: harnessRule.id, action: harnessOverride?.action ?? "unknown" } } : {};

	const team = rules.filter((r) => !r.harness && r.enabled && r.action === "execute" && r.executes === rulesetId);
	const unknown = (unknownReason: string, deployments: DeploymentEffect[] = []): OnZone => ({ coverage: "unknown", deployments, unknownReason, exceptions, ...harness });
	if (phase.exists === false) return { coverage: "not_deployed", deployments: [], exceptions, ...harness };
	if (team.length === 0) {
		return incomplete ? unknown("the evidence does not list every rule of the managed phase") : { coverage: "not_deployed", deployments: [], exceptions, ...harness };
	}

	const deployments = team.map((r): DeploymentEffect => {
		const action = resolve("action", rule, r.overrides);
		const enabled = resolve("enabled", rule, r.overrides);
		return {
			executeRuleId: r.id,
			action: String(action.value),
			actionDecidedBy: action.decidedBy,
			enabled: Boolean(enabled.value),
			enabledDecidedBy: enabled.decidedBy,
		};
	});
	// Evidence collected before overrides were recorded lists rule-level IDs only.
	const missing = team.find((r) => (r.overriddenRuleIds?.length ?? 0) > 0 && !r.overrides?.rules);
	if (missing) return unknown(`the overrides of execute rule ${missing.id} are not in the evidence`, deployments);
	if (incomplete) return unknown("the evidence does not list every rule of the managed phase", deployments);
	const each = [...new Set(deployments.map(coverageOf))];
	if (each.includes("unknown")) return unknown("the rule's action is not in the evidence", deployments);
	return { coverage: each.length === 1 ? each[0]! : "mixed", deployments, exceptions, ...harness };
}
