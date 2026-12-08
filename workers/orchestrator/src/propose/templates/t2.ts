// T2: a custom rule for one host and path and one fixed signal. The signal is a choice
// from the catalog; each maps to a fixed expression fragment and promotion action written
// here, not by a model. They follow Cloudflare's guidance:
// - waf_attack: only the "attack" class (scores 1–20). Blocking "likely_attack" (21–50) on
//   the score alone is not recommended, so it is left out.
// - bot_score_low: likely automated clients, not verified bots and not static resources.
//   Promoted to Managed Challenge, not Block, so a person wrongly scored can still pass.
import type { T2Signal } from "../../catalog.ts";
import { hostExpr, tightPathExpr } from "../expression.ts";
import { TemplateError, describe, ref, type PromoteAction, type TemplateRenderer } from "./types.ts";

export const T2_SIGNAL_EXPRESSIONS: Record<T2Signal, { expression: string; label: string; promoteAction: PromoteAction }> = {
	waf_attack: { expression: `cf.waf.score.class eq "attack"`, label: "WAF attack score class: attack", promoteAction: "block" },
	bot_score_low: {
		expression: "cf.bot_management.score lt 30 and not cf.bot_management.verified_bot and not cf.bot_management.static_resource",
		label: "bot score below 30, not a verified bot, not a static resource",
		promoteAction: "managed_challenge",
	},
};

/** The promotion action for a proposal's signal. Proposals from before the signals were renamed block, as they always did. */
export function t2PromoteAction(signal: unknown): PromoteAction {
	return T2_SIGNAL_EXPRESSIONS[String(signal) as T2Signal]?.promoteAction ?? "block";
}

export const t2: TemplateRenderer = {
	id: "T2_custom_rule_path_signal",
	phase: "http_request_firewall_custom",
	render({ caseId, proposalId, parameters, prefix }) {
		const { host = "", path = "", signal = "" } = parameters;
		const fragment = T2_SIGNAL_EXPRESSIONS[signal as T2Signal];
		if (!fragment) throw new TemplateError(`unknown signal ${signal}`);
		const label = `${fragment.label} on ${host}${path}`;
		return {
			label,
			body: {
				description: describe(prefix, caseId, label),
				ref: ref(proposalId),
				expression: `(${hostExpr(host)} and ${tightPathExpr(path)} and ${fragment.expression})`,
				action: "log",
			},
			expectedImpact: `Log only: requests to ${host}${path} with ${fragment.label} are recorded, none are blocked.`,
		};
	},
	needsEnterprise: "starts as a custom rule in Log",
	promote: (body, parameters) => ({ ...body, action: t2PromoteAction(parameters.signal) }),
	promotedImpact: (_body, parameters) =>
		t2PromoteAction(parameters.signal) === "managed_challenge"
			? "Challenges requests to the path that carry the signal (Managed Challenge). Browsers can pass it; API clients and mobile apps cannot, so check the path serves browsers."
			: "Blocks requests to the path that carry the signal.",
};
