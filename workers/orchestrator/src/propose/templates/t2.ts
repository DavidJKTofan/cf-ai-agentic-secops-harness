// T2: a custom rule for one path and one fixed signal. The signal is a choice from the
// catalog; each maps to a fixed expression fragment written here, not by a model.
import type { T2Signal } from "../../catalog.ts";
import { pathExpr } from "../expression.ts";
import { TemplateError, describe, ref, type TemplateRenderer } from "./types.ts";

export const T2_SIGNAL_EXPRESSIONS: Record<T2Signal, { expression: string; label: string }> = {
	waf_attack_score: { expression: `cf.waf.score.class in {"attack" "likely_attack"}`, label: "WAF attack score: attack or likely attack" },
	bot_score_low: { expression: "cf.bot_management.score lt 30 and not cf.bot_management.verified_bot", label: "bot score below 30, not a verified bot" },
};

export const t2: TemplateRenderer = {
	id: "T2_custom_rule_path_signal",
	phase: "http_request_firewall_custom",
	render({ caseId, proposalId, parameters, prefix }) {
		const { path = "", signal = "" } = parameters;
		const fragment = T2_SIGNAL_EXPRESSIONS[signal as T2Signal];
		if (!fragment) throw new TemplateError(`unknown signal ${signal}`);
		const label = `${fragment.label} on ${path}`;
		return {
			label,
			body: {
				description: describe(prefix, caseId, label),
				ref: ref(proposalId),
				expression: `(${pathExpr(path)} and ${fragment.expression})`,
				action: "log",
			},
			expectedImpact: `Log only: requests to ${path} with ${fragment.label} are recorded, none are blocked.`,
		};
	},
	needsEnterprise: "starts as a custom rule in Log",
	promote: (body) => ({ ...body, action: "block" }),
	promotedImpact: "Blocks requests to the path that carry the signal.",
};
