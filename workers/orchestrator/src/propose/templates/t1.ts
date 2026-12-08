// T1: rate limit one JA4 fingerprint on one host and path. A JA4 names a client's TLS
// stack, which every user of the same browser build shares, so the rule counts only
// requests Bot Management scores as likely automated (below 30, not a verified bot):
// people who share the attacker's fingerprint are never counted or limited. Counting stays
// per fingerprint (not per IP), so an attack spread over many IP addresses is still caught.
// Thresholds come from build variables, never from a model.
import { hostExpr, ja4Expr, tightPathExpr } from "../expression.ts";
import { describe, ref, seconds, type RateLimitSettings, type TemplateRenderer } from "./types.ts";

/** Defaults for SECOPS_T1_REQUESTS, SECOPS_T1_PERIOD and SECOPS_T1_TIMEOUT. */
export const T1_DEFAULTS: RateLimitSettings = { requestsPerPeriod: 30, period: 60, mitigationTimeout: 600 };

/** Likely automated and not a verified bot, the population T1 counts. */
export const T1_AUTOMATED = "cf.bot_management.score lt 30 and not cf.bot_management.verified_bot";

const rateText = (r: { requests_per_period?: unknown; period?: unknown }) =>
	`${Number(r.requests_per_period)} per ${seconds(Number(r.period))}`;

export const t1: TemplateRenderer = {
	id: "T1_ratelimit_fingerprint_path",
	phase: "http_ratelimit",
	render({ caseId, proposalId, parameters, prefix, t1: limits }) {
		const { host = "", path = "", fingerprint = "" } = parameters;
		const label = `rate limit JA4 ${fingerprint} on ${host}${path}`;
		const ratelimit = {
			characteristics: ["cf.colo.id", "cf.bot_management.ja4"],
			period: limits.period,
			requests_per_period: limits.requestsPerPeriod,
			mitigation_timeout: limits.mitigationTimeout,
		};
		return {
			label,
			body: {
				description: describe(prefix, caseId, label),
				ref: ref(proposalId),
				expression: `(${hostExpr(host)} and ${tightPathExpr(path)} and ${ja4Expr(fingerprint)} and ${T1_AUTOMATED})`,
				action: "log",
				ratelimit,
			},
			expectedImpact:
				`Log only: likely automated requests (bot score below 30, not a verified bot) from JA4 ${fingerprint} to ${host}${path} ` +
				`above ${rateText(ratelimit)} per data center are recorded, none are blocked. Requests with a higher bot score are never counted.`,
		};
	},
	needsEnterprise: "starts as a rate limiting rule in Log and counts by JA4 (Bot Management)",
	promote: (body) => ({ ...body, action: "block" }),
	promotedImpact: (body) => {
		const r = (body.ratelimit ?? {}) as { requests_per_period?: unknown; period?: unknown; mitigation_timeout?: unknown };
		return `Blocks likely automated requests from the JA4 fingerprint on the path above ${rateText(r)} per data center, for ${seconds(Number(r.mitigation_timeout))}.`;
	},
};
