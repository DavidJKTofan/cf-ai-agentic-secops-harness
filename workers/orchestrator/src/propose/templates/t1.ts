// T1: rate limit one JA4 fingerprint on one path. Thresholds are template defaults,
// never model output: 30 requests per minute per fingerprint per data center.
import { ja4Expr, pathExpr } from "../expression.ts";
import { describe, ref, type TemplateRenderer } from "./types.ts";

export const T1_DEFAULTS = { period: 60, requestsPerPeriod: 30, mitigationTimeout: 600 } as const;

export const t1: TemplateRenderer = {
	id: "T1_ratelimit_fingerprint_path",
	phase: "http_ratelimit",
	render({ caseId, proposalId, parameters, prefix }) {
		const { path = "", fingerprint = "" } = parameters;
		const label = `rate limit JA4 ${fingerprint} on ${path}`;
		return {
			label,
			body: {
				description: describe(prefix, caseId, label),
				ref: ref(proposalId),
				expression: `(${pathExpr(path)} and ${ja4Expr(fingerprint)})`,
				action: "log",
				ratelimit: {
					characteristics: ["cf.colo.id", "cf.bot_management.ja4"],
					period: T1_DEFAULTS.period,
					requests_per_period: T1_DEFAULTS.requestsPerPeriod,
					mitigation_timeout: T1_DEFAULTS.mitigationTimeout,
				},
			},
			expectedImpact: `Log only: requests from JA4 ${fingerprint} to ${path} above ${T1_DEFAULTS.requestsPerPeriod} per minute per data center are recorded, none are blocked.`,
		};
	},
	needsEnterprise: "starts as a rate limiting rule in Log and counts by JA4 (Bot Management)",
	promote: (body) => ({ ...body, action: "block" }),
	promotedImpact: `Blocks JA4 fingerprint requests over ${T1_DEFAULTS.requestsPerPeriod} per minute per data center on the path for ${T1_DEFAULTS.mitigationTimeout / 60} minutes.`,
};
