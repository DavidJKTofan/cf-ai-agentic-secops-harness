// Mitigated and logged security events in the case window: the true total, and the top
// values of each dimension (action, rule, client, ASN, JA4, host and path) on its own.
// Each rule ID comes with its source, the product the rule belongs to, so a custom rule is
// not taken for a managed rule. A second item holds the top combinations (host, path, JA4
// and action; host, path, rule, source and action): template parameters must occur
// together in one of its rows, and the action shows whether the zone's own rules skip that
// traffic.
import type { SecurityEventDimension, SecurityEventsBody } from "@secops/shared";
import { asGroupRows, empty, fromRead, isWindowComplete, jointRows, topBy, type Collector, type GroupRow } from "./common.ts";

export const SECURITY_EVENTS_ID = "ev-security-events";
export const SECURITY_EVENTS_JOINT_ID = "ev-security-events-joint";
/** Rows per dimension the broker returns. */
const TOP_N = 10;

/** The top rule IDs, each with its source. Left out when the rows give none, or more than one. */
function topRuleIds(rows: GroupRow[], n: number, total: number) {
	return topBy(rows, "ruleId", n, total).map(({ value, ...rest }) => {
		const sources = new Set(rows.filter((r) => String(r.dimensions.ruleId) === value).map((r) => r.dimensions.source));
		const [source] = sources;
		return { value, ...(sources.size === 1 && !empty(source) ? { source: String(source) } : {}), ...rest };
	});
}

export const securityEvents: Collector = {
	name: "security-events",
	fallbackIds: [SECURITY_EVENTS_ID, SECURITY_EVENTS_JOINT_ID],
	source: "security_analytics",
	appliesTo: () => true,
	async collect(ctx) {
		const { zoneId, window } = ctx.params;
		const result = await ctx.broker.securityEvents({ zoneId, window, limit: TOP_N });
		return [
			fromRead(SECURITY_EVENTS_ID, "security_analytics", result, (body) => {
				const total = typeof body.total === "number" && body.total > 0 ? body.total : 0;
				const top = (dimension: SecurityEventDimension, n = 5) => topBy(asGroupRows(body.top?.[dimension]), dimension, n, total);
				return {
					status: total > 0 ? "match" : "no_match",
					summary: {
						window,
						totalEvents: total,
						windowComplete: isWindowComplete(window.end, ctx.now),
						byAction: top("action", 8),
						topPaths: top("clientRequestPath"),
						topJa4: top("ja4"),
						topClientIps: top("clientIP"),
						topAsns: top("clientAsn"),
						topRuleIds: topRuleIds(asGroupRows(body.top?.ruleId), 5, total),
						topHosts: top("clientRequestHTTPHost", 3),
						topCountries: top("clientCountryName", 3),
						topSources: top("source", 5),
					},
				};
			}),
			fromRead(
				SECURITY_EVENTS_JOINT_ID,
				"security_analytics",
				{ ...result, body: result.body ? { total: result.body.total, joint: result.body.joint } : null },
				(body: Pick<SecurityEventsBody, "total" | "joint">) => {
					const total = typeof body.total === "number" && body.total > 0 ? body.total : 0;
					const hostPathJa4 = jointRows(asGroupRows(body.joint?.hostPathJa4), TOP_N, total);
					// The source describes the rule: a row without it still holds (an older broker sends none).
					const hostPathRule = jointRows(asGroupRows(body.joint?.hostPathRule), TOP_N, total, ["source"]);
					return {
						status: hostPathJa4.length + hostPathRule.length > 0 ? "match" : "no_match",
						summary: { window, totalEvents: total, windowComplete: isWindowComplete(window.end, ctx.now), hostPathJa4, hostPathRule },
					};
				},
			),
		];
	},
};
