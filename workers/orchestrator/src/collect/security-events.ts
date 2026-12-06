// Mitigated and logged security events in the case window: the true total, and the top
// values of each dimension (action, rule, client, ASN, JA4, host and path) on its own.
import type { SecurityEventDimension } from "@secops/shared";
import { asGroupRows, fromRead, isWindowComplete, topBy, type Collector } from "./common.ts";

export const SECURITY_EVENTS_ID = "ev-security-events";
/** Rows per dimension the broker returns. */
const TOP_N = 10;

export const securityEvents: Collector = {
	name: "security-events",
	fallbackIds: [SECURITY_EVENTS_ID],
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
						topRuleIds: top("ruleId"),
						topHosts: top("clientRequestHTTPHost", 3),
						topCountries: top("clientCountryName", 3),
						topSources: top("source", 5),
					},
				};
			}),
		];
	},
};
