// Mitigated and logged security events in the case window, grouped by action, rule,
// client, ASN, JA4, host and path.
import { asGroupRows, fromRead, isWindowComplete, sum, topBy, type Collector } from "./common.ts";

export const SECURITY_EVENTS_ID = "ev-security-events";

export const securityEvents: Collector = {
	name: "security-events",
	fallbackId: SECURITY_EVENTS_ID,
	source: "security_analytics",
	appliesTo: () => true,
	async collect(ctx) {
		const { zoneId, window } = ctx.params;
		const result = await ctx.broker.securityEvents({ zoneId, window, limit: 100 });
		return [
			fromRead(SECURITY_EVENTS_ID, "security_analytics", result, (body) => {
				const rows = asGroupRows(body);
				const total = sum(rows);
				return {
					status: total > 0 ? "match" : "no_match",
					summary: {
						window,
						totalEvents: total,
						windowComplete: isWindowComplete(window.end, ctx.now),
						byAction: topBy(rows, "action", 8),
						topPaths: topBy(rows, "clientRequestPath"),
						topJa4: topBy(rows, "ja4"),
						topClientIps: topBy(rows, "clientIP"),
						topAsns: topBy(rows, "clientAsn"),
						topRuleIds: topBy(rows, "ruleId"),
						topHosts: topBy(rows, "clientRequestHTTPHost", 3),
						topCountries: topBy(rows, "clientCountryName", 3),
						topSources: topBy(rows, "source", 5),
					},
				};
			}),
		];
	},
};
