// Request volume and status codes over a 7-day baseline ending with the case window,
// so specialists can compare the case against normal traffic for the same paths.
import type { TrafficBaselineBody } from "@secops/shared";
import { asGroupRows, fromRead, sum, type Collector, type GroupRow } from "./common.ts";

export const TRAFFIC_BASELINE_ID = "ev-traffic-baseline";
const BASELINE_MS = 7 * 86_400_000;
/** (path, status) groups the broker returns, largest first. */
const TOP_GROUPS = 100;
const NO_TOTAL = "the broker returned no ungrouped request count, so the true total is unknown";

const share = (part: number, whole: number) => (whole > 0 ? Math.round((part / whole) * 1000) / 1000 : 0);

/**
 * The true total from the broker's ungrouped aggregate, or null without one (an older
 * broker returned only the rows). Never the sum of the top groups: on a busy zone that
 * is a small part of the traffic.
 */
function trueTotal(body: unknown, inTopGroups: number): number | null {
	const total = Array.isArray(body) ? undefined : (body as Partial<TrafficBaselineBody> | null)?.total;
	if (typeof total !== "number" || !Number.isFinite(total) || total < 0) return null;
	// Both counts are sampled estimates, so when the top groups hold nearly all traffic the
	// aggregate can come out a little below their sum. A whole is never smaller than its part.
	return Math.max(total, inTopGroups);
}

function statusClass(status: unknown): string {
	const n = Number(status);
	return Number.isFinite(n) && n >= 100 ? `${Math.floor(n / 100)}xx` : "unknown";
}

function byPath(rows: GroupRow[]) {
	const paths = new Map<string, { requests: number; errors4xx: number; errors5xx: number }>();
	for (const row of rows) {
		const path = String(row.dimensions.clientRequestPath ?? "");
		if (!path) continue;
		const entry = paths.get(path) ?? { requests: 0, errors4xx: 0, errors5xx: 0 };
		entry.requests += row.count;
		const cls = statusClass(row.dimensions.edgeResponseStatus);
		if (cls === "4xx") entry.errors4xx += row.count;
		if (cls === "5xx") entry.errors5xx += row.count;
		paths.set(path, entry);
	}
	return [...paths.entries()]
		.sort((a, b) => b[1].requests - a[1].requests)
		.slice(0, 10)
		.map(([path, e]) => ({
			path,
			requests: e.requests,
			ratio4xx: e.requests ? Math.round((e.errors4xx / e.requests) * 1000) / 1000 : 0,
			ratio5xx: e.requests ? Math.round((e.errors5xx / e.requests) * 1000) / 1000 : 0,
		}));
}

export const trafficBaseline: Collector = {
	name: "traffic-baseline",
	fallbackIds: [TRAFFIC_BASELINE_ID],
	source: "traffic_analytics",
	appliesTo: (params) => params.trigger !== "expiry",
	async collect(ctx) {
		const end = ctx.params.window.end;
		const window = { start: new Date(Date.parse(end) - BASELINE_MS).toISOString(), end };
		const result = await ctx.broker.trafficBaseline({ zoneId: ctx.params.zoneId, window, limit: TOP_GROUPS });
		return [
			fromRead(TRAFFIC_BASELINE_ID, "traffic_analytics", result, (body: unknown) => {
				const rows = asGroupRows(Array.isArray(body) ? body : (body as Partial<TrafficBaselineBody> | null)?.groups);
				const inTopGroups = sum(rows);
				const total = trueTotal(body, inTopGroups);
				// Status classes are counted within the top groups; their shares are of the true total.
				const classes: Record<string, number> = {};
				for (const row of rows) classes[statusClass(row.dimensions.edgeResponseStatus)] = (classes[statusClass(row.dimensions.edgeResponseStatus)] ?? 0) + row.count;
				return {
					// Without a total, any top group still shows there was traffic.
					status: (total ?? inTopGroups) > 0 ? "match" : "no_match",
					summary: {
						window,
						totalRequests: total,
						...(total === null ? { totalRequestsReason: NO_TOTAL } : {}),
						requestsInTopGroups: inTopGroups,
						topGroups: rows.length,
						topGroupsShare: total === null ? null : share(inTopGroups, total),
						byStatusClass: classes,
						statusClassShares: total === null ? null : Object.fromEntries(Object.entries(classes).map(([cls, n]) => [cls, share(n, total)])),
						topPaths: byPath(rows),
					},
				};
			}),
		];
	},
};
