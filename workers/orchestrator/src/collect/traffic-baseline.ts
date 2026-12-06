// Request volume and status codes over a 7-day baseline ending with the case window,
// so specialists can compare the case against normal traffic for the same paths.
import { asGroupRows, fromRead, sum, type Collector, type GroupRow } from "./common.ts";

export const TRAFFIC_BASELINE_ID = "ev-traffic-baseline";
const BASELINE_MS = 7 * 86_400_000;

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
		const result = await ctx.broker.trafficBaseline({ zoneId: ctx.params.zoneId, window, limit: 100 });
		return [
			fromRead(TRAFFIC_BASELINE_ID, "traffic_analytics", result, (body) => {
				const rows = asGroupRows(body);
				const total = sum(rows);
				const classes: Record<string, number> = {};
				for (const row of rows) classes[statusClass(row.dimensions.edgeResponseStatus)] = (classes[statusClass(row.dimensions.edgeResponseStatus)] ?? 0) + row.count;
				return {
					status: total > 0 ? "match" : "no_match",
					summary: { window, totalRequests: total, byStatusClass: classes, topPaths: byPath(rows) },
				};
			}),
		];
	},
};
