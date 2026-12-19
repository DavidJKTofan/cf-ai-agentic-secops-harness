// Normal traffic, and how the case window differs from it. The baseline is the 7 days before
// the window, so the traffic under investigation never counts as normal. The rates are
// compared here, in code: a model that has to divide a count by a number of hours and
// compare two items gets it wrong.
import { errorMessage, isRetryableBrokerError, type CaseWindow, type ReadResult, type TrafficBaselineBody } from "@secops/shared";
import { asGroupRows, fromRead, share, sum, type Collector, type GroupRow } from "./common.ts";

export const TRAFFIC_BASELINE_ID = "ev-traffic-baseline";
const BASELINE_MS = 7 * 86_400_000;
const HOUR_MS = 3_600_000;
/** (path, status) groups the broker returns, largest first. */
const TOP_GROUPS = 100;
const TOP_PATHS = 10;
const NO_TOTAL = "the broker returned no ungrouped request count, so the true total is unknown";

interface Traffic {
	rows: GroupRow[];
	inTopGroups: number;
	/** The true total, or null when the aggregate is missing. */
	total: number | null;
}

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

function readTraffic(body: unknown): Traffic {
	const rows = asGroupRows(Array.isArray(body) ? body : (body as Partial<TrafficBaselineBody> | null)?.groups);
	const inTopGroups = sum(rows);
	return { rows, inTopGroups, total: trueTotal(body, inTopGroups) };
}

function statusClass(status: unknown): string {
	const n = Number(status);
	return Number.isFinite(n) && n >= 100 ? `${Math.floor(n / 100)}xx` : "unknown";
}

function byPath(rows: GroupRow[]): Array<{ path: string; requests: number; errors4xx: number; errors5xx: number }> {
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
	return [...paths.entries()].map(([path, e]) => ({ path, ...e })).sort((a, b) => b.requests - a.requests);
}

export interface RateComparison {
	perHourInWindow: number | null;
	perHourInBaseline: number | null;
	/** Window rate divided by baseline rate; null when either is unknown or the baseline is 0. */
	timesBaseline: number | null;
}

const round = (n: number, digits: number) => Math.round(n * 10 ** digits) / 10 ** digits;
const hours = (w: CaseWindow) => (Date.parse(w.end) - Date.parse(w.start)) / HOUR_MS;

function compare(inWindow: number | null, windowHours: number, inBaseline: number | null, baselineHours: number): RateComparison {
	const a = inWindow === null ? null : inWindow / windowHours;
	const b = inBaseline === null ? null : inBaseline / baselineHours;
	return {
		perHourInWindow: a === null ? null : round(a, 1),
		perHourInBaseline: b === null ? null : round(b, 1),
		timesBaseline: a === null || b === null || b === 0 ? null : round(a / b, 2),
	};
}

/**
 * Requests per hour in the window against the baseline: all traffic, and the window's top
 * paths. A path missing from the baseline's top groups has an unknown rate (null), unless
 * the baseline returned fewer groups than it was asked for: then the list is complete, and
 * the path had no requests.
 */
export function windowVsBaseline(window: CaseWindow, inWindow: Traffic, baselineWindow: CaseWindow, baseline: Traffic) {
	const [w, b] = [hours(window), hours(baselineWindow)];
	const normal = new Map(byPath(baseline.rows).map((p) => [p.path, p.requests]));
	const missing = baseline.rows.length < TOP_GROUPS ? 0 : null;
	return {
		window,
		allTraffic: compare(inWindow.total, w, baseline.total, b),
		paths: byPath(inWindow.rows)
			.slice(0, TOP_PATHS)
			.map((p) => ({ path: p.path, requestsInWindow: p.requests, ...compare(p.requests, w, normal.get(p.path) ?? missing, b) })),
		note: "HTTP requests per hour, not security events. perHourInBaseline null: the path is outside the baseline's top groups, so its normal rate is unknown.",
	};
}

export const trafficBaseline: Collector = {
	name: "traffic-baseline",
	fallbackIds: [TRAFFIC_BASELINE_ID],
	source: "traffic_analytics",
	appliesTo: (params) => params.trigger !== "expiry",
	async collect(ctx) {
		const { zoneId, window } = ctx.params;
		const before: CaseWindow = { start: new Date(Date.parse(window.start) - BASELINE_MS).toISOString(), end: new Date(Date.parse(window.start)).toISOString() };
		const read = (w: CaseWindow) => ctx.broker.trafficBaseline({ zoneId, window: w, limit: TOP_GROUPS });
		const [baseline, current] = await Promise.allSettled([read(before), read(window)]);
		if (baseline.status === "rejected") throw baseline.reason;
		// Without the window's own traffic the baseline is still evidence: retry, then say what is missing.
		if (current.status === "rejected" && isRetryableBrokerError(current.reason) && !ctx.finalAttempt) throw current.reason;
		const inWindow: ReadResult<TrafficBaselineBody> | null = current.status === "fulfilled" ? current.value : null;
		const failure = current.status === "rejected" ? errorMessage(current.reason) : (inWindow?.reason ?? "source unavailable");

		const draft = fromRead(TRAFFIC_BASELINE_ID, "traffic_analytics", baseline.value, (body: unknown) => {
			const traffic = readTraffic(body);
			const { rows, inTopGroups, total } = traffic;
			// Status classes are counted within the top groups; their shares are of the true total.
			const classes: Record<string, number> = {};
			for (const row of rows) classes[statusClass(row.dimensions.edgeResponseStatus)] = (classes[statusClass(row.dimensions.edgeResponseStatus)] ?? 0) + row.count;
			const compared = inWindow?.available && inWindow.body !== null ? windowVsBaseline(window, readTraffic(inWindow.body), before, traffic) : null;
			const seen = (total ?? inTopGroups) > 0 || (compared?.allTraffic.perHourInWindow ?? 0) > 0 || (compared?.paths.length ?? 0) > 0;
			return {
				// Without a total, any top group still shows there was traffic.
				status: seen ? "match" : "no_match",
				summary: {
					window: before,
					totalRequests: total,
					...(total === null ? { totalRequestsReason: NO_TOTAL } : {}),
					requestsInTopGroups: inTopGroups,
					topGroups: rows.length,
					topGroupsShare: total === null ? null : share(inTopGroups, total),
					byStatusClass: classes,
					statusClassShares: total === null ? null : Object.fromEntries(Object.entries(classes).map(([cls, n]) => [cls, share(n, total)])),
					topPaths: byPath(rows)
						.slice(0, TOP_PATHS)
						.map((p) => ({ path: p.path, requests: p.requests, ratio4xx: share(p.errors4xx, p.requests), ratio5xx: share(p.errors5xx, p.requests) })),
					windowVsBaseline: compared,
					...(compared ? {} : { windowVsBaselineReason: `the window's own traffic was not checked: ${failure}`.slice(0, 200) }),
				},
			};
		});
		if (draft.raw === null || !inWindow) return [draft];
		return [{ ...draft, request: `${draft.request}; ${inWindow.request}`, raw: { baseline: draft.raw, window: inWindow.body } }];
	},
};
