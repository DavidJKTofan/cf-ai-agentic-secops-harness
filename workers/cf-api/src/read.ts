// Fixed, allow-listed read calls with the read token. Every parameter is validated
// before it reaches a URL or a GraphQL variable. Results carry the exact request so an
// evidence item can be replayed. A source that is unavailable for this account (no
// token, no entitlement, no entry point) comes back as `available: false` with a reason,
// which the collector records as not_checked.
import {
	BROKER_ERROR_CODES,
	BrokerError,
	isIp,
	isRuleId,
	isZeroWireUrl,
	type CaseWindow,
	type ReadResult,
	type RuleMatchesQuery,
	type RulesetPhase,
	type SecurityEventsQuery,
	type ThreatEventsQuery,
	type TrafficBaselineQuery,
} from "@secops/shared";
import { RULE_MATCHES_QUERY, SECURITY_EVENTS_QUERY, TRAFFIC_BASELINE_QUERY } from "./graphql.ts";
import { cfApi, describeErrors, type ApiEnvelope } from "./http.ts";
import { assertManagedZone, assertPhase } from "./policy.ts";
import type { BrokerSettings } from "./settings.ts";

export interface ReadContext {
	token: string | undefined;
	settings: BrokerSettings;
	now: () => number;
}

/** A rule as the Rulesets API returns it. Only the fields the harness uses are typed. */
export interface LiveRule {
	id: string;
	ref?: string;
	description?: string;
	action: string;
	expression?: string;
	enabled?: boolean;
	action_parameters?: Record<string, unknown>;
	ratelimit?: Record<string, unknown>;
	logging?: Record<string, unknown>;
	version?: string;
	last_updated?: string;
}

export interface LiveRuleset {
	id: string;
	version: string;
	phase: string;
	rules?: LiveRule[];
}

const DAY_MS = 86_400_000;
export const MAX_WINDOW_MS = 7 * DAY_MS;
const MAX_ROWS = 100;
const MAX_BRIEFING_BYTES = 1024 * 1024;
const MAX_REDIRECTS = 3;

function clampLimit(limit: number | undefined, fallback: number): number {
	if (limit === undefined) return fallback;
	if (!Number.isInteger(limit) || limit < 1) throw new BrokerError(BROKER_ERROR_CODES.invalid, "limit must be a positive integer");
	return Math.min(limit, MAX_ROWS);
}

/** Bounded windows only: start before end, at most 7 days, not in the future. */
export function checkWindow(window: CaseWindow, now: number): { start: string; end: string } {
	const start = Date.parse(window?.start ?? "");
	const end = Date.parse(window?.end ?? "");
	if (Number.isNaN(start) || Number.isNaN(end)) throw new BrokerError(BROKER_ERROR_CODES.invalid, "window needs ISO start and end");
	if (end <= start) throw new BrokerError(BROKER_ERROR_CODES.invalid, "window end must be after start");
	if (end - start > MAX_WINDOW_MS) throw new BrokerError(BROKER_ERROR_CODES.invalid, "window is longer than 7 days");
	if (end > now + 5 * 60_000) throw new BrokerError(BROKER_ERROR_CODES.invalid, "window ends in the future");
	return { start: new Date(start).toISOString(), end: new Date(end).toISOString() };
}

function unavailable<T>(request: string, reason: string, now: number): ReadResult<T> {
	return { request, sourceVersion: null, collectedAt: new Date(now).toISOString(), available: false, reason, body: null };
}

function ok<T>(request: string, body: T, sourceVersion: string | null, now: number): ReadResult<T> {
	return { request, sourceVersion, collectedAt: new Date(now).toISOString(), available: true, body };
}

function reasonFor(status: number, envelope: ApiEnvelope | null): string {
	const detail = describeErrors(envelope, status);
	if (status === 401 || status === 403) return `not authorized for this source (${detail})`;
	return detail;
}

export async function getPhaseEntrypoint(
	ctx: ReadContext,
	zoneId: string,
	phase: RulesetPhase,
): Promise<ReadResult<LiveRuleset>> {
	assertManagedZone(ctx.settings, zoneId);
	assertPhase(phase);
	const path = `/zones/${zoneId}/rulesets/phases/${phase}/entrypoint`;
	const request = `GET ${path}`;
	const now = ctx.now();
	if (!ctx.token) return unavailable(request, "CF_READ_TOKEN is not configured", now);

	const { status, envelope } = await cfApi<LiveRuleset>(ctx.token, "GET", path);
	if (status === 404) return unavailable(request, "no entry point ruleset exists for this phase", now);
	const ruleset = envelope?.result;
	if (status !== 200 || !envelope?.success || !ruleset) return unavailable(request, reasonFor(status, envelope), now);
	return ok(request, ruleset, String(ruleset.version), now);
}

interface GraphqlZones<K extends string> {
	viewer?: { zones?: Array<Record<K, unknown[]>> };
}

async function graphql<K extends string>(
	ctx: ReadContext,
	field: K,
	query: string,
	variables: Record<string, unknown>,
): Promise<ReadResult<unknown[]>> {
	const request = `POST /graphql ${field} ${JSON.stringify(variables)}`;
	const now = ctx.now();
	if (!ctx.token) return unavailable(request, "CF_READ_TOKEN is not configured", now);

	const { status, envelope } = await cfApi<never>(ctx.token, "POST", "/graphql", JSON.stringify({ query, variables }));
	if (status !== 200 || (envelope?.errors?.length ?? 0) > 0) return unavailable(request, reasonFor(status, envelope), now);
	const data = (envelope as ApiEnvelope & { data?: GraphqlZones<K> } | null)?.data;
	const rows = data?.viewer?.zones?.[0]?.[field];
	if (!Array.isArray(rows)) return unavailable(request, "unexpected GraphQL response shape", now);
	return ok(request, rows, null, now);
}

export async function securityEvents(ctx: ReadContext, q: SecurityEventsQuery): Promise<ReadResult<unknown[]>> {
	assertManagedZone(ctx.settings, q.zoneId);
	const { start, end } = checkWindow(q.window, ctx.now());
	return graphql(ctx, "firewallEventsAdaptiveGroups", SECURITY_EVENTS_QUERY, {
		zoneTag: q.zoneId,
		start,
		end,
		limit: clampLimit(q.limit, 50),
	});
}

export async function trafficBaseline(ctx: ReadContext, q: TrafficBaselineQuery): Promise<ReadResult<unknown[]>> {
	assertManagedZone(ctx.settings, q.zoneId);
	const { start, end } = checkWindow(q.window, ctx.now());
	return graphql(ctx, "httpRequestsAdaptiveGroups", TRAFFIC_BASELINE_QUERY, {
		zoneTag: q.zoneId,
		start,
		end,
		limit: clampLimit(q.limit, 50),
	});
}

export async function ruleMatches(ctx: ReadContext, q: RuleMatchesQuery): Promise<ReadResult<unknown[]>> {
	assertManagedZone(ctx.settings, q.zoneId);
	if (!isRuleId(q.ruleId)) throw new BrokerError(BROKER_ERROR_CODES.invalid, "ruleId must be 32 hex characters");
	const { start, end } = checkWindow(q.window, ctx.now());
	return graphql(ctx, "firewallEventsAdaptiveGroups", RULE_MATCHES_QUERY, {
		zoneTag: q.zoneId,
		ruleId: q.ruleId,
		start,
		end,
		limit: MAX_ROWS,
	});
}

async function accountGet(ctx: ReadContext, suffix: string): Promise<ReadResult> {
	const now = ctx.now();
	const account = ctx.settings.accountId;
	const path = `/accounts/${account ?? "{account_id}"}${suffix}`;
	const request = `GET ${path}`;
	if (!account) return unavailable(request, "ACCOUNT_ID is not configured", now);
	if (!ctx.token) return unavailable(request, "CF_READ_TOKEN is not configured", now);
	const { status, envelope } = await cfApi(ctx.token, "GET", path);
	if (status !== 200) return unavailable(request, reasonFor(status, envelope), now);
	// Some Cloudforce One endpoints return a bare array instead of the usual envelope.
	const body = Array.isArray(envelope) ? envelope : (envelope?.result ?? null);
	if (body === null) return unavailable(request, reasonFor(status, envelope), now);
	return ok(request, body, null, now);
}

export function ipIntel(ctx: ReadContext, ip: string): Promise<ReadResult> {
	if (!isIp(ip)) throw new BrokerError(BROKER_ERROR_CODES.invalid, "not an IP address");
	const param = ip.includes(":") ? "ipv6" : "ipv4";
	return accountGet(ctx, `/intel/ip?${param}=${encodeURIComponent(ip)}`);
}

export function asnIntel(ctx: ReadContext, asn: number): Promise<ReadResult> {
	if (!Number.isInteger(asn) || asn < 1 || asn > 4_294_967_295) throw new BrokerError(BROKER_ERROR_CODES.invalid, "not an ASN");
	return accountGet(ctx, `/intel/asn/${asn}`);
}

export async function threatEvents(ctx: ReadContext, q: ThreatEventsQuery): Promise<ReadResult> {
	const { start, end } = checkWindow(q.window, ctx.now());
	const result = await accountGet(ctx, `/cloudforce-one/events?pageSize=${clampLimit(q.limit, 25)}`);
	if (!result.available || !Array.isArray(result.body)) return result;
	// Keep only events dated inside the case window.
	const from = Date.parse(start);
	const to = Date.parse(end);
	const inWindow = result.body.filter((e) => {
		const at = Date.parse((e as { date?: string })?.date ?? "");
		return Number.isNaN(at) || (at >= from && at <= to);
	});
	return { ...result, body: inWindow };
}

/**
 * Snapshots a Zero Wire briefing. No token is sent. Redirects are followed only while
 * they stay on https://radar.cloudflare.com/zero-wire, and the body is size-capped.
 * The content is untrusted: it is stored as evidence and never executed or followed.
 */
export async function zeroWireBriefing(url: string, now: () => number): Promise<ReadResult<string>> {
	if (!isZeroWireUrl(url)) throw new BrokerError(BROKER_ERROR_CODES.invalid, "not a Zero Wire briefing URL");
	const request = `GET ${url}`;
	let current = url;
	for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
		let response: Response;
		try {
			response = await fetch(current, {
				redirect: "manual",
				headers: { Accept: "text/html, text/plain;q=0.9, */*;q=0.1" },
				signal: AbortSignal.timeout(20_000),
			});
		} catch (err) {
			throw new BrokerError(BROKER_ERROR_CODES.retryable, `briefing fetch failed: ${err instanceof Error ? err.name : "error"}`);
		}
		if (response.status >= 300 && response.status < 400) {
			const location = response.headers.get("location");
			const next = location ? new URL(location, current).toString() : "";
			if (!isZeroWireUrl(next)) return unavailable(request, "briefing redirected off radar.cloudflare.com/zero-wire", now());
			current = next;
			continue;
		}
		if (response.status === 429 || response.status >= 500) {
			throw new BrokerError(BROKER_ERROR_CODES.retryable, `briefing fetch returned HTTP ${response.status}`);
		}
		if (response.status === 404) return unavailable(request, "briefing not found", now());
		if (!response.ok) return unavailable(request, `briefing fetch returned HTTP ${response.status}`, now());
		const text = await response.text();
		if (text.length > MAX_BRIEFING_BYTES) return unavailable(request, "briefing is larger than 1 MiB", now());
		const version = response.headers.get("etag") ?? response.headers.get("last-modified");
		return ok(request, text, version, now());
	}
	return unavailable(request, "too many redirects", now());
}
