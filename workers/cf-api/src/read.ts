// Fixed, allow-listed read calls with the read token. Every parameter is validated
// before it reaches a URL or a GraphQL variable. Results carry the exact request so an
// evidence item can be replayed. A source that is unavailable for this account (no
// token, no entitlement, no entry point) comes back as `available: false` with a reason,
// which the collector records as not_checked.
import {
	BROKER_ERROR_CODES,
	BrokerError,
	CVE_ID,
	HOSTNAME,
	isIp,
	isIsoDate,
	isRuleId,
	isZeroWireBriefingSlug,
	isZeroWireUrl,
	isZoneId,
	readTextCapped,
	SECURITY_EVENT_DIMENSIONS,
	SECURITY_EVENT_JOINT_GROUPS,
	sha256Hex,
	ZERO_WIRE_FEED_URL,
	zeroWireSlug,
	type CaseWindow,
	type ManagedRuleInfo,
	type ManagedRulesBody,
	type ManagedZone,
	type RadarBriefing,
	type RadarBriefingListItem,
	type RadarBriefingsBody,
	type RadarBriefingsQuery,
	type RadarCve,
	type ReadResult,
	type RuleMatchesQuery,
	type RulesetPhase,
	type SecurityEventDimension,
	type SecurityEventsBody,
	type SecurityEventsQuery,
	type ThreatEventsBody,
	type ThreatEventsQuery,
	type TrafficBaselineBody,
	type TrafficBaselineQuery,
	type ZeroWireFeedItem,
	type ZonePlanBody,
} from "@secops/shared";
import { RULE_MATCHES_QUERY, SECURITY_EVENTS_QUERY, TRAFFIC_BASELINE_QUERY } from "./graphql.ts";
import { cfApi, describeErrors, fetchFailure, type ApiEnvelope } from "./http.ts";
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
/** The whole feed, every briefing included (about 200 KB for 13 briefings in late 2026). */
const MAX_FEED_BYTES = 4 * 1024 * 1024;
const MAX_REDIRECTS = 3;
/** One deadline for the whole feed read, redirects and body included. */
const FEED_TIMEOUT_MS = 20_000;
/** Names the software, with no contact details. */
const USER_AGENT = "secops-harness-broker/1";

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

/** The zone's plan. `plan.legacy_id` is deprecated in the API but still the plain plan name. */
export async function zonePlan(ctx: ReadContext, zoneId: string): Promise<ReadResult<ZonePlanBody>> {
	assertManagedZone(ctx.settings, zoneId);
	const path = `/zones/${zoneId}`;
	const request = `GET ${path}`;
	const now = ctx.now();
	if (!ctx.token) return unavailable(request, "CF_READ_TOKEN is not configured", now);

	const { status, envelope } = await cfApi<{ plan?: { legacy_id?: unknown } }>(ctx.token, "GET", path);
	if (status !== 200 || !envelope?.success) return unavailable(request, reasonFor(status, envelope), now);
	const plan = envelope.result?.plan?.legacy_id;
	if (typeof plan !== "string" || plan === "") return unavailable(request, "the zone response has no plan", now);
	return ok(request, { plan, enterprise: plan === "enterprise" }, null, now);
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

/** Far more rules than any WAF managed ruleset has; the response itself is capped at 4 MiB. */
const MAX_MANAGED_RULES = 10_000;
const MANAGED_PHASE: RulesetPhase = "http_request_firewall_managed";

interface LiveManagedRuleset {
	id?: unknown;
	name?: unknown;
	kind?: unknown;
	phase?: unknown;
	version?: unknown;
	rules?: unknown;
}

function managedRule(value: unknown): ManagedRuleInfo | null {
	const rule = (typeof value === "object" && value !== null ? value : {}) as { id?: unknown; description?: unknown; categories?: unknown; action?: unknown; enabled?: unknown };
	if (!isRuleId(rule.id)) return null;
	const categories = Array.isArray(rule.categories) ? rule.categories.filter((c): c is string => typeof c === "string") : [];
	return {
		id: rule.id,
		description: typeof rule.description === "string" ? rule.description.slice(0, 500) : "",
		categories: categories.slice(0, 30).map((c) => c.slice(0, 100)),
		action: typeof rule.action === "string" ? rule.action.slice(0, 40) : "",
		enabled: rule.enabled !== false,
	};
}

/**
 * The rules of one WAF managed ruleset, as the zone sees it. Only managed rulesets of the
 * managed rules phase are returned, and each rule keeps only its ID, description,
 * categories, default action and whether it is enabled by default: enough to find a rule by
 * name and work out what it does on the zone, nothing about how it detects.
 */
export async function managedRules(ctx: ReadContext, zoneId: string, rulesetId: string): Promise<ReadResult<ManagedRulesBody>> {
	assertManagedZone(ctx.settings, zoneId);
	if (!isRuleId(rulesetId)) throw new BrokerError(BROKER_ERROR_CODES.invalid, "rulesetId must be 32 hex characters");
	const path = `/zones/${zoneId}/rulesets/${rulesetId}`;
	const request = `GET ${path}`;
	const now = ctx.now();
	if (!ctx.token) return unavailable(request, "CF_READ_TOKEN is not configured", now);

	const { status, envelope } = await cfApi<LiveManagedRuleset>(ctx.token, "GET", path);
	// The API answers 404 for a ruleset that does not exist and for a managed ruleset the account may not execute.
	if (status === 404) return unavailable(request, "no such managed ruleset for this zone", now);
	const ruleset = envelope?.result;
	if (status !== 200 || !envelope?.success || !ruleset) return unavailable(request, reasonFor(status, envelope), now);
	if (ruleset.kind !== "managed" || ruleset.phase !== MANAGED_PHASE) return unavailable(request, `not a managed ruleset of ${MANAGED_PHASE}`, now);
	const rules = (Array.isArray(ruleset.rules) ? ruleset.rules : []).slice(0, MAX_MANAGED_RULES).flatMap((r) => managedRule(r) ?? []);
	const version = ruleset.version === undefined || ruleset.version === null ? "" : String(ruleset.version).slice(0, 20);
	const name = typeof ruleset.name === "string" ? ruleset.name.slice(0, 200) : "";
	return ok(request, { rulesetId, name, version, rules }, version || null, now);
}

interface GraphqlZones {
	viewer?: { zones?: Array<Record<string, unknown>> };
}

/** Runs a fixed query and returns the zone's object, or why it is unavailable. */
async function graphqlZone(
	ctx: ReadContext,
	query: string,
	variables: Record<string, unknown>,
): Promise<{ zone: Record<string, unknown> } | { reason: string }> {
	if (!ctx.token) return { reason: "CF_READ_TOKEN is not configured" };
	const { status, envelope } = await cfApi<never>(ctx.token, "POST", "/graphql", JSON.stringify({ query, variables }));
	if (status !== 200 || (envelope?.errors?.length ?? 0) > 0) return { reason: reasonFor(status, envelope) };
	const zone = (envelope as (ApiEnvelope & { data?: GraphqlZones }) | null)?.data?.viewer?.zones?.[0];
	return zone ? { zone } : { reason: "unexpected GraphQL response shape" };
}

async function graphql(ctx: ReadContext, field: string, query: string, variables: Record<string, unknown>): Promise<ReadResult<unknown[]>> {
	const request = `POST /graphql ${field} ${JSON.stringify(variables)}`;
	const result = await graphqlZone(ctx, query, variables);
	const now = ctx.now();
	if ("reason" in result) return unavailable(request, result.reason, now);
	const rows = result.zone[field];
	if (!Array.isArray(rows)) return unavailable(request, "unexpected GraphQL response shape", now);
	return ok(request, rows, null, now);
}

/** One row of a grouped GraphQL query: a count and its dimensions. */
type GroupRow = SecurityEventsBody["top"][SecurityEventDimension][number];

function groupRows(value: unknown): GroupRow[] {
	if (!Array.isArray(value)) return [];
	return value.filter((r): r is GroupRow => typeof r?.count === "number" && typeof r?.dimensions === "object" && r.dimensions !== null);
}

export async function securityEvents(ctx: ReadContext, q: SecurityEventsQuery): Promise<ReadResult<SecurityEventsBody>> {
	assertManagedZone(ctx.settings, q.zoneId);
	const { start, end } = checkWindow(q.window, ctx.now());
	const variables = { zoneTag: q.zoneId, start, end, limit: clampLimit(q.limit, 10) };
	const request = `POST /graphql firewallEventsAdaptiveGroups ${JSON.stringify(variables)}`;
	const result = await graphqlZone(ctx, SECURITY_EVENTS_QUERY, variables);
	const now = ctx.now();
	if ("reason" in result) return unavailable(request, result.reason, now);
	const totalRows = result.zone.total;
	if (!Array.isArray(totalRows)) return unavailable(request, "unexpected GraphQL response shape", now);
	// No events at all comes back as no rows.
	const total = typeof totalRows[0]?.count === "number" ? totalRows[0].count : 0;
	const top = Object.fromEntries(SECURITY_EVENT_DIMENSIONS.map((d) => [d, groupRows(result.zone[d])])) as SecurityEventsBody["top"];
	const joint = Object.fromEntries(
		Object.keys(SECURITY_EVENT_JOINT_GROUPS).map((name) => [name, groupRows(result.zone[`joint_${name}`])]),
	) as SecurityEventsBody["joint"];
	return ok(request, { total, top, joint }, null, now);
}

/**
 * The true eyeball request count from the ungrouped aggregate, or null when the response
 * has no usable aggregate. No rows means no requests.
 */
function aggregateCount(value: unknown): number | null {
	if (!Array.isArray(value)) return null;
	if (value.length === 0) return 0;
	const count = (value[0] as { count?: unknown } | null)?.count;
	return typeof count === "number" && Number.isFinite(count) && count >= 0 ? count : null;
}

export async function trafficBaseline(ctx: ReadContext, q: TrafficBaselineQuery): Promise<ReadResult<TrafficBaselineBody>> {
	assertManagedZone(ctx.settings, q.zoneId);
	const { start, end } = checkWindow(q.window, ctx.now());
	const variables = { zoneTag: q.zoneId, start, end, limit: clampLimit(q.limit, 50) };
	const request = `POST /graphql httpRequestsAdaptiveGroups ${JSON.stringify(variables)}`;
	const result = await graphqlZone(ctx, TRAFFIC_BASELINE_QUERY, variables);
	const now = ctx.now();
	if ("reason" in result) return unavailable(request, result.reason, now);
	const groups = result.zone.groups;
	if (!Array.isArray(groups)) return unavailable(request, "unexpected GraphQL response shape", now);
	// A missing aggregate stays null: the sum of the top groups is not the total.
	return ok(request, { total: aggregateCount(result.zone.total), groups: groupRows(groups) }, null, now);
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

export async function threatEvents(ctx: ReadContext, q: ThreatEventsQuery): Promise<ReadResult<ThreatEventsBody>> {
	const { start, end } = checkWindow(q.window, ctx.now());
	const pageSize = clampLimit(q.limit, 25);
	// The API filters by date, so the page holds the newest events of the window, not the
	// newest events overall.
	const search = JSON.stringify([
		{ field: "date", op: "gte", value: start },
		{ field: "date", op: "lte", value: end },
	]);
	const result = await accountGet(ctx, `/cloudforce-one/events?pageSize=${pageSize}&orderBy=date&order=desc&search=${encodeURIComponent(search)}`);
	if (!result.available) return { ...result, body: null };
	if (!Array.isArray(result.body)) return unavailable(result.request, "unexpected Threat Events response shape", ctx.now());
	// Checked again here: an event without a date, or outside the window, is not evidence for it.
	const from = Date.parse(start);
	const to = Date.parse(end);
	const events = result.body.filter((e) => {
		const at = Date.parse((e as { date?: string } | null)?.date ?? "");
		return !Number.isNaN(at) && at >= from && at <= to;
	});
	return { ...result, body: { events, pageFull: result.body.length >= pageSize } };
}

// ── Radar API: Zero Wire briefings and CVE records ────────────────────────────
// Global data, not tied to a zone, read with the read token (Account › Radar: Read).

const DAY = /^\d{4}-\d{2}-\d{2}$/;
const MAX_BRIEFINGS = 100;

function str(value: unknown, max: number): string {
	return typeof value === "string" ? value.trim().slice(0, max) : "";
}

function strs(value: unknown, n: number, max: number): string[] {
	return Array.isArray(value) ? value.slice(0, n).flatMap((v) => str(v, max) || []) : [];
}

function day(value: unknown): string | null {
	return typeof value === "string" && DAY.test(value) ? value : null;
}

/** One item of the briefing list, checked and capped, or null when its slug is unusable. */
function briefingListItem(value: unknown): RadarBriefingListItem | null {
	const b = (typeof value === "object" && value !== null ? value : {}) as Record<string, unknown>;
	if (!isZeroWireBriefingSlug(b.slug)) return null;
	const cves = strs(b.cves, 50, 30)
		.map((c) => c.toUpperCase())
		.filter((c) => CVE_ID.test(c));
	return {
		slug: b.slug,
		title: str(b.title, 200) || b.slug,
		cves: [...new Set(cves)],
		tags: strs(b.tags, 10, 60),
		summary: str(b.summary, 600),
		mainAction: str(b.mainAction, 20) || null,
		mitigationAvailable: b.mitigationAvailable === true,
		datePublished: day(b.datePublished),
		dateModified: day(b.dateModified),
	};
}

/**
 * Zero Wire briefings from the Radar API (`GET /radar/zero_wire/briefings`), newest update
 * first, for analysts to pick from. Every parameter is checked before it reaches the URL,
 * and every item is checked and capped: the list is shown in the UI, never sent to a model.
 */
export async function radarBriefings(ctx: ReadContext, q: RadarBriefingsQuery): Promise<ReadResult<RadarBriefingsBody>> {
	const params = new URLSearchParams();
	if (q?.cve !== undefined) {
		const cve = typeof q.cve === "string" ? q.cve.trim().toUpperCase() : "";
		if (!CVE_ID.test(cve)) throw new BrokerError(BROKER_ERROR_CODES.invalid, "cve must look like CVE-2026-12345");
		params.set("cve", cve);
	}
	if (q?.query !== undefined) {
		const query = typeof q.query === "string" ? q.query.trim() : "";
		if (query.length < 2 || query.length > 200) throw new BrokerError(BROKER_ERROR_CODES.invalid, "query must be 2 to 200 characters");
		params.set("query", query);
	}
	params.set("limit", String(Math.min(clampLimit(q?.limit, 50), MAX_BRIEFINGS)));
	const path = `/radar/zero_wire/briefings?${params.toString()}`;
	const request = `GET ${path}`;
	const now = ctx.now();
	if (!ctx.token) return unavailable(request, "CF_READ_TOKEN is not configured", now);

	const { status, envelope } = await cfApi<{ briefings?: unknown; totalCount?: unknown }>(ctx.token, "GET", path);
	const result = envelope?.result;
	if (status !== 200 || !envelope?.success || !result || !Array.isArray(result.briefings)) return unavailable(request, reasonFor(status, envelope), now);
	const briefings = result.briefings.slice(0, MAX_BRIEFINGS).flatMap((b) => briefingListItem(b) ?? []);
	const totalCount = typeof result.totalCount === "number" && Number.isInteger(result.totalCount) && result.totalCount >= 0 ? result.totalCount : briefings.length;
	return ok(request, { briefings, totalCount }, null, now);
}

/**
 * One Zero Wire briefing from the Radar API (`GET /radar/zero_wire/briefings/{slug}`),
 * exactly as returned. The content is untrusted: it is stored as evidence and never
 * executed or followed.
 */
export async function radarBriefing(ctx: ReadContext, slug: string): Promise<ReadResult<RadarBriefing>> {
	if (!isZeroWireBriefingSlug(slug)) throw new BrokerError(BROKER_ERROR_CODES.invalid, "not a Zero Wire briefing slug");
	const path = `/radar/zero_wire/briefings/${slug}`;
	const request = `GET ${path}`;
	const now = ctx.now();
	if (!ctx.token) return unavailable(request, "CF_READ_TOKEN is not configured", now);

	const { status, envelope } = await cfApi<{ briefing?: unknown }>(ctx.token, "GET", path);
	if (status === 404) return unavailable(request, `no published Zero Wire briefing "${slug}"`, now);
	const briefing = envelope?.result?.briefing;
	if (status !== 200 || !envelope?.success || typeof briefing !== "object" || briefing === null || Array.isArray(briefing)) {
		return unavailable(request, reasonFor(status, envelope), now);
	}
	// Briefings keep their dates when edited within a day, so the version is a hash of the content.
	const version = `sha256:${(await sha256Hex(JSON.stringify(briefing))).slice(0, 16)}`;
	return ok(request, briefing as RadarBriefing, version, now);
}

/** The CVE Program's state the API gives with a 404 (for example RESERVED), if any. */
function cveState(envelope: ApiEnvelope | null): string | null {
	for (const error of envelope?.errors ?? []) {
		const state = (error as { state?: unknown }).state;
		if (typeof state === "string" && /^[A-Z]{1,20}$/.test(state)) return state;
	}
	return null;
}

/**
 * One CVE record from the Radar API (`GET /radar/cves/{cve_id}`), exactly as returned. A CVE
 * that Radar has not published (reserved, or unknown) is unavailable, with the CVE
 * Program's state when the API gives it.
 */
export async function radarCve(ctx: ReadContext, cveId: string): Promise<ReadResult<RadarCve>> {
	if (typeof cveId !== "string" || !CVE_ID.test(cveId)) throw new BrokerError(BROKER_ERROR_CODES.invalid, "cveId must look like CVE-2026-12345");
	const path = `/radar/cves/${cveId}`;
	const request = `GET ${path}`;
	const now = ctx.now();
	if (!ctx.token) return unavailable(request, "CF_READ_TOKEN is not configured", now);

	const { status, envelope } = await cfApi<{ cve?: unknown }>(ctx.token, "GET", path);
	if (status === 404) {
		const state = cveState(envelope);
		return unavailable(request, `Radar has no published record of ${cveId}${state ? ` (CVE Program state: ${state})` : ""}`, now);
	}
	const cve = envelope?.result?.cve;
	if (status !== 200 || !envelope?.success || typeof cve !== "object" || cve === null || Array.isArray(cve)) return unavailable(request, reasonFor(status, envelope), now);
	const updated = (cve as { updated?: unknown }).updated;
	return ok(request, cve as RadarCve, isIsoDate(updated) ? updated.slice(0, 40) : null, now);
}

/** More zones than a harness manages; names past this are left out. */
const MAX_ZONE_NAMES = 50;

/**
 * The zones in SECOPS_MANAGED_ZONES, in that order, for the UI's zone picker. Names come
 * from one `GET /zones` with the read token and are best effort: a zone the token cannot
 * see, or any failure, leaves its name null.
 */
export async function managedZones(ctx: ReadContext): Promise<ManagedZone[]> {
	const ids = [...ctx.settings.managedZones];
	if (ids.length === 0) return [];
	const names = new Map<string, string>();
	if (ctx.token) {
		try {
			const { status, envelope } = await cfApi<unknown[]>(ctx.token, "GET", `/zones?per_page=${MAX_ZONE_NAMES}`);
			const zones = status === 200 && envelope?.success && Array.isArray(envelope.result) ? envelope.result : [];
			for (const zone of zones) {
				const { id, name } = (typeof zone === "object" && zone !== null ? zone : {}) as { id?: unknown; name?: unknown };
				if (isZoneId(id) && typeof name === "string" && HOSTNAME.test(name)) names.set(id, name);
			}
		} catch {
			// Names are a convenience; the IDs are what the picker submits.
		}
	}
	return ids.map((id) => ({ id, name: names.get(id) ?? null }));
}

/** Finds the briefing in a JSON Feed document by its slug. */
function findFeedItem(text: string, slug: string): ZeroWireFeedItem | null | "malformed" {
	let feed: unknown;
	try {
		feed = JSON.parse(text);
	} catch {
		return "malformed";
	}
	const items = (feed as { items?: unknown } | null)?.items;
	if (!Array.isArray(items)) return "malformed";
	for (const item of items) {
		if (typeof item !== "object" || item === null || Array.isArray(item)) continue;
		const extension = (item as { _zero_wire?: { slug?: unknown } })._zero_wire;
		const itemSlug = typeof extension?.slug === "string" ? extension.slug.toLowerCase() : zeroWireSlug((item as { url?: unknown }).url);
		if (itemSlug === slug) return item as ZeroWireFeedItem;
	}
	return null;
}

export interface BriefingOptions {
	/** For tests: the deadline for the whole read. */
	timeoutMs?: number;
}

/**
 * @deprecated Orchestrators from this release read briefings with `radarBriefing`. This
 * stays for one deploy, for the previous orchestrator.
 *
 * Snapshots one Zero Wire briefing from Radar's JSON Feed, found by the slug in the
 * briefing URL. The briefing pages answer non-browser clients with a challenge; the feed
 * does not, and carries the same content as fields. No token is sent. Redirects are
 * followed only while they stay in radar.cloudflare.com/zero-wire, the whole read has one
 * deadline, and the body is size-capped while it streams. The content is untrusted: it is
 * stored as evidence and never executed or followed.
 */
export async function zeroWireBriefing(url: string, now: () => number, opts: BriefingOptions = {}): Promise<ReadResult<ZeroWireFeedItem>> {
	const slug = zeroWireSlug(url);
	if (!slug) throw new BrokerError(BROKER_ERROR_CODES.invalid, "not a Zero Wire briefing URL");
	const request = `GET ${ZERO_WIRE_FEED_URL} (item ${slug})`;
	const signal = AbortSignal.timeout(opts.timeoutMs ?? FEED_TIMEOUT_MS);
	const discard = (response: Response) => response.body?.cancel().catch(() => {});
	let current = ZERO_WIRE_FEED_URL;
	for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
		let response: Response;
		try {
			response = await fetch(current, {
				redirect: "manual",
				headers: { Accept: "application/feed+json, application/json;q=0.9", "User-Agent": USER_AGENT },
				signal,
			});
		} catch (err) {
			throw new BrokerError(BROKER_ERROR_CODES.retryable, `Zero Wire feed fetch failed: ${fetchFailure(err)}`);
		}
		if (response.status >= 300 && response.status < 400) {
			await discard(response);
			const location = response.headers.get("location");
			const next = location ? new URL(location, current).toString() : "";
			if (!isZeroWireUrl(next)) return unavailable(request, "the Zero Wire feed redirected off radar.cloudflare.com/zero-wire", now());
			current = next;
			continue;
		}
		if (response.headers.get("cf-mitigated") === "challenge") {
			await discard(response);
			return unavailable(request, `radar.cloudflare.com answered with a challenge (HTTP ${response.status}); open the briefing in a browser`, now());
		}
		if (response.status === 429 || response.status >= 500) {
			await discard(response);
			throw new BrokerError(BROKER_ERROR_CODES.retryable, `Zero Wire feed returned HTTP ${response.status}`);
		}
		if (!response.ok) {
			await discard(response);
			return unavailable(request, `the Zero Wire feed returned HTTP ${response.status}`, now());
		}
		let body;
		try {
			body = await readTextCapped(response, MAX_FEED_BYTES);
		} catch (err) {
			throw new BrokerError(BROKER_ERROR_CODES.retryable, `reading the Zero Wire feed failed: ${fetchFailure(err)}`);
		}
		if (!body.ok) return unavailable(request, "the Zero Wire feed is larger than 4 MiB", now());
		const item = findFeedItem(body.text, slug);
		if (item === "malformed") return unavailable(request, "the Zero Wire feed is not a JSON Feed", now());
		if (item === null) return unavailable(request, `briefing "${slug}" is not in the Zero Wire feed`, now());
		// Items keep their dates when edited, so the version is a hash of the item's content.
		const version = `sha256:${(await sha256Hex(JSON.stringify(item))).slice(0, 16)}`;
		return ok(request, item, version, now());
	}
	return unavailable(request, "too many redirects", now());
}
