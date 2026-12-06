// Read methods: parameter validation, fixed queries, and how unavailable sources and
// rate limits are reported.
import { env, exports } from "cloudflare:workers";
import { setupNetwork } from "@msw/cloudflare";
import { http, HttpResponse } from "msw";
import type { BrokerRpc } from "@secops/shared";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vite-plus/test";
import { checkWindow, getPhaseEntrypoint, zeroWireBriefing } from "../src/read.ts";
import { readSettings } from "../src/settings.ts";
import { ACCOUNT_ID, UNMANAGED_ZONE, ZONES } from "./bindings.ts";
import { FakeCloudflare } from "./fake-cloudflare.ts";
import { RULESET_RL } from "./fixtures.ts";
import { rpc } from "./rpc.ts";

// Typed by the shared contract, so the tests also pin the RPC surface the orchestrator relies on.
const broker = rpc<BrokerRpc>(exports.default);
const network = setupNetwork();
let api: FakeCloudflare;

const hoursAgo = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString();
const window = { start: hoursAgo(2), end: hoursAgo(1) };

beforeAll(() => network.enable());
afterAll(() => network.disable());
beforeEach(() => {
	api = new FakeCloudflare();
	api.addRuleset(ZONES[0]!, "http_ratelimit", { id: RULESET_RL, version: "42" });
	network.use(...api.handlers());
});
afterEach(() => network.resetHandlers());

describe("getPhaseEntrypoint", () => {
	it("returns the ruleset and its version, read with the read token", async () => {
		const result = await broker.getPhaseEntrypoint(ZONES[0]!, "http_ratelimit");
		expect(result).toMatchObject({
			available: true,
			sourceVersion: "42",
			request: `GET /zones/${ZONES[0]}/rulesets/phases/http_ratelimit/entrypoint`,
		});
		expect((result.body as { id: string }).id).toBe(RULESET_RL);
		expect(result.request).not.toContain(env.CF_READ_TOKEN);
	});

	it("reports a phase without an entry point as unavailable, not as an error", async () => {
		const result = await broker.getPhaseEntrypoint(ZONES[0]!, "http_request_firewall_custom");
		expect(result).toMatchObject({ available: false, reason: "no entry point ruleset exists for this phase", body: null });
	});

	it("refuses unmanaged zones and other phases", async () => {
		await expect(broker.getPhaseEntrypoint(UNMANAGED_ZONE, "http_ratelimit")).rejects.toThrow(/\[E_POLICY\]/);
		await expect(broker.getPhaseEntrypoint("../../accounts", "http_ratelimit")).rejects.toThrow(/\[E_INVALID\]/);
		await expect(broker.getPhaseEntrypoint(ZONES[0]!, "ddos_l7" as never)).rejects.toThrow(/\[E_POLICY\]/);
	});

	it("reports a missing read token as unavailable, so collectors record not_checked", async () => {
		const result = await getPhaseEntrypoint({ token: undefined, settings: readSettings(env), now: Date.now }, ZONES[0]!, "http_ratelimit");
		expect(result).toMatchObject({ available: false, reason: "CF_READ_TOKEN is not configured" });
	});

	it("turns HTTP 429 into a retryable error", async () => {
		network.use(
			http.get("https://api.cloudflare.com/client/v4/zones/:zone/rulesets/phases/:phase/entrypoint", () =>
				HttpResponse.json({ success: false, errors: [{ code: 10429, message: "Too many requests" }] }, { status: 429 }),
			),
		);
		await expect(broker.getPhaseEntrypoint(ZONES[0]!, "http_ratelimit")).rejects.toThrow(/\[E_RETRYABLE\].*Too many requests/);
	});
});

describe("GraphQL reads", () => {
	it("sends the fixed security-events query with validated variables only", async () => {
		api.graphqlResponse = {
			data: { viewer: { zones: [{ firewallEventsAdaptiveGroups: [{ count: 12, dimensions: { action: "block", clientIP: "203.0.113.7" } }] }] } },
			errors: null,
		};
		const result = await broker.securityEvents({ zoneId: ZONES[0]!, window, limit: 5000 });
		expect(result.available).toBe(true);
		expect(result.body).toEqual([{ count: 12, dimensions: { action: "block", clientIP: "203.0.113.7" } }]);
		const call = api.graphqlCalls[0]!;
		expect(call.query).toContain("firewallEventsAdaptiveGroups");
		expect(call.variables).toEqual({
			zoneTag: ZONES[0],
			start: new Date(window.start).toISOString(),
			end: new Date(window.end).toISOString(),
			limit: 100,
		});
	});

	it("records GraphQL errors as unavailable with the API's message", async () => {
		api.graphqlResponse = { data: null, errors: [{ message: "zone does not have access to the field ja4" }] };
		const result = await broker.securityEvents({ zoneId: ZONES[0]!, window });
		expect(result).toMatchObject({ available: false, reason: "zone does not have access to the field ja4" });
	});

	it("rejects unbounded or inverted windows", async () => {
		await expect(broker.securityEvents({ zoneId: ZONES[0]!, window: { start: hoursAgo(24 * 8), end: hoursAgo(0) } })).rejects.toThrow(
			/longer than 7 days/,
		);
		await expect(broker.trafficBaseline({ zoneId: ZONES[0]!, window: { start: hoursAgo(1), end: hoursAgo(2) } })).rejects.toThrow(
			/end must be after start/,
		);
		expect(() => checkWindow({ start: "yesterday", end: "today" }, Date.now())).toThrow(/ISO/);
	});

	it("validates rule IDs before they reach a query", async () => {
		await expect(broker.ruleMatches({ zoneId: ZONES[0]!, ruleId: '") { secrets }', window })).rejects.toThrow(/\[E_INVALID\]/);
	});
});

describe("Intel and Threat Events", () => {
	it("looks up IPv6 addresses with the ipv6 parameter", async () => {
		let seen = "";
		network.use(
			http.get("https://api.cloudflare.com/client/v4/accounts/:account/intel/ip", ({ request }) => {
				seen = request.url;
				return HttpResponse.json({ success: true, result: [{ ip: "2001:db8::1", belongs_to_ref: { value: 64496 } }] });
			}),
		);
		const result = await broker.ipIntel("2001:db8::1");
		expect(result.available).toBe(true);
		expect(seen).toBe(`https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_ID}/intel/ip?ipv6=2001%3Adb8%3A%3A1`);
	});

	it("rejects anything that is not an IP or an ASN", async () => {
		await expect(broker.ipIntel("example.com")).rejects.toThrow(/\[E_INVALID\]/);
		await expect(broker.asnIntel(-1)).rejects.toThrow(/\[E_INVALID\]/);
	});

	it("reports a missing entitlement as unavailable", async () => {
		network.use(
			http.get("https://api.cloudflare.com/client/v4/accounts/:account/cloudforce-one/events", () =>
				HttpResponse.json({ success: false, errors: [{ code: 10000, message: "not entitled" }] }, { status: 403 }),
			),
		);
		const result = await broker.threatEvents({ window });
		expect(result).toMatchObject({ available: false });
		expect(result.reason).toMatch(/not authorized.*not entitled/);
	});
});

describe("zeroWireBriefing", () => {
	const url = "https://radar.cloudflare.com/zero-wire/cve-2026-12345";

	it("snapshots the briefing without sending a token", async () => {
		let auth: string | null = "unset";
		network.use(
			http.get(url, ({ request }) => {
				auth = request.headers.get("authorization");
				return new HttpResponse("<h1>CVE-2026-12345</h1>", { headers: { "content-type": "text/html", etag: '"v1"' } });
			}),
		);
		const result = await broker.zeroWireBriefing(url);
		expect(result).toMatchObject({ available: true, body: "<h1>CVE-2026-12345</h1>", sourceVersion: '"v1"' });
		expect(auth).toBeNull();
	});

	it("does not follow redirects off the Zero Wire path", async () => {
		network.use(http.get(url, () => new HttpResponse(null, { status: 302, headers: { location: "https://evil.example/x" } })));
		const result = await zeroWireBriefing(url, Date.now);
		expect(result).toMatchObject({ available: false, reason: "briefing redirected off radar.cloudflare.com/zero-wire" });
	});

	it("rejects lookalike URLs before fetching", async () => {
		await expect(broker.zeroWireBriefing("https://radar.cloudflare.com.evil.example/zero-wire/x")).rejects.toThrow(/\[E_INVALID\]/);
	});
});

describe("HTTP surface", () => {
	it("has no HTTP API: fetch answers 404", async () => {
		const response = await exports.default.fetch("https://secops-cf-api.internal/anything");
		expect(response.status).toBe(404);
	});
});
