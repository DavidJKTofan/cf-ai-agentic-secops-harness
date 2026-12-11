// Read methods: parameter validation, fixed queries, and how unavailable sources and
// rate limits are reported.
import { env, exports } from "cloudflare:workers";
import { setupNetwork } from "@msw/cloudflare";
import { delay, http, HttpResponse } from "msw";
import { ZERO_WIRE_FEED_URL, type BrokerRpc } from "@secops/shared";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vite-plus/test";
import { checkWindow, getPhaseEntrypoint, managedRules, managedZones, radarBriefing, radarBriefings, radarCve, zeroWireBriefing } from "../src/read.ts";
import { readSettings } from "../src/settings.ts";
import { ACCOUNT_ID, UNMANAGED_ZONE, ZONES } from "./bindings.ts";
import { FakeCloudflare } from "./fake-cloudflare.ts";
import { CLOUDFLARE_MANAGED_RULESET, MANAGED_RULE, RULESET_RL } from "./fixtures.ts";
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
			data: {
				viewer: {
					zones: [
						{
							total: [{ count: 5000 }],
							action: [{ count: 4000, dimensions: { action: "block" } }],
							clientIP: [{ count: 12, dimensions: { clientIP: "203.0.113.7" } }, { count: "bad" }],
							joint_hostPathJa4: [
								{ count: 900, dimensions: { clientRequestHTTPHost: "shop.example.com", clientRequestPath: "/api/login", ja4: "t13d1516h2_8daaf6152771_e5627efa2ab1" } },
							],
						},
					],
				},
			},
			errors: null,
		};
		const result = await broker.securityEvents({ zoneId: ZONES[0]!, window, limit: 5000 });
		expect(result.available).toBe(true);
		// The true total, and each dimension's own top list; missing dimensions are empty.
		expect(result.body).toMatchObject({
			total: 5000,
			top: { action: [{ count: 4000, dimensions: { action: "block" } }], clientIP: [{ count: 12, dimensions: { clientIP: "203.0.113.7" } }], ja4: [] },
		});
		const call = api.graphqlCalls[0]!;
		expect(call.query).toMatch(/total: firewallEventsAdaptiveGroups\(limit: 1,/);
		expect(call.query).toMatch(/ja4: firewallEventsAdaptiveGroups\(limit: \$limit,/);
		// Joint groupings: the top combinations, so parameters can be shown to occur together.
		expect(call.query).toMatch(/joint_hostPathJa4: firewallEventsAdaptiveGroups\(limit: \$limit,[\s\S]*?dimensions \{\s*clientRequestHTTPHost\s*clientRequestPath\s*ja4\s*action\s*\}/);
		expect(call.query).toMatch(/joint_hostPathRule: firewallEventsAdaptiveGroups\(limit: \$limit,[\s\S]*?dimensions \{\s*clientRequestHTTPHost\s*clientRequestPath\s*ruleId\s*action\s*\}/);
		expect(result.body!.joint).toEqual({
			hostPathJa4: [{ count: 900, dimensions: { clientRequestHTTPHost: "shop.example.com", clientRequestPath: "/api/login", ja4: "t13d1516h2_8daaf6152771_e5627efa2ab1" } }],
			hostPathRule: [],
		});
		expect(call.variables).toEqual({
			zoneTag: ZONES[0],
			start: new Date(window.start).toISOString(),
			end: new Date(window.end).toISOString(),
			limit: 100,
		});
	});

	it("reports a window with no events as a total of zero", async () => {
		api.graphqlResponse = { data: { viewer: { zones: [{ total: [], action: [] }] } }, errors: null };
		const result = await broker.securityEvents({ zoneId: ZONES[0]!, window });
		expect(result).toMatchObject({ available: true, body: { total: 0 } });
	});

	it("takes the baseline's total from the ungrouped aggregate, apart from the top groups", async () => {
		api.graphqlResponse = {
			data: {
				viewer: {
					zones: [
						{
							total: [{ count: 1_250_000 }],
							groups: [
								{ count: 60_000, dimensions: { clientRequestPath: "/", edgeResponseStatus: 200 } },
								{ count: 30_972, dimensions: { clientRequestPath: "/login", edgeResponseStatus: 401 } },
								{ count: "bad" },
							],
						},
					],
				},
			},
			errors: null,
		};
		const result = await broker.trafficBaseline({ zoneId: ZONES[0]!, window, limit: 100 });
		expect(result).toMatchObject({ available: true, request: expect.stringMatching(/^POST \/graphql httpRequestsAdaptiveGroups /) });
		const body = result.body!;
		expect(body.total).toBe(1_250_000);
		expect(body.groups).toEqual([
			{ count: 60_000, dimensions: { clientRequestPath: "/", edgeResponseStatus: 200 } },
			{ count: 30_972, dimensions: { clientRequestPath: "/login", edgeResponseStatus: 401 } },
		]);
		// The top groups are a part of the traffic: their sum is not the total.
		expect(body.groups.reduce((n, g) => n + g.count, 0)).toBeLessThanOrEqual(body.total!);
		const call = api.graphqlCalls[0]!;
		const filter = 'filter: { datetime_geq: $start, datetime_leq: $end, requestSource: "eyeball" }';
		expect(call.query).toContain(`total: httpRequestsAdaptiveGroups(limit: 1, ${filter}) {\n        count\n      }`);
		expect(call.query).toContain(`groups: httpRequestsAdaptiveGroups(limit: $limit, ${filter}, orderBy: [count_DESC])`);
		expect(call.variables).toEqual({
			zoneTag: ZONES[0],
			start: new Date(window.start).toISOString(),
			end: new Date(window.end).toISOString(),
			limit: 100,
		});
	});

	it("reports a baseline with no requests as a total of zero", async () => {
		api.graphqlResponse = { data: { viewer: { zones: [{ total: [], groups: [] }] } }, errors: null };
		const result = await broker.trafficBaseline({ zoneId: ZONES[0]!, window });
		expect(result).toMatchObject({ available: true, body: { total: 0, groups: [] } });
	});

	it("leaves the baseline total null when the aggregate is missing, never the sum of the groups", async () => {
		const groups = [{ count: 10, dimensions: { clientRequestPath: "/", edgeResponseStatus: 200 } }];
		for (const zone of [{ groups }, { total: [{ count: "bad" }], groups }, { total: null, groups }]) {
			api.graphqlResponse = { data: { viewer: { zones: [zone] } }, errors: null };
			const result = await broker.trafficBaseline({ zoneId: ZONES[0]!, window });
			expect(result).toMatchObject({ available: true, body: { total: null, groups } });
		}
		api.graphqlResponse = { data: { viewer: { zones: [{ total: [{ count: 10 }] }] } }, errors: null };
		expect(await broker.trafficBaseline({ zoneId: ZONES[0]!, window })).toMatchObject({ available: false, reason: "unexpected GraphQL response shape" });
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

describe("zonePlan", () => {
	it("reads the plan name from the zone, with the read token", async () => {
		let auth = "";
		network.use(
			http.get("https://api.cloudflare.com/client/v4/zones/:zone", ({ request }) => {
				auth = request.headers.get("authorization") ?? "";
				return HttpResponse.json({ success: true, result: { id: ZONES[0], plan: { id: "x", name: "Pro Plan", legacy_id: "pro" } } });
			}),
		);
		const result = await broker.zonePlan(ZONES[0]!);
		expect(result).toMatchObject({ available: true, request: `GET /zones/${ZONES[0]}`, body: { plan: "pro", enterprise: false } });
		expect(auth).toBe(`Bearer ${env.CF_READ_TOKEN}`);
	});

	it("marks Enterprise zones, and reports a zone without a plan as unavailable", async () => {
		network.use(http.get("https://api.cloudflare.com/client/v4/zones/:zone", () => HttpResponse.json({ success: true, result: { plan: { legacy_id: "enterprise" } } })));
		expect((await broker.zonePlan(ZONES[0]!)).body).toEqual({ plan: "enterprise", enterprise: true });
		network.use(http.get("https://api.cloudflare.com/client/v4/zones/:zone", () => HttpResponse.json({ success: true, result: {} })));
		expect(await broker.zonePlan(ZONES[0]!)).toMatchObject({ available: false, reason: "the zone response has no plan" });
	});

	it("refuses unmanaged zones", async () => {
		await expect(broker.zonePlan(UNMANAGED_ZONE)).rejects.toThrow(/\[E_POLICY\]/);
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

	it("asks the API for the window's events, newest first, and keeps only dated events inside it", async () => {
		let seen: URL | null = null;
		network.use(
			http.get("https://api.cloudflare.com/client/v4/accounts/:account/cloudforce-one/events", ({ request }) => {
				seen = new URL(request.url);
				return HttpResponse.json([
					{ uuid: "1", date: hoursAgo(1.5), event: "in the window" },
					{ uuid: "2", event: "undated" },
					{ uuid: "3", date: hoursAgo(30), event: "outside the window" },
				]);
			}),
		);
		const result = await broker.threatEvents({ window, limit: 3 });
		expect(result).toMatchObject({ available: true, body: { events: [{ uuid: "1" }], pageFull: true } });
		const url = seen as unknown as URL;
		expect(url.searchParams.get("pageSize")).toBe("3");
		expect(url.searchParams.get("orderBy")).toBe("date");
		expect(url.searchParams.get("order")).toBe("desc");
		expect(JSON.parse(url.searchParams.get("search")!)).toEqual([
			{ field: "date", op: "gte", value: new Date(window.start).toISOString() },
			{ field: "date", op: "lte", value: new Date(window.end).toISOString() },
		]);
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

describe("zeroWireBriefing (deprecated)", () => {
	const url = "https://radar.cloudflare.com/zero-wire/nginx2root";
	const FEED = "https://radar.cloudflare.com/zero-wire/feed";
	const item = (slug: string) => ({
		id: `https://radar.cloudflare.com/zero-wire/${slug}`,
		url: `https://radar.cloudflare.com/zero-wire/${slug}`,
		title: slug,
		content_text: "Patch now.",
		_zero_wire: { slug, cves: ["CVE-2026-12345"], summary: "S", last_reviewed: "2026-11-19", recommended_action_steps: [], updates: [], sources: [] },
	});
	const feed = (...slugs: string[]) => ({ version: "https://jsonfeed.org/version/1.1", title: "Zero Wire", items: slugs.map(item) });

	it("reads the briefing from the JSON Feed by its slug, without sending a token", async () => {
		let seen: { auth: string | null; accept: string | null; agent: string | null; format: string | null } | null = null;
		network.use(
			http.get(FEED, ({ request }) => {
				seen = {
					auth: request.headers.get("authorization"),
					accept: request.headers.get("accept"),
					agent: request.headers.get("user-agent"),
					format: new URL(request.url).searchParams.get("format"),
				};
				return HttpResponse.json(feed("java4shell", "nginx2root"), { headers: { "content-type": "application/feed+json" } });
			}),
		);
		const result = await broker.zeroWireBriefing(url);
		expect(result).toMatchObject({ available: true, request: `GET ${ZERO_WIRE_FEED_URL} (item nginx2root)`, body: item("nginx2root") });
		expect(result.sourceVersion).toMatch(/^sha256:[0-9a-f]{16}$/);
		expect(seen).toEqual({ auth: null, accept: expect.stringContaining("application/feed+json"), agent: "secops-harness-broker/1", format: "json" });
	});

	it("accepts the /security/zero-wire/ links the Cloudflare docs use", async () => {
		network.use(http.get(FEED, () => HttpResponse.json(feed("linux-ipv4-tcp-use-after-free"))));
		const result = await broker.zeroWireBriefing("https://radar.cloudflare.com/security/zero-wire/linux-ipv4-tcp-use-after-free");
		expect(result).toMatchObject({ available: true, body: { title: "linux-ipv4-tcp-use-after-free" } });
	});

	it("reports a briefing that is not in the feed as unavailable", async () => {
		network.use(http.get(FEED, () => HttpResponse.json(feed("java4shell"))));
		expect(await broker.zeroWireBriefing(url)).toMatchObject({ available: false, reason: 'briefing "nginx2root" is not in the Zero Wire feed' });
	});

	it("says so when Radar answers with a challenge", async () => {
		network.use(http.get(FEED, () => new HttpResponse("<html>Just a moment...</html>", { status: 403, headers: { "cf-mitigated": "challenge", "content-type": "text/html" } })));
		const result = await broker.zeroWireBriefing(url);
		expect(result).toMatchObject({ available: false, reason: "radar.cloudflare.com answered with a challenge (HTTP 403); open the briefing in a browser" });
	});

	it("refuses a feed that is not JSON, or larger than 4 MiB, while reading it", async () => {
		network.use(http.get(FEED, () => new HttpResponse("<html></html>", { headers: { "content-type": "text/html" } })));
		expect(await broker.zeroWireBriefing(url)).toMatchObject({ available: false, reason: "the Zero Wire feed is not a JSON Feed" });

		// Streamed with no Content-Length, so the limit must hold while reading.
		const chunk = new Uint8Array(64 * 1024).fill(0x20);
		let sent = 0;
		const endless = new ReadableStream<Uint8Array>({
			pull(controller) {
				sent += chunk.byteLength;
				controller.enqueue(chunk);
			},
		});
		network.use(http.get(FEED, () => new HttpResponse(endless, { headers: { "content-type": "application/feed+json" } })));
		expect(await broker.zeroWireBriefing(url)).toMatchObject({ available: false, reason: "the Zero Wire feed is larger than 4 MiB" });
		expect(sent).toBeLessThan(6 * 1024 * 1024);
	});

	it("does not follow redirects off the Zero Wire path", async () => {
		network.use(http.get(FEED, () => new HttpResponse(null, { status: 302, headers: { location: "https://evil.example/x" } })));
		const result = await zeroWireBriefing(url, Date.now);
		expect(result).toMatchObject({ available: false, reason: "the Zero Wire feed redirected off radar.cloudflare.com/zero-wire" });
	});

	it("follows redirects inside Zero Wire, under one deadline for the whole read", async () => {
		network.use(
			http.get(FEED, () => new HttpResponse(null, { status: 301, headers: { location: "/zero-wire/feed/v2?format=json" } })),
			http.get("https://radar.cloudflare.com/zero-wire/feed/v2", () => HttpResponse.json(feed("nginx2root"))),
		);
		expect(await zeroWireBriefing(url, Date.now)).toMatchObject({ available: true });

		// Each hop is fast enough on its own, but together they pass the deadline.
		network.use(
			http.get(FEED, async () => {
				await delay(150);
				return new HttpResponse(null, { status: 301, headers: { location: "/zero-wire/feed/v2?format=json" } });
			}),
			http.get("https://radar.cloudflare.com/zero-wire/feed/v2", async () => {
				await delay(150);
				return HttpResponse.json(feed("nginx2root"));
			}),
		);
		await expect(zeroWireBriefing(url, Date.now, { timeoutMs: 200 })).rejects.toThrow(/\[E_RETRYABLE\].*timed out/);
	});

	it("rejects lookalike URLs, the hub and the feeds before fetching", async () => {
		for (const bad of [
			"https://radar.cloudflare.com.evil.example/zero-wire/x",
			"https://radar.cloudflare.com/zero-wire",
			"https://radar.cloudflare.com/zero-wire/rss",
		]) {
			await expect(broker.zeroWireBriefing(bad), bad).rejects.toThrow(/\[E_INVALID\]/);
		}
	});
});

describe("managedRules", () => {
	const RULESET_URL = "https://api.cloudflare.com/client/v4/zones/:zone/rulesets/:ruleset";
	const managed = (rules: unknown[], overrides: Record<string, unknown> = {}) => ({
		success: true,
		errors: [],
		messages: [],
		result: {
			id: CLOUDFLARE_MANAGED_RULESET,
			name: "Cloudflare Managed Ruleset",
			kind: "managed",
			phase: "http_request_firewall_managed",
			version: "93",
			rules,
			...overrides,
		},
	});

	it("returns each rule's ID, description, categories, default action and enabled only, read with the read token", async () => {
		let seen: { url: string; auth: string } | null = null;
		network.use(
			http.get(RULESET_URL, ({ request }) => {
				seen = { url: request.url, auth: request.headers.get("authorization") ?? "" };
				return HttpResponse.json(
					managed([
						{
							id: MANAGED_RULE,
							version: "4",
							action: "log",
							categories: ["cve-2026-129289", "php", 7],
							description: "PHP-FPM - CVE:CVE-2026-129289",
							enabled: true,
							ref: "e8c1a2d3",
							last_updated: "2026-11-20T10:00:00Z",
						},
						{ id: "not-a-rule-id", description: "dropped" },
						{ id: "9".repeat(32) },
					]),
				);
			}),
		);
		const result = await broker.managedRules(ZONES[0]!, CLOUDFLARE_MANAGED_RULESET);
		expect(result).toEqual({
			request: `GET /zones/${ZONES[0]}/rulesets/${CLOUDFLARE_MANAGED_RULESET}`,
			sourceVersion: "93",
			collectedAt: expect.any(String),
			available: true,
			body: {
				rulesetId: CLOUDFLARE_MANAGED_RULESET,
				name: "Cloudflare Managed Ruleset",
				version: "93",
				rules: [
					{ id: MANAGED_RULE, description: "PHP-FPM - CVE:CVE-2026-129289", categories: ["cve-2026-129289", "php"], action: "log", enabled: true },
					{ id: "9".repeat(32), description: "", categories: [], action: "", enabled: true },
				],
			},
		});
		const call = seen as unknown as { url: string; auth: string };
		expect(call.url).toBe(`https://api.cloudflare.com/client/v4/zones/${ZONES[0]}/rulesets/${CLOUDFLARE_MANAGED_RULESET}`);
		expect(call.auth).toBe(`Bearer ${env.CF_READ_TOKEN}`);
	});

	it("refuses unmanaged zones and malformed ruleset IDs before calling the API", async () => {
		await expect(broker.managedRules(UNMANAGED_ZONE, CLOUDFLARE_MANAGED_RULESET)).rejects.toThrow(/\[E_POLICY\]/);
		await expect(broker.managedRules(ZONES[0]!, "../phases/http_ratelimit/entrypoint")).rejects.toThrow(/\[E_INVALID\]/);
		await expect(broker.managedRules(ZONES[0]!, CLOUDFLARE_MANAGED_RULESET.toUpperCase())).rejects.toThrow(/\[E_INVALID\]/);
	});

	it("returns only managed rulesets of the managed rules phase", async () => {
		network.use(http.get(RULESET_URL, () => HttpResponse.json(managed([{ id: MANAGED_RULE, description: "x" }], { kind: "zone" }))));
		expect(await broker.managedRules(ZONES[0]!, RULESET_RL)).toMatchObject({
			available: false,
			reason: "not a managed ruleset of http_request_firewall_managed",
			body: null,
		});
		network.use(http.get(RULESET_URL, () => HttpResponse.json(managed([], { phase: "ddos_l7" }))));
		expect(await broker.managedRules(ZONES[0]!, CLOUDFLARE_MANAGED_RULESET)).toMatchObject({ available: false });
	});

	it("reports a missing ruleset, a missing permission or a missing token as unavailable", async () => {
		network.use(http.get(RULESET_URL, () => HttpResponse.json({ success: false, errors: [{ code: 10003, message: "not found" }] }, { status: 404 })));
		expect(await broker.managedRules(ZONES[0]!, CLOUDFLARE_MANAGED_RULESET)).toMatchObject({ available: false, reason: "no such managed ruleset for this zone" });

		network.use(http.get(RULESET_URL, () => HttpResponse.json({ success: false, errors: [{ code: 10000, message: "Authentication error" }] }, { status: 403 })));
		expect((await broker.managedRules(ZONES[0]!, CLOUDFLARE_MANAGED_RULESET)).reason).toMatch(/not authorized.*Authentication error/);

		const result = await managedRules({ token: undefined, settings: readSettings(env), now: Date.now }, ZONES[0]!, CLOUDFLARE_MANAGED_RULESET);
		expect(result).toMatchObject({ available: false, reason: "CF_READ_TOKEN is not configured" });
	});

	it("stops reading a response larger than 4 MiB, and retries rate limits", async () => {
		// Streamed with no Content-Length, so the limit must hold while reading.
		const chunk = new Uint8Array(64 * 1024).fill(0x20);
		let sent = 0;
		const endless = new ReadableStream<Uint8Array>({
			pull(controller) {
				sent += chunk.byteLength;
				controller.enqueue(chunk);
			},
		});
		network.use(http.get(RULESET_URL, () => new HttpResponse(endless, { headers: { "content-type": "application/json" } })));
		await expect(broker.managedRules(ZONES[0]!, CLOUDFLARE_MANAGED_RULESET)).rejects.toThrow(/\[E_UPSTREAM\].*larger than 4 MiB/);
		expect(sent).toBeLessThan(6 * 1024 * 1024);

		network.use(http.get(RULESET_URL, () => HttpResponse.json({ success: false, errors: [{ code: 10429, message: "Too many requests" }] }, { status: 429 })));
		await expect(broker.managedRules(ZONES[0]!, CLOUDFLARE_MANAGED_RULESET)).rejects.toThrow(/\[E_RETRYABLE\]/);
	});
});

describe("Radar Zero Wire briefings", () => {
	const API = "https://api.cloudflare.com/client/v4";
	const LIST = `${API}/radar/zero_wire/briefings`;
	const listed = (slug: string, extra: Record<string, unknown> = {}) => ({
		slug,
		title: `Title of ${slug}`,
		mainAction: "PATCH",
		tags: ["RCE"],
		cves: ["CVE-2026-141110"],
		summary: "S".repeat(800),
		risk: "R",
		recommendedAction: "Upgrade.",
		mitigationAvailable: true,
		lastReviewed: "2026-12-10",
		datePublished: "2026-12-10",
		dateModified: "2026-12-11",
		...extra,
	});

	it("lists briefings with the read token, sending the CVE in upper case, the query and a capped limit", async () => {
		const seen: Array<{ auth: string | null; params: Record<string, string> }> = [];
		network.use(
			http.get(LIST, ({ request }) => {
				seen.push({ auth: request.headers.get("authorization"), params: Object.fromEntries(new URL(request.url).searchParams) });
				return HttpResponse.json({ success: true, errors: [], result: { briefings: [listed("citrix-netscaler-adc-gateway-memory-flaws")], totalCount: 1 } });
			}),
		);
		const result = await broker.radarBriefings({ cve: " cve-2026-141115 ", limit: 500 });
		expect(result).toMatchObject({ available: true, request: "GET /radar/zero_wire/briefings?cve=CVE-2026-141115&limit=100" });
		expect(result.body).toEqual({
			briefings: [
				{
					slug: "citrix-netscaler-adc-gateway-memory-flaws",
					title: "Title of citrix-netscaler-adc-gateway-memory-flaws",
					cves: ["CVE-2026-141110"],
					tags: ["RCE"],
					summary: "S".repeat(600),
					mainAction: "PATCH",
					mitigationAvailable: true,
					datePublished: "2026-12-10",
					dateModified: "2026-12-11",
				},
			],
			totalCount: 1,
		});
		await broker.radarBriefings({ query: "  nginx root  " });
		expect(seen).toEqual([
			{ auth: `Bearer ${env.CF_READ_TOKEN}`, params: { cve: "CVE-2026-141115", limit: "100" } },
			{ auth: `Bearer ${env.CF_READ_TOKEN}`, params: { query: "nginx root", limit: "50" } },
		]);
		expect(result.request).not.toContain(env.CF_READ_TOKEN);
	});

	it("drops briefings with an unusable slug and checks every field it keeps", async () => {
		network.use(
			http.get(LIST, () =>
				HttpResponse.json({
					success: true,
					result: {
						briefings: [
							listed("../../accounts"),
							listed("Upper-Case"),
							"nope",
							listed("ok-one", { cves: ["CVE-2026-0001", "not a cve", "cve-2026-0001", 7], dateModified: "yesterday", mainAction: undefined, mitigationAvailable: "yes", title: "" }),
						],
						totalCount: 40,
					},
				}),
			),
		);
		const result = await broker.radarBriefings({});
		expect(result.body).toEqual({
			briefings: [
				{
					slug: "ok-one",
					title: "ok-one",
					cves: ["CVE-2026-0001"],
					tags: ["RCE"],
					summary: "S".repeat(600),
					mainAction: null,
					mitigationAvailable: false,
					datePublished: "2026-12-10",
					dateModified: null,
				},
			],
			totalCount: 40,
		});
	});

	it("refuses a malformed CVE, a query outside 2 to 200 characters or a bad limit, before any request", async () => {
		let requests = 0;
		network.use(
			http.get(LIST, () => {
				requests++;
				return HttpResponse.json({ success: true, result: { briefings: [], totalCount: 0 } });
			}),
		);
		await expect(broker.radarBriefings({ cve: "CVE-26-1" })).rejects.toThrow(/\[E_INVALID\]/);
		await expect(broker.radarBriefings({ cve: 7 as never })).rejects.toThrow(/\[E_INVALID\]/);
		await expect(broker.radarBriefings({ query: " x " })).rejects.toThrow(/\[E_INVALID\]/);
		await expect(broker.radarBriefings({ query: "x".repeat(201) })).rejects.toThrow(/\[E_INVALID\]/);
		await expect(broker.radarBriefings({ limit: 0 })).rejects.toThrow(/\[E_INVALID\]/);
		expect(requests).toBe(0);
	});

	it("reports a refused token as unavailable with the API's error, and a missing token without a request", async () => {
		network.use(http.get(LIST, () => HttpResponse.json({ success: false, errors: [{ code: 10000, message: "Authentication error" }] }, { status: 403 })));
		expect(await broker.radarBriefings({})).toMatchObject({ available: false, reason: "not authorized for this source (10000: Authentication error)", body: null });
		const ctx = { token: undefined, settings: readSettings(env), now: Date.now };
		expect(await radarBriefings(ctx, {})).toMatchObject({ available: false, reason: "CF_READ_TOKEN is not configured" });
		expect(await radarBriefing(ctx, "nginx2root")).toMatchObject({ available: false, reason: "CF_READ_TOKEN is not configured" });
		expect(await radarCve(ctx, "CVE-2026-0001")).toMatchObject({ available: false, reason: "CF_READ_TOKEN is not configured" });
	});

	it("reads one briefing by its slug, exactly as returned, with a content hash as its version", async () => {
		const briefing = { slug: "nginx2root", title: "nginx", cves: ["CVE-2026-1"], productCoverage: { mitigations: { waf: { rules: [{ name: "N", plans: ["PAID"], cves: [], defaultAction: "BLOCK" }] } } } };
		let auth: string | null = null;
		network.use(
			http.get(`${LIST}/nginx2root`, ({ request }) => {
				auth = request.headers.get("authorization");
				return HttpResponse.json({ success: true, errors: [], result: { briefing } });
			}),
		);
		const result = await broker.radarBriefing("nginx2root");
		expect(result).toMatchObject({ available: true, request: "GET /radar/zero_wire/briefings/nginx2root", body: briefing });
		expect(result.sourceVersion).toMatch(/^sha256:[0-9a-f]{16}$/);
		expect(auth).toBe(`Bearer ${env.CF_READ_TOKEN}`);
	});

	it("reports an unknown briefing as unavailable, and refuses a malformed slug before any request", async () => {
		network.use(http.get(`${LIST}/gone`, () => HttpResponse.json({ success: false, errors: [{ code: 7003, message: "Briefing gone not found" }], result: {} }, { status: 404 })));
		expect(await broker.radarBriefing("gone")).toMatchObject({ available: false, reason: 'no published Zero Wire briefing "gone"' });
		for (const slug of ["../zones", "Nginx2root", "a--b", "-a", "feed", "x".repeat(201), ""]) {
			await expect(broker.radarBriefing(slug)).rejects.toThrow(/\[E_INVALID\]/);
		}
	});
});

describe("Radar CVE records", () => {
	const CVE_URL = "https://api.cloudflare.com/client/v4/radar/cves/:id";

	it("reads one CVE record exactly as returned, with its update time as the version", async () => {
		const cve = { id: "CVE-2021-44228", state: "PUBLISHED", updated: "2026-12-01T10:00:00.000Z", severity: "CRITICAL", kev: { dateAdded: "2021-12-10" } };
		let id: unknown = null;
		network.use(
			http.get(CVE_URL, ({ params }) => {
				id = params.id;
				return HttpResponse.json({ success: true, result: { cve } });
			}),
		);
		expect(await broker.radarCve("CVE-2021-44228")).toMatchObject({
			available: true,
			request: "GET /radar/cves/CVE-2021-44228",
			sourceVersion: "2026-12-01T10:00:00.000Z",
			body: cve,
		});
		expect(id).toBe("CVE-2021-44228");
	});

	it("reports a CVE Radar has not published as unavailable, with the CVE Program's state", async () => {
		network.use(
			http.get(CVE_URL, () =>
				HttpResponse.json({ success: false, errors: [{ code: 7003, message: "CVE not found", state: "RESERVED" }] }, { status: 404 }),
			),
		);
		expect(await broker.radarCve("CVE-2026-999999")).toMatchObject({
			available: false,
			reason: "Radar has no published record of CVE-2026-999999 (CVE Program state: RESERVED)",
		});
	});

	it("refuses anything but an upper-case CVE ID before any request", async () => {
		for (const id of ["cve-2021-44228", "CVE-2021-1", "CVE-2021-44228/../../zones", "", 7]) {
			await expect(broker.radarCve(id as string)).rejects.toThrow(/\[E_INVALID\]/);
		}
	});
});

describe("managedZones", () => {
	const ZONES_URL = "https://api.cloudflare.com/client/v4/zones";

	it("lists every managed zone in order, named from one zone list read with the read token", async () => {
		let auth: string | null = null;
		network.use(
			http.get(ZONES_URL, ({ request }) => {
				auth = request.headers.get("authorization");
				return HttpResponse.json({
					success: true,
					result: [
						{ id: ZONES[1], name: "shop.example.com" },
						{ id: UNMANAGED_ZONE, name: "other.example.com" },
						{ id: ZONES[0], name: "<b>not a hostname</b>" },
					],
				});
			}),
		);
		const zones = await broker.managedZones();
		expect(zones.map((z) => z.id)).toEqual(ZONES);
		expect(zones[0]).toEqual({ id: ZONES[0], name: null });
		expect(zones[1]).toEqual({ id: ZONES[1], name: "shop.example.com" });
		expect(zones.some((z) => z.id === UNMANAGED_ZONE)).toBe(false);
		expect(auth).toBe(`Bearer ${env.CF_READ_TOKEN}`);
	});

	it("still lists the zones, unnamed, when the names cannot be read", async () => {
		network.use(http.get(ZONES_URL, () => HttpResponse.json({ success: false, errors: [{ code: 9109, message: "no access" }] }, { status: 403 })));
		expect((await broker.managedZones()).every((z) => z.name === null)).toBe(true);
		network.use(http.get(ZONES_URL, () => HttpResponse.json({ success: false }, { status: 503 })));
		expect((await broker.managedZones()).map((z) => z.name)).toEqual(ZONES.map(() => null));
		expect(await managedZones({ token: undefined, settings: readSettings(env), now: Date.now })).toEqual(ZONES.map((id) => ({ id, name: null })));
		expect(await managedZones({ token: "t", settings: readSettings({}), now: Date.now })).toEqual([]);
	});
});

describe("HTTP surface", () => {
	it("has no HTTP API: fetch answers 404", async () => {
		const response = await exports.default.fetch("https://secops-cf-api.internal/anything");
		expect(response.status).toBe(404);
	});
});
