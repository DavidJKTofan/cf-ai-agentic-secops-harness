// Evidence: redaction before storage, immutable R2 objects with SHA-256, the D1 index,
// sealed manifests, and the collectors' status rules.
import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { sha256Hex, type Approval, type BrokerRpc, type CaseOutcome, type CaseParams, type ManagedRuleInfo, type Proposal } from "@secops/shared";
import { broker } from "../src/broker.ts";
import { closeCase, insertApproval, insertCase, insertProposal, saveFinding, setApplied } from "../src/cases.ts";
import { caseHistory } from "../src/collect/case-history.ts";
import { clientSignals } from "../src/collect/client-signals.ts";
import type { CollectContext } from "../src/collect/common.ts";
import { collectImpact } from "../src/collect/impact.ts";
import { runCollector } from "../src/collect/index.ts";
import { intel } from "../src/collect/intel.ts";
import { effectiveOnZone, type OnZone } from "../src/collect/managed-coverage.ts";
import { rules, summarizeRuleset, type ExecuteOverrides, type RulesSummary } from "../src/collect/rules.ts";
import { securityEvents } from "../src/collect/security-events.ts";
import { trafficBaseline } from "../src/collect/traffic-baseline.ts";
import { zeroWireRuleMatches } from "../src/collect/zero-wire-rule-matches.ts";
import { briefingRules, cvesIn, matchBriefingRules, zeroWireRules, type BriefingRule } from "../src/collect/zero-wire-rules.ts";
import { cve, summarizeCve } from "../src/collect/cve.ts";
import { summarizeBriefing, zeroWire } from "../src/collect/zero-wire.ts";
import { getItem, itemKey, listItems, manifestKey, putOnce, readRaw, sealPackage, storeItem, toFacts, type EvidenceDraft } from "../src/evidence-store.ts";
import { redact, redactString } from "../src/redact.ts";
import {
	CLOUDFLARE_MANAGED_RULESET,
	HOST,
	JA4,
	MANAGED_EXECUTE_RULE,
	MANAGED_RULE,
	PATH,
	RULESET_MANAGED,
	attackEvents,
	fakeBroker,
	newZone,
	openInput,
	pastWindow,
} from "./helpers.ts";

const deps = () => ({ db: env.DB, bucket: env.EVIDENCE });
const JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlLXNpZ25hdHVyZQ";

async function newCase(overrides: Partial<CaseParams> = {}): Promise<CaseParams> {
	const params: CaseParams = { ...openInput(newZone()), caseId: crypto.randomUUID(), ...overrides };
	await insertCase(env.DB, params, Date.now());
	return params;
}

const draft = (overrides: Partial<EvidenceDraft> = {}): EvidenceDraft => ({
	id: "ev-security-events",
	source: "security_analytics",
	request: "graphql:firewallEventsAdaptiveGroups",
	sourceVersion: null,
	collectedAt: new Date().toISOString(),
	status: "match",
	summary: { totalEvents: 3 },
	raw: { rows: 3 },
	...overrides,
});

describe("redaction", () => {
	it("removes credential-shaped values and secret keys at any depth", () => {
		const out = redact({
			headers: { Authorization: "Bearer abcdefghijklmnop", cookie: "session=1", "user-agent": "curl/8" },
			nested: [{ note: `token ${JWT}` }, { url: "https://x.example/?api_key=sk_live_123&page=2" }],
			aws: "AKIAABCDEFGHIJKLMNOP",
			cfToken: "Ab3dEfGhIjKlMnOpQrStUvWxYz0123456789ABCD",
			ruleId: "5de7edfa648c4d6891dc3e7f84534ffa",
			key: "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----",
		});
		expect(out.headers).toEqual({ Authorization: "[redacted]", cookie: "[redacted]", "user-agent": "curl/8" });
		expect(out.nested[0]!.note).toBe("token [redacted-jwt]");
		expect(out.nested[1]!.url).toBe("https://x.example/?api_key=[redacted]&page=2");
		expect(out.aws).toBe("[redacted-aws-key]");
		expect(out.cfToken).toBe("[redacted-token]");
		// Hex IDs are evidence, not secrets.
		expect(out.ruleId).toBe("5de7edfa648c4d6891dc3e7f84534ffa");
		expect(out.key).toBe("[redacted-private-key]");
		expect(redactString("Basic dXNlcjpwYXNzd29yZA==")).toBe("Basic [redacted]");
	});

	it("summarizes a Zero Wire briefing from the Radar API, capped and redacted", () => {
		const summary = summarizeBriefing("CVE-2026-0001", "https://radar.cloudflare.com/zero-wire/x", {
			slug: "x",
			title: "Example flaw",
			mainAction: "PATCH",
			summary: "S".repeat(5000),
			risk: "Unauthenticated attackers run code. Exploitation is reported.",
			cves: ["cve-2026-0001", 42],
			details: `Rule ${"a".repeat(32)} protects "/wp-admin/admin-ajax.php". Header: Bearer ${"t".repeat(30)}`,
			affectedDeployments: 'Sites that expose "/xmlrpc.php".',
			recommendedAction: { description: "Upgrade.", steps: [{ text: "Upgrade.", links: [] }, "not a step"], assessmentPrompt: "Assess whether my servers are affected." },
			productCoverage: {
				text: "Cloudflare's managed rules cover it.",
				mitigations: { waf: { rules: [{ name: "Example RCE", plans: ["FREE", "PAID"], cves: ["CVE-2026-0001"], defaultAction: "LOG" }, { plans: [] }] } },
			},
			serviceStatus: "Cloudflare's own services are not affected.",
			updates: [{ date: "2026-11-19", text: "Fix released.", links: [] }],
			lastReviewed: "2026-11-20",
		});
		expect(summary).toMatchObject({
			slug: "x",
			title: "Example flaw",
			mainAction: "PATCH",
			risk: "Unauthenticated attackers run code. Exploitation is reported.",
			cveListed: true,
			cves: ["CVE-2026-0001"],
			recommendedActions: ["Upgrade."],
			productCoverage: "Cloudflare's managed rules cover it.",
			// Plans and actions in lower case, as the rulesets give them.
			wafRules: [{ name: "Example RCE", plans: ["free", "paid"], cves: ["CVE-2026-0001"], defaultAction: "log" }],
			serviceStatus: "Cloudflare's own services are not affected.",
			assessmentPrompt: "Assess whether my servers are affected.",
			latestUpdate: { date: "2026-11-19", text: "Fix released." },
			lastReviewed: "2026-11-20",
			ruleIdsMentioned: ["a".repeat(32)],
			pathsMentioned: ["/wp-admin/admin-ajax.php", "/xmlrpc.php"],
		});
		expect((summary.summary as string).length).toBe(600);
		expect(summary.excerpt).toContain("Bearer [redacted]");
	});

	it("summarizes a malformed briefing without throwing", () => {
		expect(summarizeBriefing("CVE-2026-0001", "https://radar.cloudflare.com/zero-wire/x", { productCoverage: "nope", recommendedAction: [], title: 7 })).toMatchObject({
			title: null,
			cveListed: false,
			wafRules: [],
			recommendedActions: [],
			assessmentPrompt: null,
			latestUpdate: null,
		});
	});

	it("summarizes a CVE record from the Radar API: severity, exploitation and affected versions only, capped", () => {
		const summary = summarizeCve("CVE-2026-0001", {
			id: "CVE-2026-0001",
			title: "Example RCE",
			state: "PUBLISHED",
			published: "2026-11-30T10:00:00Z",
			description: "D".repeat(5000),
			severity: "CRITICAL",
			score: 9.8,
			cvssVersion: "3.1",
			cvss: [
				{ type: "SECONDARY", vector: "CVSS:3.1/AV:N/AC:H", score: 7 },
				{ type: "PRIMARY", vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", score: 9.8 },
			],
			fixAvailable: true,
			kev: { dateAdded: "2026-12-01", name: "Example RCE", dueDate: "2026-12-22", ransomware: false, requiredAction: "Apply updates." },
			epss: { date: "2026-12-10", score: 0.91, percentile: 0.99 },
			ssvc: { exploitation: "ACTIVE", automatable: true, technicalImpact: "TOTAL" },
			affected: [{ vendor: "Example", product: "Example Server", versions: Array.from({ length: 8 }, (_, i) => ({ status: "affected", version: `${i}.0`, lessThan: `${i}.9` })) }, { vendor: "X" }],
			weaknesses: [{ id: "CWE-78", name: "OS Command Injection", description: "long text the model does not need" }],
			references: [{ url: "https://example.com/advisory" }],
			cpes: [{ criteria: "cpe:2.3:a:example:server:*:*:*:*:*:*:*:*" }],
		});
		expect(summary).toEqual({
			id: "CVE-2026-0001",
			title: "Example RCE",
			state: "PUBLISHED",
			published: "2026-11-30T10:00:00Z",
			severity: "CRITICAL",
			score: 9.8,
			cvssVersion: "3.1",
			vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			fixAvailable: true,
			kev: { dateAdded: "2026-12-01", dueDate: "2026-12-22", ransomware: false },
			epss: { score: 0.91, percentile: 0.99, date: "2026-12-10" },
			ssvc: { exploitation: "ACTIVE", automatable: true, technicalImpact: "TOTAL" },
			affected: [
				{
					vendor: "Example",
					product: "Example Server",
					versions: Array.from({ length: 5 }, (_, i) => ({ status: "affected", version: `${i}.0`, lessThan: `${i}.9` })),
				},
			],
			weaknesses: [{ id: "CWE-78", name: "OS Command Injection" }],
			description: "D".repeat(600),
		});
	});

	it("summarizes a sparse or malformed CVE record without throwing", () => {
		expect(summarizeCve("CVE-2026-0001", { score: 42, kev: "yes", epss: { score: 2 }, affected: "nope" })).toMatchObject({
			id: "CVE-2026-0001",
			score: null,
			kev: false,
			epss: null,
			ssvc: null,
			affected: [],
			weaknesses: [],
			fixAvailable: false,
		});
	});
});

describe("evidence store", () => {
	it("stores the redacted raw response once, with its SHA-256, and indexes it in D1", async () => {
		const params = await newCase();
		await storeItem(deps(), params.caseId, 1, draft({ raw: { auth: `Bearer ${"x".repeat(20)}`, jwt: JWT }, summary: { note: JWT } }));
		const object = await env.EVIDENCE.get(itemKey(params.caseId, 1, "ev-security-events"));
		const text = await object!.text();
		expect(text).not.toContain(JWT);
		expect(text).toContain("Bearer [redacted]");
		const item = (await getItem(env.DB, params.caseId, 1, "ev-security-events"))!;
		expect(item.sha256).toBe(await sha256Hex(text));
		expect(object!.customMetadata?.sha256).toBe(item.sha256);
		expect(item.summary).toEqual({ note: "[redacted-jwt]" });
	});

	it("never overwrites an item: a retried step keeps the first copy and hash", async () => {
		const params = await newCase();
		await storeItem(deps(), params.caseId, 1, draft({ raw: { attempt: 1 } }));
		const first = (await getItem(env.DB, params.caseId, 1, "ev-security-events"))!;
		await storeItem(deps(), params.caseId, 1, draft({ raw: { attempt: 2 }, status: "no_match" }));
		const second = (await getItem(env.DB, params.caseId, 1, "ev-security-events"))!;
		expect(second).toEqual(first);
		expect(await (await env.EVIDENCE.get(first.r2Key))!.text()).toContain('"attempt":1');
	});

	it("lets only one of two concurrent writers create an object", async () => {
		const key = `test/${crypto.randomUUID()}.json`;
		const [a, b] = await Promise.all([putOnce(env.EVIDENCE, key, '{"writer":"a"}'), putOnce(env.EVIDENCE, key, '{"writer":"b"}')]);
		const stored = await (await env.EVIDENCE.get(key))!.text();
		// Both callers get the hash of the one stored copy.
		expect(a).toBe(b);
		expect(a).toBe(await sha256Hex(stored));
	});

	it("reads only the first bytes of a large raw item", async () => {
		const key = `test/${crypto.randomUUID()}.json`;
		await env.EVIDENCE.put(key, "é".repeat(100));
		expect(await readRaw(env.EVIDENCE, key, 11)).toEqual({ raw: "é".repeat(5), truncated: true });
		expect(await readRaw(env.EVIDENCE, key, 200)).toEqual({ raw: "é".repeat(100), truncated: false });
	});

	it("rejects evidence IDs a model could not cite reliably", async () => {
		const params = await newCase();
		await expect(storeItem(deps(), params.caseId, 1, draft({ id: "../../escape" }))).rejects.toThrow(/invalid evidence ID/);
	});

	it("seals a package with a manifest written last, listing every item's hash", async () => {
		const params = await newCase();
		await storeItem(deps(), params.caseId, 1, draft());
		await storeItem(deps(), params.caseId, 1, draft({ id: "ev-traffic-baseline", source: "traffic_analytics", status: "no_match" }));
		const manifest = await sealPackage(deps(), params.caseId, 1, "2026-12-01T00:00:00.000Z");
		expect(manifest.items.map((i) => i.id)).toEqual(["ev-security-events", "ev-traffic-baseline"]);
		const stored = JSON.parse(await (await env.EVIDENCE.get(manifestKey(params.caseId, 1)))!.text());
		expect(stored).toEqual(manifest);
		const items = await listItems(env.DB, params.caseId, 1);
		expect(toFacts(items)[0]).toEqual({ id: "ev-security-events", source: "security_analytics", status: "match", summary: { totalEvents: 3 } });
		expect(Object.keys(toFacts(items)[0]!)).toEqual(["id", "source", "status", "summary"]);
	});
});

describe("collectors", () => {
	const ctx = (params: CaseParams): CollectContext => ({ params, packageVersion: 1, broker: broker(env), db: env.DB, now: Date.now() });

	it("summarizes security events and marks them match", async () => {
		const params = await newCase();
		await fakeBroker().__configure(params.zoneId, { events: attackEvents() });
		const [item] = await securityEvents.collect(ctx(params));
		expect(item!.status).toBe("match");
		expect(item!.summary).toMatchObject({ totalEvents: 1190, windowComplete: true });
		expect((item!.summary.topJa4 as Array<{ value: string }>)[0]!.value).toBe(JA4);
		expect((item!.summary.topPaths as Array<{ value: string; share: number }>)[0]).toMatchObject({ value: PATH, share: 0.966 });
	});

	it("gives each rule ID its source, in the top rule IDs and in the host, path and rule rows", async () => {
		const params = await newCase();
		const dims = { action: "log", clientRequestHTTPHost: HOST, clientRequestPath: PATH };
		await fakeBroker().__configure(params.zoneId, {
			events: [
				{ count: 60, dimensions: { ...dims, ruleId: "a".repeat(32), source: "firewallCustom" } },
				{ count: 30, dimensions: { ...dims, ruleId: MANAGED_RULE, source: "firewallManaged" } },
				// As from a broker deployed before rule rows had a source: the rows stay, without one.
				{ count: 10, dimensions: { ...dims, ruleId: "b".repeat(32) } },
			],
		});
		const [events, joint] = await securityEvents.collect(ctx(params));
		expect(events!.summary.topRuleIds).toEqual([
			{ value: "a".repeat(32), source: "firewallCustom", count: 60, share: 0.6 },
			{ value: MANAGED_RULE, source: "firewallManaged", count: 30, share: 0.3 },
			{ value: "b".repeat(32), count: 10, share: 0.1 },
		]);
		expect(joint!.summary.hostPathRule).toEqual([
			{ host: HOST, path: PATH, ruleId: "a".repeat(32), source: "firewallCustom", action: "log", count: 60, share: 0.6 },
			{ host: HOST, path: PATH, ruleId: MANAGED_RULE, source: "firewallManaged", action: "log", count: 30, share: 0.3 },
			{ host: HOST, path: PATH, ruleId: "b".repeat(32), action: "log", count: 10, share: 0.1 },
		]);
	});

	it("takes shares against the true total, not against the top rows", async () => {
		const params = await newCase();
		// 30 paths with 10 events each: the broker returns only the top 10 paths.
		const events = Array.from({ length: 30 }, (_, i) => ({ count: 10, dimensions: { action: "block", clientRequestPath: `/p${i}` } }));
		await fakeBroker().__configure(params.zoneId, { events });
		const [item] = await securityEvents.collect(ctx(params));
		expect(item!.summary).toMatchObject({ totalEvents: 300, byAction: [{ value: "block", share: 1 }] });
		expect((item!.summary.topPaths as Array<{ share: number }>)[0]!.share).toBe(0.033);
	});

	it("reports the baseline's true total, not the sum of its top 100 groups", async () => {
		const params = await newCase();
		// 200 (path, status) groups of 100 requests: the broker returns only the top 100.
		const baseline = Array.from({ length: 200 }, (_, i) => ({ count: 100, dimensions: { clientRequestPath: `/p${i}`, edgeResponseStatus: i % 2 ? 404 : 200 } }));
		await fakeBroker().__configure(params.zoneId, { baseline });
		const [item] = await trafficBaseline.collect(ctx(params));
		expect(item!.status).toBe("match");
		expect(item!.summary).toMatchObject({
			totalRequests: 20_000,
			requestsInTopGroups: 10_000,
			topGroups: 100,
			topGroupsShare: 0.5,
			byStatusClass: { "2xx": 5_000, "4xx": 5_000 },
			statusClassShares: { "2xx": 0.25, "4xx": 0.25 },
		});
		expect(item!.summary).not.toHaveProperty("totalRequestsReason");
		expect(item!.summary.requestsInTopGroups as number).toBeLessThanOrEqual(item!.summary.totalRequests as number);
		expect((item!.summary.topPaths as unknown[]).length).toBe(10);
	});

	it("never reports a baseline total below the sum of its top groups", async () => {
		const params = await newCase();
		const baseline = [
			{ count: 700, dimensions: { clientRequestPath: "/", edgeResponseStatus: 200 } },
			{ count: 300, dimensions: { clientRequestPath: "/x", edgeResponseStatus: 503 } },
		];
		// Sampled estimates: the aggregate can come out a little below the groups' sum.
		await fakeBroker().__configure(params.zoneId, { baseline, baselineTotal: 990 });
		const [item] = await trafficBaseline.collect(ctx(params));
		expect(item!.summary).toMatchObject({ totalRequests: 1_000, requestsInTopGroups: 1_000, topGroupsShare: 1, statusClassShares: { "2xx": 0.7, "5xx": 0.3 } });
	});

	it("gives an explicit null total when the aggregate is missing, never the sum of the top groups", async () => {
		const params = await newCase();
		const baseline = [{ count: 500, dimensions: { clientRequestPath: "/", edgeResponseStatus: 200 } }];
		const expected = {
			totalRequests: null,
			totalRequestsReason: expect.stringMatching(/no ungrouped request count/),
			requestsInTopGroups: 500,
			topGroupsShare: null,
			byStatusClass: { "2xx": 500 },
			statusClassShares: null,
		};
		await fakeBroker().__configure(params.zoneId, { baseline, baselineTotal: null });
		const [item] = await trafficBaseline.collect(ctx(params));
		expect(item).toMatchObject({ status: "match", summary: expected });
		// An older broker answered with the bare rows: still no total.
		const legacy = {
			trafficBaseline: async () => ({ request: "graphql:httpRequestsAdaptiveGroups", sourceVersion: null, collectedAt: new Date().toISOString(), available: true, body: baseline }),
		} as unknown as BrokerRpc;
		const [old] = await trafficBaseline.collect({ ...ctx(params), broker: legacy });
		expect(old).toMatchObject({ status: "match", summary: expected });
	});

	it("records a baseline with no requests as no_match, and an unavailable one as not_checked", async () => {
		const params = await newCase();
		await fakeBroker().__configure(params.zoneId, { baseline: [] });
		const [empty] = await trafficBaseline.collect(ctx(params));
		expect(empty).toMatchObject({ status: "no_match", summary: { totalRequests: 0, requestsInTopGroups: 0, topGroupsShare: 0, statusClassShares: {} } });
		await fakeBroker().__configure(params.zoneId, { fail: { baseline: "[E_POLICY] zone is not in MANAGED_ZONES" } });
		const [failed] = await runCollector(trafficBaseline, ctx(params), { current: 1, max: 4 });
		expect(failed).toMatchObject({ id: "ev-traffic-baseline", status: "not_checked" });
	});

	describe("the case window against the baseline", () => {
		const rows = (entries: Array<[string, number, number?]>) => entries.map(([clientRequestPath, count, edgeResponseStatus = 200]) => ({ count, dimensions: { clientRequestPath, edgeResponseStatus } }));
		type Compared = { allTraffic: unknown; paths: Array<Record<string, unknown>> };

		it("compares requests per hour in code, against the 7 days before the window", async () => {
			const params = await newCase({ window: pastWindow(2) });
			await fakeBroker().__configure(params.zoneId, {
				// 168 hours: /api/login at 10 an hour, / at 100 an hour.
				baseline: rows([["/", 16_800], ["/api/login", 1_000], ["/api/login", 680, 401]]),
				// 2 hours: /api/login at 505 an hour, / as usual, and a path never seen before.
				windowTraffic: rows([["/api/login", 1_010, 401], ["/", 200], ["/new", 40, 404]]),
			});
			const [item] = await trafficBaseline.collect(ctx(params));
			const compared = item!.summary.windowVsBaseline as Compared;
			expect(compared.paths).toEqual([
				{ path: PATH, requestsInWindow: 1_010, perHourInWindow: 505, perHourInBaseline: 10, timesBaseline: 50.5 },
				{ path: "/", requestsInWindow: 200, perHourInWindow: 100, perHourInBaseline: 100, timesBaseline: 1 },
				// The baseline listed every group, so a path missing from it had no requests. No ratio: it would be infinite.
				{ path: "/new", requestsInWindow: 40, perHourInWindow: 20, perHourInBaseline: 0, timesBaseline: null },
			]);
			expect(compared.allTraffic).toEqual({ perHourInWindow: 625, perHourInBaseline: 110, timesBaseline: 5.68 });

			const calls = (await fakeBroker().__calls(params.zoneId)).filter((c) => c.method === "trafficBaseline").map((c) => c.window!);
			const start = Date.parse(params.window.start);
			expect(calls).toEqual([{ start: new Date(start - 7 * 86_400_000).toISOString(), end: params.window.start }, params.window]);
			expect(item!.raw).toMatchObject({ baseline: { total: 18_480 }, window: { total: 1_250 } });
		});

		it("says a path's normal rate is unknown, not zero, when the baseline's list was cut at 100 groups", async () => {
			const params = await newCase();
			await fakeBroker().__configure(params.zoneId, {
				baseline: rows(Array.from({ length: 150 }, (_, i) => [`/p${i}`, 1_000 - i])),
				windowTraffic: rows([["/p0", 100], ["/rare", 50]]),
			});
			const [item] = await trafficBaseline.collect(ctx(params));
			const compared = item!.summary.windowVsBaseline as Compared;
			expect(compared.paths[0]).toMatchObject({ path: "/p0", perHourInBaseline: 6, timesBaseline: 8.4 });
			expect(compared.paths[1]).toMatchObject({ path: "/rare", perHourInWindow: 25, perHourInBaseline: null, timesBaseline: null });
		});

		it("keeps the baseline and says why when the window's own traffic cannot be read, after retrying", async () => {
			const params = await newCase();
			const baseline = rows([["/", 500]]);
			await fakeBroker().__configure(params.zoneId, { baseline, fail: { windowTraffic: "[E_RETRYABLE] Cloudflare API returned 429" } });
			await expect(runCollector(trafficBaseline, ctx(params), { current: 1, max: 4 })).rejects.toThrow(/E_RETRYABLE/);
			const [item] = await runCollector(trafficBaseline, ctx(params), { current: 4, max: 4 });
			expect(item).toMatchObject({ status: "match", summary: { totalRequests: 500, windowVsBaseline: null, windowVsBaselineReason: expect.stringContaining("was not checked: [E_RETRYABLE]") } });
		});
	});

	describe("client signals", () => {
		const event = (count: number, dims: Record<string, string | number>) => ({
			count,
			dimensions: { action: "log", clientRequestHTTPHost: HOST, clientRequestPath: PATH, ja4: JA4, botScore: 50, verifiedBotCategory: "", wafAttackScoreClass: "clean", ...dims },
		});
		const events = [
			event(700, { botScore: 2 }),
			event(200, { clientRequestPath: "/", botScore: 1, verifiedBotCategory: "Search Engine Crawler" }),
			event(60, { clientRequestPath: "/upload", action: "block", wafAttackScoreClass: "attack" }),
			event(40, { botScore: 0 }),
		];

		it("separates verified bots from likely automated clients, and lists WAF attack scores, by host, path and action", async () => {
			const params = await newCase();
			await fakeBroker().__configure(params.zoneId, { events });
			const [bots, waf] = await clientSignals.collect(ctx(params));
			expect(bots).toMatchObject({
				id: "ev-client-bots",
				status: "match",
				summary: {
					totalEvents: 1_000,
					// A verified bot's score is low too; it is counted as a verified bot only. Score 0 is "not scored".
					lowScoreEvents: 700,
					lowScoreShare: 0.7,
					lowScore: [{ host: HOST, path: PATH, ja4: JA4, action: "log", count: 700, share: 0.7 }],
					verifiedBotsEvents: 200,
					verifiedBots: [{ host: HOST, path: "/", verifiedBotCategory: "Search Engine Crawler", action: "log", count: 200, share: 0.2 }],
				},
			});
			expect(waf).toMatchObject({ id: "ev-waf-attack-score", status: "match", summary: { attackScoreEvents: 60, attackScore: [{ host: HOST, path: "/upload", action: "block", count: 60, share: 0.06 }] } });
		});

		it("keeps a low bot score seen over plain HTTP, which has no JA4", async () => {
			const params = await newCase();
			await fakeBroker().__configure(params.zoneId, { events: [event(30, { botScore: 1, ja4: "" }), event(10, { botScore: 1, clientRequestPath: "" })] });
			const [bots] = await clientSignals.collect(ctx(params));
			expect(bots!.summary).toMatchObject({ lowScoreEvents: 40, lowScore: [{ host: HOST, path: PATH, action: "log", count: 30, share: 0.75 }] });
			expect((bots!.summary.lowScore as object[])[0]).not.toHaveProperty("ja4");
		});

		it("loses only the signal a zone cannot read, and never claims absence for one nobody carried", async () => {
			const params = await newCase();
			await fakeBroker().__configure(params.zoneId, { events: [event(5, {})], fail: { bots: "[E_UPSTREAM] zone does not have access to the field botScore" } });
			const items = await clientSignals.collect(ctx(params));
			expect(items.map((i) => [i.id, i.status])).toEqual([
				["ev-client-bots", "not_checked"],
				["ev-waf-attack-score", "no_match"],
			]);
			expect(items[0]!.reason).toContain("does not have access to the field botScore");
		});

		it("retries a rate limit while the step has attempts left", async () => {
			const params = await newCase();
			await fakeBroker().__configure(params.zoneId, { events, fail: { waf_attack: "[E_RETRYABLE] Cloudflare API returned 429" } });
			await expect(runCollector(clientSignals, ctx(params), { current: 1, max: 4 })).rejects.toThrow(/E_RETRYABLE/);
			expect((await runCollector(clientSignals, ctx(params), { current: 4, max: 4 })).map((i) => i.status)).toEqual(["match", "not_checked"]);
		});
	});

	describe("case history", () => {
		const APPROVER = "bob@example.com";

		async function closedCase(zoneId: string, outcome: CaseOutcome, decision?: "approve" | "reject", overrides: Partial<CaseParams> = {}) {
			const params = await newCase({ zoneId, ...overrides });
			if (decision) {
				const id = crypto.randomUUID();
				const proposal: Proposal = {
					id, caseId: params.caseId, zoneId, phase: "http_ratelimit", rulesetId: "1".repeat(32), ruleId: null, stage: "log", operation: "create_rule",
					template: "T1_ratelimit_fingerprint_path", parameters: { host: HOST, path: PATH, fingerprint: JA4 }, body: "{}", requestSha256: "a".repeat(64), previousJson: null,
					rationale: "secret rationale", evidenceIds: [], expectedImpact: "", baselineVersion: "7", dryRunOk: true, dryRunError: null, expiresAt: null,
					createdAt: new Date().toISOString(), appliedVersion: null, appliedRuleId: null,
				};
				await insertProposal(env.DB, proposal);
				const approval: Approval = { caseId: params.caseId, proposalId: id, stage: "log", decision, requestSha256: proposal.requestSha256, approver: APPROVER, expiresAt: new Date().toISOString(), sig: "s" };
				await insertApproval(env.DB, params.caseId, approval, "private note", Date.now());
				if (decision === "approve") {
					await setApplied(env.DB, id, "8", "9".repeat(32));
					await storeItem(deps(), params.caseId, 2, draft({ id: "ev-impact", summary: { totalMatches: 37 } }));
				}
			}
			await saveFinding(env.DB, params.caseId, { classification: "credential_attack", claims: [], evidenceIds: [], template: null, parameters: {}, recommendedBy: null, candidates: [] }, Date.now());
			await closeCase(env.DB, params.caseId, outcome, `rejected by ${APPROVER}`, Date.now());
			return params;
		}

		it("lists what people decided about earlier proposals on the zone, and what the rules matched", async () => {
			const zoneId = newZone();
			await closedCase(zoneId, "rollback", "approve");
			await closedCase(zoneId, "not_approved", "reject", { ref: "same-alert" });
			await closedCase(zoneId, "report_only");
			await closedCase(newZone(), "block", "approve"); // another zone
			await closedCase(zoneId, "rollback", undefined, { trigger: "expiry", ref: "expire:x" }); // upkeep, not a finding
			await newCase({ zoneId }); // still open
			const [item] = await caseHistory.collect(ctx(await newCase({ zoneId, ref: "same-alert" })));
			const cases = item!.summary.cases as Array<{ outcome: string; sameReference: boolean; proposed: Record<string, unknown> | null }>;
			expect(item).toMatchObject({ id: "ev-case-history", source: "case_history", status: "match", summary: { moreCases: false } });
			const by = Object.fromEntries(cases.map((c) => [c.outcome, c]));
			expect(Object.keys(by).sort()).toEqual(["not_approved", "report_only", "rollback"]);
			expect(by.rollback!.proposed).toEqual({ template: "T1_ratelimit_fingerprint_path", parameters: { host: HOST, path: PATH, fingerprint: JA4 }, decision: "approved", deployed: true, matchesInLog: 37 });
			expect(by.not_approved).toMatchObject({ sameReference: true, proposed: { decision: "rejected", deployed: false, matchesInLog: null } });
			expect(by.report_only).toMatchObject({ sameReference: false, proposed: null });
		});

		it("never holds an earlier classification, a note, a reason, or who decided", async () => {
			const zoneId = newZone();
			await closedCase(zoneId, "not_approved", "reject");
			const params = await newCase({ zoneId });
			const [item] = await caseHistory.collect(ctx(params));
			expect(item!.status).toBe("match");
			expect(JSON.stringify(item)).not.toMatch(/credential_attack|classification|private note|rationale|rejected by|@example\.com/);
			// D1 accepts the new source.
			await storeItem(deps(), params.caseId, 1, item!);
			expect((await getItem(env.DB, params.caseId, 1, "ev-case-history"))?.source).toBe("case_history");
		});

		it("is no_match on a zone without closed cases, and says when there are more than 20", async () => {
			const zoneId = newZone();
			const params = await newCase({ zoneId });
			expect((await caseHistory.collect(ctx(params)))[0]).toMatchObject({ status: "no_match", summary: { cases: [] } });
			for (let i = 0; i < 21; i++) await closedCase(zoneId, "report_only", undefined, { ref: `r${i}` });
			const [item] = await caseHistory.collect(ctx(params));
			expect(item!.summary.cases).toHaveLength(20);
			expect(item!.summary.moreCases).toBe(true);
		});
	});

	it("records every phase as not_checked when the rules collector fails, not only one", async () => {
		const params = await newCase();
		await fakeBroker().__configure(params.zoneId, { fail: { rules: "[E_UPSTREAM] boom" } });
		const drafts = await runCollector(rules, ctx(params), { current: 4, max: 4 });
		expect(drafts.map((d) => [d.id, d.status])).toEqual([
			["ev-rules-custom", "not_checked"],
			["ev-rules-ratelimit", "not_checked"],
			["ev-rules-managed", "not_checked"],
		]);
	});

	it("records an unavailable source as not_checked, never as no_match", async () => {
		const params = await newCase();
		await fakeBroker().__configure(params.zoneId, { fail: { events: "[E_POLICY] zone is not in MANAGED_ZONES" } });
		const [item] = await runCollector(securityEvents, ctx(params), { current: 1, max: 4 });
		expect(item).toMatchObject({ status: "not_checked", reason: "collector failed: [E_POLICY] zone is not in MANAGED_ZONES" });
		await fakeBroker().__configure(params.zoneId, { events: [] });
		expect((await securityEvents.collect(ctx(params)))[0]!.status).toBe("no_match");
	});

	it("rethrows retryable failures while the step has attempts left", async () => {
		const params = await newCase();
		await fakeBroker().__configure(params.zoneId, { fail: { events: "[E_RETRYABLE] Cloudflare API returned 429" } });
		await expect(runCollector(securityEvents, ctx(params), { current: 1, max: 4 })).rejects.toThrow(/E_RETRYABLE/);
		const [last] = await runCollector(securityEvents, ctx(params), { current: 4, max: 4 });
		expect(last!.status).toBe("not_checked");
	});

	it("records a phase without an entry point ruleset as checked (no_match), with harness rules flagged", async () => {
		const params = await newCase();
		await fakeBroker().__configure(params.zoneId, {
			rulesets: {
				http_request_firewall_custom: null,
				http_ratelimit: {
					id: "1".repeat(32),
					version: 12,
					rules: [{ id: "9".repeat(32), ref: "secops-0b2c", description: "[secops-harness] case x – y", action: "log", expression: "true" }],
				},
			},
		});
		const drafts = await rules.collect(ctx(params));
		expect(drafts.find((d) => d.id === "ev-rules-custom")).toMatchObject({ status: "no_match", summary: { exists: false } });
		const rl = drafts.find((d) => d.id === "ev-rules-ratelimit")!;
		expect(rl.status).toBe("match");
		expect(rl.summary).toMatchObject({ version: "12", harnessRuleCount: 1, rules: [{ harness: true, enabled: true }] });
	});

	it("looks up intel only for clients seen in the security events", async () => {
		const params = await newCase();
		expect((await intel.collect(ctx(params)))[0]).toMatchObject({ id: "ev-intel", status: "not_checked" });
		await fakeBroker().__configure(params.zoneId, { events: attackEvents() });
		for (const d of await securityEvents.collect(ctx(params))) await storeItem(deps(), params.caseId, 1, d);
		const drafts = await intel.collect(ctx(params));
		expect(drafts.map((d) => d.id)).toEqual(["ev-intel-ip-1", "ev-intel-ip-2", "ev-intel-asn-1"]);
		expect(drafts[0]!.summary).toMatchObject({ ip: "203.0.113.7", asnName: "EXAMPLE-NET" });
	});

	it("records one failed intel lookup as one not_checked item, and retries rate limits until the last attempt", async () => {
		const params = await newCase();
		const events = attackEvents().map((r, i) => ({ ...r, dimensions: { ...r.dimensions, clientIP: i === 0 ? "198.51.100.71" : "198.51.100.72" } }));
		await fakeBroker().__configure(params.zoneId, { events });
		for (const d of await securityEvents.collect(ctx(params))) await storeItem(deps(), params.caseId, 1, d);

		await fakeBroker().__failIntel("198.51.100.71", "[E_UPSTREAM] intel lookup failed");
		const drafts = await intel.collect(ctx(params));
		expect(drafts.map((d) => [d.id, d.status])).toEqual([
			["ev-intel-ip-1", "not_checked"],
			["ev-intel-ip-2", "match"],
			["ev-intel-asn-1", "match"],
		]);
		expect(drafts[0]!.reason).toMatch(/lookup failed: .*intel lookup failed/);

		await fakeBroker().__failIntel("198.51.100.72", "[E_RETRYABLE] Cloudflare API returned 429");
		await expect(intel.collect(ctx(params))).rejects.toThrow(/E_RETRYABLE/);
		const last = await intel.collect({ ...ctx(params), finalAttempt: true });
		expect(last.map((d) => d.status)).toEqual(["not_checked", "not_checked", "match"]);
	});

	it("supports absence only over a complete window", async () => {
		const zoneId = newZone();
		await fakeBroker().__configure(zoneId, { matches: [] });
		const complete = await collectImpact(broker(env), { zoneId, ruleId: "e".repeat(32), window: pastWindow(1), now: Date.now() });
		expect(complete.status).toBe("absence_supported");
		const open = { start: new Date(Date.now() - 60_000).toISOString(), end: new Date(Date.now() + 60_000).toISOString() };
		expect((await collectImpact(broker(env), { zoneId, ruleId: "e".repeat(32), window: open, now: Date.now() })).status).toBe("no_match");
		await fakeBroker().__configure(zoneId, { matches: [{ count: 5, dimensions: { action: "log" } }] });
		expect((await collectImpact(broker(env), { zoneId, ruleId: "e".repeat(32), window: pastWindow(1), now: Date.now() })).status).toBe("match");
	});
});

describe("Zero Wire rule names to managed rule IDs", () => {
	const FREE_MANAGED_RULESET = "77454fe2d30c4220b5701f6fdfb893ba";
	const id = (c: string) => c.repeat(32);
	const want = (name: string, cves: string[] = [], defaultAction: string | null = "log"): BriefingRule => ({ name, cves, defaultAction });
	const paid = {
		rulesetId: CLOUDFLARE_MANAGED_RULESET,
		name: "Cloudflare Managed Ruleset",
		version: "93",
		rules: [
			{ id: id("a"), description: "PHP-FPM - CVE:CVE-2026-129289", categories: [], action: "block", enabled: true },
			{ id: id("b"), description: "PHP Remote Code Execution Attack (CVE-2026-109618, CVE-2026-109619)", categories: [], action: "block", enabled: true },
			{ id: id("c"), description: "PHP Remote Code Execution Attack (CVE-2026-109618, CVE-2026-109619) #2", categories: [], action: "block", enabled: true },
			// Renamed since the briefing was written; the CVEs still identify it.
			{ id: id("d"), description: "Ruby - Heap Overflow - Integer Parsing - CVE:CVE-2026-132825", categories: [], action: "block", enabled: true },
			{ id: id("e"), description: "PHP SOAP - CVE:CVE-2026-15353, CVE:CVE-2026-129506", categories: [], action: "block", enabled: true },
		],
	};
	const free = { ...paid, rulesetId: FREE_MANAGED_RULESET, name: "Cloudflare Free Managed Ruleset", rules: [{ id: id("f"), description: "PHP-FPM - CVE:CVE-2026-129289", categories: [], action: "block", enabled: true }] };

	it("matches by exact description, or by exactly the same CVEs in one rule only", () => {
		const { matches, unmatched } = matchBriefingRules(
			[
				want("PHP-FPM - CVE:CVE-2026-129289", ["CVE-2026-129289"]),
				want("PHP Remote Code Execution Attack (CVE-2026-109618, CVE-2026-109619) #2", ["CVE-2026-109618", "CVE-2026-109619"], "block"),
				want("Ruby - Heap Overflow - CVE:CVE-2026-132825", ["cve-2026-132825"]),
			],
			[paid, free],
		);
		expect(matches).toEqual([
			{ name: "PHP-FPM - CVE:CVE-2026-129289", managedRulesetId: CLOUDFLARE_MANAGED_RULESET, ruleId: id("a"), matchedBy: "description", briefingDefaultAction: "log" },
			{ name: "PHP-FPM - CVE:CVE-2026-129289", managedRulesetId: FREE_MANAGED_RULESET, ruleId: id("f"), matchedBy: "description", briefingDefaultAction: "log" },
			{
				name: "PHP Remote Code Execution Attack (CVE-2026-109618, CVE-2026-109619) #2",
				managedRulesetId: CLOUDFLARE_MANAGED_RULESET,
				ruleId: id("c"),
				matchedBy: "description",
				briefingDefaultAction: "block",
			},
			{
				name: "Ruby - Heap Overflow - CVE:CVE-2026-132825",
				managedRulesetId: CLOUDFLARE_MANAGED_RULESET,
				ruleId: id("d"),
				matchedBy: "cves",
				description: "Ruby - Heap Overflow - Integer Parsing - CVE:CVE-2026-132825",
				briefingDefaultAction: "log",
			},
		]);
		expect(unmatched).toEqual([]);
	});

	it("gives no ID when several rules share the CVEs, the CVEs only overlap, or there is nothing to match on", () => {
		const { matches, unmatched } = matchBriefingRules(
			[
				// #3 is not in the ruleset, and two rules cover exactly its CVEs.
				want("PHP Remote Code Execution Attack (CVE-2026-109618, CVE-2026-109619) #3", ["CVE-2026-109618", "CVE-2026-109619"]),
				// One rule covers this CVE and another: not the same rule.
				want("PHP SOAP - CVE:CVE-2026-15353", ["CVE-2026-15353"]),
				want("Ruby - Integer Overflow - GHSA-87fm-7w84-j2px"),
			],
			[paid],
		);
		expect(matches).toEqual([]);
		expect(unmatched).toEqual([
			{
				name: "PHP Remote Code Execution Attack (CVE-2026-109618, CVE-2026-109619) #3",
				reason: "2 rules in the Cloudflare Managed Ruleset cover exactly these CVEs, none with this description",
			},
			{ name: "PHP SOAP - CVE:CVE-2026-15353", reason: "no rule has this description or covers exactly these CVEs" },
			{ name: "Ruby - Integer Overflow - GHSA-87fm-7w84-j2px", reason: "no rule has this description, and the briefing gives no CVE for it" },
		]);
	});

	it("reads CVEs and briefing rules defensively", () => {
		expect(cvesIn("A - CVE:cve-2026-0002, CVE:CVE-2026-0001 and CVE-2026-0002")).toEqual(["CVE-2026-0001", "CVE-2026-0002"]);
		expect(briefingRules([{ name: " X ", cves: ["CVE-2026-0001", 3], defaultAction: null }, { name: "" }, "y", null])).toEqual([
			{ name: "X", cves: ["CVE-2026-0001"], defaultAction: null },
		]);
		expect(briefingRules("nope")).toEqual([]);
	});

	describe("collector", () => {
		const ctx = (params: CaseParams): CollectContext => ({ params, packageVersion: 1, broker: broker(env), db: env.DB, now: Date.now() });
		const zeroWireCase = () =>
			newCase({ trigger: "zero_wire", ref: "CVE-2026-129289", zeroWire: { cveId: "CVE-2026-129289", briefingUrl: "https://radar.cloudflare.com/zero-wire/php" } });

		async function storeBriefing(params: CaseParams, rules: unknown[]) {
			const item = { slug: "php", cves: ["CVE-2026-129289"], productCoverage: { mitigations: { waf: { rules } } } };
			const summary = summarizeBriefing("CVE-2026-129289", "https://radar.cloudflare.com/zero-wire/php", item);
			await storeItem(deps(), params.caseId, 1, draft({ id: "ev-zero-wire", source: "zero_wire", request: "GET /radar/zero_wire/briefings/php", summary, raw: item }));
		}

		async function storeRules(params: CaseParams) {
			for (const d of await rules.collect(ctx(params))) await storeItem(deps(), params.caseId, 1, d);
		}

		const FPM = { name: "PHP-FPM - CVE:CVE-2026-129289", plans: ["PAID"], cves: ["CVE-2026-129289"], defaultAction: "LOG" };

		it("reads the briefing from the Radar API by the slug in the case's briefing URL, older /security/ URLs included", async () => {
			await fakeBroker().__configure("global", { briefing: { slug: "php", title: "PHP", cves: ["CVE-2026-129289"] } });
			const params = await newCase({
				trigger: "zero_wire",
				ref: "CVE-2026-129289",
				zeroWire: { cveId: "CVE-2026-129289", briefingUrl: "https://radar.cloudflare.com/security/zero-wire/PHP/" },
			});
			const [item] = await zeroWire.collect(ctx(params));
			expect(item).toMatchObject({
				id: "ev-zero-wire",
				source: "zero_wire",
				status: "match",
				request: "GET /radar/zero_wire/briefings/php",
				sourceVersion: "sha256:fake",
				summary: { slug: "php", cveListed: true },
			});
			expect((await fakeBroker().__calls("global")).filter((c) => c.method === "radarBriefing").at(-1)).toMatchObject({ slug: "php" });
		});

		it("records the briefing and the CVE record as not_checked, with the reason, when Radar does not return them", async () => {
			await fakeBroker().__configure("global", {});
			const params = await zeroWireCase();
			expect((await zeroWire.collect(ctx(params)))[0]).toMatchObject({ id: "ev-zero-wire", status: "not_checked", reason: "not entitled (fake)" });
			expect((await cve.collect(ctx(params)))[0]).toMatchObject({ id: "ev-cve", source: "zero_wire", status: "not_checked", reason: "not entitled (fake)" });
		});

		it("records the case's CVE record from the Radar API", async () => {
			await fakeBroker().__configure("global", { cve: { id: "CVE-2026-129289", severity: "HIGH", score: 8.1, updated: "2026-12-01T00:00:00Z" } });
			const params = await zeroWireCase();
			const [item] = await cve.collect(ctx(params));
			expect(item).toMatchObject({
				id: "ev-cve",
				status: "match",
				request: "GET /radar/cves/CVE-2026-129289",
				sourceVersion: "2026-12-01T00:00:00Z",
				summary: { id: "CVE-2026-129289", severity: "HIGH", score: 8.1, kev: false },
			});
			expect((await fakeBroker().__calls("global")).filter((c) => c.method === "radarCve").at(-1)).toMatchObject({ cveId: "CVE-2026-129289" });
		});

		it("records the matched rule ID with its ruleset, name and how it matched, reading only deployed rulesets", async () => {
			const params = await zeroWireCase();
			await fakeBroker().__configure(params.zoneId, {
				managedRules: { [CLOUDFLARE_MANAGED_RULESET]: [{ id: MANAGED_RULE, description: FPM.name, categories: ["cve-2026-129289"], action: "block", enabled: true }] },
			});
			await storeBriefing(params, [FPM, { name: "Ruby - Integer Overflow - GHSA-87fm-7w84-j2px", plans: ["free", "paid"], cves: [] }]);
			await storeRules(params);

			const [item] = await zeroWireRules.collect(ctx(params));
			expect(item).toMatchObject({
				id: "ev-zero-wire-rules",
				source: "rulesets_api",
				status: "match",
				request: `GET /zones/${params.zoneId}/rulesets/${CLOUDFLARE_MANAGED_RULESET}`,
				sourceVersion: `${CLOUDFLARE_MANAGED_RULESET}@88`,
			});
			expect(item!.summary).toEqual({
				briefingRules: 2,
				rulesets: [{ managedRulesetId: CLOUDFLARE_MANAGED_RULESET, name: "Cloudflare Managed Ruleset", version: "88", ruleCount: 1 }],
				matches: [
					{
						name: FPM.name,
						managedRulesetId: CLOUDFLARE_MANAGED_RULESET,
						ruleId: MANAGED_RULE,
						matchedBy: "description",
						briefingDefaultAction: "log",
						ruleDefault: { action: "block", enabled: true },
						onZone: {
							coverage: "blocks",
							deployments: [{ executeRuleId: MANAGED_EXECUTE_RULE, action: "block", actionDecidedBy: "rule_default", enabled: true, enabledDecidedBy: "rule_default" }],
							exceptions: [],
						},
					},
				],
				unmatched: [{ name: "Ruby - Integer Overflow - GHSA-87fm-7w84-j2px", reason: "no rule has this description, and the briefing gives no CVE for it" }],
			});
			// The zone runs only the Cloudflare Managed Ruleset, so the Free Managed Ruleset is never read.
			const reads = (await fakeBroker().__calls(params.zoneId)).filter((c) => c.method === "managedRules");
			expect(reads).toEqual([{ method: "managedRules", rulesetId: CLOUDFLARE_MANAGED_RULESET }]);
		});

		/** A managed phase whose one execute rule runs the Cloudflare Managed Ruleset with these overrides. */
		const deployedWith = (overrides: Record<string, unknown>, extra: Array<Record<string, unknown>> = []) => ({
			http_request_firewall_managed: {
				id: RULESET_MANAGED,
				version: "7",
				rules: [
					...extra,
					{
						id: MANAGED_EXECUTE_RULE,
						description: "Cloudflare Managed Ruleset",
						action: "execute",
						enabled: true,
						expression: "true",
						action_parameters: { id: CLOUDFLARE_MANAGED_RULESET, overrides },
					},
				],
			},
		});
		const onZoneOf = (item: EvidenceDraft | undefined) => (item!.summary.matches as Array<{ onZone: OnZone }>)[0]!.onZone;

		it("works out a rule that ships with Block but logs because the team runs the whole ruleset in Log", async () => {
			const params = await zeroWireCase();
			await fakeBroker().__configure(params.zoneId, {
				managedRules: { [CLOUDFLARE_MANAGED_RULESET]: [{ id: MANAGED_RULE, description: FPM.name, categories: ["new"], action: "block", enabled: true }] },
				// The rule override only enables another rule: the ruleset-wide Log still decides this one.
				rulesets: deployedWith({ action: "log", rules: [{ id: "8".repeat(32), enabled: true }] }, [
					{ id: "9".repeat(32), action: "skip", enabled: true, expression: 'http.request.uri.path eq "/hook"', action_parameters: { rulesets: [CLOUDFLARE_MANAGED_RULESET] } },
				]),
			});
			await storeBriefing(params, [{ ...FPM, defaultAction: "BLOCK" }]);
			await storeRules(params);
			const [item] = await zeroWireRules.collect(ctx(params));
			expect((item!.summary.matches as Array<Record<string, unknown>>)[0]).toMatchObject({ briefingDefaultAction: "block", ruleDefault: { action: "block", enabled: true } });
			expect(onZoneOf(item)).toEqual({
				coverage: "logs_only",
				deployments: [{ executeRuleId: MANAGED_EXECUTE_RULE, action: "log", actionDecidedBy: "ruleset_override", enabled: true, enabledDecidedBy: "rule_default" }],
				exceptions: ["9".repeat(32)],
			});
		});

		it("records a rule override as the team's decision", async () => {
			const params = await zeroWireCase();
			await fakeBroker().__configure(params.zoneId, {
				managedRules: { [CLOUDFLARE_MANAGED_RULESET]: [{ id: MANAGED_RULE, description: FPM.name, categories: [], action: "block", enabled: true }] },
				rulesets: deployedWith({ rules: [{ id: MANAGED_RULE, action: "log" }] }),
			});
			await storeBriefing(params, [FPM]);
			await storeRules(params);
			const [item] = await zeroWireRules.collect(ctx(params));
			expect(onZoneOf(item)).toMatchObject({ coverage: "logs_only", deployments: [{ action: "log", actionDecidedBy: "rule_override" }] });
		});

		it("records no_match when the zone deploys neither ruleset the briefing refers to, without reading any", async () => {
			const params = await zeroWireCase();
			await fakeBroker().__configure(params.zoneId, {
				rulesets: {
					http_request_firewall_managed: {
						id: RULESET_MANAGED,
						version: "7",
						rules: [{ id: MANAGED_EXECUTE_RULE, action: "execute", enabled: true, expression: "true", action_parameters: { id: "4814384a9e5d4991b9815dcfc25d2f1f" } }],
					},
				},
			});
			await storeBriefing(params, [FPM]);
			await storeRules(params);
			const [item] = await zeroWireRules.collect(ctx(params));
			expect(item).toMatchObject({ status: "no_match", summary: { briefingRules: 1, rulesets: [], matches: [] } });
			expect((await fakeBroker().__calls(params.zoneId)).some((c) => c.method === "managedRules")).toBe(false);
		});

		it("records not_checked, with the reason, when there is nothing to match or a ruleset could not be read", async () => {
			const params = await zeroWireCase();
			expect((await zeroWireRules.collect(ctx(params)))[0]).toMatchObject({ status: "not_checked", reason: "the briefing was not read" });

			await storeBriefing(params, []);
			expect((await zeroWireRules.collect(ctx(params)))[0]).toMatchObject({ status: "not_checked", reason: "the briefing names no WAF managed rules" });

			const other = await zeroWireCase();
			await storeBriefing(other, [FPM]);
			expect((await zeroWireRules.collect(ctx(other)))[0]).toMatchObject({ status: "not_checked", reason: "the zone's managed rules were not read" });

			await fakeBroker().__configure(other.zoneId, { managedRules: { [CLOUDFLARE_MANAGED_RULESET]: "unavailable" } });
			await storeRules(other);
			const [item] = await zeroWireRules.collect(ctx(other));
			expect(item).toMatchObject({ status: "not_checked", reason: `${CLOUDFLARE_MANAGED_RULESET}: not entitled (fake)` });
			expect(item!.summary).toMatchObject({ matches: [], notChecked: [{ managedRulesetId: CLOUDFLARE_MANAGED_RULESET, reason: "not entitled (fake)" }] });
		});

		it("records the item as not_checked when the broker refuses, and retries rate limits", async () => {
			const params = await zeroWireCase();
			await storeBriefing(params, [FPM]);
			await storeRules(params);
			await fakeBroker().__configure(params.zoneId, { fail: { managedRules: "[E_RETRYABLE] Cloudflare API returned 429" } });
			await expect(runCollector(zeroWireRules, ctx(params), { current: 1, max: 4 })).rejects.toThrow(/E_RETRYABLE/);
			const [last] = await runCollector(zeroWireRules, ctx(params), { current: 4, max: 4 });
			expect(last).toMatchObject({ id: "ev-zero-wire-rules", status: "not_checked", reason: expect.stringContaining("E_RETRYABLE") });
		});

		describe("each matched rule's own matches", () => {
			async function matchedCase() {
				const params = { ...(await zeroWireCase()), window: pastWindow(1) };
				await fakeBroker().__configure(params.zoneId, {
					managedRules: { [CLOUDFLARE_MANAGED_RULESET]: [{ id: MANAGED_RULE, description: FPM.name, categories: [], action: "block", enabled: true }] },
				});
				await storeBriefing(params, [FPM]);
				await storeRules(params);
				for (const d of await zeroWireRules.collect(ctx(params))) await storeItem(deps(), params.caseId, 1, d);
				return params;
			}

			it("counts the matches of each matched rule ID on its own, by action", async () => {
				const params = await matchedCase();
				await fakeBroker().__configure(params.zoneId, {
					matches: [
						{ count: 30, dimensions: { action: "log", clientRequestPath: "/cgi-bin/x", clientAsn: 64496, clientCountryName: "US" } },
						{ count: 2, dimensions: { action: "log", clientRequestPath: "/", clientAsn: 64497, clientCountryName: "DE" } },
					],
				});
				const [item] = await zeroWireRuleMatches.collect(ctx(params));
				expect(item).toMatchObject({ id: "ev-zero-wire-rule-matches", source: "security_analytics", status: "match" });
				expect(item!.summary).toMatchObject({
					windowComplete: true,
					rules: [{ ruleId: MANAGED_RULE, name: FPM.name, totalMatches: 32, byAction: [{ value: "log", count: 32, share: 1 }], topPaths: [{ value: "/cgi-bin/x", count: 30 }, { value: "/", count: 2 }] }],
				});
				const calls = (await fakeBroker().__calls(params.zoneId)).filter((c) => c.method === "ruleMatches");
				expect(calls.map((c) => c.ruleId)).toEqual([MANAGED_RULE]);
			});

			it("agrees with the security events when a scenario sets no matches of its own", async () => {
				const params = await matchedCase();
				const dims = { action: "log", clientRequestPath: "/cgi-bin/x", source: "firewallManaged" };
				await fakeBroker().__configure(params.zoneId, {
					events: [
						{ count: 365, dimensions: { ...dims, ruleId: MANAGED_RULE } },
						{ count: 900, dimensions: { ...dims, ruleId: "a".repeat(32), source: "firewallCustom" } },
					],
				});
				const [item] = await zeroWireRuleMatches.collect(ctx(params));
				expect(item).toMatchObject({ status: "match", summary: { rules: [{ ruleId: MANAGED_RULE, totalMatches: 365 }] } });
			});

			it("supports absence over a complete window, and is not checked without a matched rule ID", async () => {
				const params = await matchedCase();
				expect((await zeroWireRuleMatches.collect(ctx(params)))[0]).toMatchObject({ status: "absence_supported", summary: { rules: [{ totalMatches: 0 }] } });
				const none = await zeroWireCase();
				expect((await zeroWireRuleMatches.collect(ctx(none)))[0]).toMatchObject({ status: "not_checked", reason: "the briefing's managed rules were not matched to rule IDs" });
			});

			it("records not_checked when Security Analytics cannot be read", async () => {
				const params = await matchedCase();
				await fakeBroker().__configure(params.zoneId, { fail: { matches: "[E_UPSTREAM] GraphQL failed" } });
				const [item] = await runCollector(zeroWireRuleMatches, ctx(params), { current: 1, max: 1 });
				expect(item).toMatchObject({ id: "ev-zero-wire-rule-matches", status: "not_checked", reason: expect.stringContaining("E_UPSTREAM") });
			});
		});
	});
});

describe("what a managed rule does on the zone", () => {
	const RULE: ManagedRuleInfo = { id: MANAGED_RULE, description: "x", categories: ["php", "rce"], action: "block", enabled: true };
	const execute = (overrides?: ExecuteOverrides, id = MANAGED_EXECUTE_RULE) => ({
		id,
		ref: null,
		action: "execute",
		enabled: true,
		description: "Cloudflare Managed Ruleset",
		harness: false,
		executes: CLOUDFLARE_MANAGED_RULESET,
		overriddenRuleIds: (overrides?.rules ?? []).map((r) => r.id),
		...(overrides ? { overrides } : {}),
	});
	const phase = (...rules: Array<ReturnType<typeof execute>>): Partial<RulesSummary> => ({ exists: true, ruleCount: rules.length, rules });
	const on = (p: Partial<RulesSummary>, rule = RULE) => effectiveOnZone(rule, CLOUDFLARE_MANAGED_RULESET, p);

	it("takes the rule's default when nothing overrides it", () => {
		expect(on(phase(execute()))).toMatchObject({ coverage: "blocks", deployments: [{ action: "block", actionDecidedBy: "rule_default" }] });
		expect(on(phase(execute()), { ...RULE, action: "log" }).coverage).toBe("logs_only");
		expect(on(phase(execute()), { ...RULE, enabled: false }).coverage).toBe("disabled");
	});

	it("lets a rule override win over tags, and the last matching tag win over earlier ones and the ruleset", () => {
		const tags = { action: "log", categories: [{ category: "php", action: "block" }, { category: "rce", action: "managed_challenge" }, { category: "other", action: "log" }] };
		expect(on(phase(execute(tags)))).toMatchObject({ coverage: "blocks", deployments: [{ action: "managed_challenge", actionDecidedBy: "tag_override:rce" }] });
		expect(on(phase(execute({ ...tags, rules: [{ id: MANAGED_RULE, action: "log" }] })))).toMatchObject({
			coverage: "logs_only",
			deployments: [{ action: "log", actionDecidedBy: "rule_override" }],
		});
	});

	it("resolves action and enabled separately: a rule override that only enables keeps the ruleset's action", () => {
		expect(on(phase(execute({ action: "log", enabled: false, rules: [{ id: MANAGED_RULE, enabled: true }] })))).toMatchObject({
			coverage: "logs_only",
			deployments: [{ action: "log", actionDecidedBy: "ruleset_override", enabled: true, enabledDecidedBy: "rule_override" }],
		});
		expect(on(phase(execute({ enabled: false }))).coverage).toBe("disabled");
	});

	it("reports mixed deployments, missing deployments, and what it cannot know", () => {
		expect(on(phase(execute(), execute({ action: "log" }, "5".repeat(32)))).coverage).toBe("mixed");
		expect(on({ exists: true, ruleCount: 0, rules: [] }).coverage).toBe("not_deployed");
		expect(on({ exists: false }).coverage).toBe("not_deployed");
		expect(on({ exists: true, ruleCount: 50, rules: [] })).toMatchObject({ coverage: "unknown", unknownReason: expect.stringContaining("every rule") });
		// Evidence from before overrides were recorded: rule-level IDs only.
		const old = { ...execute(), overriddenRuleIds: [MANAGED_RULE] };
		expect(on(phase(old))).toMatchObject({ coverage: "unknown", unknownReason: expect.stringContaining("overrides") });
		expect(on(phase(execute()), { ...RULE, action: "" }).coverage).toBe("unknown");
	});

	it("names a harness rule that already runs the rule", () => {
		const harness = { ...execute({ enabled: false, rules: [{ id: MANAGED_RULE, enabled: true, action: "log" }] }, "c".repeat(32)), harness: true };
		expect(on(phase(execute({ action: "log" }), harness))).toMatchObject({ coverage: "logs_only", harness: { ruleId: "c".repeat(32), action: "log" } });
	});

	it("records every override level in the rules summary", () => {
		const summary = summarizeRuleset("http_request_firewall_managed", {
			id: RULESET_MANAGED,
			version: 3,
			rules: [
				{
					id: MANAGED_EXECUTE_RULE,
					action: "execute",
					expression: "true",
					action_parameters: { id: CLOUDFLARE_MANAGED_RULESET, overrides: { action: "log", categories: [{ category: "wordpress", enabled: false }], rules: [{ id: MANAGED_RULE, enabled: true }] } },
				},
				{ id: "9".repeat(32), action: "skip", expression: "true", action_parameters: { ruleset: "current", rulesets: [CLOUDFLARE_MANAGED_RULESET] } },
			],
		});
		expect(summary.rules![0]).toMatchObject({
			overriddenRuleIds: [MANAGED_RULE],
			overrides: { action: "log", categories: [{ category: "wordpress", enabled: false }], rules: [{ id: MANAGED_RULE, enabled: true }] },
		});
		expect(summary.rules![1]).toMatchObject({ skipsRulesets: [CLOUDFLARE_MANAGED_RULESET], skipsRemaining: true });
	});
});
