// Evidence: redaction before storage, immutable R2 objects with SHA-256, the D1 index,
// sealed manifests, and the collectors' status rules.
import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { sha256Hex, type CaseParams } from "@secops/shared";
import { broker } from "../src/broker.ts";
import { insertCase } from "../src/cases.ts";
import type { CollectContext } from "../src/collect/common.ts";
import { collectImpact } from "../src/collect/impact.ts";
import { runCollector } from "../src/collect/index.ts";
import { intel } from "../src/collect/intel.ts";
import { rules } from "../src/collect/rules.ts";
import { securityEvents } from "../src/collect/security-events.ts";
import { summarizeBriefing } from "../src/collect/zero-wire.ts";
import { getItem, itemKey, listItems, manifestKey, sealPackage, storeItem, toFacts, type EvidenceDraft } from "../src/evidence-store.ts";
import { htmlToText, redact, redactString } from "../src/redact.ts";
import { JA4, PATH, attackEvents, fakeBroker, newZone, openInput, pastWindow } from "./helpers.ts";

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

	it("turns a briefing page into text without scripts, styles or tags", () => {
		const text = htmlToText("<style>p{}</style><p>Patch &amp; upgrade</p><script>steal()</script><b>now</b>", 100);
		expect(text).toContain("Patch & upgrade");
		expect(text).not.toMatch(/steal|<|p\{\}/);
		const summary = summarizeBriefing("CVE-2026-0001", "https://radar.cloudflare.com/zero-wire/x", `<title>T</title><p>Rule ${"a".repeat(32)} protects "/wp-admin/admin-ajax.php"</p>`);
		expect(summary).toMatchObject({ title: "T", ruleIdsMentioned: ["a".repeat(32)], pathsMentioned: ["/wp-admin/admin-ajax.php"] });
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
