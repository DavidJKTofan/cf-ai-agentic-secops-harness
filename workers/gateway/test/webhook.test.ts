// The Notifications webhook: the one route outside Access. The secret is checked before
// the body is read, and only a verified payload can open a case.
import { exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { alertTime, ALERT_WINDOW_MS, parseAlert } from "../src/intake/alert-payload.ts";
import { readCapped } from "../src/http.ts";
import { secretMatches } from "../src/intake/webhook.ts";
import { TEST_WEBHOOK_SECRET } from "./bindings.ts";
import { fake, newZone, openCalls, ORIGIN } from "./helpers.ts";

/** Posts like Notifications does. `secret: null` sends no cf-webhook-auth header at all. */
function post(body: string, { secret = TEST_WEBHOOK_SECRET as string | null, query = "" } = {}) {
	const headers = new Headers({ "Content-Type": "application/json" });
	if (secret !== null) headers.set("cf-webhook-auth", secret);
	return exports.default.fetch(new Request(`${ORIGIN}/webhooks/notifications${query}`, { method: "POST", body, headers }));
}

function securityEventsAlert(zoneId: string, overrides: Record<string, unknown> = {}) {
	return {
		name: "Security Events Alert",
		text: "Spike in mitigated security events on shop.example.com",
		data: { zone_tag: zoneId, zone_name: "shop.example.com" },
		ts: Math.floor(Date.now() / 1000) - 120,
		account_id: "b".repeat(32),
		policy_id: "policy-1",
		policy_name: "Security events spike",
		alert_type: "clickhouse_alert_fw_anomaly",
		alert_correlation_id: `corr-${crypto.randomUUID()}`,
		alert_event: "ALERT_STATE_EVENT_START",
		...overrides,
	};
}

describe("webhook authentication", () => {
	it("rejects a missing or wrong secret with 401, before parsing the body", async () => {
		const zoneId = newZone();
		const body = JSON.stringify(securityEventsAlert(zoneId));
		expect((await post(body, { secret: null })).status).toBe(401);
		expect((await post(body, { secret: "" })).status).toBe(401);
		expect((await post(body, { secret: `${TEST_WEBHOOK_SECRET}x` })).status).toBe(401);
		expect((await post(body, { secret: TEST_WEBHOOK_SECRET.toUpperCase() })).status).toBe(401);
		// Not JSON, and still 401: the body is never read without the secret.
		expect((await post("{not json", { secret: "wrong" })).status).toBe(401);
		expect(await openCalls(zoneId)).toEqual([]);
	});

	it("compares secrets in constant time and refuses a short configured secret", async () => {
		expect(await secretMatches(TEST_WEBHOOK_SECRET, TEST_WEBHOOK_SECRET)).toBe(true);
		expect(await secretMatches("short", "short")).toBe(false);
		expect(await secretMatches(null, TEST_WEBHOOK_SECRET)).toBe(false);
		expect(await secretMatches(TEST_WEBHOOK_SECRET, undefined)).toBe(false);
	});

	it("only accepts POST, and caps the body size", async () => {
		const get = await exports.default.fetch(new Request(`${ORIGIN}/webhooks/notifications`));
		expect(get.status).toBe(405);
		expect(get.headers.get("Allow")).toBe("POST");
		expect((await post("x".repeat(70 * 1024))).status).toBe(413);
		expect((await post("{not json")).status).toBe(400);
	});

	it("caps a streamed body that declares no length, or less than it sends", async () => {
		/** `count` chunks of 16 KiB, sent as a stream (no Content-Length of its own). */
		const stream = (count: number) =>
			new ReadableStream<Uint8Array>({
				start(controller) {
					for (let i = 0; i < count; i++) controller.enqueue(new Uint8Array(16 * 1024).fill(0x78));
					controller.close();
				},
			});
		const streamed = (count: number, headers: Record<string, string> = {}) =>
			new Request(`${ORIGIN}/webhooks/notifications`, { method: "POST", body: stream(count), headers: { "cf-webhook-auth": TEST_WEBHOOK_SECRET, ...headers } });

		expect(streamed(5).headers.get("Content-Length")).toBeNull();
		expect(await readCapped(streamed(5), 64 * 1024)).toBeNull();
		expect(await readCapped(streamed(5, { "Content-Length": "10" }), 64 * 1024)).toBeNull();
		expect(await readCapped(streamed(2), 64 * 1024)).toHaveLength(32 * 1024);
		// End to end: 80 KiB streamed to the webhook is refused before it is parsed.
		expect((await exports.default.fetch(streamed(5))).status).toBe(413);
	});
});

describe("webhook intake", () => {
	it("opens one case per alert, as system, over the hour before the alert", async () => {
		const zoneId = newZone();
		const alert = securityEventsAlert(zoneId);
		const response = await post(JSON.stringify(alert));
		expect(response.status).toBe(202);
		const result = (await response.json()) as { caseId: string; created: boolean };
		expect(result.created).toBe(true);

		const [call] = await openCalls(zoneId);
		const end = new Date(alert.ts * 1000).toISOString();
		expect(call!.input).toEqual({
			zoneId,
			trigger: "alert",
			ref: `alert:${alert.alert_correlation_id}`,
			openedBy: "system",
			window: { start: new Date(alert.ts * 1000 - ALERT_WINDOW_MS).toISOString(), end },
			alert: {
				name: "Security Events Alert",
				text: alert.text,
				type: "clickhouse_alert_fw_anomaly",
				policyName: "Security events spike",
				firedAt: end,
				data: JSON.stringify(alert.data, null, 2),
			},
		});
		expect(response.headers.get("Content-Security-Policy")).toContain("default-src 'none'");

		// A repeated delivery maps to the same reference, so the orchestrator returns the open case.
		const again = (await (await post(JSON.stringify(alert))).json()) as { caseId: string; created: boolean };
		expect(again).toEqual({ caseId: result.caseId, created: false });
	});

	it("ignores Cloudflare's test messages with 202, and opens no case for them", async () => {
		const zoneId = newZone();
		const query = `?zone=${zoneId}`;
		// "Save and Test" on a webhook destination: no policy, no data.
		const destinationTest = { text: "Hello World! This is a test message sent from https://cloudflare.com. If you can see this, your webhook is configured correctly.", name: "SecOps webhook" };
		// A policy test (dashboard "Test" or POST .../policies/{id}/test), as delivered on 2026-12-07.
		const policyTest = {
			name: "SecOps webhook",
			text: "A spike in security events has been detected for zone-name on account-name for service 1234 at 2022-10-27T06:00:22Z UTC.\nNumber of events that triggered the alert: 44.",
			data: { account_name: "account-name", zone_name: "zone-name", zone_tag: "zYxW9876vUtS5432zYxW9876vUtS5432", events_count: "44", services: "1234", severity: "INFO" },
			ts: Math.floor(Date.now() / 1000),
			policy_id: "a522a1ad-945f-4273-9210-d9bd632012ec",
			policy_name: "SecOps · Advanced Security Events",
			alert_type: "clickhouse_alert_fw_ent_anomaly",
		};
		for (const [payload, reason] of [
			[destinationTest, "Cloudflare test message (webhook destination test)"],
			[policyTest, "Cloudflare test notification (policy test with sample data)"],
		] as const) {
			const response = await post(JSON.stringify(payload), { query });
			expect(response.status).toBe(202);
			expect(await response.json()).toEqual({ ignored: reason });
		}
		expect(await openCalls(zoneId)).toHaveLength(0);
	});

	it("still opens cases for real alerts that only look a little like test messages", async () => {
		const opts = { zoneParam: null, triggerParam: null, now: Date.now() };
		const zoneId = newZone();
		for (const overrides of [
			{ text: "Spike after the Hello World! This is a test message sent from https://cloudflare.com campaign" },
			{ data: { zone_tag: zoneId, zone_name: "zone-name.example.com" } },
			{ data: { zone_tag: zoneId, account_name: "account-name" } },
		]) {
			expect(parseAlert(securityEventsAlert(zoneId, overrides), opts).kind).toBe("open");
		}
	});

	it("ignores the end of an alert and payloads without a zone, with 202 so Notifications does not retry", async () => {
		const zoneId = newZone();
		const ended = await post(JSON.stringify(securityEventsAlert(zoneId, { alert_event: "ALERT_STATE_EVENT_END" })));
		expect(ended.status).toBe(202);
		expect(await ended.json()).toEqual({ ignored: "alert ended" });
		const test = await post(JSON.stringify({ text: "Hello World! This is a test message." }));
		expect(await test.json()).toEqual({ ignored: "no zone in the alert or the webhook URL" });
		expect(await openCalls(zoneId)).toEqual([]);
	});

	it("takes the zone and trigger from the webhook URL when the payload has none", async () => {
		const zoneId = newZone();
		const body = JSON.stringify({ name: "Threat Events saved view", text: "New events", ts: new Date().toISOString(), policy_id: "p2" });
		expect((await post(body, { query: `?zone=${zoneId.toUpperCase()}&trigger=threat_events` })).status).toBe(202);
		const [call] = await openCalls(zoneId);
		expect(call!.input).toMatchObject({ zoneId, trigger: "threat_events", ref: expect.stringMatching(/^alert:p2:\d{4}-\d{2}-\d{2}T\d{2}$/) });
		const bad = await post(body, { query: `?zone=${zoneId}&trigger=expiry` });
		expect(await bad.json()).toEqual({ ignored: "unknown trigger in the webhook URL" });
	});

	it("answers 502 when the orchestrator cannot open the case", async () => {
		const zoneId = newZone();
		await fake().__fail(zoneId, "orchestrator unavailable");
		expect((await post(JSON.stringify(securityEventsAlert(zoneId)))).status).toBe(502);
	});
});

describe("alert payload parsing", () => {
	const now = Date.UTC(2026, 11, 5, 12, 0, 0);

	it("reads ts in seconds, milliseconds or ISO 8601, never in the future or older than 7 days", () => {
		expect(alertTime(now / 1000 - 60, now)).toBe(now - 60_000);
		expect(alertTime(now - 60_000, now)).toBe(now - 60_000);
		expect(alertTime(String(now / 1000 - 60), now)).toBe(now - 60_000);
		expect(alertTime("2026-12-05T11:00:00Z", now)).toBe(now - 3_600_000);
		expect(alertTime(now / 1000 + 3600, now)).toBe(now);
		expect(alertTime(now / 1000 - 8 * 86_400, now)).toBe(now);
		expect(alertTime("yesterday", now)).toBe(now);
	});

	it("never takes a malformed zone, and caps free text", () => {
		const opts = { zoneParam: null, triggerParam: null, now };
		expect(parseAlert({ data: { zone_tag: "../../zones" } }, opts)).toEqual({ kind: "ignore", reason: "no zone in the alert or the webhook URL" });
		expect(parseAlert([], opts)).toEqual({ kind: "ignore", reason: "payload is not a JSON object" });
		const parsed = parseAlert({ data: { zone_id: "A".repeat(32) }, text: "x".repeat(10_000), alert_correlation_id: "bad id with spaces" }, opts);
		expect(parsed.kind).toBe("open");
		if (parsed.kind !== "open") return;
		expect(parsed.input.zoneId).toBe("a".repeat(32));
		expect(parsed.input.alert!.text).toHaveLength(4000);
		expect(parsed.input.ref).toBe("alert:unknown-policy:2026-12-05T12");
	});
});
