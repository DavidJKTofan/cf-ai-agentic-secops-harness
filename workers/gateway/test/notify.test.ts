// Approver notifications: what is posted, where, and what happens when the webhook fails.
import { describe, expect, it, vi } from "vitest";
import type { HarnessNotification } from "@secops/shared";
import { caseUrl, handleNotifications, isDiscordWebhook, parseNotification, postNotification, retryDelaySeconds, webhookBody, type NotifyEnv } from "../src/notify.ts";

const CASE = "6f1c2c1e-6a4b-4c1e-9d55-0b9a4c1d2e3f";
const ZONE = "2bb1a91e4cde44fe323f5bac5e84b569";
const HOOK = "https://hooks.example.com/services/T000/B000/secret";
const ENV: NotifyEnv = { NOTIFY_WEBHOOK_URL: HOOK, NOTIFY_FORMAT: "text", PUBLIC_HOSTNAME: "secops.example.com" };

const decision: HarnessNotification = {
	event: "decision_needed",
	caseId: CASE,
	zoneId: ZONE,
	trigger: "alert",
	decision: "approve_log",
	deadline: "2026-12-09T08:00:00.000Z",
	at: "2026-12-08T08:00:00.000Z",
};

function fakeFetch(status: number) {
	return vi.fn(async (_url: string | URL | Request, _init?: RequestInit) => new Response("ok", { status }));
}

function message(body: unknown, attempts = 1) {
	return { body, attempts, ack: vi.fn(), retry: vi.fn() };
}

describe("message format", () => {
	it("posts one line with the link to the case, as Slack and Google Chat expect", () => {
		const body = JSON.parse(webhookBody(ENV, decision));
		expect(Object.keys(body)).toEqual(["text"]);
		expect(body.text).toBe(
			`SecOps harness: decision needed on case 6f1c2c1e (alert, zone 2bb1a91e): approve or reject a new rule in Log by 2026-12-09 08:00 UTC; no decision counts as no. https://secops.example.com/cases/${CASE}`,
		);
	});

	it("adds the structured fields in json format", () => {
		const body = JSON.parse(webhookBody({ ...ENV, NOTIFY_FORMAT: "json" }, decision));
		expect(body).toMatchObject({ event: "decision_needed", caseId: CASE, zoneId: ZONE, decision: "approve_log", url: `https://secops.example.com/cases/${CASE}` });
	});

	it("posts Discord's format to a Discord webhook, with mentions disabled, whatever NOTIFY_FORMAT says", () => {
		const discord = new URL("https://discord.com/api/webhooks/123456789012345678/abc_DEF-123");
		for (const format of ["text", "json"]) {
			const body = JSON.parse(webhookBody({ ...ENV, NOTIFY_FORMAT: format }, decision, discord));
			expect(body).toEqual({ content: expect.stringContaining(`https://secops.example.com/cases/${CASE}`), allowed_mentions: { parse: [] } });
		}
		const long = JSON.parse(webhookBody(ENV, { ...decision, event: "case_failed", outcome: "error", reason: "x".repeat(5000) }, discord));
		expect(long.content.length).toBe(2000);
	});

	it("recognizes only Discord's own webhook URLs as Discord", () => {
		expect(isDiscordWebhook(new URL("https://discord.com/api/webhooks/1/tok"))).toBe(true);
		expect(isDiscordWebhook(new URL("https://discordapp.com/api/v10/webhooks/1/tok"))).toBe(true);
		// The Slack-compatible endpoint takes {"text": …}.
		expect(isDiscordWebhook(new URL("https://discord.com/api/webhooks/1/tok/slack"))).toBe(false);
		expect(isDiscordWebhook(new URL("https://discord.com.evil.example/api/webhooks/1/tok"))).toBe(false);
		expect(isDiscordWebhook(new URL(HOOK))).toBe(false);
	});

	it("treats Discord's 204 No Content as delivered", async () => {
		const send = vi.fn(async (_url: string | URL | Request, _init?: RequestInit) => new Response(null, { status: 204 }));
		expect(await postNotification({ ...ENV, NOTIFY_WEBHOOK_URL: "https://discord.com/api/webhooks/1/tok" }, decision, send)).toBe("sent");
		expect(JSON.parse(String(send.mock.calls[0]![1]!.body))).toHaveProperty("content");
	});

	it("has no link without a hostname, and never links an invalid case ID", () => {
		expect(caseUrl({}, CASE)).toBeNull();
		expect(caseUrl(ENV, "../admin")).toBe("https://secops.example.com/cases");
	});

	it("accepts only notification-shaped queue messages", () => {
		expect(parseNotification(decision)).toEqual(decision);
		expect(parseNotification({ event: "something_else", at: "x" })).toBeNull();
		expect(parseNotification("text")).toBeNull();
	});
});

describe("delivery", () => {
	it("sends nothing when NOTIFY_WEBHOOK_URL is not set", async () => {
		const send = fakeFetch(200);
		expect(await postNotification({ ...ENV, NOTIFY_WEBHOOK_URL: "" }, decision, send)).toBe("skipped");
		expect(send).not.toHaveBeenCalled();
	});

	it("refuses a webhook URL that is not https", async () => {
		const send = fakeFetch(200);
		expect(await postNotification({ ...ENV, NOTIFY_WEBHOOK_URL: "http://hooks.example.com/x" }, decision, send)).toBe("dropped");
		expect(send).not.toHaveBeenCalled();
	});

	it("posts JSON to the webhook without following redirects", async () => {
		const send = fakeFetch(200);
		expect(await postNotification(ENV, decision, send)).toBe("sent");
		const [url, init] = send.mock.calls[0]!;
		expect(url).toBe(HOOK);
		expect(init).toMatchObject({ method: "POST", redirect: "manual", headers: { "Content-Type": "application/json" } });
	});

	it.each([
		[429, "retry"],
		[503, "retry"],
		[404, "dropped"],
	] as const)("treats HTTP %i as %s", async (status, expected) => {
		expect(await postNotification(ENV, decision, fakeFetch(status))).toBe(expected);
	});

	it("acks delivered and unusable messages, and retries transient failures", async () => {
		const ok = message(decision);
		const junk = message({ hello: "world" });
		await handleNotifications({ queue: "secops-notifications", messages: [ok, junk] } as unknown as MessageBatch<unknown>, ENV, fakeFetch(200));
		expect(ok.ack).toHaveBeenCalled();
		expect(junk.ack).toHaveBeenCalled();

		const later = message(decision);
		await handleNotifications({ queue: "secops-notifications", messages: [later] } as unknown as MessageBatch<unknown>, ENV, fakeFetch(502));
		expect(later.retry).toHaveBeenCalledWith({ delaySeconds: 60 });
		expect(later.ack).not.toHaveBeenCalled();

		const fifth = message(decision, 5);
		await handleNotifications({ queue: "secops-notifications", messages: [fifth] } as unknown as MessageBatch<unknown>, ENV, fakeFetch(502));
		expect(fifth.retry).toHaveBeenCalledWith({ delaySeconds: 960 });
	});

	it("backs off for about an hour before the dead-letter queue takes the message", () => {
		const delays = [1, 2, 3, 4, 5, 6].map(retryDelaySeconds);
		expect(delays).toEqual([60, 120, 240, 480, 960, 1800]);
		// Six retries (maxRetries in cloudflare.config.ts), so 61 minutes in all.
		expect(delays.reduce((a, b) => a + b, 0)).toBe(3660);
		expect(retryDelaySeconds(20)).toBe(1800);
	});
});
