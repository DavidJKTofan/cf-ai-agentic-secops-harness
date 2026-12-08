// Approver notifications: what is posted, where, and what happens when the webhook fails.
import { describe, expect, it, vi } from "vitest";
import type { HarnessNotification } from "@secops/shared";
import { caseUrl, handleNotifications, parseNotification, postNotification, webhookBody, type NotifyEnv } from "../src/notify.ts";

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

function message(body: unknown) {
	return { body, ack: vi.fn(), retry: vi.fn() };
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
	});
});
