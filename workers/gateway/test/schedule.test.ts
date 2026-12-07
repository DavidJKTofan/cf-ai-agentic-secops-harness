// The Cron Triggers: weekly, one review case per scheduled zone; daily, the expiry check
// and the stale case check.
import { createScheduledController } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import worker from "../src/index.ts";
import { DAILY_UPKEEP_CRON, isoWeek, WEEKLY_REVIEW_CRON } from "../src/intake/schedule.ts";
import { SCHEDULED } from "./bindings.ts";
import { fake, openCalls } from "./helpers.ts";

async function run(cron: string, scheduledTime: number) {
	await worker.scheduled(createScheduledController({ cron, scheduledTime }), env);
}

const callCount = async (method: string) => (await fake().__calls()).filter((c) => c.method === method).length;
const expiryCalls = () => callCount("openExpiryCases");

describe("weekly review", () => {
	it("opens one case per scheduled zone over the last 7 days", async () => {
		const expiryBefore = await expiryCalls();
		const scheduledTime = Date.UTC(2031, 2, 10, 6, 0, 30); // a Monday
		await run(WEEKLY_REVIEW_CRON, scheduledTime);
		for (const zoneId of SCHEDULED) {
			const calls = (await openCalls(zoneId)).filter((c) => c.input.ref === "schedule:2031-W11");
			expect(calls).toHaveLength(1);
			expect(calls[0]!.input).toEqual({
				zoneId,
				trigger: "schedule",
				ref: "schedule:2031-W11",
				openedBy: "system",
				window: { start: "2031-03-03T06:00:00.000Z", end: "2031-03-10T06:00:00.000Z" },
			});
		}
		// Expiry runs on the daily schedule, not here.
		expect(await expiryCalls()).toBe(expiryBefore);
	});

	it("does nothing for an unknown cron", async () => {
		const expiryBefore = await expiryCalls();
		await run("*/5 * * * *", Date.UTC(2031, 2, 17, 6));
		for (const zoneId of SCHEDULED) expect((await openCalls(zoneId)).filter((c) => c.input.ref === "schedule:2031-W12")).toEqual([]);
		expect(await expiryCalls()).toBe(expiryBefore);
	});

	it("keeps going when one zone fails, then fails the invocation so the Cron event shows it", async () => {
		await fake().__fail(SCHEDULED[0]!, "orchestrator unavailable");
		await expect(run(WEEKLY_REVIEW_CRON, Date.UTC(2031, 2, 24, 6))).rejects.toThrow(/1 failure\(s\).*orchestrator unavailable/);
		expect((await openCalls(SCHEDULED[1]!)).filter((c) => c.input.ref === "schedule:2031-W13")).toHaveLength(1);
	});

	it("names weeks by ISO 8601, across year boundaries", () => {
		expect(isoWeek(new Date("2026-12-07T06:00:00Z"))).toBe("2026-W50");
		expect(isoWeek(new Date("2026-12-31T06:00:00Z"))).toBe("2026-W53");
		expect(isoWeek(new Date("2027-01-01T06:00:00Z"))).toBe("2026-W53");
		expect(isoWeek(new Date("2024-12-30T06:00:00Z"))).toBe("2025-W01");
		expect(isoWeek(new Date("2021-01-03T06:00:00Z"))).toBe("2020-W53");
	});
});

describe("daily upkeep", () => {
	it("checks for expired rules and stale cases, purges old cases, and opens no reviews", async () => {
		const [expiryBefore, reconcileBefore, purgeBefore] = [await expiryCalls(), await callCount("reconcileOpenCases"), await callCount("purgeOldCases")];
		await run(DAILY_UPKEEP_CRON, Date.UTC(2031, 3, 1, 5));
		expect(await expiryCalls()).toBe(expiryBefore + 1);
		expect(await callCount("reconcileOpenCases")).toBe(reconcileBefore + 1);
		expect(await callCount("purgeOldCases")).toBe(purgeBefore + 1);
		for (const zoneId of SCHEDULED) expect((await openCalls(zoneId)).filter((c) => c.input.ref === "schedule:2031-W14")).toEqual([]);
	});

	it("runs the stale case check when the expiry check fails, then fails the invocation", async () => {
		const reconcileBefore = await callCount("reconcileOpenCases");
		await fake().__fail("openExpiryCases", "D1 unavailable");
		await expect(run(DAILY_UPKEEP_CRON, Date.UTC(2031, 3, 2, 5))).rejects.toThrow(/1 failure\(s\): expiry check: D1 unavailable/);
		expect(await callCount("reconcileOpenCases")).toBe(reconcileBefore + 1);
	});

	it("runs the other checks when the retention purge fails, then fails the invocation", async () => {
		const [expiryBefore, reconcileBefore] = [await expiryCalls(), await callCount("reconcileOpenCases")];
		await fake().__fail("purgeOldCases", "RETENTION_DAYS must be empty, 0 (off), or a whole number of days between 1 and 3650");
		await expect(run(DAILY_UPKEEP_CRON, Date.UTC(2031, 3, 3, 5))).rejects.toThrow(/1 failure\(s\): retention purge: RETENTION_DAYS must be/);
		expect(await expiryCalls()).toBe(expiryBefore + 1);
		expect(await callCount("reconcileOpenCases")).toBe(reconcileBefore + 1);
	});
});
