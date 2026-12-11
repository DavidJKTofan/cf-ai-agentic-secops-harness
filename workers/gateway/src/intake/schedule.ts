// The Cron Triggers. Weekly: one review case per zone in SCHEDULED_ZONES over the last
// 7 days. Daily: a rollback case for every applied harness rule past its expiry, open
// cases whose Workflow ended without closing them are closed, and closed cases older
// than SECOPS_RETENTION_DAYS (180 by default; 0 turns it off) are deleted.
import { errorMessage, log, parseZoneList, type OpenCaseInput } from "@secops/shared";
import { cases } from "../cases-client.ts";

/**
 * Mondays 06:00 UTC. MON rather than a number: Cloudflare counts weekdays from 1 = Sunday.
 * Every *_CRON here must be a trigger in cloudflare.config.ts (checked by test/architecture).
 */
export const WEEKLY_REVIEW_CRON = "0 6 * * MON";
/** Every day at 05:00 UTC, so a rule outlives its expiry by a day at most. */
export const DAILY_UPKEEP_CRON = "0 5 * * *";
const REVIEW_WINDOW_MS = 7 * 86_400_000;
const HOUR_MS = 3_600_000;

/** ISO 8601 week, for example "2026-W49". One open review per zone and week. */
export function isoWeek(date: Date): string {
	const d = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate()));
	const day = d.getUTCDay() || 7;
	d.setUTCDate(d.getUTCDate() + 4 - day); // the Thursday of this week decides the year
	const yearStart = Date.UTC(d.getUTCFullYear(), 0, 1);
	const week = Math.ceil(((d.getTime() - yearStart) / 86_400_000 + 1) / 7);
	return `${d.getUTCFullYear()}-W${String(week).padStart(2, "0")}`;
}

export function weeklyReviews(zones: string[], scheduledTime: number): OpenCaseInput[] {
	const end = Math.floor(scheduledTime / HOUR_MS) * HOUR_MS;
	const window = { start: new Date(end - REVIEW_WINDOW_MS).toISOString(), end: new Date(end).toISOString() };
	const ref = `schedule:${isoWeek(new Date(scheduledTime))}`;
	return zones.map((zoneId) => ({ zoneId, trigger: "schedule", ref, openedBy: "system", window }));
}

export interface ScheduleResult {
	opened: string[];
	expiryCases: string[];
	reconciled: string[];
	purged: string[];
	failures: string[];
}

async function reviews(rpc: ReturnType<typeof cases>, env: Env, scheduledTime: number, result: ScheduleResult): Promise<void> {
	const inputs = weeklyReviews(parseZoneList(env.SCHEDULED_ZONES), scheduledTime);
	const settled = await Promise.allSettled(inputs.map((input) => rpc.openCase(input)));
	settled.forEach((s, i) => {
		if (s.status === "fulfilled") result.opened.push(s.value.caseId);
		else result.failures.push(`review of ${inputs[i]!.zoneId}: ${errorMessage(s.reason)}`);
	});
}

async function upkeep(rpc: ReturnType<typeof cases>, result: ScheduleResult): Promise<void> {
	const [expiry, reconcile, purge] = await Promise.allSettled([rpc.openExpiryCases(), rpc.reconcileOpenCases(), rpc.purgeOldCases()]);
	if (expiry.status === "fulfilled") result.expiryCases = expiry.value.opened;
	else result.failures.push(`expiry check: ${errorMessage(expiry.reason)}`);
	if (reconcile.status === "fulfilled") result.reconciled = reconcile.value.closed;
	else result.failures.push(`stale case check: ${errorMessage(reconcile.reason)}`);
	if (purge.status === "fulfilled") result.purged = purge.value.deleted;
	else result.failures.push(`retention purge: ${errorMessage(purge.reason)}`);
}

export async function runSchedule(controller: Pick<ScheduledController, "cron" | "scheduledTime">, env: Env): Promise<ScheduleResult> {
	const result: ScheduleResult = { opened: [], expiryCases: [], reconciled: [], purged: [], failures: [] };
	const rpc = cases(env);
	if (controller.cron === WEEKLY_REVIEW_CRON) await reviews(rpc, env, controller.scheduledTime, result);
	else if (controller.cron === DAILY_UPKEEP_CRON) await upkeep(rpc, result);
	else {
		log.warn("unknown cron; nothing to do", { worker: "gateway", cron: controller.cron });
		return result;
	}
	log.info("schedule ran", {
		worker: "gateway",
		cron: controller.cron,
		opened: result.opened.length,
		expiryCases: result.expiryCases.length,
		reconciled: result.reconciled.length,
		purged: result.purged.length,
		failures: result.failures,
	});
	return result;
}
