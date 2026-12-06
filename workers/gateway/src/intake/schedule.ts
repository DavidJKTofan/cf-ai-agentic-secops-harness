// The weekly Cron Trigger: one review case per zone in SCHEDULED_ZONES over the last
// 7 days, and a rollback case for every applied harness rule past its expiry.
import { errorMessage, log, parseZoneList, type OpenCaseInput } from "@secops/shared";
import { cases } from "../cases-client.ts";

/**
 * Mondays 06:00 UTC. MON rather than a number: Cloudflare counts weekdays from 1 = Sunday.
 * Must match the schedule in cloudflare.config.ts (checked by test/architecture).
 */
export const WEEKLY_REVIEW_CRON = "0 6 * * MON";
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
	failures: string[];
}

export async function runSchedule(controller: Pick<ScheduledController, "cron" | "scheduledTime">, env: Env): Promise<ScheduleResult> {
	const result: ScheduleResult = { opened: [], expiryCases: [], failures: [] };
	if (controller.cron !== WEEKLY_REVIEW_CRON) {
		log.warn("unknown cron; nothing to do", { worker: "gateway", cron: controller.cron });
		return result;
	}
	const rpc = cases(env);
	const reviews = weeklyReviews(parseZoneList(env.SCHEDULED_ZONES), controller.scheduledTime);
	const settled = await Promise.allSettled(reviews.map((input) => rpc.openCase(input)));
	settled.forEach((s, i) => {
		if (s.status === "fulfilled") result.opened.push(s.value.caseId);
		else result.failures.push(`review of ${reviews[i]!.zoneId}: ${errorMessage(s.reason)}`);
	});
	try {
		result.expiryCases = (await rpc.openExpiryCases()).opened;
	} catch (err) {
		result.failures.push(`expiry check: ${errorMessage(err)}`);
	}
	log.info("weekly schedule ran", { worker: "gateway", opened: result.opened.length, expiryCases: result.expiryCases.length, failures: result.failures });
	return result;
}
