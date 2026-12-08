// Notifications to approvers. The orchestrator, which holds no secrets, puts a small
// message on the secops-notifications queue; the gateway consumes it and posts it to the
// NOTIFY_WEBHOOK_URL secret. A message says that something needs a person, and where:
// never evidence, model output, notes or anyone's email.
import type { CaseOutcome, CaseTrigger } from "./types.ts";

export const NOTIFY_QUEUE = "secops-notifications";
export const NOTIFY_DEAD_LETTER_QUEUE = "secops-notifications-dlq";

export const NOTIFICATION_EVENTS = ["decision_needed", "case_failed", "rehearsed", "upkeep_failed"] as const;
export type NotificationEvent = (typeof NOTIFICATION_EVENTS)[number];

/** Which decision a case waits for. */
export type PendingDecision = "approve_log" | "next_stage" | "approve_rollback";

export interface HarnessNotification {
	event: NotificationEvent;
	caseId?: string;
	zoneId?: string;
	trigger?: CaseTrigger;
	/** decision_needed only. */
	decision?: PendingDecision;
	/** decision_needed only: when no decision counts as "no". ISO 8601. */
	deadline?: string;
	/** case_failed and rehearsed. */
	outcome?: CaseOutcome;
	/** case_failed and upkeep_failed: text the harness wrote (broker or step errors), capped. */
	reason?: string;
	/** ISO 8601. */
	at: string;
}

const DECISIONS: Record<PendingDecision, string> = {
	approve_log: "approve or reject a new rule in Log",
	next_stage: "promote the rule to Block or roll it back",
	approve_rollback: "approve disabling an expired rule",
};

const short = (id: string | undefined) => (id ? id.slice(0, 8) : "?");

/** One line for chat tools (Slack, Google Chat, Mattermost), with the link when there is one. */
export function notificationText(n: HarnessNotification, url: string | null): string {
	const where = n.caseId ? `case ${short(n.caseId)} (${n.trigger ?? "case"}, zone ${short(n.zoneId)})` : "the harness";
	const link = url ? ` ${url}` : "";
	switch (n.event) {
		case "decision_needed": {
			const by = n.deadline ? ` by ${n.deadline.replace("T", " ").slice(0, 16)} UTC; no decision counts as no` : "";
			return `SecOps harness: decision needed on ${where}: ${DECISIONS[n.decision ?? "approve_log"]}${by}.${link}`;
		}
		case "case_failed":
			return `SecOps harness: ${where} closed as ${n.outcome ?? "error"}: ${n.reason ?? "see the case"}.${link}`;
		case "rehearsed":
			return `SecOps harness: ${where} approved and rehearsed. The broker is in dry_run mode, so nothing was written.${link}`;
		case "upkeep_failed":
			return `SecOps harness: a scheduled run failed: ${n.reason ?? "see the gateway's Cron events"}.${link}`;
	}
}
