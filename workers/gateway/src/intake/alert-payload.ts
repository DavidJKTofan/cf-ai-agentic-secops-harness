// Turns a Notifications webhook payload into a case. The payload is authenticated (the
// secret matched) but its content still varies by alert type, so every field is optional
// and checked. https://developers.cloudflare.com/notifications/reference/webhook-payload-schema/
import { isZoneId, type CaseTrigger, type OpenCaseInput } from "@secops/shared";

export interface NotificationPayload {
	name?: unknown;
	text?: unknown;
	data?: unknown;
	ts?: unknown;
	account_id?: unknown;
	policy_id?: unknown;
	policy_name?: unknown;
	alert_type?: unknown;
	alert_correlation_id?: unknown;
	alert_event?: unknown;
}

export type ParsedAlert = { kind: "open"; input: OpenCaseInput } | { kind: "ignore"; reason: string };

export interface AlertOptions {
	/** `?zone=` on the webhook URL, for alerts whose payload names no zone. */
	zoneParam: string | null;
	/** `?trigger=threat_events` on the webhook URL routes Threat Events alerts; default "alert". */
	triggerParam: string | null;
	now: number;
}

/** How far back a case looks from the moment of the alert. */
export const ALERT_WINDOW_MS = 60 * 60 * 1000;
const MAX_AGE_MS = 7 * 86_400_000;
/** Cap on the alert's `data` object as shown on the case page. */
export const MAX_ALERT_DATA_CHARS = 4000;
const REF_PART = /^[A-Za-z0-9._:-]{1,120}$/;
const ZONE_FIELDS = ["zone_tag", "zone_id", "zoneTag", "zoneId"] as const;

const str = (v: unknown, max: number): string | null => (typeof v === "string" && v.trim() ? v.trim().slice(0, max) : null);

export function parseAlert(payload: unknown, opts: AlertOptions): ParsedAlert {
	const ignore = (reason: string): ParsedAlert => ({ kind: "ignore", reason });
	if (typeof payload !== "object" || payload === null || Array.isArray(payload)) return ignore("payload is not a JSON object");
	const p = payload as NotificationPayload;
	// Some alerts send a second event when the condition clears. Only the start opens a case.
	if (typeof p.alert_event === "string" && /END/i.test(p.alert_event)) return ignore("alert ended");
	// Cloudflare's own test sends carry no real event: opening a case would run the
	// whole investigation on nothing.
	const test = testMessageKind(p);
	if (test) return ignore(test);

	const trigger = triggerOf(opts.triggerParam);
	if (!trigger) return ignore("unknown trigger in the webhook URL");
	const zoneId = zoneOf(p.data) ?? zoneFromParam(opts.zoneParam);
	if (!zoneId) return ignore("no zone in the alert or the webhook URL");

	const at = alertTime(p.ts, opts.now);
	const name = str(p.name, 200) ?? str(p.alert_type, 200) ?? str(p.policy_name, 200) ?? "Notification";
	const text = str(p.text, 4000);
	const type = str(p.alert_type, 200);
	const policyName = str(p.policy_name, 200);
	const data = dataOf(p.data);
	return {
		kind: "open",
		input: {
			zoneId,
			trigger,
			ref: refOf(p, at),
			openedBy: "system",
			window: { start: new Date(at - ALERT_WINDOW_MS).toISOString(), end: new Date(at).toISOString() },
			alert: {
				name,
				...(text ? { text } : {}),
				...(type ? { type } : {}),
				...(policyName ? { policyName } : {}),
				firedAt: new Date(at).toISOString(),
				...(data ? { data } : {}),
			},
		},
	};
}

/** Text of the message a webhook destination's "Save and Test" sends. */
const DESTINATION_TEST_TEXT = /^Hello World! This is a test message sent from https:\/\/cloudflare\.com\b/;
/** Placeholder zone name in the sample data of a policy test. Not a valid hostname (no TLD), so no real zone has it. */
const SAMPLE_ZONE_NAME = "zone-name";

/** Why a payload is one of Cloudflare's test sends, or null for a real alert. */
export function testMessageKind(p: NotificationPayload): string | null {
	if (typeof p.text === "string" && DESTINATION_TEST_TEXT.test(p.text.trim())) return "Cloudflare test message (webhook destination test)";
	const data = p.data;
	if (typeof data === "object" && data !== null && (data as Record<string, unknown>).zone_name === SAMPLE_ZONE_NAME) {
		return "Cloudflare test notification (policy test with sample data)";
	}
	return null;
}

/** The alert's `data` object as indented JSON for people to read, capped; null when there is none. */
function dataOf(data: unknown): string | null {
	if (typeof data !== "object" || data === null || Object.keys(data).length === 0) return null;
	const json = JSON.stringify(data, null, 2);
	return json.length > MAX_ALERT_DATA_CHARS ? `${json.slice(0, MAX_ALERT_DATA_CHARS - 1)}…` : json;
}

function triggerOf(param: string | null): CaseTrigger | null {
	if (param === null || param === "" || param === "alert") return "alert";
	return param === "threat_events" ? "threat_events" : null;
}

function zoneOf(data: unknown): string | null {
	if (typeof data !== "object" || data === null) return null;
	for (const field of ZONE_FIELDS) {
		const value = (data as Record<string, unknown>)[field];
		if (typeof value === "string" && isZoneId(value.toLowerCase())) return value.toLowerCase();
	}
	return null;
}

function zoneFromParam(param: string | null): string | null {
	const zone = param?.trim().toLowerCase() ?? "";
	return isZoneId(zone) ? zone : null;
}

/** When the alert fired: `ts` in seconds, milliseconds or ISO 8601, never in the future or older than 7 days. */
export function alertTime(ts: unknown, now: number): number {
	let at = Number.NaN;
	if (typeof ts === "number") at = ts > 1e12 ? ts : ts * 1000;
	else if (typeof ts === "string") at = /^\d+$/.test(ts) ? alertTime(Number(ts), now) : Date.parse(ts);
	if (!Number.isFinite(at) || at < now - MAX_AGE_MS) return now;
	return Math.min(at, now);
}

/** Deduplicates repeated deliveries: the correlation ID when there is one, else policy and hour. */
function refOf(p: NotificationPayload, at: number): string {
	if (typeof p.alert_correlation_id === "string" && REF_PART.test(p.alert_correlation_id)) return `alert:${p.alert_correlation_id}`;
	const policy = typeof p.policy_id === "string" && REF_PART.test(p.policy_id) ? p.policy_id : "unknown-policy";
	return `alert:${policy}:${new Date(at).toISOString().slice(0, 13)}`;
}
