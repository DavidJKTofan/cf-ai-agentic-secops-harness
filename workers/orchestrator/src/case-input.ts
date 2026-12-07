// Validates what the gateway asks the orchestrator to open. The gateway validates too;
// this is the orchestrator's own boundary, so a bug there cannot start a bad case.
import {
	CASE_TRIGGERS,
	CVE_ID,
	isIsoDate,
	isUuid,
	zeroWireSlug,
	isZoneId,
	type CaseTrigger,
	type OpenCaseInput,
} from "@secops/shared";

const MAX_WINDOW_MS = 7 * 86_400_000;
const isText = (v: unknown, max: number): v is string => typeof v === "string" && v.length > 0 && v.length <= max;

/** Returns a clean copy of the input (unknown fields dropped), or an error message. */
export function parseOpenCase(input: unknown): { ok: true; value: OpenCaseInput } | { ok: false; error: string } {
	const i = (input ?? {}) as Partial<OpenCaseInput>;
	if (!isZoneId(i.zoneId)) return { ok: false, error: "zoneId must be 32 hex characters" };
	if (!(CASE_TRIGGERS as readonly string[]).includes(i.trigger as string)) return { ok: false, error: "unknown trigger" };
	const trigger = i.trigger as CaseTrigger;
	if (!isText(i.ref, 200)) return { ok: false, error: "ref must be 1–200 characters" };
	if (!isText(i.openedBy, 200)) return { ok: false, error: "openedBy must be 1–200 characters" };
	const start = i.window?.start;
	const end = i.window?.end;
	if (!isIsoDate(start) || !isIsoDate(end)) return { ok: false, error: "window needs ISO 8601 start and end" };
	const span = Date.parse(end) - Date.parse(start);
	if (span <= 0 || span > MAX_WINDOW_MS) return { ok: false, error: "window must be positive and at most 7 days" };

	const value: OpenCaseInput = { zoneId: i.zoneId, trigger, ref: i.ref, openedBy: i.openedBy, window: { start, end } };
	if (trigger === "zero_wire") {
		const cveId = i.zeroWire?.cveId;
		const briefingUrl = i.zeroWire?.briefingUrl;
		if (typeof cveId !== "string" || !CVE_ID.test(cveId)) return { ok: false, error: "zeroWire.cveId must look like CVE-2026-12345" };
		if (typeof briefingUrl !== "string" || !zeroWireSlug(briefingUrl)) return { ok: false, error: "zeroWire.briefingUrl must be a radar.cloudflare.com/zero-wire briefing URL" };
		value.zeroWire = { cveId, briefingUrl };
	}
	if (i.alert !== undefined) {
		if (!isText(i.alert.name, 200)) return { ok: false, error: "alert.name must be 1–200 characters" };
		const a = i.alert;
		const opt = (v: unknown, max: number) => (typeof v === "string" && v.length > 0 ? v.slice(0, max) : undefined);
		const text = opt(a.text, 4000);
		const type = opt(a.type, 200);
		const policyName = opt(a.policyName, 200);
		const firedAt = isIsoDate(a.firedAt) ? a.firedAt : undefined;
		const data = opt(a.data, 4000);
		value.alert = {
			name: a.name,
			...(text ? { text } : {}),
			...(type ? { type } : {}),
			...(policyName ? { policyName } : {}),
			...(firedAt ? { firedAt } : {}),
			...(data ? { data } : {}),
		};
	}
	if (trigger === "expiry") {
		if (!isUuid(i.expiryOf)) return { ok: false, error: "expiry cases need expiryOf (a proposal ID)" };
		value.expiryOf = i.expiryOf;
	}
	return { ok: true, value };
}
