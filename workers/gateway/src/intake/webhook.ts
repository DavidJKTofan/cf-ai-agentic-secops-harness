// POST /webhooks/notifications: Cloudflare Notifications (Security Events Alert, Advanced
// Security Events Alert, Threat Events). The only route outside Access, so the shared
// secret is checked before anything else, including reading the body.
// https://developers.cloudflare.com/notifications/get-started/configure-webhooks/
import { errorMessage, log } from "@secops/shared";
import { cases } from "../cases-client.ts";
import { json, readCapped, text } from "../http.ts";
import { parseAlert } from "./alert-payload.ts";

export const WEBHOOK_PATH = "/webhooks/notifications";
const MAX_BODY_BYTES = 64 * 1024;
const MIN_SECRET_LENGTH = 16;

const sha256 = async (value: string) => crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));

/** Compares hashes of both values in constant time, so neither length nor content leaks. */
export async function secretMatches(given: string | null, expected: string | undefined): Promise<boolean> {
	if (!given || !expected || expected.length < MIN_SECRET_LENGTH) return false;
	const [a, b] = await Promise.all([sha256(given), sha256(expected)]);
	return crypto.subtle.timingSafeEqual(a, b);
}

export async function handleWebhook(request: Request, env: Env): Promise<Response> {
	if (request.method !== "POST") return text("Method not allowed", 405, { Allow: "POST" });
	if (!(await secretMatches(request.headers.get("cf-webhook-auth"), env.WEBHOOK_SECRET))) {
		if (!env.WEBHOOK_SECRET || env.WEBHOOK_SECRET.length < MIN_SECRET_LENGTH) log.error("WEBHOOK_SECRET is not set or too short", { worker: "gateway" });
		return text("Unauthorized", 401);
	}

	const body = await readCapped(request, MAX_BODY_BYTES);
	if (body === null) return text("Payload too large", 413);
	let payload: unknown;
	try {
		payload = JSON.parse(body);
	} catch {
		return text("Body must be JSON", 400);
	}

	const url = new URL(request.url);
	const parsed = parseAlert(payload, { zoneParam: url.searchParams.get("zone"), triggerParam: url.searchParams.get("trigger"), now: Date.now() });
	// 202 for ignored events too, so Notifications does not retry them.
	if (parsed.kind === "ignore") {
		log.info("webhook ignored", { worker: "gateway", reason: parsed.reason });
		return json({ ignored: parsed.reason }, 202);
	}
	try {
		const result = await cases(env).openCase(parsed.input);
		if (result.capped) {
			// Still 202: Notifications must not retry an alert the open cases already cover.
			log.warn("alert not opened: the zone already has the maximum of open cases for it", { worker: "gateway", newestCaseId: result.caseId, zoneId: parsed.input.zoneId, ref: parsed.input.ref });
		} else {
			log.info("case opened from webhook", { worker: "gateway", caseId: result.caseId, created: result.created, zoneId: parsed.input.zoneId });
		}
		return json(result, 202);
	} catch (err) {
		log.error("could not open a case from the webhook", { worker: "gateway", error: errorMessage(err) });
		return text("Could not open a case", 502);
	}
}
