// Approver notifications. The orchestrator queues them (it holds no secrets); this
// consumer posts each one to the NOTIFY_WEBHOOK_URL secret:
// - a Discord webhook (recognized by its URL): {"content": …}, with mentions disabled;
// - a Slack, Google Chat or Mattermost incoming webhook (NOTIFY_FORMAT "text", the
//   default): {"text": …};
// - any endpoint that takes the structured message (NOTIFY_FORMAT "json"), such as a SIEM
//   or an automation platform.
// The webhook URL is a secret and is never logged.
import { NOTIFICATION_EVENTS, errorMessage, isUuid, log, notificationText, type HarnessNotification } from "@secops/shared";

export interface NotifyEnv {
	NOTIFY_WEBHOOK_URL?: string;
	NOTIFY_FORMAT?: string;
	PUBLIC_HOSTNAME?: string;
}

const TIMEOUT_MS = 10_000;
/** Discord refuses message content over 2,000 characters. */
const DISCORD_MAX_CONTENT = 2000;
const DISCORD_HOSTS = new Set(["discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"]);
/**
 * Backoff between deliveries: 1, 2, 4, 8, 16, then 30 minutes. With the consumer's
 * maxRetries of 6 (cloudflare.config.ts) a message is retried for about an hour before it
 * moves to the dead-letter queue.
 */
const RETRY_BASE_SECONDS = 60;
const RETRY_MAX_SECONDS = 1800;

/** The delay before the next delivery, after `attempts` deliveries (1 on the first). */
export function retryDelaySeconds(attempts: number): number {
	const n = Math.max(1, Math.floor(attempts));
	return Math.min(RETRY_BASE_SECONDS * 2 ** (n - 1), RETRY_MAX_SECONDS);
}

export type PostResult = "sent" | "skipped" | "retry" | "dropped";

/** The case's page on the gateway, when the gateway has a hostname. */
export function caseUrl(env: NotifyEnv, caseId: string | undefined): string | null {
	const host = env.PUBLIC_HOSTNAME?.trim();
	if (!host) return null;
	return caseId && isUuid(caseId) ? `https://${host}/cases/${caseId}` : `https://${host}/cases`;
}

/**
 * A Discord channel webhook (/api/webhooks/<id>/<token>), which takes {"content": …}.
 * Its /slack and /github variants take those services' formats, so they are not.
 */
export function isDiscordWebhook(url: URL): boolean {
	return DISCORD_HOSTS.has(url.hostname) && /^\/api(\/v\d+)?\/webhooks\/\d+\/[\w-]+\/?$/.test(url.pathname);
}

/** The request body: Discord's format for a Discord webhook, otherwise NOTIFY_FORMAT. */
export function webhookBody(env: NotifyEnv, n: HarnessNotification, webhook?: URL): string {
	const url = caseUrl(env, n.caseId);
	const text = notificationText(n, url);
	// No @everyone, @here, role or user pings, whatever the text holds.
	if (webhook && isDiscordWebhook(webhook)) return JSON.stringify({ content: text.slice(0, DISCORD_MAX_CONTENT), allowed_mentions: { parse: [] } });
	return JSON.stringify(env.NOTIFY_FORMAT?.trim() === "json" ? { text, ...n, ...(url ? { url } : {}) } : { text });
}

/** A queued message as a notification, or null when it is not one. */
export function parseNotification(body: unknown): HarnessNotification | null {
	if (typeof body !== "object" || body === null || Array.isArray(body)) return null;
	const n = body as Partial<HarnessNotification>;
	if (!(NOTIFICATION_EVENTS as readonly string[]).includes(String(n.event)) || typeof n.at !== "string") return null;
	return n as HarnessNotification;
}

function webhookUrl(env: NotifyEnv): URL | null {
	const raw = env.NOTIFY_WEBHOOK_URL?.trim();
	if (!raw) return null;
	try {
		const url = new URL(raw);
		return url.protocol === "https:" ? url : null;
	} catch {
		return null;
	}
}

/**
 * Posts one notification. "retry" for failures worth retrying (network, 429, 5xx);
 * "dropped" for a webhook that refuses the message; "skipped" when none is configured.
 */
export async function postNotification(env: NotifyEnv, n: HarnessNotification, send: typeof fetch = fetch): Promise<PostResult> {
	if (!env.NOTIFY_WEBHOOK_URL?.trim()) return "skipped";
	const url = webhookUrl(env);
	if (!url) {
		log.error("NOTIFY_WEBHOOK_URL is not an https URL; notification dropped", { worker: "gateway", event: n.event, caseId: n.caseId });
		return "dropped";
	}
	let response: Response;
	try {
		response = await send(url.toString(), {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: webhookBody(env, n, url),
			redirect: "manual",
			signal: AbortSignal.timeout(TIMEOUT_MS),
		});
	} catch (err) {
		log.warn("notification not delivered; will retry", { worker: "gateway", event: n.event, caseId: n.caseId, error: errorMessage(err).slice(0, 200) });
		return "retry";
	}
	await response.body?.cancel().catch(() => {});
	if (response.ok) return "sent";
	if (response.status === 429 || response.status >= 500) {
		log.warn("notification not delivered; will retry", { worker: "gateway", event: n.event, caseId: n.caseId, status: response.status });
		return "retry";
	}
	log.error("notification refused by the webhook; dropped", { worker: "gateway", event: n.event, caseId: n.caseId, status: response.status });
	return "dropped";
}

/** The queue consumer: one webhook call per message, retried with a growing delay on transient failures. */
export async function handleNotifications(batch: MessageBatch<unknown>, env: NotifyEnv, send: typeof fetch = fetch): Promise<void> {
	let skipped = 0;
	for (const message of batch.messages) {
		const n = parseNotification(message.body);
		if (!n) {
			log.warn("queue message is not a notification; dropped", { worker: "gateway", queue: batch.queue });
			message.ack();
			continue;
		}
		const result = await postNotification(env, n, send);
		if (result === "retry") message.retry({ delaySeconds: retryDelaySeconds(message.attempts) });
		else message.ack();
		if (result === "skipped") skipped++;
	}
	if (skipped > 0) log.info("notifications not sent: NOTIFY_WEBHOOK_URL is not set", { worker: "gateway", skipped });
}
