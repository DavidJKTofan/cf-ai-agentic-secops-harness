// What Cloudflare's own detections say about the clients in the security events: verified
// bots, low bot scores, and the WAF attack score. Code reads them, so no specialist has to
// guess whether a client is a search engine or an attacker. One read and one item per
// signal: a zone without Bot Management still gets its WAF attack scores.
import { errorMessage, isRetryableBrokerError, type ClientSignal, type ClientSignalsBody } from "@secops/shared";
import type { EvidenceDraft } from "../evidence-store.ts";
import { asGroupRows, fromRead, isWindowComplete, jointRows, notChecked, share, type Collector } from "./common.ts";

export const CLIENT_BOTS_ID = "ev-client-bots";
export const WAF_ATTACK_SCORE_ID = "ev-waf-attack-score";
/** Rows per grouping the broker returns. */
const TOP_N = 10;

const ITEMS: ReadonlyArray<{ id: string; signal: ClientSignal; meaning: Record<string, string> }> = [
	{
		id: CLIENT_BOTS_ID,
		signal: "bots",
		meaning: {
			lowScore: "events from likely automated clients: bot score 1 to 29, and not a verified bot",
			verifiedBots: "events from verified bots, such as search engines and monitoring services, with their category",
		},
	},
	{ id: WAF_ATTACK_SCORE_ID, signal: "waf_attack", meaning: { attackScore: "events whose request WAF attack score classifies as attack (1 to 20)" } },
];

export const clientSignals: Collector = {
	name: "client-signals",
	fallbackIds: ITEMS.map((i) => i.id),
	source: "security_analytics",
	appliesTo: (params) => params.trigger !== "expiry",
	async collect(ctx) {
		const { zoneId, window } = ctx.params;
		const settled = await Promise.allSettled(ITEMS.map((i) => ctx.broker.clientSignals({ zoneId, window, signal: i.signal, limit: TOP_N })));
		// A rate limit or network failure retries the step while it has attempts left.
		const retry = settled.find((s): s is PromiseRejectedResult => s.status === "rejected" && isRetryableBrokerError(s.reason));
		if (retry && !ctx.finalAttempt) throw retry.reason;
		return settled.map((s, i): EvidenceDraft => {
			const item = ITEMS[i]!;
			if (s.status === "rejected") return notChecked(item.id, "security_analytics", `clientSignals ${item.signal}`, `read failed: ${errorMessage(s.reason)}`, ctx.now);
			return fromRead(item.id, "security_analytics", s.value, (body: ClientSignalsBody) => {
				const events = body.events;
				const groups = Object.entries(item.meaning).map(([name, meaning]) => {
					const total = body.groups?.[name]?.total ?? null;
					// A plain HTTP request has no JA4; its host, path and action still show the signal.
					const rows = jointRows(asGroupRows(body.groups?.[name]?.rows), TOP_N, events ?? 0, ["ja4"]);
					return { name, meaning, total, rows, seen: (total ?? 0) > 0 || rows.length > 0 };
				});
				return {
					// No event with a signal is no_match, never absence_supported: a zone whose
					// product is off may answer with nothing instead of an error.
					status: groups.some((g) => g.seen) ? "match" : "no_match",
					summary: {
						window,
						windowComplete: isWindowComplete(window.end, ctx.now),
						totalEvents: events,
						scope: "security events only, not all requests",
						...Object.fromEntries(
							groups.flatMap((g) => [
								[`${g.name}Meaning`, g.meaning],
								[`${g.name}Events`, g.total],
								[`${g.name}Share`, g.total === null || events === null ? null : share(g.total, events)],
								[g.name, g.rows],
							]),
						),
					},
				};
			});
		});
	},
};
