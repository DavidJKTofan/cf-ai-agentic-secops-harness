// Cloudforce One Threat Events in the case window: actor and campaign context.
// Accounts without the entitlement get a not_checked item with the reason.
import { fromRead, truncate, type Collector } from "./common.ts";

export const THREAT_EVENTS_ID = "ev-threat-events";

export const threatEvents: Collector = {
	name: "threat-events",
	fallbackId: THREAT_EVENTS_ID,
	source: "threat_events",
	appliesTo: (params) => params.trigger !== "expiry",
	async collect(ctx) {
		const result = await ctx.broker.threatEvents({ window: ctx.params.window, limit: 25 });
		return [
			fromRead(THREAT_EVENTS_ID, "threat_events", result, (body) => {
				const events = (Array.isArray(body) ? body : []) as Array<Record<string, unknown>>;
				return {
					status: events.length > 0 ? "match" : "no_match",
					summary: {
						count: events.length,
						events: events.slice(0, 10).map((e) => ({
							date: e.date ?? null,
							category: truncate(e.category ?? null, 60),
							attacker: truncate(e.attacker ?? null, 60),
							targetIndustry: truncate(e.targetIndustry ?? null, 60),
							event: truncate(e.event ?? null, 200),
						})),
					},
				};
			}),
		];
	},
};
