// Cloudforce One Threat Events in the case window: actor and campaign context. They are
// global (Cloudflare-wide), not tied to the zone. Accounts without the entitlement get a
// not_checked item with the reason.
import { fromRead, truncate, type Collector } from "./common.ts";

export const THREAT_EVENTS_ID = "ev-threat-events";

export const threatEvents: Collector = {
	name: "threat-events",
	fallbackIds: [THREAT_EVENTS_ID],
	source: "threat_events",
	appliesTo: (params) => params.trigger !== "expiry",
	async collect(ctx) {
		const result = await ctx.broker.threatEvents({ window: ctx.params.window, limit: 25 });
		return [
			fromRead(THREAT_EVENTS_ID, "threat_events", result, (body) => {
				const events = (Array.isArray(body.events) ? body.events : []) as Array<Record<string, unknown>>;
				return {
					// The API filtered by the window, so an empty page means none in it.
					status: events.length > 0 ? "match" : "no_match",
					summary: {
						scope: "global: the account's default Cloudforce One dataset, not filtered to this zone",
						count: events.length,
						// The page limit was reached: there may be more events in the window.
						mayHaveMore: body.pageFull === true,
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
