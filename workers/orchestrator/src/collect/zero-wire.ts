// The Zero Wire briefing for analyst-opened cases, read from Radar's JSON Feed. The raw
// feed item is stored in R2; the model sees the briefing's fields, checked and capped
// here. The content is untrusted: its assessment prompt is input for the exposure
// specialist, not an order.
import type { ZeroWireFeedItem } from "@secops/shared";
import { redactString } from "../redact.ts";
import { fromRead, type Collector } from "./common.ts";

export const ZERO_WIRE_ID = "ev-zero-wire";

const unique = (values: string[], n: number) => [...new Set(values)].slice(0, n);
const PATH = /(?<=[\s"'(])\/[A-Za-z0-9._~\-/]{1,100}/g;
const RULE_ID = /\b[0-9a-f]{32}\b/g;

function record(value: unknown): Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

function list(value: unknown, n: number): unknown[] {
	return Array.isArray(value) ? value.slice(0, n) : [];
}

/** A trimmed, redacted string of at most `max` characters, or null. */
function text(value: unknown, max: number): string | null {
	if (typeof value !== "string") return null;
	const trimmed = value.trim();
	return trimmed ? redactString(trimmed).slice(0, max) : null;
}

function texts(value: unknown, n: number, max: number): string[] {
	return list(value, n).flatMap((v) => text(v, max) ?? []);
}

/** The briefing's fields as compact facts. See https://radar.cloudflare.com/zero-wire/feed/schema.json. */
export function summarizeBriefing(cveId: string, url: string, item: ZeroWireFeedItem): Record<string, unknown> {
	const zw = record(item._zero_wire);
	const cves = texts(zw.cves, 50, 30).map((c) => c.toUpperCase());
	const content = text(item.content_text, 200_000) ?? "";
	const wafRules = list(record(record(zw.product_mitigations).waf).rules, 10).flatMap((value) => {
		const rule = record(value);
		const name = text(rule.name, 200);
		return name ? [{ name, plans: texts(rule.plans, 5, 20), cves: texts(rule.cves, 10, 30), defaultAction: text(rule.default_action, 20) }] : [];
	});
	const latest = record(list(zw.updates, 1)[0]);
	return {
		cveId,
		url,
		slug: text(zw.slug, 120),
		title: text(item.title, 200),
		mainAction: text(zw.main_action, 40),
		lastReviewed: text(zw.last_reviewed, 10),
		summary: text(zw.summary, 600) ?? text(item.summary, 600),
		// Whether the briefing lists the CVE the analyst entered.
		cveListed: cves.includes(cveId),
		cves: cves.slice(0, 20),
		recommendedActions: list(zw.recommended_action_steps, 8).flatMap((step) => text(record(step).text, 400) ?? []),
		productCoverage: text(zw.product_coverage, 1000),
		// Managed rules that cover the threat, by name; the feed does not give rule IDs.
		wafRules,
		serviceStatus: text(zw.service_status, 500),
		assessmentPrompt: text(zw.assessment_prompt, 1500),
		latestUpdate: text(latest.text, 400) ? { date: text(latest.date, 10), text: text(latest.text, 400) } : null,
		excerpt: content.slice(0, 2000),
		ruleIdsMentioned: unique(content.match(RULE_ID) ?? [], 10),
		pathsMentioned: unique(` ${content}`.match(PATH) ?? [], 10),
	};
}

export const zeroWire: Collector = {
	name: "zero-wire",
	fallbackIds: [ZERO_WIRE_ID],
	source: "zero_wire",
	appliesTo: (params) => params.trigger === "zero_wire" && params.zeroWire !== undefined,
	async collect(ctx) {
		const { cveId, briefingUrl } = ctx.params.zeroWire!;
		const result = await ctx.broker.zeroWireBriefing(briefingUrl);
		return [
			fromRead(ZERO_WIRE_ID, "zero_wire", result, (item) => ({
				status: "match",
				summary: summarizeBriefing(cveId, briefingUrl, item),
			})),
		];
	},
};
