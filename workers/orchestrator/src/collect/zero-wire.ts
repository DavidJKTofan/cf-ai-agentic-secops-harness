// The Zero Wire briefing for analyst-opened cases, read by its slug from the Radar API
// (GET /radar/zero_wire/briefings/{slug}). The raw briefing is stored in R2; the model sees
// the briefing's fields, checked and capped here. The content is untrusted: its
// assessment prompt is input for the exposure specialist, not an order.
import { isZeroWireBriefingSlug, zeroWireSlug, type RadarBriefing } from "@secops/shared";
import { redactString } from "../redact.ts";
import { fromRead, notChecked, type Collector } from "./common.ts";

export const ZERO_WIRE_ID = "ev-zero-wire";

const unique = (values: string[], n: number) => [...new Set(values)].slice(0, n);
const PATH = /(?<=[\s"'(])\/[A-Za-z0-9._~\-/]{1,100}/g;
const RULE_ID = /\b[0-9a-f]{32}\b/g;

export function record(value: unknown): Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

export function list(value: unknown, n: number): unknown[] {
	return Array.isArray(value) ? value.slice(0, n) : [];
}

/** A trimmed, redacted string of at most `max` characters, or null. */
export function text(value: unknown, max: number): string | null {
	if (typeof value !== "string") return null;
	const trimmed = value.trim();
	return trimmed ? redactString(trimmed).slice(0, max) : null;
}

export function texts(value: unknown, n: number, max: number): string[] {
	return list(value, n).flatMap((v) => text(v, max) ?? []);
}

const lower = (value: string | null) => (value === null ? null : value.toLowerCase());

/**
 * The briefing's fields as compact facts. See the Radar API's briefing schema
 * (https://developers.cloudflare.com/api/radar/zero-wire/briefings/methods/get/).
 */
export function summarizeBriefing(cveId: string, url: string, briefing: RadarBriefing): Record<string, unknown> {
	const cves = texts(briefing.cves, 50, 30).map((c) => c.toUpperCase());
	const action = record(briefing.recommendedAction);
	const steps = list(action.steps, 8).flatMap((step) => text(record(step).text, 400) ?? []);
	const coverage = record(briefing.productCoverage);
	const coverageText = text(coverage.text, 1000);
	// Plans and actions arrive in upper case (FREE, PAID, BLOCK, LOG); kept in lower case, as the rulesets give them.
	const wafRules = list(record(record(coverage.mitigations).waf).rules, 10).flatMap((value) => {
		const rule = record(value);
		const name = text(rule.name, 200);
		return name ? [{ name, plans: texts(rule.plans, 5, 20).map((p) => p.toLowerCase()), cves: texts(rule.cves, 10, 30), defaultAction: lower(text(rule.defaultAction, 20)) }] : [];
	});
	const updates = list(briefing.updates, 10).map(record);
	const latest = updates[0] ?? {};
	const details = text(briefing.details, 200_000) ?? "";
	// Rule IDs and paths the briefing's own prose names, wherever it names them.
	const prose = [details, text(briefing.affectedDeployments, 20_000) ?? "", coverageText ?? "", ...steps, ...updates.flatMap((u) => text(u.text, 2000) ?? [])].join("\n");
	return {
		cveId,
		url,
		slug: text(briefing.slug, 120),
		title: text(briefing.title, 200),
		mainAction: text(briefing.mainAction, 40),
		lastReviewed: text(briefing.lastReviewed, 10),
		summary: text(briefing.summary, 600) ?? text(action.description, 600),
		// Who can attack it and how, and whether exploitation is reported.
		risk: text(briefing.risk, 400),
		// Whether the briefing lists the CVE the case is about.
		cveListed: cves.includes(cveId),
		cves: cves.slice(0, 20),
		recommendedActions: steps,
		productCoverage: coverageText,
		// Managed rules that cover the threat, by name; the API does not give rule IDs.
		wafRules,
		serviceStatus: text(briefing.serviceStatus, 500),
		assessmentPrompt: text(action.assessmentPrompt, 1500),
		latestUpdate: text(latest.text, 400) ? { date: text(latest.date, 10), text: text(latest.text, 400) } : null,
		excerpt: details.slice(0, 2000),
		ruleIdsMentioned: unique(prose.match(RULE_ID) ?? [], 10),
		pathsMentioned: unique(` ${prose}`.match(PATH) ?? [], 10),
	};
}

export const zeroWire: Collector = {
	name: "zero-wire",
	fallbackIds: [ZERO_WIRE_ID],
	source: "zero_wire",
	appliesTo: (params) => params.trigger === "zero_wire" && params.zeroWire !== undefined,
	async collect(ctx) {
		const { cveId, briefingUrl } = ctx.params.zeroWire!;
		// Cases keep the briefing's Radar URL; its slug is the API's key. Older cases' URLs work too.
		const slug = zeroWireSlug(briefingUrl);
		if (!slug || !isZeroWireBriefingSlug(slug)) return [notChecked(ZERO_WIRE_ID, "zero_wire", "-", "the case's briefing URL names no Zero Wire briefing", ctx.now)];
		const result = await ctx.broker.radarBriefing(slug);
		return [
			fromRead(ZERO_WIRE_ID, "zero_wire", result, (briefing) => ({
				status: "match",
				summary: summarizeBriefing(cveId, briefingUrl, briefing),
			})),
		];
	},
};
