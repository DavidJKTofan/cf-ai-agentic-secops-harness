// Links out of the harness: Cloudflare dashboard deep links, developer documentation, and
// URLs found in evidence. Every external link opens in a new tab without an opener or a
// referrer. Evidence is attacker-influenced, so a URL inside it becomes a link only when its
// host is on TRUSTED_HOSTS; anything else stays plain text.
import { isZoneId, radarCveUrl, type CaseView, type EvidenceItem, type EvidenceSource } from "@secops/shared";
import { html, type SafeHtml } from "./html.ts";

const DASH = "https://dash.cloudflare.com";
const DOCS = "https://developers.cloudflare.com";
/** The SecOpsCase Workflow's name. Keep in step with workers/orchestrator/cloudflare.config.ts. */
export const WORKFLOW_NAME = "secops-case";

/** Where links point. `accountId` (32 hex, or null) picks the account; without it the dashboard asks. */
export interface LinkContext {
	accountId: string | null;
}

/** The link context from the gateway's ACCOUNT_ID variable (ignored unless it is 32 hex characters). */
export function linkContext(env: { ACCOUNT_ID?: string }): LinkContext {
	const id = env.ACCOUNT_ID?.trim().toLowerCase();
	return { accountId: isZoneId(id) ? id : null };
}

/** An external link: new tab, no opener, no referrer. */
export function ext(href: string, label: string | SafeHtml, cls = "ext"): SafeHtml {
	return html`<a class="${cls}" href="${href}" target="_blank" rel="noopener noreferrer">${label}<span class="ext-mark" aria-hidden="true">↗</span><span class="sr-only"> (opens in a new tab)</span></a>`;
}

/** An account-level dashboard page. */
export function dashAccount(ctx: LinkContext, path: string): string {
	return ctx.accountId ? `${DASH}/${ctx.accountId}/${path}` : `${DASH}/?to=/:account/${path}`;
}

/**
 * A zone-level dashboard page. Dashboard paths name the zone by its domain, which the harness
 * does not store, so the dashboard asks which zone (pick the one whose ID the case shows).
 */
export function dashZone(path: string): string {
	return `${DASH}/?to=/:account/:zone/${path}`;
}

export function workflowInstanceUrl(ctx: LinkContext, instanceId: string): string {
	return dashAccount(ctx, `workers/workflows/${WORKFLOW_NAME}/instance/${encodeURIComponent(instanceId)}`);
}

export function workflowUrl(ctx: LinkContext): string {
	return dashAccount(ctx, `workers/workflows/${WORKFLOW_NAME}`);
}

export interface SourceLinks {
	/** What the source is, in a few words. */
	label: string;
	dash: Array<{ label: string; href: string }>;
	docs: Array<{ label: string; href: string }>;
}

/** Dashboard pages and docs for each evidence source. */
export function sourceLinks(ctx: LinkContext, source: EvidenceSource): SourceLinks {
	switch (source) {
		case "security_analytics":
			return {
				label: "Security Analytics (GraphQL)",
				dash: [{ label: "Security Analytics", href: dashZone("security/analytics") }],
				docs: [{ label: "Security Analytics docs", href: `${DOCS}/waf/analytics/security-analytics/` }],
			};
		case "traffic_analytics":
			return {
				label: "HTTP traffic (GraphQL)",
				dash: [{ label: "HTTP Traffic analytics", href: dashZone("analytics/traffic") }],
				docs: [{ label: "GraphQL Analytics API docs", href: `${DOCS}/analytics/graphql-api/` }],
			};
		case "rulesets_api":
			return {
				label: "Rulesets API",
				dash: [
					{ label: "Security rules", href: dashZone("security/security-rules") },
					{ label: "Managed rulesets (Security settings)", href: dashZone("security/settings") },
				],
				docs: [
					{ label: "Rulesets API docs", href: `${DOCS}/ruleset-engine/rulesets-api/` },
					{ label: "WAF managed rules docs", href: `${DOCS}/waf/managed-rules/` },
				],
			};
		case "intel":
			return {
				label: "IP and ASN intelligence",
				dash: [{ label: "Security Center Investigate", href: dashAccount(ctx, "security-center/investigate") }],
				docs: [{ label: "Investigate docs", href: `${DOCS}/security-center/investigate/investigate-threats/` }],
			};
		case "threat_events":
			return {
				label: "Cloudforce One Threat Events",
				dash: [{ label: "Threat Events", href: dashAccount(ctx, "security-center/threat-intelligence/threat-events") }],
				docs: [{ label: "Cloudforce One docs", href: `${DOCS}/security-center/cloudforce-one/` }],
			};
		case "zero_wire":
			return {
				label: "Radar Zero Wire briefing and CVE record",
				dash: [
					{ label: "Zero Wire on Radar", href: "https://radar.cloudflare.com/zero-wire" },
					{ label: "CVEs on Radar", href: "https://radar.cloudflare.com/zero-wire/cves" },
				],
				docs: [{ label: "WAF managed rules docs", href: `${DOCS}/waf/managed-rules/` }],
			};
		case "case_history":
			return { label: "Earlier cases in this harness", dash: [], docs: [] };
		default:
			// The Workers deploy one at a time, so the orchestrator may store a source this
			// version does not know yet: show its name instead of failing the page.
			return { label: String(source), dash: [], docs: [] };
	}
}

export function sourceLinkList(ctx: LinkContext, source: EvidenceSource): SafeHtml {
	const links = sourceLinks(ctx, source);
	return html`<span class="links">${[...links.dash, ...links.docs].map((l) => ext(l.href, l.label))}</span>`;
}

/** Item-specific links: a Radar page for an ASN looked up by the intel collector. */
export function itemLinks(item: Pick<EvidenceItem, "id" | "request">): Array<{ label: string; href: string }> {
	const asn = /^asnIntel (\d{1,10})$/.exec(item.request)?.[1];
	return asn ? [{ label: `AS${asn} on Radar`, href: `https://radar.cloudflare.com/as${asn}` }] : [];
}

/** Hosts whose URLs may become links when they appear in evidence or briefings. */
const TRUSTED_HOSTS = [/^(?:[a-z0-9-]+\.)*cloudflare\.com$/, /^(?:www\.)?cve\.org$/, /^nvd\.nist\.gov$/, /^(?:www\.)?cisa\.gov$/];

/** True for an https URL with no credentials on a trusted host. */
export function isTrustedUrl(value: string): boolean {
	let url: URL;
	try {
		url = new URL(value);
	} catch {
		return false;
	}
	if (url.protocol !== "https:" || url.username || url.password) return false;
	return TRUSTED_HOSTS.some((h) => h.test(url.hostname));
}

const URL_IN_TEXT = /https:\/\/[^\s"'<>\\`)]+/g;

/** Escapes text and turns trusted https URLs in it into external links. */
export function linkify(text: string): SafeHtml {
	const parts: Array<string | SafeHtml> = [];
	let last = 0;
	for (const match of text.matchAll(URL_IN_TEXT)) {
		const url = match[0].replace(/[.,;:]+$/, "");
		const start = match.index!;
		if (!isTrustedUrl(url)) continue;
		parts.push(text.slice(last, start), ext(url, url, "ext inline"));
		last = start + url.length;
	}
	parts.push(text.slice(last));
	return html`${parts}`;
}

/** The case's CVE on Radar, or null when the case has no valid CVE ID. */
export function cveLink(view: Pick<CaseView, "zeroWire">): SafeHtml | null {
	const cveId = view.zeroWire?.cveId;
	const url = cveId ? radarCveUrl(cveId) : null;
	return cveId && url ? ext(url, cveId) : null;
}

/** The case's Zero Wire briefing (validated as a Radar Zero Wire URL when the case opened). */
export function briefingLink(view: Pick<CaseView, "zeroWire">): SafeHtml | null {
	const url = view.zeroWire?.briefingUrl;
	return url && isTrustedUrl(url) ? ext(url, url, "ext inline") : null;
}
