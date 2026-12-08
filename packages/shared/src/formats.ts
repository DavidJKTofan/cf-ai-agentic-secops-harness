// Input formats checked at every trust boundary. Anything that ends up in a rule
// expression, an API path or a GraphQL variable passes one of these first.

/** Cloudflare zone, account, ruleset and rule IDs. */
export const HEX32 = /^[0-9a-f]{32}$/;
export const SHA256_HEX = /^[0-9a-f]{64}$/;
export const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const CVE_ID = /^CVE-\d{4}-\d{4,7}$/;
/** JA4 TLS fingerprint, for example t13d1516h2_8daaf6152771_e5627efa2ab1. */
export const JA4 = /^[tqd][0-9a-z]{2}[di][0-9]{4}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$/;
/** A URL path the harness may put in a rule: no quotes, spaces, backslashes or query strings. */
export const SAFE_PATH = /^\/[A-Za-z0-9._~\-/]{0,200}$/;
/**
 * A SAFE_PATH that names one path exactly: no trailing slash (which the harness reads as a
 * prefix) and no empty segments. "/" alone is the home page.
 */
export const EXACT_PATH = /^(?=.{1,201}$)(?:\/|(?:\/[A-Za-z0-9._~-]+)+)$/;
/** A lowercase DNS hostname, as Cloudflare reports it in analytics (for example www.example.com). */
export const HOSTNAME = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/;
export const ZERO_WIRE_PREFIX = "https://radar.cloudflare.com/zero-wire";
/** Cloudflare docs link to briefings under /security/zero-wire/, which redirects to /zero-wire/. */
const ZERO_WIRE_SECURITY_PREFIX = "https://radar.cloudflare.com/security/zero-wire";
/**
 * Radar's Zero Wire JSON Feed: every briefing, with a published schema
 * (https://radar.cloudflare.com/zero-wire/feed/schema.json). Unlike the briefing pages,
 * it answers non-browser clients, so the broker reads briefings from here.
 */
export const ZERO_WIRE_FEED_URL = "https://radar.cloudflare.com/zero-wire/feed?format=json";
/** Every rule the harness creates starts its description with this. The broker refuses any other rule. */
export const HARNESS_PREFIX = "[secops-harness]";

export const isZoneId = (v: unknown): v is string => typeof v === "string" && HEX32.test(v);
export const isRuleId = isZoneId;
export const isUuid = (v: unknown): v is string => typeof v === "string" && UUID.test(v);

/** Parses a comma-separated list of zone IDs from a variable, dropping anything malformed. */
export function parseZoneList(value: string | undefined): string[] {
	return (value ?? "")
		.split(",")
		.map((z) => z.trim().toLowerCase())
		.filter(isZoneId);
}

/**
 * Accepts only URLs in Radar's Zero Wire section on radar.cloudflare.com. Parsing first
 * means `https://radar.cloudflare.com.evil.example/zero-wire` and userinfo tricks fail.
 */
export function isZeroWireUrl(value: unknown): value is string {
	if (typeof value !== "string" || value.length > 300) return false;
	let url: URL;
	try {
		url = new URL(value);
	} catch {
		return false;
	}
	const path = url.pathname.replace(/^\/security(?=\/zero-wire(\/|$))/, "");
	return (
		url.protocol === "https:" &&
		url.hostname === "radar.cloudflare.com" &&
		url.port === "" &&
		url.username === "" &&
		url.password === "" &&
		(path === "/zero-wire" || path.startsWith("/zero-wire/")) &&
		(value.startsWith(ZERO_WIRE_PREFIX) || value.startsWith(ZERO_WIRE_SECURITY_PREFIX))
	);
}

const BRIEFING_PATH = /^(?:\/security)?\/zero-wire\/([A-Za-z0-9][A-Za-z0-9-]{0,120})\/?$/;
const NOT_BRIEFINGS = new Set(["feed", "rss"]);

/**
 * The briefing's slug (its identity in the feed) from a briefing URL such as
 * https://radar.cloudflare.com/zero-wire/nginx2root. Null for the hub page, the feeds,
 * a query string or anything outside Zero Wire.
 */
export function zeroWireSlug(value: unknown): string | null {
	if (!isZeroWireUrl(value)) return null;
	const url = new URL(value);
	if (url.search !== "" || url.hash !== "") return null;
	const slug = BRIEFING_PATH.exec(url.pathname)?.[1]?.toLowerCase() ?? null;
	return slug && !NOT_BRIEFINGS.has(slug) ? slug : null;
}

export function isIsoDate(v: unknown): v is string {
	return typeof v === "string" && /^\d{4}-\d{2}-\d{2}T/.test(v) && !Number.isNaN(Date.parse(v));
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const IPV6 = /^[0-9a-f:]{2,39}$/i;

export function isIp(v: unknown): v is string {
	if (typeof v !== "string") return false;
	if (IPV4.test(v)) return true;
	return IPV6.test(v) && v.includes(":") && (v.match(/::/g)?.length ?? 0) <= 1;
}
