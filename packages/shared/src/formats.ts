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
export const ZERO_WIRE_PREFIX = "https://radar.cloudflare.com/zero-wire";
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
 * Accepts only Zero Wire briefing URLs on radar.cloudflare.com. Parsing first means
 * `https://radar.cloudflare.com.evil.example/zero-wire` and userinfo tricks fail.
 */
export function isZeroWireUrl(value: unknown): value is string {
	if (typeof value !== "string" || value.length > 300) return false;
	let url: URL;
	try {
		url = new URL(value);
	} catch {
		return false;
	}
	return (
		url.protocol === "https:" &&
		url.hostname === "radar.cloudflare.com" &&
		url.port === "" &&
		url.username === "" &&
		url.password === "" &&
		(url.pathname === "/zero-wire" || url.pathname.startsWith("/zero-wire/")) &&
		value.startsWith(ZERO_WIRE_PREFIX)
	);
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
