// Redaction before anything is stored or shown to a model. Evidence comes from APIs and
// web pages, and an attacker can influence parts of it, so credential-shaped data is
// removed by key name and by value shape, at any depth.

const SECRET_KEY = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api[-_]?key|apikey|token|access[-_]?token|refresh[-_]?token|id[-_]?token|secret|client[-_]?secret|password|passwd|jwt|cf-access-jwt-assertion|session(id)?|private[-_]?key)$/i;

const VALUE_PATTERNS: Array<[RegExp, string]> = [
	// JSON Web Tokens, including Access JWTs.
	[/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "[redacted-jwt]"],
	// Bearer and Basic credentials.
	[/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, "$1 [redacted]"],
	// PEM private keys.
	[/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, "[redacted-private-key]"],
	// AWS access key IDs.
	[/\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, "[redacted-aws-key]"],
	// Credentials in query strings or form bodies.
	[/\b(api[_-]?key|access[_-]?token|token|secret|password|passwd|sig|signature)=([^&\s"'<>]+)/gi, "$1=[redacted]"],
	// Cloudflare API tokens and similar 40-character mixed-case secrets (hex hashes are left alone).
	[/\b(?=[A-Za-z0-9_-]{40}\b)(?=[A-Za-z0-9_-]*[A-Z])(?=[A-Za-z0-9_-]*[a-z])(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{40}\b/g, "[redacted-token]"],
];

export function redactString(value: string): string {
	let out = value;
	for (const [pattern, replacement] of VALUE_PATTERNS) out = out.replace(pattern, replacement);
	return out;
}

/** Returns a deep copy with secret keys masked and credential-shaped strings replaced. */
export function redact<T>(value: T, depth = 0): T {
	if (depth > 32) return "[redacted-depth]" as T;
	if (typeof value === "string") return redactString(value) as T;
	if (Array.isArray(value)) return value.map((v) => redact(v, depth + 1)) as T;
	if (value && typeof value === "object") {
		const out: Record<string, unknown> = {};
		for (const [k, v] of Object.entries(value)) out[k] = SECRET_KEY.test(k) ? "[redacted]" : redact(v, depth + 1);
		return out as T;
	}
	return value;
}

/**
 * Plain text from an HTML page, for summaries: scripts, styles and tags removed,
 * entities for the common characters decoded, whitespace collapsed.
 */
export function htmlToText(html: string, maxChars: number): string {
	const text = html
		.replace(/<(script|style|noscript|template)[\s\S]*?<\/\1>/gi, " ")
		.replace(/<!--[\s\S]*?-->/g, " ")
		.replace(/<[^>]+>/g, " ")
		.replace(/&nbsp;/g, " ")
		.replace(/&lt;/g, "<")
		.replace(/&gt;/g, ">")
		.replace(/&quot;/g, '"')
		.replace(/&#39;/g, "'")
		.replace(/&amp;/g, "&")
		.replace(/\s+/g, " ")
		.trim();
	return redactString(text).slice(0, maxChars);
}
