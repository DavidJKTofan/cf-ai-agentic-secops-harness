// Headers on every response. The UI shows attacker-influenced evidence, so the page
// may run no script at all, load nothing from elsewhere, and post forms only to itself.

export const CONTENT_SECURITY_POLICY =
	"default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

const HEADERS: Record<string, string> = {
	"Content-Security-Policy": CONTENT_SECURITY_POLICY,
	"X-Content-Type-Options": "nosniff",
	"Referrer-Policy": "no-referrer",
	"Cross-Origin-Opener-Policy": "same-origin",
	"Cross-Origin-Resource-Policy": "same-origin",
	"Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
	"Strict-Transport-Security": "max-age=31536000",
};

export function withSecurityHeaders(response: Response): Response {
	const out = new Response(response.body, response);
	for (const [name, value] of Object.entries(HEADERS)) out.headers.set(name, value);
	// Case pages change as the Workflow runs and carry evidence: never cache them.
	if (!out.headers.has("Cache-Control")) out.headers.set("Cache-Control", "no-store");
	return out;
}
