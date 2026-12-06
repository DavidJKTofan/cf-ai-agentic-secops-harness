// Headers on every response. The UI shows attacker-influenced evidence, so the page
// may run no script at all, load nothing from elsewhere, and post forms only to itself.

/**
 * The page's Content Security Policy. When an Access session has expired, Access answers a
 * form post with a redirect to the team's login page, and Chrome applies form-action to
 * that redirect, so the team domain is allowed as a form target too.
 */
export function contentSecurityPolicy(accessTeamHost: string | null): string {
	const formAction = accessTeamHost ? `'self' https://${accessTeamHost}` : "'self'";
	return `default-src 'none'; style-src 'self'; img-src 'self'; form-action ${formAction}; frame-ancestors 'none'; base-uri 'none'`;
}

const HEADERS: Record<string, string> = {
	"X-Content-Type-Options": "nosniff",
	// Not no-referrer: under it, browsers send `Origin: null` on same-origin form posts.
	// same-origin still sends nothing to other sites.
	"Referrer-Policy": "same-origin",
	"Cross-Origin-Opener-Policy": "same-origin",
	"Cross-Origin-Resource-Policy": "same-origin",
	"Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
	"Strict-Transport-Security": "max-age=31536000",
};

/** `accessTeamHost` is the validated Access team domain (see teamHost in access.ts), or null. */
export function withSecurityHeaders(response: Response, accessTeamHost: string | null): Response {
	const out = new Response(response.body, response);
	out.headers.set("Content-Security-Policy", contentSecurityPolicy(accessTeamHost));
	for (const [name, value] of Object.entries(HEADERS)) out.headers.set(name, value);
	// Case pages change as the Workflow runs and carry evidence: never cache them.
	if (!out.headers.has("Cache-Control")) out.headers.set("Cache-Control", "no-store");
	return out;
}
