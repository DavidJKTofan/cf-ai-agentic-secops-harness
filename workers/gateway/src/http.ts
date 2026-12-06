// Small request helpers: bounded body reads, same-origin checks and plain responses.
import { readTextCapped } from "@secops/shared";

/** Reads at most `max` bytes of the body. Returns null when the body is larger. */
export async function readCapped(request: Request, max: number): Promise<string | null> {
	const result = await readTextCapped(request, max);
	return result.ok ? result.text : null;
}

/** Parses a urlencoded form of at most `max` bytes. */
export async function readForm(request: Request, max: number): Promise<URLSearchParams | null> {
	const type = request.headers.get("Content-Type") ?? "";
	if (!type.toLowerCase().startsWith("application/x-www-form-urlencoded")) return null;
	const body = await readCapped(request, max);
	return body === null ? null : new URLSearchParams(body);
}

/**
 * A state-changing request must come from a page of this gateway.
 *
 * Browsers that send Fetch Metadata say where a request came from in Sec-Fetch-Site; it
 * must be same-origin. They may also send `Origin: null` on a same-origin form POST (under
 * a no-referrer policy, for example), so "null" is accepted only alongside same-origin.
 * Without Sec-Fetch-Site, Origin must name this gateway exactly.
 */
export function isSameOrigin(request: Request): boolean {
	const origin = request.headers.get("Origin");
	const ownOrigin = new URL(request.url).origin;
	const site = request.headers.get("Sec-Fetch-Site");
	if (site !== null) return site === "same-origin" && (origin === null || origin === "null" || origin === ownOrigin);
	return origin === ownOrigin;
}

export function json(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json; charset=utf-8" } });
}

export function text(body: string, status: number, headers: Record<string, string> = {}): Response {
	return new Response(body, { status, headers: { "Content-Type": "text/plain; charset=utf-8", ...headers } });
}

export function redirect(location: string): Response {
	return new Response(null, { status: 303, headers: { Location: location } });
}
