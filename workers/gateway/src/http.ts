// Small request helpers: bounded body reads, same-origin checks and plain responses.

/** Reads at most `max` bytes of the body. Returns null when the body is larger. */
export async function readCapped(request: Request, max: number): Promise<string | null> {
	const declared = Number(request.headers.get("Content-Length") ?? "0");
	if (declared > max) return null;
	if (!request.body) return "";
	const reader = request.body.getReader();
	const chunks: Uint8Array[] = [];
	let size = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		size += value.byteLength;
		if (size > max) {
			await reader.cancel();
			return null;
		}
		chunks.push(value);
	}
	const bytes = new Uint8Array(size);
	let offset = 0;
	for (const chunk of chunks) {
		bytes.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return new TextDecoder().decode(bytes);
}

/** Parses a urlencoded form of at most `max` bytes. */
export async function readForm(request: Request, max: number): Promise<URLSearchParams | null> {
	const type = request.headers.get("Content-Type") ?? "";
	if (!type.toLowerCase().startsWith("application/x-www-form-urlencoded")) return null;
	const body = await readCapped(request, max);
	return body === null ? null : new URLSearchParams(body);
}

/**
 * A state-changing request must come from a page of this gateway. Browsers send Origin
 * on every POST; Sec-Fetch-Site, where sent, must say same-origin too.
 */
export function isSameOrigin(request: Request): boolean {
	const origin = request.headers.get("Origin");
	if (!origin || origin !== new URL(request.url).origin) return false;
	const site = request.headers.get("Sec-Fetch-Site");
	return site === null || site === "same-origin";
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
