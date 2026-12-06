// Bounded body reads for requests and responses. The limit is enforced while the body
// streams in, in bytes, so an oversized or endless body never sits whole in memory.

/** Anything with headers and a body stream: a Request or a Response. */
export interface BodySource {
	headers: Headers;
	body: ReadableStream<Uint8Array> | null;
}

export type CappedText = { ok: true; text: string; bytes: number } | { ok: false; reason: "too_large" };

/**
 * Reads the body as UTF-8 text, at most `maxBytes` bytes. A declared Content-Length over
 * the limit is refused before reading; otherwise the stream is cancelled as soon as the
 * running byte count passes the limit.
 */
export async function readTextCapped(source: BodySource, maxBytes: number): Promise<CappedText> {
	const declared = Number(source.headers.get("Content-Length") ?? "0");
	if (declared > maxBytes) {
		await source.body?.cancel().catch(() => {});
		return { ok: false, reason: "too_large" };
	}
	if (!source.body) return { ok: true, text: "", bytes: 0 };
	const reader = source.body.getReader();
	const chunks: Uint8Array[] = [];
	let size = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		size += value.byteLength;
		if (size > maxBytes) {
			await reader.cancel().catch(() => {});
			return { ok: false, reason: "too_large" };
		}
		chunks.push(value);
	}
	const bytes = new Uint8Array(size);
	let offset = 0;
	for (const chunk of chunks) {
		bytes.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return { ok: true, text: new TextDecoder().decode(bytes), bytes: size };
}

/** Byte length of a string as UTF-8. */
export function utf8Length(value: string): number {
	return new TextEncoder().encode(value).byteLength;
}

/**
 * Cuts a string to at most `maxBytes` bytes of UTF-8 without splitting a character.
 * Returns the string unchanged when it already fits.
 */
export function truncateUtf8(value: string, maxBytes: number): string {
	const encoded = new TextEncoder().encode(value);
	if (encoded.byteLength <= maxBytes) return value;
	// Step back over UTF-8 continuation bytes (10xxxxxx) so the cut lands on a boundary.
	let end = Math.max(0, maxBytes);
	while (end > 0 && ((encoded[end] ?? 0) & 0xc0) === 0x80) end--;
	return new TextDecoder().decode(encoded.subarray(0, end));
}
