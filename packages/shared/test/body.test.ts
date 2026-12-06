import { describe, expect, it } from "vite-plus/test";
import { readTextCapped, truncateUtf8, utf8Length } from "../src/body.ts";

/** A body that yields `chunks` chunks of `size` bytes, and records whether it was cancelled. */
function stream(chunks: number, size: number, headers: Record<string, string> = {}) {
	const state = { cancelled: false, pulled: 0 };
	const body = new ReadableStream<Uint8Array>({
		pull(controller) {
			if (state.pulled >= chunks) return controller.close();
			state.pulled++;
			controller.enqueue(new Uint8Array(size).fill(0x61));
		},
		cancel() {
			state.cancelled = true;
		},
	});
	return { source: new Response(body, { headers }), state };
}

describe("readTextCapped", () => {
	it("reads a body within the limit", async () => {
		const { source } = stream(2, 10);
		expect(await readTextCapped(source, 20)).toEqual({ ok: true, text: "a".repeat(20), bytes: 20 });
	});

	it("stops and cancels a body with no Content-Length as soon as it passes the limit", async () => {
		const { source, state } = stream(1000, 1024);
		expect(await readTextCapped(source, 4096)).toEqual({ ok: false, reason: "too_large" });
		expect(state.cancelled).toBe(true);
		// It read just past the limit, not the whole 1000 chunks.
		expect(state.pulled).toBeLessThan(10);
	});

	it("refuses a declared Content-Length over the limit without reading", async () => {
		const { source, state } = stream(1, 10, { "Content-Length": "100000" });
		expect(await readTextCapped(source, 1000)).toEqual({ ok: false, reason: "too_large" });
		expect(state.pulled).toBe(0);
	});

	it("counts bytes, not characters", async () => {
		// "é" is 2 bytes in UTF-8: 600 of them are 1200 bytes but only 600 characters.
		const text = "é".repeat(600);
		expect(await readTextCapped(new Response(text), 1000)).toEqual({ ok: false, reason: "too_large" });
		expect(await readTextCapped(new Response(text), 1200)).toEqual({ ok: true, text, bytes: 1200 });
	});

	it("reads an empty body", async () => {
		expect(await readTextCapped(new Response(null), 10)).toEqual({ ok: true, text: "", bytes: 0 });
	});
});

describe("truncateUtf8", () => {
	it("leaves a string that fits unchanged", () => expect(truncateUtf8("abc", 3)).toBe("abc"));

	it("never splits a multibyte character", () => {
		// "a" is 1 byte, "é" 2 and "€" 3: a 4-byte cut keeps "aé" (3 bytes) and drops the "€".
		const cut = truncateUtf8("aé€", 4);
		expect(cut).toBe("aé");
		expect(utf8Length(cut)).toBeLessThanOrEqual(4);
		expect(truncateUtf8("€€", 2)).toBe("");
	});
});
