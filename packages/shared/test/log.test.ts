// Structured logs: one JSON line per event, and secret-looking fields never printed.
import { afterEach, describe, expect, it, vi } from "vitest";
import { log } from "../src/log.ts";

afterEach(() => vi.restoreAllMocks());

describe("log", () => {
	it("writes one JSON line with the case ID", () => {
		const out = vi.spyOn(console, "log").mockImplementation(() => {});
		log.info("case opened", { caseId: "c1", step: "intake" });
		const line = JSON.parse(out.mock.calls[0]![0] as string);
		expect(line).toMatchObject({ level: "info", message: "case opened", caseId: "c1", step: "intake" });
	});

	it("redacts fields that could carry tokens, JWTs, signatures or keys", () => {
		const out = vi.spyOn(console, "error").mockImplementation(() => {});
		log.error("failed", {
			token: "t-123",
			cfWriteToken: "t-456",
			authorization: "Bearer x",
			assertion: "eyJ...",
			jwt: "eyJ...",
			sig: "abc",
			approvalKey: "k",
			cookie: "CF_Authorization=x",
			reason: "kept",
		});
		const line = JSON.parse(out.mock.calls[0]![0] as string);
		for (const key of ["token", "cfWriteToken", "authorization", "assertion", "jwt", "sig", "approvalKey", "cookie"]) expect(line[key], key).toBe("[redacted]");
		expect(line.reason).toBe("kept");
	});
});
