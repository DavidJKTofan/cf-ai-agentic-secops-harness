// Case settings: invalid values fail the Workflow's first step loudly instead of quietly
// changing what a case does.
import { describe, expect, it } from "vitest";
import { CLAIM_CHECK_MODELS } from "../src/analyze/claim-check.ts";
import { readCaseSettings } from "../src/settings.ts";

describe("readCaseSettings", () => {
	it("reads allowed templates, ignoring blanks and repeats", () => {
		const settings = readCaseSettings({ ALLOWED_TEMPLATES: " T1_ratelimit_fingerprint_path, ,T1_ratelimit_fingerprint_path" });
		expect(settings.allowedTemplates).toEqual(["T1_ratelimit_fingerprint_path"]);
	});

	it("refuses a misspelled template ID instead of dropping it", () => {
		expect(() => readCaseSettings({ ALLOWED_TEMPLATES: "T1_ratelimit_fingerprint" })).toThrow(/unknown template IDs: T1_ratelimit_fingerprint/);
	});

	it("leaves the claim check off unless a model it knows is named", () => {
		expect(readCaseSettings({}).aiClaimCheckModel).toBe("");
		expect(readCaseSettings({ AI_CLAIM_CHECK_MODEL: " " }).aiClaimCheckModel).toBe("");
		for (const model of CLAIM_CHECK_MODELS) expect(readCaseSettings({ AI_CLAIM_CHECK_MODEL: model }).aiClaimCheckModel).toBe(model);
		// Clef-flash reads only 24,000 tokens, and a chat model answers with text.
		for (const model of ["@cf/cloudflare/clef-flash", "clef-2", "@cf/meta/llama-3.3-70b-instruct-fp8-fast"]) {
			expect(() => readCaseSettings({ AI_CLAIM_CHECK_MODEL: model }), model).toThrow(/AI_CLAIM_CHECK_MODEL must be empty \(off\) or one of/);
		}
	});

	it("refuses decision timeouts longer than the broker keeps a dry run (7 days)", () => {
		expect(() => readCaseSettings({ APPROVAL_TIMEOUT: "8 days" })).toThrow(/APPROVAL_TIMEOUT must be at most 7 days/);
		expect(() => readCaseSettings({ PROMOTION_TIMEOUT: "8 days" })).toThrow(/PROMOTION_TIMEOUT must be at most 7 days/);
		expect(readCaseSettings({ APPROVAL_TIMEOUT: "7 days" }).approvalTimeout).toBe("7 days");
	});
});
