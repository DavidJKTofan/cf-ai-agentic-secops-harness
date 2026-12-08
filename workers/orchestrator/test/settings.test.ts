// Case settings: invalid values fail the Workflow's first step loudly instead of quietly
// changing what a case does.
import { describe, expect, it } from "vitest";
import { readCaseSettings } from "../src/settings.ts";

describe("readCaseSettings", () => {
	it("reads allowed templates, ignoring blanks and repeats", () => {
		const settings = readCaseSettings({ ALLOWED_TEMPLATES: " T1_ratelimit_fingerprint_path, ,T1_ratelimit_fingerprint_path" });
		expect(settings.allowedTemplates).toEqual(["T1_ratelimit_fingerprint_path"]);
	});

	it("refuses a misspelled template ID instead of dropping it", () => {
		expect(() => readCaseSettings({ ALLOWED_TEMPLATES: "T1_ratelimit_fingerprint" })).toThrow(/unknown template IDs: T1_ratelimit_fingerprint/);
	});

	it("refuses decision timeouts longer than the broker keeps a dry run (7 days)", () => {
		expect(() => readCaseSettings({ APPROVAL_TIMEOUT: "8 days" })).toThrow(/APPROVAL_TIMEOUT must be at most 7 days/);
		expect(() => readCaseSettings({ PROMOTION_TIMEOUT: "8 days" })).toThrow(/PROMOTION_TIMEOUT must be at most 7 days/);
		expect(readCaseSettings({ APPROVAL_TIMEOUT: "7 days" }).approvalTimeout).toBe("7 days");
	});
});
