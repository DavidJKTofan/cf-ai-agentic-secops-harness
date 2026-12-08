import { describe, expect, it } from "vite-plus/test";
import {
	APPROVAL_EVENTS,
	approvalEventType,
	requestDigest,
	signApproval,
	verifyApproval,
	type UnsignedApproval,
} from "../src/approval.ts";

const KEY = "k".repeat(48);
const change = {
	zoneId: "0123456789abcdef0123456789abcdef",
	rulesetId: "fedcba9876543210fedcba9876543210",
	baseVersion: "7",
	body: JSON.stringify({ description: "[secops-harness] case 1", action: "log" }),
};

async function unsigned(overrides: Partial<UnsignedApproval> = {}): Promise<UnsignedApproval> {
	return {
		caseId: "6f1c3b8e-6c1a-4c7b-9d55-0e4a3a1f2b10",
		proposalId: "c2b9a1f0-2d3e-4f5a-8b6c-7d8e9f0a1b2c",
		stage: "log",
		decision: "approve",
		requestSha256: await requestDigest(change),
		approver: "alice@example.com",
		expiresAt: "2026-12-05T12:00:00.000Z",
		...overrides,
	};
}

describe("signApproval / verifyApproval", () => {
	it("verifies an approval signed with the same key", async () => {
		const approval = await signApproval(KEY, await unsigned());
		expect(approval.sig).toMatch(/^[0-9a-f]{64}$/);
		expect(await verifyApproval(KEY, approval)).toBe(true);
	});

	it("rejects an approval signed with another key", async () => {
		const approval = await signApproval("x".repeat(48), await unsigned());
		expect(await verifyApproval(KEY, approval)).toBe(false);
	});

	it.each([
		["caseId", "00000000-0000-4000-8000-000000000000"],
		["proposalId", "00000000-0000-4000-8000-000000000001"],
		["stage", "block"],
		["decision", "reject"],
		["requestSha256", "0".repeat(64)],
		["approver", "mallory@example.com"],
		["expiresAt", "2099-01-01T00:00:00.000Z"],
	] as const)("detects a changed %s", async (field, value) => {
		const approval = await signApproval(KEY, await unsigned());
		expect(await verifyApproval(KEY, { ...approval, [field]: value })).toBe(false);
	});

	it("cannot be confused by moving characters between fields", async () => {
		// With a naive "a\nb" join, these two would sign the same bytes.
		const a = await signApproval(KEY, await unsigned({ approver: "a@example.com", expiresAt: "x" }));
		const shifted = { ...a, approver: "a@example.com\nx", expiresAt: "" };
		expect(await verifyApproval(KEY, shifted)).toBe(false);
	});

	it.each(["", "zz", "a".repeat(63), "A".repeat(64)])("treats a malformed signature %j as invalid", async (sig) => {
		const approval = await signApproval(KEY, await unsigned());
		expect(await verifyApproval(KEY, { ...approval, sig })).toBe(false);
	});

	it("refuses keys shorter than 32 characters", async () => {
		await expect(signApproval("short", await unsigned())).rejects.toThrow(/at least 32/);
	});
});

describe("requestDigest", () => {
	it("is stable for the same request", async () => {
		expect(await requestDigest(change)).toBe(await requestDigest({ ...change }));
	});

	it("uses 'new' when there is no rule ID, so create and patch differ", async () => {
		const create = await requestDigest(change);
		const patch = await requestDigest({ ...change, ruleId: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" });
		expect(create).not.toBe(patch);
	});

	it.each(["zoneId", "rulesetId", "baseVersion", "body"] as const)("changes when %s changes", async (field) => {
		const before = await requestDigest(change);
		const after = await requestDigest({ ...change, [field]: `${change[field]} ` });
		expect(after).not.toBe(before);
	});
});

describe("approvalEventType", () => {
	it("maps stages to Workflow event types", () => {
		expect(approvalEventType("log")).toBe(APPROVAL_EVENTS.log);
		expect(approvalEventType("block")).toBe(APPROVAL_EVENTS.next);
		expect(approvalEventType("rollback")).toBe(APPROVAL_EVENTS.next);
		expect(approvalEventType("rollback", { expiryCase: true })).toBe(APPROVAL_EVENTS.rollback);
	});

	it("only produces valid Workflow event type names", () => {
		for (const type of Object.values(APPROVAL_EVENTS)) expect(type).toMatch(/^[a-zA-Z0-9_][a-zA-Z0-9-_]*$/);
	});
});
