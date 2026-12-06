// Decisions: the approver comes from Access, the signature covers the exact stored
// request, and nothing reaches the orchestrator unless every check passes.
import { createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { APPROVAL_TTL_MS, verifyApproval } from "@secops/shared";
import worker from "../src/index.ts";
import { accessToken } from "./access-keys.ts";
import { TEST_APPROVAL_KEY } from "./bindings.ts";
import { decideCalls, fake, form, ORIGIN, request, seeded } from "./helpers.ts";

const decision = (p: { id: string; stage: string; requestSha256: string }, extra: Record<string, string> = {}) => ({
	proposalId: p.id,
	stage: p.stage,
	requestSha256: p.requestSha256,
	decision: "approve",
	...extra,
});

describe("approving a proposal", () => {
	it("signs the stored request as the Access user, never as a form field says", async () => {
		const { view, proposal } = await seeded();
		const before = Date.now();
		const response = await request(`/cases/${view.id}/decide`, {
			as: "Bob@Example.com",
			...form(decision(proposal, { approver: "mallory@example.com", note: "Matches the login spike" })),
		});
		expect(response.status).toBe(303);
		expect(response.headers.get("Location")).toBe(`/cases/${view.id}?decided=approve`);

		const [call] = await decideCalls(view.id);
		expect(call!.note).toBe("Matches the login spike");
		const approval = call!.approval;
		expect(approval).toMatchObject({
			caseId: view.id,
			proposalId: proposal.id,
			stage: "log",
			decision: "approve",
			requestSha256: proposal.requestSha256,
			approver: "bob@example.com",
		});
		const expires = Date.parse(approval.expiresAt);
		expect(expires).toBeGreaterThanOrEqual(before + APPROVAL_TTL_MS);
		expect(expires).toBeLessThanOrEqual(Date.now() + APPROVAL_TTL_MS);
		// The broker verifies with the same key; any change to a field breaks it.
		expect(await verifyApproval(TEST_APPROVAL_KEY, approval)).toBe(true);
		expect(await verifyApproval(TEST_APPROVAL_KEY, { ...approval, approver: "mallory@example.com" })).toBe(false);
	});

	it("signs a rejection the same way", async () => {
		const { view, proposal } = await seeded();
		const response = await request(`/cases/${view.id}/decide`, form(decision(proposal, { decision: "reject" })));
		expect(response.headers.get("Location")).toBe(`/cases/${view.id}?decided=reject`);
		const [call] = await decideCalls(view.id);
		expect(call!.approval.decision).toBe("reject");
		expect(await verifyApproval(TEST_APPROVAL_KEY, call!.approval)).toBe(true);
	});
});

describe("refusing a decision", () => {
	it("refuses with 409 when the stored request changed after the page was loaded", async () => {
		const { view, proposal } = await seeded();
		const response = await request(`/cases/${view.id}/decide`, form(decision({ ...proposal, requestSha256: "e".repeat(64) })));
		expect(response.status).toBe(409);
		expect(await response.text()).toContain("changed after you loaded the page");
		expect(await decideCalls(view.id)).toEqual([]);
	});

	it("refuses a proposal that is not waiting for a decision, or failed its dry run", async () => {
		const { view, proposal } = await seeded({ status: "logging" });
		await fake().__seed({ ...view, pending: [] });
		expect((await request(`/cases/${view.id}/decide`, form(decision(proposal)))).status).toBe(409);
		expect((await request(`/cases/${view.id}/decide`, form(decision({ ...proposal, stage: "block" })))).status).toBe(409);
		expect(await decideCalls(view.id)).toEqual([]);

		const failed = await seeded({}, { dryRunOk: false, dryRunError: "[E_UPSTREAM] Cloudflare API rejected the rule" });
		const response = await request(`/cases/${failed.view.id}/decide`, form(decision(failed.proposal)));
		expect(response.status).toBe(409);
		expect(await response.text()).toContain("did not pass its dry run");
		expect(await decideCalls(failed.view.id)).toEqual([]);
	});

	/** The browser form post with some headers replaced (a string) or removed (null). */
	const postWith = (proposal: { id: string; stage: string; requestSha256: string }, changes: Record<string, string | null>) => {
		const init = form(decision(proposal));
		const headers = new Headers(init.headers);
		for (const [name, value] of Object.entries(changes)) {
			if (value === null) headers.delete(name);
			else headers.set(name, value);
		}
		return { ...init, headers };
	};

	it.each([
		["no Origin and no Fetch Metadata", { Origin: null, "Sec-Fetch-Site": null }],
		["another Origin", { Origin: "https://evil.example" }],
		["another Origin without Fetch Metadata", { Origin: "https://evil.example", "Sec-Fetch-Site": null }],
		["a cross-site fetch", { "Sec-Fetch-Site": "cross-site" }],
		["a same-site fetch from a sibling subdomain", { Origin: "https://other.example.com", "Sec-Fetch-Site": "same-site" }],
		["Origin null from a cross-site page (sandboxed frame)", { Origin: "null", "Sec-Fetch-Site": "cross-site" }],
		["Origin null without Fetch Metadata", { Origin: "null", "Sec-Fetch-Site": null }],
	])("refuses %s with 403 (CSRF)", async (_name, changes) => {
		const { view, proposal } = await seeded();
		const response = await request(`/cases/${view.id}/decide`, postWith(proposal, changes));
		expect(response.status).toBe(403);
		expect(await decideCalls(view.id)).toEqual([]);
	});

	it.each([
		// What browsers send on a same-origin form post from a page with Referrer-Policy: no-referrer.
		["Origin null with Sec-Fetch-Site same-origin", { Origin: "null" }],
		// Older browsers send no Fetch Metadata; the Origin alone must match.
		["a matching Origin without Fetch Metadata", { "Sec-Fetch-Site": null }],
	])("accepts %s", async (_name, changes) => {
		const { view, proposal } = await seeded();
		const response = await request(`/cases/${view.id}/decide`, postWith(proposal, changes));
		expect(response.status).toBe(303);
		expect(await decideCalls(view.id)).toHaveLength(1);
	});

	it("refuses without Access, and refuses malformed forms", async () => {
		const { view, proposal } = await seeded();
		expect((await request(`/cases/${view.id}/decide`, { as: null, ...form(decision(proposal)) })).status).toBe(403);
		expect((await request(`/cases/${view.id}/decide`, form(decision(proposal, { decision: "maybe" })))).status).toBe(400);
		expect((await request(`/cases/${view.id}/decide`, form(decision(proposal, { requestSha256: "short" })))).status).toBe(400);
		expect((await request(`/cases/${view.id}/decide`, { ...form(decision(proposal)), method: "GET", body: null })).status).toBe(405);
		expect(await decideCalls(view.id)).toEqual([]);
	});

	it("shows the orchestrator's reason when it refuses, for example four-eyes", async () => {
		const { view, proposal } = await seeded({ openedBy: "bob@example.com" });
		await fake().__decideResult(view.id, { accepted: false, reason: "four-eyes: the person who opened the case cannot approve it" });
		const response = await request(`/cases/${view.id}/decide`, form(decision(proposal)));
		expect(response.status).toBe(409);
		expect(await response.text()).toContain("four-eyes: the person who opened the case cannot approve it");
	});
});

describe("configuration", () => {
	async function decideWith(overrides: Partial<Env>, as: string) {
		const { view, proposal } = await seeded();
		const init = form(decision(proposal));
		const headers = new Headers(init.headers);
		headers.set("Cf-Access-Jwt-Assertion", await accessToken(as));
		const ctx = createExecutionContext();
		const req = new Request(`${ORIGIN}/cases/${view.id}/decide`, { ...init, headers }) as Request<unknown, IncomingRequestCfProperties>;
		const response = await worker.fetch(req, { ...env, ...overrides }, ctx);
		await waitOnExecutionContext(ctx);
		return { response, calls: await decideCalls(view.id) };
	}

	it("allows only listed approvers when APPROVERS is set", async () => {
		const refused = await decideWith({ APPROVERS: "carol@example.com, dave@example.com" }, "bob@example.com");
		expect(refused.response.status).toBe(403);
		expect(refused.calls).toEqual([]);
		const allowed = await decideWith({ APPROVERS: "carol@example.com, dave@example.com" }, "Carol@Example.com");
		expect(allowed.response.status).toBe(303);
		expect(allowed.calls[0]!.approval.approver).toBe("carol@example.com");
	});

	it("cannot sign without APPROVAL_KEY", async () => {
		const { response, calls } = await decideWith({ APPROVAL_KEY: "" }, "bob@example.com");
		expect(response.status).toBe(503);
		expect(calls).toEqual([]);
	});
});
