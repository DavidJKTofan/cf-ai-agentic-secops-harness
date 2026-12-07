// Deleting a case: only admins, only from this site, only after typing the case's short ID,
// and the actor always comes from Access. The orchestrator decides whether the case may go.
import { createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import worker from "../src/index.ts";
import { accessToken } from "./access-keys.ts";
import { ADMIN } from "./bindings.ts";
import { deleteCalls, fake, form, ORIGIN, request, seeded } from "./helpers.ts";

const closed = { status: "closed" as const, outcome: "report_only" as const, closedAt: new Date().toISOString(), pending: [] };
const confirmFor = (caseId: string, extra: Record<string, string> = {}) => form({ confirm: caseId.slice(0, 8), ...extra });

describe("the delete page", () => {
	it("shows admins what will be deleted and asks them to type the short ID", async () => {
		const { view } = await seeded(closed);
		const response = await request(`/cases/${view.id}/delete`, { as: ADMIN });
		expect(response.status).toBe(200);
		const body = await response.text();
		expect(body).toContain(`Delete case <code>${view.id.slice(0, 8)}</code>`);
		expect(body).toContain("1 proposal");
		expect(body).toContain("cannot be undone");
		expect(body).toContain(`action="/cases/${view.id}/delete"`);
		expect(body).toContain('name="confirm"');
		expect(body).toContain('class="danger"');
		expect(response.headers.get("Refresh")).toBeNull();
		expect(body).not.toContain('http-equiv="refresh"');
	});

	it("shows why a case cannot be deleted, without a form", async () => {
		const open = await seeded();
		const openBody = await (await request(`/cases/${open.view.id}/delete`, { as: ADMIN })).text();
		expect(openBody).toContain("Only closed cases can be deleted");
		expect(openBody).not.toContain('name="confirm"');

		const { view } = await seeded(closed);
		await fake().__deleteResult(view.id, { deleted: false, reason: "Rule abc that this case applied is still live" });
		const body = await (await request(`/cases/${view.id}/delete`, { as: ADMIN })).text();
		expect(body).toContain("Rule abc that this case applied is still live");
		expect(body).not.toContain('name="confirm"');
	});

	it("offers the Delete link only to admins, and only on closed cases", async () => {
		const { view } = await seeded(closed);
		const link = `href="/cases/${view.id}/delete"`;
		expect(await (await request(`/cases/${view.id}`, { as: ADMIN })).text()).toContain(link);
		expect(await (await request(`/cases/${view.id}`)).text()).not.toContain(link);
		const open = await seeded();
		expect(await (await request(`/cases/${open.view.id}`, { as: ADMIN })).text()).not.toContain(`href="/cases/${open.view.id}/delete"`);
	});

	it("refuses non-admins, without Access, unknown cases and other methods", async () => {
		const { view } = await seeded(closed);
		expect((await request(`/cases/${view.id}/delete`)).status).toBe(403);
		expect((await request(`/cases/${view.id}/delete`, { as: null })).status).toBe(403);
		expect((await request(`/cases/${crypto.randomUUID()}/delete`, { as: ADMIN })).status).toBe(404);
		expect((await request(`/cases/${view.id}/delete`, { as: ADMIN, method: "PUT" })).status).toBe(405);
	});
});

describe("deleting a case", () => {
	it("deletes as the Access user, never as a form field says, and says so on the list", async () => {
		const { view } = await seeded(closed);
		const response = await request(`/cases/${view.id}/delete`, { as: "Admin@Example.com", ...confirmFor(view.id, { actor: "mallory@example.com" }) });
		expect(response.status).toBe(303);
		expect(response.headers.get("Location")).toBe(`/cases?deleted=${view.id.slice(0, 8)}`);
		expect(await deleteCalls(view.id)).toEqual([{ method: "deleteCase", caseId: view.id, actor: ADMIN }]);

		const list = await (await request(`/cases?deleted=${view.id.slice(0, 8)}`)).text();
		expect(list).toContain(`Case ${view.id.slice(0, 8)} and everything stored for it were deleted.`);
		expect(await (await request(`/cases?deleted=<b>x</b>`)).text()).not.toContain("were deleted");
	});

	it("needs the short ID typed to confirm", async () => {
		const { view } = await seeded(closed);
		for (const confirm of ["", "deadbeef", view.id.slice(0, 7)]) {
			const response = await request(`/cases/${view.id}/delete`, { as: ADMIN, ...form({ confirm }) });
			expect(response.status).toBe(400);
			expect(await response.text()).toContain(`Type ${view.id.slice(0, 8)} in the box`);
		}
		expect((await request(`/cases/${view.id}/delete`, { as: ADMIN, ...form({ confirm: view.id.toUpperCase() }) })).status).toBe(303);
	});

	it.each([
		["no Origin and no Fetch Metadata", { Origin: null, "Sec-Fetch-Site": null }],
		["another Origin", { Origin: "https://evil.example" }],
		["a cross-site fetch", { "Sec-Fetch-Site": "cross-site" }],
		["a same-site fetch from a sibling subdomain", { Origin: "https://other.example.com", "Sec-Fetch-Site": "same-site" }],
		["Origin null without Fetch Metadata", { Origin: "null", "Sec-Fetch-Site": null }],
	])("refuses %s with 403 (CSRF)", async (_name, changes) => {
		const { view } = await seeded(closed);
		const init = confirmFor(view.id);
		const headers = new Headers(init.headers);
		for (const [name, value] of Object.entries(changes)) {
			if (value === null) headers.delete(name);
			else headers.set(name, value);
		}
		const response = await request(`/cases/${view.id}/delete`, { as: ADMIN, ...init, headers });
		expect(response.status).toBe(403);
		expect(await deleteCalls(view.id)).toEqual([]);
	});

	it("refuses non-admins before reading the form", async () => {
		const { view } = await seeded(closed);
		expect((await request(`/cases/${view.id}/delete`, confirmFor(view.id))).status).toBe(403);
		expect(await deleteCalls(view.id)).toEqual([]);
	});

	it("shows the orchestrator's reason when it refuses", async () => {
		const { view } = await seeded(closed);
		await fake().__deleteResult(view.id, { deleted: false, reason: "The case changed while it was being deleted; try again." });
		const response = await request(`/cases/${view.id}/delete`, { as: ADMIN, ...confirmFor(view.id) });
		expect(response.status).toBe(409);
		expect(await response.text()).toContain("The case was not deleted: The case changed while it was being deleted; try again.");
	});
});

describe("configuration", () => {
	it("lets nobody delete when ADMINS is empty", async () => {
		const { view } = await seeded(closed);
		const init = confirmFor(view.id);
		const headers = new Headers(init.headers);
		headers.set("Cf-Access-Jwt-Assertion", await accessToken(ADMIN));
		const ctx = createExecutionContext();
		const req = new Request(`${ORIGIN}/cases/${view.id}/delete`, { ...init, headers }) as Request<unknown, IncomingRequestCfProperties>;
		const response = await worker.fetch(req, { ...env, ADMINS: "" }, ctx);
		await waitOnExecutionContext(ctx);
		expect(response.status).toBe(403);
		expect(await response.text()).toContain("SECOPS_ADMINS");
		expect(await deleteCalls(view.id)).toEqual([]);
	});
});
