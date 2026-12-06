// The approval UI: what the approver sees, that attacker-influenced text is escaped,
// and the headers that keep the page inert. Also the Zero Wire form.
import { describe, expect, it } from "vitest";
import { CASES_METHODS } from "@secops/shared";
import { contentSecurityPolicy } from "../src/security-headers.ts";
import { TEAM } from "./bindings.ts";
import { lineDiff } from "../src/ui/diff.ts";
import { escapeHtml, html } from "../src/ui/html.ts";
import { fake, form, newZone, openCalls, request, seeded } from "./helpers.ts";

/** The policy for the test team domain (TEAM_DOMAIN in test/bindings.ts). */
const CSP = contentSecurityPolicy(TEAM);

const XSS = `<script>alert("x")</script><img src=x onerror=alert(1)>`;

describe("case page", () => {
	it("shows the finding, cited evidence, the exact request, its diff and a decision form", async () => {
		const { view, proposal } = await seeded();
		const response = await request(`/cases/${view.id}`);
		expect(response.status).toBe(200);
		const page = await response.text();
		expect(page).toContain("credential_attack");
		expect(page).toContain(`href="/cases/${view.id}/evidence/1/ev-security-events"`);
		// Not checked is highlighted with its reason.
		expect(page).toContain('class="status-not_checked"');
		expect(page).toContain("1 item(s) were not checked");
		expect(page).toContain("Intel is not available for this account");
		// The exact body, pretty-printed, and the hash the approver is approving.
		expect(page).toContain("&quot;mitigation_timeout&quot;: 600");
		expect(page).toContain(proposal.requestSha256);
		expect(page).toContain(`<input type="hidden" name="requestSha256" value="${proposal.requestSha256}">`);
		expect(page).toContain("Approve: deploy in Log");
		expect(page).toContain("an absence claim may cite only absence_supported evidence");
	});

	it("escapes attacker-influenced text everywhere and runs no script", async () => {
		const { view } = await seeded(
			{ ref: XSS, outcomeReason: XSS },
			{ rationale: XSS, expectedImpact: XSS, dryRunOk: false, dryRunError: XSS },
		);
		await fake().__seed({
			...view,
			finding: { ...view.finding!, claims: [{ ...view.finding!.claims[0]!, text: XSS }] },
			evidence: view.evidence.map((e) => ({ ...e, reason: XSS })),
			audit: [{ ...view.audit[0]!, detail: { note: XSS } }],
		});
		const response = await request(`/cases/${view.id}`);
		const page = await response.text();
		expect(page).not.toMatch(/<script|<img|onerror=alert\(1\)>/i);
		expect(page).toContain("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;");
		expect(response.headers.get("Content-Security-Policy")).toBe(CSP);
	});

	it("disables approval when the dry run failed, and tells the opener about four-eyes", async () => {
		const { view } = await seeded({ openedBy: "bob@example.com" }, { dryRunOk: false, dryRunError: "rule rejected" });
		const page = await (await request(`/cases/${view.id}`)).text();
		expect(page).toMatch(/value="approve" disabled>/);
		expect(page).toContain("You opened this case");
	});

	it("shows Block and Roll back once the rule has been observed, with a diff for the rollback", async () => {
		const { view, proposal } = await seeded({ status: "awaiting_next_stage" }, { appliedVersion: "8", appliedRuleId: "e".repeat(32) });
		const applied = JSON.parse(proposal.body);
		const rollback = { ...proposal, id: crypto.randomUUID(), stage: "rollback" as const, operation: "patch_rule" as const, ruleId: "e".repeat(32), previousJson: JSON.stringify(applied), body: JSON.stringify({ ...applied, enabled: false }) };
		const block = { ...proposal, id: crypto.randomUUID(), stage: "block" as const, operation: "patch_rule" as const, ruleId: "e".repeat(32), previousJson: JSON.stringify(applied), body: JSON.stringify({ ...applied, action: "block" }) };
		await fake().__seed({ ...view, proposals: [proposal, block, rollback], pending: [{ proposalId: block.id, stage: "block" }, { proposalId: rollback.id, stage: "rollback" }] });
		const page = await (await request(`/cases/${view.id}`)).text();
		expect(page).toContain("Approve: promote to Block");
		expect(page).toContain("Approve: roll back");
		expect(page).toContain("Reject (keep in Log)");
		expect(page).toContain('<span class="add">+   &quot;enabled&quot;: false</span>');
		expect(page).toContain('<span class="del">-   &quot;action&quot;: &quot;log&quot;,</span>');
	});

	it("serves evidence with its stored response escaped, and 404s for anything unknown", async () => {
		const { view } = await seeded({}, {}, { "ev-security-events": JSON.stringify({ userAgent: XSS }) });
		const response = await request(`/cases/${view.id}/evidence/1/ev-security-events`);
		expect(response.status).toBe(200);
		const page = await response.text();
		expect(page).toContain("&lt;script&gt;");
		expect(page).not.toContain("<script");
		expect(page).toContain("c".repeat(64));
		expect((await request(`/cases/${view.id}/evidence/1/ev-missing`)).status).toBe(404);
		expect((await request(`/cases/${view.id}/evidence/1/..%2F..%2Fsecrets`)).status).toBe(404);
		expect((await request(`/cases/${crypto.randomUUID()}`)).status).toBe(404);
		expect((await request("/cases/not-a-uuid")).status).toBe(404);
		expect((await request("/cases", { method: "POST" })).status).toBe(405);
	});

	it("pages the case list by the last case shown, and refuses a malformed cursor", async () => {
		for (let i = 0; i < 101; i++) await seeded();
		const first = await (await request("/cases")).text();
		const next = /href="\/cases\?before=([0-9a-f-]{36})"/.exec(first)?.[1];
		expect(next).toBeDefined();
		const older = await (await request(`/cases?before=${next}`)).text();
		expect(older).toContain(`href="/cases">Newest cases`);
		expect(older).not.toContain(`href="/cases/${next}"`);
		const calls = (await fake().__calls()).filter((c) => c.method === "listCases");
		expect(calls.at(-1)!.options).toEqual({ limit: 101, before: next });
		expect((await request("/cases?before=1%20OR%201=1")).status).toBe(400);
	});

	it("lists cases and serves the stylesheet", async () => {
		const { view } = await seeded();
		const list = await (await request("/cases")).text();
		expect(list).toContain(`href="/cases/${view.id}"`);
		const css = await request("/style.css");
		expect(css.headers.get("Content-Type")).toBe("text/css; charset=utf-8");
		expect((await request("/")).headers.get("Location")).toBe("/cases");
	});
});

describe("security headers", () => {
	it("sets a strict policy on every response, including errors", async () => {
		for (const response of [await request("/cases"), await request("/nope"), await request("/cases", { as: null })]) {
			expect(response.headers.get("Content-Security-Policy")).toBe(CSP);
			expect(response.headers.get("X-Content-Type-Options")).toBe("nosniff");
			// same-origin, not no-referrer: under no-referrer browsers send `Origin: null` on form posts.
			expect(response.headers.get("Referrer-Policy")).toBe("same-origin");
			expect(response.headers.get("Cache-Control")).toBe("no-store");
		}
		expect(CSP).toContain("frame-ancestors 'none'");
		expect(CSP).not.toMatch(/script-src|unsafe-inline/);
		// Forms post to the gateway, or follow Access's redirect to the team login page when the session expired.
		expect(CSP).toContain(`form-action 'self' https://${TEAM};`);
		expect(contentSecurityPolicy(null)).toContain("form-action 'self';");
	});
});

describe("Zero Wire form", () => {
	const valid = (zones: string) => ({ cveId: "cve-2026-12345", briefingUrl: "https://radar.cloudflare.com/zero-wire/cve-2026-12345", zones, hours: "48" });

	it("opens a case as the Access user, with the briefing to snapshot", async () => {
		const zoneId = newZone();
		expect((await request("/cases/new")).status).toBe(200);
		const response = await request("/cases/new", { as: "Alice@Example.com", ...form(valid(zoneId)) });
		expect(response.status).toBe(303);
		const [call] = await openCalls(zoneId);
		expect(response.headers.get("Location")).toMatch(/^\/cases\/[0-9a-f-]{36}$/);
		expect(call!.input).toMatchObject({
			zoneId,
			trigger: "zero_wire",
			ref: "zero-wire:CVE-2026-12345",
			openedBy: "alice@example.com",
			zeroWire: { cveId: "CVE-2026-12345", briefingUrl: "https://radar.cloudflare.com/zero-wire/cve-2026-12345" },
		});
		const { start, end } = call!.input.window;
		expect(Date.parse(end) - Date.parse(start)).toBe(48 * 3_600_000);
	});

	it("opens one case per zone and returns to the list", async () => {
		const zones = [newZone(), newZone()];
		const response = await request("/cases/new", form(valid(zones.join("\n"))));
		expect(response.headers.get("Location")).toBe("/cases");
		for (const zoneId of zones) expect(await openCalls(zoneId)).toHaveLength(1);
	});

	it.each([
		["a look-alike host", { briefingUrl: "https://radar.cloudflare.com.evil.example/zero-wire/x" }, "The briefing URL must name one Zero Wire briefing"],
		["userinfo in the URL", { briefingUrl: "https://radar.cloudflare.com@evil.example/zero-wire/x" }, "The briefing URL must name one Zero Wire briefing"],
		["another Radar page", { briefingUrl: "https://radar.cloudflare.com/traffic" }, "The briefing URL must name one Zero Wire briefing"],
		["the Zero Wire hub", { briefingUrl: "https://radar.cloudflare.com/zero-wire" }, "The briefing URL must name one Zero Wire briefing"],
		["a malformed CVE ID", { cveId: "CVE-26-1" }, "The CVE ID must look like"],
		["a malformed zone", { zones: "zone-one" }, "Not a zone ID"],
		["too long a window", { hours: "500" }, "Look back between 1 and 168 hours"],
	])("refuses %s and opens nothing", async (_name, override, message) => {
		const zoneId = newZone();
		const response = await request("/cases/new", form({ ...valid(zoneId), ...override }));
		expect(response.status).toBe(400);
		expect(await response.text()).toContain(escapeHtml(message));
		expect(await openCalls(zoneId)).toEqual([]);
	});

	it("refuses a cross-site submission", async () => {
		const zoneId = newZone();
		expect((await request("/cases/new", form(valid(zoneId), { Origin: "https://evil.example" }))).status).toBe(403);
		expect(await openCalls(zoneId)).toEqual([]);
	});
});

describe("building blocks", () => {
	it("escapes interpolated values but not nested html", () => {
		expect(html`<p>${XSS}</p>`.value).toBe(`<p>${escapeHtml(XSS)}</p>`);
		expect(html`<ul>${["a", "<b>"].map((x) => html`<li>${x}</li>`)}</ul>`.value).toBe("<ul><li>a</li><li>&lt;b&gt;</li></ul>");
		expect(escapeHtml(`'"&`)).toBe("&#39;&quot;&amp;");
	});

	it("diffs line by line", () => {
		expect(lineDiff("a\nb\nc", "a\nx\nc")).toEqual([
			{ op: " ", text: "a" },
			{ op: "-", text: "b" },
			{ op: "+", text: "x" },
			{ op: " ", text: "c" },
		]);
		expect(lineDiff("", "a")).toEqual([{ op: "+", text: "a" }]);
	});

	it("talks to an orchestrator that implements the whole CasesRpc contract", () => {
		const stub = fake() as unknown as Record<string, unknown>;
		for (const method of CASES_METHODS) expect(typeof stub[method], method).toBe("function");
	});
});
