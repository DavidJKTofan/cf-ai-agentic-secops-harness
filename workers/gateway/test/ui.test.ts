// The approval UI: what the approver sees, that attacker-influenced text is escaped,
// and the headers that keep the page inert. Also the Zero Wire form.
import { beforeEach, describe, expect, it } from "vitest";
import { CASES_METHODS, type CaseView, type EvidenceItem } from "@secops/shared";
import { contentSecurityPolicy } from "../src/security-headers.ts";
import { TEAM } from "./bindings.ts";
import { lineDiff } from "../src/ui/diff.ts";
import { escapeHtml, html } from "../src/ui/html.ts";
import { isTrustedUrl, linkContext, linkify, workflowInstanceUrl } from "../src/ui/links.ts";
import { caseView, fake, form, newZone, openCalls, request, seeded } from "./helpers.ts";
import { outcomeSummary } from "../src/ui/next-steps.ts";
import { caseDetail, caseRefreshSeconds } from "../src/ui/case-detail.ts";
import { promotionTarget } from "../src/ui/labels.ts";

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

	it("shows the alert that opened the case, and nothing for cases without one", async () => {
		const { view } = await seeded();
		const page = await (await request(`/cases/${view.id}`)).text();
		expect(page).toContain('<h2 id="alert-title" class="flush">Alert</h2>');
		expect(page).toContain("Advanced Security Events Alert");
		expect(page).toContain("<code>clickhouse_alert_fw_ent_anomaly</code>");
		expect(page).toContain("SecOps · Advanced Security Events");
		expect(page).toContain("A spike in security events has been detected for example.com for service firewallManaged.");
		expect(page).toContain("Alert data");
		expect(page).toContain("&quot;service&quot;: &quot;firewallManaged&quot;");

		await fake().__seed({ ...view, alert: null });
		expect(await (await request(`/cases/${view.id}`)).text()).not.toContain('id="alert-title"');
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
			alert: { name: XSS, text: XSS, type: XSS, policyName: XSS, data: XSS },
		});
		const response = await request(`/cases/${view.id}`);
		const page = await response.text();
		expect(page).not.toMatch(/<script|<img|onerror=alert\(1\)>/i);
		// style-src 'self' blocks inline style attributes, so the UI uses none.
		expect(page).not.toMatch(/\sstyle=/i);
		expect(page).toContain("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;");
		expect(response.headers.get("Content-Security-Policy")).toBe(CSP);
	});

	it("disables approval when the dry run failed, and tells the opener about four-eyes", async () => {
		const { view } = await seeded({ openedBy: "bob@example.com" }, { dryRunOk: false, dryRunError: "rule rejected" });
		const page = await (await request(`/cases/${view.id}`)).text();
		expect(page).toMatch(/value="approve" disabled>/);
		expect(page).toContain("You opened this case");
	});

	it("shows decision forms only to approvers, and the four-eyes note only when four-eyes is on", async () => {
		const { view } = await seeded({ openedBy: "bob@example.com" });
		const as = (opts: { canDecide?: boolean; fourEyes?: boolean }) => String(caseDetail(view, { email: "bob@example.com", ...opts }));
		const watcher = as({ canDecide: false });
		expect(watcher).not.toContain('<form class="decide"');
		expect(watcher).toContain("Waiting for an approver");
		expect(watcher).toContain("Only the approvers this deployment lists can decide");
		expect(as({ canDecide: true, fourEyes: true })).toContain("You opened this case");
		const single = as({ canDecide: true, fourEyes: false });
		expect(single).toContain('<form class="decide"');
		expect(single).not.toContain("You opened this case");
	});

	it("says a decision was recorded and follows the case while the harness applies it", async () => {
		const { view, proposal } = await seeded();
		const approval = {
			id: crypto.randomUUID(),
			proposalId: proposal.id,
			stage: "log" as const,
			approver: "carol@example.com",
			decision: "approve" as const,
			requestSha256: proposal.requestSha256,
			expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
			note: null,
			decidedAt: new Date().toISOString(),
		};
		await fake().__seed({ ...view, pending: [], approvals: [approval] });
		const page = await (await request(`/cases/${view.id}`)).text();
		expect(page).toContain("Decision recorded: applying");
		expect(page).toContain("<strong>carol@example.com</strong> chose to approve");
		expect(page).toContain('<meta http-equiv="refresh" content="4">');
		expect(page).not.toContain('<form class="decide"');
		expect(caseRefreshSeconds({ status: "awaiting_approval", pending: [{ proposalId: proposal.id, stage: "log" }] })).toBeUndefined();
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

	it("follows a running case live, and never reloads while it waits for a decision", async () => {
		const { view } = await seeded({
			status: "analyzing",
			finding: null,
			proposals: [],
			pending: [],
			plan: { collectors: [{ name: "security-events", evidenceIds: ["ev-security-events"] }, { name: "intel", evidenceIds: ["ev-intel"] }], specialists: ["traffic", "intelligence"] },
		});
		const page = await (await request(`/cases/${view.id}`)).text();
		expect(page).toContain('<meta http-equiv="refresh" content="4">');
		expect(page).toContain("Investigation in progress");
		expect(page).toContain("Specialists are analyzing the evidence");
		expect(page).toContain("The <strong>intelligence</strong> specialist is analyzing");
		expect(page).toContain('class="spinner"');
		expect(page).toMatch(/<progress class="bar" max="100" value="75"/);
		const waiting = await seeded();
		const decision = await (await request(`/cases/${waiting.view.id}`)).text();
		expect(decision).not.toContain('http-equiv="refresh"');
		expect(decision).toContain("Your decision is needed");
	});

	it("shows the outcome and next steps, with Workflow, dashboard and briefing links that open in a new tab", async () => {
		const briefingUrl = "https://radar.cloudflare.com/zero-wire/nginx2root";
		const { view } = await seeded({
			trigger: "zero_wire",
			ref: "zero-wire:CVE-2026-123007",
			zeroWire: { cveId: "CVE-2026-123007", briefingUrl },
			status: "closed",
			outcome: "report_only",
			outcomeReason: 'proposals are disabled (PROPOSALS_ENABLED is not "true")',
			closedAt: new Date().toISOString(),
			proposals: [],
			pending: [],
			finding: { classification: "insufficient_evidence", claims: [], evidenceIds: [], template: null, parameters: {}, recommendedBy: null, candidates: [] },
		});
		const page = await (await request(`/cases/${view.id}`)).text();
		expect(page).toContain("Report only: nothing was changed");
		expect(page).toContain("<h3>Next steps</h3>");
		expect(page).toContain("no confirmed attack");
		expect(page).toContain("enabling proposals would not change this case");
		expect(page).toContain(`href="https://dash.cloudflare.com/?to=/:account/workers/workflows/secops-case/instance/${view.id}" target="_blank" rel="noopener noreferrer"`);
		expect(page).toContain('href="https://dash.cloudflare.com/?to=/:account/:zone/security/analytics"');
		expect(page).toContain(`href="${briefingUrl}" target="_blank" rel="noopener noreferrer"`);
		// The not-checked item becomes a step that says where to check it by hand.
		expect(page).toMatch(/Check <a href="\/cases\/[0-9a-f-]+\/evidence\/1\/ev-intel"><code>ev-intel<\/code><\/a> by hand/);
		expect(page).not.toContain('http-equiv="refresh"');
	});

	it("groups many not-checked items and rejected specialists into one step each, reasons grouped", async () => {
		const base = await caseView();
		const policy = "collector failed: BrokerError: [E_POLICY] zone is not in MANAGED_ZONES";
		const item = (id: string, source: EvidenceItem["source"], reason: string): CaseView["evidence"][number] => ({ ...base.evidence[1]!, id, source, reason, status: "not_checked" });
		const rejected = (specialist: string) => ({ ...base.analyses[0]!, specialist, claims: [], rejected: "no checked evidence for this specialist; the model was not called" });
		const view: CaseView = {
			...base,
			status: "closed",
			outcome: "insufficient_evidence",
			finding: null,
			evidence: [item("ev-security-events", "security_analytics", policy), item("ev-traffic-baseline", "traffic_analytics", policy), item("ev-rules-custom", "rulesets_api", policy), item("ev-intel", "intel", "no security events to enrich")],
			analyses: [rejected("traffic"), rejected("configuration")],
		};
		const steps = outcomeSummary(view, { accountId: null }, { email: "someone@example.com", canDecide: true, fourEyes: true }).steps.map((s) => `${s.text}|${s.why ?? ""}`);
		expect(steps.filter((s) => s.includes("by hand"))).toHaveLength(1);
		const grouped = steps.find((s) => s.includes("4 evidence items were not checked"))!;
		// One reason line for the three items that share it, one for the other.
		expect(grouped.match(/<li>/g)).toHaveLength(2);
		expect(grouped).toContain(`<code>ev-rules-custom</code></a>: ${policy}`);
		expect(grouped).toContain("Security Analytics");
		expect(steps.filter((s) => s.includes("rejected"))).toHaveLength(1);
		expect(steps.find((s) => s.includes("rejected"))).toContain("<strong>traffic</strong> and <strong>configuration</strong> specialists");
	});

	describe("managed-rule coverage for a Zero Wire case", () => {
		const RULE = "3".repeat(32);
		const EXECUTE = "6".repeat(32);
		const viewer = { email: "someone@example.com", canDecide: true, fourEyes: true };
		async function zeroWireView(onZone: Record<string, unknown>, matches: Partial<CaseView["evidence"][number]> | null): Promise<CaseView> {
			const base = await caseView();
			const item = (id: string, source: EvidenceItem["source"], summary: Record<string, unknown>, status: EvidenceItem["status"] = "match"): CaseView["evidence"][number] => ({
				...base.evidence[0]!,
				id,
				source,
				status,
				reason: undefined,
				summary,
			});
			const evidence = [
				item("ev-zero-wire-rules", "rulesets_api", {
					matches: [{ name: "Code Injection - Anomalous URL Path", managedRulesetId: "e".repeat(32), ruleId: RULE, matchedBy: "description", briefingDefaultAction: "block", onZone }],
				}),
			];
			if (matches) evidence.push({ ...item("ev-zero-wire-rule-matches", "security_analytics", {}), ...matches });
			return {
				...base,
				trigger: "zero_wire",
				zeroWire: { cveId: "CVE-2026-142748", briefingUrl: "https://radar.cloudflare.com/zero-wire/x" },
				status: "closed",
				outcome: "no_action",
				outcomeReason: "no recommended rule change could be used: T3_managed_rule_override is not in ALLOWED_TEMPLATES",
				pending: [],
				finding: { classification: "automated_scanning", claims: [], evidenceIds: [], template: null, parameters: {}, recommendedBy: null, candidates: [] },
				evidence,
			};
		}
		const steps = (v: CaseView) => outcomeSummary(v, { accountId: null }, viewer).steps.map((s) => `${s.text}`);
		const loggedRuleset = {
			coverage: "logs_only",
			deployments: [{ executeRuleId: EXECUTE, action: "log", actionDecidedBy: "ruleset_override", enabled: true, enabledDecidedBy: "rule_default" }],
			exceptions: [],
		};

		it("leads with the coverage gap, its logged matches and how to block it, before generic scanning advice", async () => {
			const v = await zeroWireView(loggedRuleset, {
				summary: { windowComplete: true, rules: [{ ruleId: RULE, totalMatches: 1234, byAction: [{ value: "log", count: 1234, share: 1 }] }] },
			});
			const [first, ...rest] = steps(v);
			expect(first).toContain("<strong>Coverage gap:</strong>");
			expect(first).toContain(`(<code>${RULE}</code>) covers CVE-2026-142748 but only <strong>logs</strong> on this zone`);
			expect(first).toContain(`a ruleset-wide override in execute rule <code>${EXECUTE}</code>`);
			expect(first).toContain("It matched 1,234 request(s) (log: 1,234) in the case window. Those requests reached your origin.");
			expect(first).toContain("add a rule override setting it to Block");
			expect(first).toContain("Run one managed rule in Log, then Block");
			expect(first).toContain('href="https://dash.cloudflare.com/?to=/:account/:zone/security/analytics"');
			// The classification's generic advice comes after the briefing's own steps.
			const scanning = rest.findIndex((s) => s.includes("/.env"));
			const origin = rest.findIndex((s) => s.includes("Confirm whether this zone's origin runs"));
			expect(origin).toBeGreaterThanOrEqual(0);
			expect(scanning).toBeGreaterThan(origin);
			expect(rest.some((s) => s.includes("SECOPS_ALLOWED_TEMPLATES"))).toBe(true);
		});

		it("suggests Block before exploitation when the rule logs but matched nothing over a complete window", async () => {
			const v = await zeroWireView(loggedRuleset, { status: "absence_supported", summary: { windowComplete: true, rules: [{ ruleId: RULE, totalMatches: 0, byAction: [] }] } });
			const [first] = steps(v);
			expect(first).toContain("No request matched it in the case window.");
			expect(first).toContain("Consider blocking it before exploitation starts.");
			expect(first).not.toContain("reached your origin");
		});

		it("leaves a team's rule override to the team, and confirms a blocking rule", async () => {
			const team = await zeroWireView({ ...loggedRuleset, deployments: [{ ...loggedRuleset.deployments[0], actionDecidedBy: "rule_override" }] }, null);
			const [first] = steps(team);
			expect(first).toContain("the harness will not change it");
			expect(first).toContain("Its matches were not counted.");
			expect(first).not.toContain("Run one managed rule in Log, then Block");
			const blocking = await zeroWireView(
				{ coverage: "blocks", deployments: [{ executeRuleId: EXECUTE, action: "block", actionDecidedBy: "rule_default", enabled: true, enabledDecidedBy: "rule_default" }], exceptions: ["9".repeat(32)] },
				{ summary: { windowComplete: true, rules: [{ ruleId: RULE, totalMatches: 5, byAction: [{ value: "block", count: 5 }] }] } },
			);
			const [ok] = steps(blocking);
			expect(ok).toContain("covers CVE-2026-142748 and blocks on this zone. It matched 5 request(s) (block: 5)");
			expect(ok).toContain(`Exceptions may skip it where their expressions match: <code>${"9".repeat(32)}</code>`);
			expect(ok).not.toContain("Coverage gap");
		});

		it("shows the coverage gap first while an unrelated proposal waits for a decision", async () => {
			const closed = await zeroWireView(loggedRuleset, { status: "absence_supported", summary: { windowComplete: true, rules: [{ ruleId: RULE, totalMatches: 0, byAction: [] }] } });
			const waiting: CaseView = { ...closed, status: "awaiting_approval", outcome: null, outcomeReason: null, pending: [{ proposalId: closed.proposals[0]!.id, stage: "log" }] as CaseView["pending"] };
			const summary = outcomeSummary(waiting, { accountId: null }, viewer);
			expect(summary.title).toBe("Your decision is needed");
			const [first, ...rest] = summary.steps.map((s) => `${s.text}`);
			expect(first).toContain("<strong>Coverage gap:</strong>");
			expect(rest.some((s) => s.includes("Approve or reject"))).toBe(true);
			// Not a closed case: the briefing's other steps and generic advice stay out.
			expect(rest.some((s) => s.includes("/.env"))).toBe(false);
		});

		it("escapes evidence values it shows", async () => {
			const v = await zeroWireView({ ...loggedRuleset, deployments: [{ ...loggedRuleset.deployments[0], executeRuleId: XSS }] }, null);
			expect(steps(v)[0]).not.toContain("<script>");
		});
	});

	describe("the claim check", () => {
		const MODEL = "@cf/cloudflare/clef-2";
		const withChecks = async (...checks: Array<{ supported: number | null; reason?: string } | null>) => {
			const { view } = await seeded();
			const base = view.finding!.claims[0]!;
			const claims = checks.map((c, i) => ({ ...base, text: `Claim number ${i}.`, ...(c ? { check: { model: MODEL, ...c } } : {}) }));
			await fake().__seed({ ...view, finding: { ...view.finding!, claims } });
			return (await request(`/cases/${view.id}`)).text();
		};
		const marks = (page: string) => page.match(/<span class="badge warn">Check this claim<\/span>/g)?.length ?? 0;

		it("marks only the claims it doubts, and sends the approver to them first", async () => {
			const page = await withChecks({ supported: 0.031 }, { supported: 0.5 }, { supported: 0.98 });
			expect(marks(page)).toBe(1);
			expect(page).toMatch(/Claim number 0\.<span class="sub"><span class="badge warn">Check this claim<\/span>[^<]*<span class="muted small">a second model gives 3% /);
			expect(page).toContain("Start with the <strong>1 claim(s)</strong> marked <em>Check this claim</em>");
			expect(page.indexOf("Start with the")).toBeLessThan(page.indexOf("Read the claims below"));
			// The decision is still the approver's: nothing is disabled.
			expect(page).toContain("Approve: deploy in Log");
		});

		it("never presents a claim without a mark as confirmed", async () => {
			const page = await withChecks({ supported: 1 });
			expect(marks(page)).toBe(0);
			expect(page).not.toContain("Start with the");
			expect(page).toContain("a claim without a mark is not confirmed");
			expect(page).not.toMatch(/100%|badge good">(verified|supported|confirmed)/i);
		});

		it("says which claims were not reviewed and why, escaped, and nothing when the check is off", async () => {
			const page = await withChecks({ supported: null, reason: `failed: ${XSS}` }, { supported: 0.9 });
			expect(page).toContain("compared 1 of 2 claim(s)");
			expect(page).toContain("1 claim(s) were not reviewed: failed: &lt;script&gt;");
			expect(page).not.toContain(XSS);
			expect(await withChecks(null)).not.toMatch(/Claim check|Check this claim/);
		});
	});

	it("shows earlier cases as evidence, and a source a newer orchestrator added instead of failing", async () => {
		const { view } = await seeded();
		const item = { ...view.evidence[0]!, id: "ev-case-history", source: "case_history" as const, summary: { cases: [] } };
		const unknown = { ...item, id: "ev-future", source: "not_known_yet" as never, status: "not_checked" as const, reason: "test" };
		await fake().__seed({ ...view, evidence: [...view.evidence, item, unknown] });
		const response = await request(`/cases/${view.id}`);
		expect(response.status).toBe(200);
		const page = await response.text();
		expect(page).toContain("Earlier cases in this harness");
		expect(page).toContain("not_known_yet");
	});

	it("links only URLs on trusted hosts in evidence, and collapses long evidence", async () => {
		const long = JSON.stringify({ briefing: "https://radar.cloudflare.com/zero-wire/x", other: "https://evil.example/phish", js: "javascript:alert(1)", rows: Array.from({ length: 120 }, (_, i) => ({ i })) });
		const { view } = await seeded({}, {}, { "ev-security-events": long });
		const page = await (await request(`/cases/${view.id}/evidence/1/ev-security-events`)).text();
		expect(page).toContain('href="https://radar.cloudflare.com/zero-wire/x" target="_blank" rel="noopener noreferrer"');
		expect(page).toContain("https://evil.example/phish");
		expect(page).not.toContain('href="https://evil.example');
		expect(page).not.toContain('href="javascript:');
		// The stored response is long: collapsed. The summary is short: open.
		expect(page).toMatch(/<details class="fold"><summary>Stored response <span class="hint">[\d,]+ lines/);
		expect(page).toMatch(/<details class="fold" open><summary>Summary <span class="hint">/);
		expect(page).toContain('href="https://dash.cloudflare.com/?to=/:account/:zone/security/analytics"');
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

	it("pages the case list by keyset cursors, older and back newer, and refuses a malformed cursor", async () => {
		for (let i = 0; i < 51; i++) await seeded();
		const first = await (await request("/cases")).text();
		const next = /href="\/cases\?before=([0-9a-f-]{36})"/.exec(first)?.[1];
		expect(next).toBeDefined();
		expect(first).toMatch(/aria-disabled="true">← Newest/);
		const older = await (await request(`/cases?before=${next}`)).text();
		expect(older).toContain(`href="/cases">« Newest`);
		expect(older).toMatch(/rel="prev" href="\/cases\?after=[0-9a-f-]{36}"/);
		expect(older).not.toContain(`href="/cases/${next}"`);
		const calls = (await fake().__calls()).filter((c) => c.method === "listCases");
		expect(calls.at(-1)!.options).toEqual({ limit: 50, before: next });
		expect((await request("/cases?before=1%20OR%201=1")).status).toBe(400);
		expect((await request("/cases?after=x")).status).toBe(400);
	});

	it("searches and filters through the query string, dropping anything malformed", async () => {
		const { view } = await seeded({ trigger: "zero_wire", ref: "zero-wire:CVE-2026-77777", status: "closed", outcome: "report_only", pending: [] });
		const response = await request("/cases?q=CVE-2026-77777&trigger=zero_wire&status=bogus&classification=credential_attack&limit=25");
		const page = await response.text();
		expect(response.status).toBe(200);
		expect(page).toContain(`href="/cases/${view.id}"`);
		expect(page).toContain('value="CVE-2026-77777"');
		expect(page).toContain('<option value="zero_wire" selected>');
		expect(page).toContain("Showing 1 of 1 matching case(s)");
		const calls = (await fake().__calls()).filter((c) => c.method === "listCases");
		expect(calls.at(-1)!.options).toEqual({ q: "CVE-2026-77777", trigger: "zero_wire", classification: "credential_attack", limit: 25 });
		// An unknown page size falls back to the default.
		await request("/cases?limit=7");
		expect((await fake().__calls()).filter((c) => c.method === "listCases").at(-1)!.options).toEqual({ limit: 50 });
		const none = await (await request("/cases?q=no-such-case-anywhere")).text();
		expect(none).toContain("No cases match these filters.");
	});

	it("reloads the list only while a case on it is collecting or analyzing, and can be paused", async () => {
		const { view } = await seeded({ status: "collecting", ref: "zero-wire:CVE-2026-88888", finding: null, pending: [] });
		const live = await (await request("/cases?q=CVE-2026-88888")).text();
		expect(live).toContain('<meta http-equiv="refresh" content="10">');
		expect(live).toContain("1 case(s) in progress");
		expect(live).toContain(`href="/cases/${view.id}"`);
		const paused = await (await request("/cases?q=CVE-2026-88888&live=0")).text();
		expect(paused).not.toContain('http-equiv="refresh"');
		expect(paused).toContain("Automatic refresh paused");
		await seeded({ ref: "zero-wire:CVE-2026-99999" });
		expect(await (await request("/cases?q=CVE-2026-99999")).text()).not.toContain('http-equiv="refresh"');
	});

	it("lists cases and serves the stylesheet and the glossary", async () => {
		const { view } = await seeded();
		const list = await (await request("/cases")).text();
		expect(list).toContain(`href="/cases/${view.id}"`);
		const glossary = await request("/glossary");
		expect(glossary.status).toBe(200);
		const text = await glossary.text();
		expect(text).toContain('<dt id="ev-traffic-baseline">');
		expect(text).toContain('<a href="/glossary" aria-current="page">Glossary</a>');
		expect((await request("/glossary", { method: "POST" })).status).toBe(405);
		const css = await request("/style.css");
		expect(css.headers.get("Content-Type")).toBe("text/css; charset=utf-8");
		expect(css.headers.get("Cache-Control")).toBe("private, no-cache");
		// Pages link the stylesheet by a hash of its content, so a deploy never pairs new pages with stale styles.
		const href = /<link rel="stylesheet" href="(\/style\.css\?v=[0-9a-f]{8})">/.exec(text)?.[1];
		expect(href).toBeDefined();
		expect((await request(href!)).headers.get("Cache-Control")).toBe("private, max-age=31536000, immutable");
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
	const NGINX = "nginx2root CVE-2026-12345";
	const pick = (zones: string[], extra: Record<string, string | string[]> = {}) => ({ briefing: NGINX, zone: zones, hours: "48", ...extra });
	const lastList = async () => (await fake().__calls()).filter((c) => c.method === "listZeroWireBriefings").at(-1);
	const openCount = async () => (await fake().__calls()).filter((c) => c.method === "openCase").length;
	const daysAgo = (n: number) => new Date(Date.now() - n * 86_400_000).toISOString().slice(0, 10);
	/** A briefing list as the broker returns it: `ages` are days since each briefing's last update. */
	const listed = (ages: number[], totalCount = ages.length) => ({
		request: "GET /radar/zero_wire/briefings",
		sourceVersion: null,
		collectedAt: "",
		available: true,
		body: {
			totalCount,
			briefings: ages.map((age, i) => ({
				slug: `briefing-${i}`,
				title: `Briefing ${i}`,
				cves: [`CVE-2026-${10_000 + i}`],
				tags: [],
				summary: "",
				mainAction: "ASSESS",
				mitigationAvailable: false,
				datePublished: daysAgo(age + 30),
				dateModified: daysAgo(age),
			})),
		},
	});
	const radios = (page: string) => [...page.matchAll(/name="briefing" form="open-case" value="(briefing-\d+) /g)].map((m) => m[1]);
	beforeEach(() => fake().__zeroWire(null));

	it("lists the Radar briefings and every managed zone, ticked, with no URL or zone ID to type", async () => {
		const zones = [newZone(), newZone()];
		await fake().__zeroWire({ zones: [{ id: zones[0]!, name: "shop.example.com" }, { id: zones[1]!, name: null }] });
		const response = await request("/cases/new");
		expect(response.status).toBe(200);
		const page = await response.text();
		expect(await lastList()).toMatchObject({ query: { limit: 100 } });
		expect(page).toContain(`value="${NGINX}"`);
		// A briefing with several CVEs: the case is about the first one unless a search names another.
		expect(page).toContain('value="citrix-netscaler-adc-gateway-memory-flaws CVE-2026-141110"');
		expect(page).toContain('<code class="case-cve">CVE-2026-141110</code><code>CVE-2026-141115</code><code>CVE-2026-141116</code><span class="muted">+1 more</span>');
		expect(page).toContain('href="https://radar.cloudflare.com/zero-wire/nginx2root" target="_blank" rel="noopener noreferrer"');
		// Newest update first: the Citrix briefing (yesterday) before nginx (two days ago).
		expect(page.indexOf("citrix-netscaler-adc-gateway-memory-flaws CVE")).toBeLessThan(page.indexOf(NGINX));
		expect(page).toContain(`Updated <time datetime="${daysAgo(1)}">${daysAgo(1)}</time>, yesterday`);
		// The radios belong to the submission form, which sits beside the list.
		expect(page).toContain('<form id="open-case" class="card step step-side" method="post" action="/cases/new"');
		// Briefing text is untrusted.
		expect(page).toContain(escapeHtml(`nginx <script>alert("x")</script> root`));
		expect(page).not.toContain("<script>");
		expect(page).toContain(`<input type="checkbox" name="zone" value="${zones[0]}" checked>`);
		expect(page).toContain(`<input type="checkbox" name="zone" value="${zones[1]}" checked>`);
		expect(page).toContain("shop.example.com");
		// How to add a zone the list does not hold.
		expect(page).toContain("The list holds the zones in <code>SECOPS_MANAGED_ZONES</code>");
		expect(page).toContain("To add one, add its zone ID to that setting and redeploy");
		expect(page).not.toContain('name="briefingUrl"');
		expect(page).not.toContain('name="cveId"');
	});

	it("searches by CVE ID or by keywords, and preselects the one briefing that matches", async () => {
		const byCve = await (await request("/cases/new?q=cve-2026-141115")).text();
		expect(await lastList()).toEqual({ method: "listZeroWireBriefings", query: { cve: "CVE-2026-141115", limit: 100 } });
		expect(byCve).toContain('value="citrix-netscaler-adc-gateway-memory-flaws CVE-2026-141115" required checked');
		expect(byCve).not.toContain(`value="${NGINX}"`);

		await request("/cases/new?q=nginx");
		expect(await lastList()).toEqual({ method: "listZeroWireBriefings", query: { query: "nginx", limit: 100 } });
		await request("/cases/new?q=x");
		expect(await lastList()).toEqual({ method: "listZeroWireBriefings", query: { limit: 100 } });

		const none = await (await request("/cases/new?q=CVE-2020-0001")).text();
		expect(none).toContain("No Zero Wire briefing matches <strong>CVE-2020-0001</strong>");
		expect(none).toMatch(/<button type="submit" disabled>Open case/);
	});

	it("shows the briefings updated in the last 7 days, five to a page, and links to Zero Wire for the rest", async () => {
		// Nine briefings updated today to six days ago, three older; Radar lists them newest update first.
		await fake().__zeroWire({ briefings: listed([0, 0, 1, 2, 3, 4, 5, 6, 6, 7, 10, 40]) });
		const first = await (await request("/cases/new")).text();
		expect(radios(first)).toEqual(["briefing-0", "briefing-1", "briefing-2", "briefing-3", "briefing-4"]);
		expect(first).toContain("Only briefings updated in the last 7 days are shown, newest first.");
		expect(first).toContain("Showing 1–5 of 9 briefings");
		expect(first).toContain('<a class="ext inline" href="https://radar.cloudflare.com/zero-wire" target="_blank" rel="noopener noreferrer">every briefing on Zero Wire');
		expect(first).toContain('<span class="btn" aria-disabled="true">← Newer</span>');
		expect(first).toContain("Page 1 of 2");
		expect(first).toContain('<a class="btn" rel="next" href="/cases/new?page=2">Older →</a>');

		const second = await (await request("/cases/new?page=2")).text();
		expect(radios(second)).toEqual(["briefing-5", "briefing-6", "briefing-7", "briefing-8"]);
		expect(second).toContain("Showing 6–9 of 9 briefings");
		expect(second).toContain('<a class="btn" rel="prev" href="/cases/new">← Newer</a>');
		expect(second).toContain('<input type="hidden" name="page" value="2">');
		// Briefings last updated more than 6 days before today are never listed without a search.
		expect(second).not.toContain("briefing-9 ");

		// A page past the end shows the last one; a page that is not a number shows the first.
		expect(radios(await (await request("/cases/new?page=9")).text())).toEqual(radios(second));
		expect(radios(await (await request("/cases/new?page=abc")).text())).toEqual(radios(first));
	});

	it("searches every date, keeps the search across pages, and says when Radar cut the list", async () => {
		await fake().__zeroWire({ briefings: listed([0, 0, 1, 2, 3, 4, 5, 6, 6, 7, 10, 40], 250) });
		const third = await (await request("/cases/new?q=assess&page=3")).text();
		expect(radios(third)).toEqual(["briefing-10", "briefing-11"]);
		expect(third).toContain("Briefings matching <strong>assess</strong>, from every date, newest update first.");
		expect(third).toContain('<a class="btn" rel="prev" href="/cases/new?q=assess&amp;page=2">← Newer</a>');
		expect(third).toContain("Showing 11–12 of 12 briefings, the 100 most recently updated. Narrow the search to see others");
		expect(third).toContain('<input type="hidden" name="q" value="assess"><input type="hidden" name="page" value="3">');
	});

	it("says when no briefing was updated in the last 7 days, and offers no submission", async () => {
		await fake().__zeroWire({ briefings: listed([7, 12, 30]), zones: [{ id: newZone(), name: null }] });
		const page = await (await request("/cases/new")).text();
		expect(page).toContain("No Zero Wire briefing was updated in the last 7 days. Search by CVE ID or keyword to find an older one, or browse");
		expect(page).toContain('href="https://radar.cloudflare.com/zero-wire" target="_blank"');
		expect(radios(page)).toEqual([]);
		expect(page).toMatch(/<button type="submit" disabled>Open case/);
	});

	it("opens a case as the Access user, with the briefing URL built from the picked slug", async () => {
		const zoneId = newZone();
		const response = await request("/cases/new", { as: "Alice@Example.com", ...form(pick([zoneId])) });
		expect(response.status).toBe(303);
		const [call] = await openCalls(zoneId);
		expect(response.headers.get("Location")).toMatch(/^\/cases\/[0-9a-f-]{36}$/);
		expect(call!.input).toMatchObject({
			zoneId,
			trigger: "zero_wire",
			ref: "zero-wire:CVE-2026-12345",
			openedBy: "alice@example.com",
			zeroWire: { cveId: "CVE-2026-12345", briefingUrl: "https://radar.cloudflare.com/zero-wire/nginx2root" },
		});
		const { start, end } = call!.input.window;
		expect(Date.parse(end) - Date.parse(start)).toBe(48 * 3_600_000);
	});

	it("opens one case per ticked zone and returns to the list", async () => {
		const zones = [newZone(), newZone()];
		const response = await request("/cases/new", form(pick([...zones, zones[0]!])));
		expect(response.headers.get("Location")).toBe("/cases?q=zero-wire%3ACVE-2026-12345");
		for (const zoneId of zones) expect(await openCalls(zoneId)).toHaveLength(1);
	});

	it.each([
		["no briefing", { briefing: "" }, "Pick a briefing."],
		["a slug with a path", { briefing: "../zones CVE-2026-12345" }, "That briefing choice is not valid"],
		["an upper-case slug", { briefing: "Nginx2root CVE-2026-12345" }, "That briefing choice is not valid"],
		["a malformed CVE ID", { briefing: "nginx2root CVE-26-1" }, "That briefing choice is not valid"],
		["extra words", { briefing: "nginx2root CVE-2026-12345 x" }, "That briefing choice is not valid"],
		["no zone", { zone: [] }, "Pick at least one zone."],
		["a malformed zone", { zone: ["zone-one"] }, "Not a zone ID"],
		["too many zones", { zone: Array.from({ length: 11 }, newZone) }, "At most 10 zones per submission"],
		["too long a window", { hours: "500" }, "Look back between 1 and 168 hours"],
	])("refuses %s, opens nothing, and shows the briefings again", async (_name, override, message) => {
		const before = await openCount();
		const response = await request("/cases/new", form({ ...pick([newZone()]), q: "nginx", ...override }));
		expect(response.status).toBe(400);
		const page = await response.text();
		expect(page).toContain(escapeHtml(message));
		expect(page).toContain('name="briefing"');
		// The search and the page are kept.
		expect(page).toContain('<input type="hidden" name="q" value="nginx"><input type="hidden" name="page" value="1">');
		expect(await openCount()).toBe(before);
	});

	it("says why the briefings cannot be listed, and offers no submission", async () => {
		await fake().__zeroWire({
			briefings: { request: "GET /radar/zero_wire/briefings", sourceVersion: null, collectedAt: "", available: false, reason: "not authorized for this source (10000: Authentication error)", body: null },
			zones: [{ id: newZone(), name: null }],
		});
		const page = await (await request("/cases/new")).text();
		expect(page).toContain("Could not list the Zero Wire briefings: not authorized for this source (10000: Authentication error)");
		expect(page).toContain("Account › Radar: Read");
		expect(page).toMatch(/<button type="submit" disabled>Open case/);
	});

	it("says when no zone is managed, or the zones cannot be listed", async () => {
		const page = await (await request("/cases/new")).text();
		expect(page).toContain("No managed zones. Set <code>SECOPS_MANAGED_ZONES</code>");
		expect(page).toMatch(/<button type="submit" disabled>Open case/);
		await fake().__fail("managedZones", "broker unreachable");
		expect(await (await request("/cases/new")).text()).toContain("Could not list the managed zones: broker unreachable");
	});

	it("refuses a cross-site submission", async () => {
		const zoneId = newZone();
		expect((await request("/cases/new", form(pick([zoneId]), { Origin: "https://evil.example" }))).status).toBe(403);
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

	it("builds dashboard links for the configured account, and trusts only Cloudflare and CVE hosts", () => {
		const id = "c".repeat(32);
		expect(linkContext({ ACCOUNT_ID: id.toUpperCase() })).toEqual({ accountId: id });
		expect(linkContext({ ACCOUNT_ID: "not-an-account" })).toEqual({ accountId: null });
		expect(workflowInstanceUrl({ accountId: id }, "abc")).toBe(`https://dash.cloudflare.com/${id}/workers/workflows/secops-case/instance/abc`);
		expect(workflowInstanceUrl({ accountId: null }, "abc")).toBe("https://dash.cloudflare.com/?to=/:account/workers/workflows/secops-case/instance/abc");
		for (const ok of ["https://radar.cloudflare.com/zero-wire/x", "https://developers.cloudflare.com/waf/", "https://www.cve.org/CVERecord?id=CVE-2026-1"]) expect(isTrustedUrl(ok), ok).toBe(true);
		for (const bad of ["http://radar.cloudflare.com/x", "https://radar.cloudflare.com.evil.example/x", "https://user@radar.cloudflare.com/x", "https://evilcloudflare.com/x", "javascript:alert(1)"]) expect(isTrustedUrl(bad), bad).toBe(false);
		expect(linkify(`see https://radar.cloudflare.com/a, and <b>https://evil.example/</b>`).value).toBe(
			`see <a class="ext inline" href="https://radar.cloudflare.com/a" target="_blank" rel="noopener noreferrer">https://radar.cloudflare.com/a<span class="ext-mark" aria-hidden="true">↗</span><span class="sr-only"> (opens in a new tab)</span></a>, and &lt;b&gt;https://evil.example/&lt;/b&gt;`,
		);
	});

	it("talks to an orchestrator that implements the whole CasesRpc contract", () => {
		const stub = fake() as unknown as Record<string, unknown>;
		for (const method of CASES_METHODS) expect(typeof stub[method], method).toBe("function");
	});
});

describe("promotion labels", () => {
	it("names what the signed request switches the rule to", () => {
		expect(promotionTarget({ body: JSON.stringify({ action: "block" }) })).toBe("Block");
		expect(promotionTarget({ body: JSON.stringify({ action: "managed_challenge" }) })).toBe("Managed Challenge");
		expect(promotionTarget({ body: "not json" })).toBe("Block");
	});
});
