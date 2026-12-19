// The Cases RPC: input validation, deduplication, and the checks decide() makes before
// a decision may reach a Workflow. Rows are seeded directly, so no Workflow runs here.
import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { CASES_METHODS, HARNESS_PREFIX, type CaseParams, type CaseStatus, type Proposal } from "@secops/shared";
import { closeCase, expiredRules, getCaseRow, insertApproval, insertCase, insertProposal, saveFinding, setApplied, setDryRun, setResolved, setStatus, WORKFLOW_NOT_STARTED } from "../src/cases.ts";
import { storeItem } from "../src/evidence-store.ts";
import { parseOpenCase } from "../src/case-input.ts";
import { cases, newZone, openInput, TEST_APPROVAL_KEY } from "./helpers.ts";
import { APPROVAL_TTL_MS, signApproval, type Approval } from "@secops/shared";
import { proposalIdFor } from "../src/propose/index.ts";

async function seed(status: CaseStatus, overrides: Partial<CaseParams> = {}) {
	const params: CaseParams = { ...openInput(newZone()), caseId: crypto.randomUUID(), ...overrides };
	await insertCase(env.DB, params, Date.now());
	if (status !== "open" && status !== "closed") await setStatus(env.DB, params.caseId, status, Date.now());
	const proposal: Proposal = {
		id: await proposalIdFor(params.caseId, "log"),
		caseId: params.caseId,
		zoneId: params.zoneId,
		phase: "http_ratelimit",
		rulesetId: "1".repeat(32),
		ruleId: null,
		stage: "log",
		operation: "create_rule",
		template: "T1_ratelimit_fingerprint_path",
		parameters: {},
		body: JSON.stringify({ description: `${HARNESS_PREFIX} case ${params.caseId}`, ref: "secops-x", expression: "true", action: "log" }),
		requestSha256: "a".repeat(64),
		previousJson: null,
		rationale: "test",
		evidenceIds: [],
		expectedImpact: "test",
		baselineVersion: "7",
		dryRunOk: false,
		dryRunError: null,
		expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
		createdAt: new Date().toISOString(),
		appliedVersion: null,
		appliedRuleId: null,
	};
	await insertProposal(env.DB, proposal);
	await setDryRun(env.DB, proposal.id, true, null);
	return { params, proposal };
}

function approval(params: CaseParams, proposal: Proposal, overrides: Partial<Omit<Approval, "sig">> = {}) {
	return signApproval(TEST_APPROVAL_KEY, {
		caseId: params.caseId,
		proposalId: proposal.id,
		stage: "log",
		decision: "approve",
		requestSha256: proposal.requestSha256,
		approver: "bob@example.com",
		expiresAt: new Date(Date.now() + APPROVAL_TTL_MS).toISOString(),
		...overrides,
	});
}

describe("Cases RPC", () => {
	it("implements every method of the CasesRpc contract", () => {
		for (const method of CASES_METHODS) expect(typeof (cases() as unknown as Record<string, unknown>)[method]).toBe("function");
	});

	it.each([
		[{ zoneId: "not-a-zone" }, "zoneId must be 32 hex characters"],
		[{ trigger: "manual" }, "unknown trigger"],
		[{ window: { start: "2026-11-01T00:00:00Z", end: "2026-11-20T00:00:00Z" } }, "at most 7 days"],
		[{ trigger: "zero_wire", zeroWire: { cveId: "CVE-2026-0001", briefingUrl: "https://radar.cloudflare.com.evil.example/zero-wire/x" } }, "radar.cloudflare.com/zero-wire"],
		[{ trigger: "zero_wire", zeroWire: { cveId: "cve 1", briefingUrl: "https://radar.cloudflare.com/zero-wire/x" } }, "CVE-2026-12345"],
		[{ trigger: "expiry" }, "expiryOf"],
	])("refuses an invalid case: %j", async (overrides, message) => {
		await expect(cases().openCase({ ...openInput(newZone()), ...(overrides as object) })).rejects.toThrow(message);
	});

	it("returns the open case instead of opening a duplicate", async () => {
		const { params } = await seed("analyzing");
		const again = await cases().openCase({ ...openInput(params.zoneId), ref: params.ref });
		expect(again).toEqual({ caseId: params.caseId, created: false });
	});

	it("keeps the alert as delivered and shows it on the case, dropping malformed fields", async () => {
		const alert = {
			name: "Advanced Security Events Alert",
			text: "A spike in security events has been detected for shop.example.com.",
			type: "clickhouse_alert_fw_ent_anomaly",
			policyName: "SecOps · Advanced Security Events",
			firedAt: "2026-12-06T22:28:00.000Z",
			data: '{\n  "service": "firewallManaged"\n}',
		};
		const parsed = parseOpenCase({ ...openInput(newZone()), alert: { ...alert, firedAt: "yesterday", type: 42, extra: "dropped" } });
		expect(parsed.ok && parsed.value.alert).toEqual({ name: alert.name, text: alert.text, policyName: alert.policyName, data: alert.data });
		const { params } = await seed("analyzing", { alert });
		expect((await cases().getCase(params.caseId))?.alert).toEqual(alert);
		const { params: none } = await seed("analyzing", { trigger: "schedule", alert: undefined });
		expect((await cases().getCase(none.caseId))?.alert).toBeNull();
	});

	it("lists cases and serves redacted evidence", async () => {
		const { params } = await seed("analyzing");
		await storeItem({ db: env.DB, bucket: env.EVIDENCE }, params.caseId, 1, {
			id: "ev-security-events",
			source: "security_analytics",
			request: "graphql",
			sourceVersion: null,
			collectedAt: new Date().toISOString(),
			status: "match",
			summary: {},
			raw: { authorization: "Bearer abcdefghijkl" },
		});
		const view = await cases().getEvidence(params.caseId, 1, "ev-security-events");
		expect(view?.raw).toContain('"authorization":"[redacted]"');
		expect(view?.item).not.toHaveProperty("caseId");
		expect(await cases().getEvidence(params.caseId, 1, "ev-missing")).toBeNull();
		expect((await cases().listCases({ zoneId: params.zoneId })).cases.some((c) => c.id === params.caseId)).toBe(true);
		expect(await cases().getCase("not-a-uuid")).toBeNull();
	});

	it("shows the pending proposal while the case waits for approval", async () => {
		const { params, proposal } = await seed("awaiting_approval");
		expect((await cases().getCase(params.caseId))?.pending).toEqual([{ proposalId: proposal.id, stage: "log" }]);
		const { params: early } = await seed("analyzing");
		expect((await cases().getCase(early.caseId))?.pending).toEqual([]);
	});
});

describe("decide", () => {
	it("refuses a decision for a request that differs from the stored proposal", async () => {
		const { params, proposal } = await seed("awaiting_approval");
		const result = await cases().decide(params.caseId, await approval(params, proposal, { requestSha256: "b".repeat(64) }));
		expect(result).toEqual({ accepted: false, reason: "request differs from the proposal" });
	});

	it("enforces four-eyes: whoever opened the case cannot approve it", async () => {
		const { params, proposal } = await seed("awaiting_approval");
		const result = await cases().decide(params.caseId, await approval(params, proposal, { approver: "Alice@example.com" }));
		expect(result.reason).toMatch(/four-eyes/);
		// Rejecting your own case is allowed.
		const reject = await cases().decide(params.caseId, await approval(params, proposal, { approver: "alice@example.com", decision: "reject" }));
		expect(reject.reason).not.toMatch(/four-eyes/);
	});

	it.each([
		["another case", async (p: CaseParams, q: Proposal) => ({ ...(await approval(p, q)), caseId: crypto.randomUUID() }), "approval is for another case"],
		["another stage", async (p: CaseParams, q: Proposal) => approval(p, q, { stage: "block" }), "approval is for another stage"],
		["an expired approval", async (p: CaseParams, q: Proposal) => approval(p, q, { expiresAt: new Date(Date.now() - 1).toISOString() }), "approval has expired"],
		["an unsigned approval", async (p: CaseParams, q: Proposal) => ({ ...(await approval(p, q)), sig: "" }), "approval is not signed"],
		["an unknown proposal", async (p: CaseParams, q: Proposal) => approval(p, { ...q, id: crypto.randomUUID() }), "proposal not found in this case"],
	])("refuses %s", async (_name, make, reason) => {
		const { params, proposal } = await seed("awaiting_approval");
		expect(await cases().decide(params.caseId, await make(params, proposal))).toEqual({ accepted: false, reason });
	});

	it("refuses decisions while the case is not waiting, or after it closed", async () => {
		const analyzing = await seed("analyzing");
		expect((await cases().decide(analyzing.params.caseId, await approval(analyzing.params, analyzing.proposal))).reason).toBe(
			"proposal is not waiting for a decision",
		);
		const closed = await seed("awaiting_approval");
		await env.DB.prepare(`UPDATE cases SET status = 'closed', outcome = 'not_approved' WHERE id = ?`).bind(closed.params.caseId).run();
		expect((await cases().decide(closed.params.caseId, await approval(closed.params, closed.proposal))).reason).toBe("case is closed");
	});

	it("keeps no decision when it cannot reach the case's Workflow", async () => {
		// Seeded without a Workflow instance, so delivery fails and the approval is removed.
		const { params, proposal } = await seed("awaiting_approval");
		const result = await cases().decide(params.caseId, await approval(params, proposal));
		expect(result).toEqual({ accepted: false, reason: "the decision could not be delivered to the case; try again" });
		expect((await cases().getCase(params.caseId))?.approvals).toEqual([]);
		expect((await getCaseRow(env.DB, params.caseId))?.status).toBe("awaiting_approval");
	});
});

describe("expiry selection", () => {
	it("selects applied Log rules past expiry that were never rolled back", async () => {
		const now = Date.now();
		const { proposal: expired } = await seed("closed");
		await env.DB.prepare(`UPDATE proposals SET expires_at = ? WHERE id = ?`).bind(new Date(now - 1000).toISOString(), expired.id).run();
		await setApplied(env.DB, expired.id, "8", "e".repeat(32));
		const { proposal: fresh } = await seed("closed");
		await setApplied(env.DB, fresh.id, "8", "d".repeat(32));
		const { proposal: unapplied } = await seed("closed");
		await env.DB.prepare(`UPDATE proposals SET expires_at = ? WHERE id = ?`).bind(new Date(now - 1000).toISOString(), unapplied.id).run();

		const selected = (await expiredRules(env.DB, now)).map((p) => p.id);
		expect(selected).toContain(expired.id);
		expect(selected).not.toContain(fresh.id);
		expect(selected).not.toContain(unapplied.id);

		// Once a rollback of that rule is applied, it is no longer selected.
		await insertProposal(env.DB, { ...expired, id: crypto.randomUUID(), stage: "rollback", operation: "patch_rule", ruleId: "e".repeat(32), expiresAt: null });
		await env.DB.prepare(`UPDATE proposals SET applied_version = '9' WHERE stage = 'rollback' AND rule_id = ?`).bind("e".repeat(32)).run();
		expect((await expiredRules(env.DB, now)).map((p) => p.id)).not.toContain(expired.id);
	});

	it("skips rules with an open expiry case, and rules an expiry case found already gone", async () => {
		const now = Date.now();
		const past = new Date(now - 1000).toISOString();
		const { params, proposal: waiting } = await seed("closed");
		await env.DB.prepare(`UPDATE proposals SET expires_at = ? WHERE id = ?`).bind(past, waiting.id).run();
		await setApplied(env.DB, waiting.id, "8", "c".repeat(32));
		const { proposal: gone } = await seed("closed");
		await env.DB.prepare(`UPDATE proposals SET expires_at = ? WHERE id = ?`).bind(past, gone.id).run();
		await setApplied(env.DB, gone.id, "8", "b".repeat(32));
		expect((await expiredRules(env.DB, now)).map((p) => p.id)).toEqual(expect.arrayContaining([waiting.id, gone.id]));

		await insertCase(env.DB, { ...openInput(params.zoneId), caseId: crypto.randomUUID(), trigger: "expiry", ref: `expire:${waiting.id}`, expiryOf: waiting.id }, now);
		await setResolved(env.DB, gone.id, now);
		const selected = (await expiredRules(env.DB, now)).map((p) => p.id);
		expect(selected).not.toContain(waiting.id);
		expect(selected).not.toContain(gone.id);
	});
});

describe("decisions after Log", () => {
	it("records only one decision per case for Block or rollback, even when two arrive at once", async () => {
		const { params, proposal: log } = await seed("awaiting_next_stage");
		const decision = (proposalId: string, stage: "block" | "rollback", decision: "approve" | "reject") =>
			insertApproval(
				env.DB,
				params.caseId,
				{ caseId: params.caseId, proposalId, stage, decision, requestSha256: "a".repeat(64), approver: `${stage}@example.com`, expiresAt: new Date(Date.now() + 3_600_000).toISOString(), sig: "b".repeat(64) },
				null,
				Date.now(),
			);
		const block = await proposalIdFor(params.caseId, "block");
		const rollback = await proposalIdFor(params.caseId, "rollback");
		for (const [id, stage] of [[block, "block"], [rollback, "rollback"]] as const) {
			await insertProposal(env.DB, { ...log, id, stage, operation: "patch_rule", ruleId: "e".repeat(32) });
		}
		const [first, second] = await Promise.all([decision(block, "block", "reject"), decision(rollback, "rollback", "approve")]);
		expect([first, second].filter(Boolean)).toHaveLength(1);
	});
});

describe("listCases", () => {
	/** Cases in one zone, one second apart, oldest first. */
	async function zoneOf(n: number, overrides: (i: number) => Partial<CaseParams> = () => ({})) {
		const zoneId = newZone();
		const ids: string[] = [];
		const base = Date.now() - 3_600_000;
		for (let i = 0; i < n; i++) {
			const params: CaseParams = { ...openInput(zoneId), caseId: crypto.randomUUID(), ...overrides(i) };
			await insertCase(env.DB, params, base + i * 1000);
			ids.push(params.caseId);
		}
		return { zoneId, ids };
	}

	it("pages newest first, older and back newer, by keyset cursors", async () => {
		const { zoneId, ids } = await zoneOf(5);
		const newest = [...ids].reverse();
		const first = await cases().listCases({ zoneId, limit: 2 });
		expect(first.cases.map((c) => c.id)).toEqual(newest.slice(0, 2));
		expect(first).toMatchObject({ total: 5, totalCapped: false, newer: null, older: newest[1] });
		const second = await cases().listCases({ zoneId, limit: 2, before: first.older! });
		expect(second.cases.map((c) => c.id)).toEqual(newest.slice(2, 4));
		expect(second.newer).toBe(newest[2]);
		const third = await cases().listCases({ zoneId, limit: 2, before: second.older! });
		expect(third.cases.map((c) => c.id)).toEqual(newest.slice(4));
		expect(third.older).toBeNull();
		// Back to newer pages: the same rows, in the same newest-first order.
		const back = await cases().listCases({ zoneId, limit: 2, after: third.newer! });
		expect(back.cases.map((c) => c.id)).toEqual(newest.slice(2, 4));
		const top = await cases().listCases({ zoneId, limit: 2, after: back.newer! });
		expect(top.cases.map((c) => c.id)).toEqual(newest.slice(0, 2));
		expect(top.newer).toBeNull();
		expect(top.older).toBe(newest[1]);
	});

	it("filters by status group, status, trigger, classification and free text", async () => {
		const { zoneId, ids } = await zoneOf(4, (i) => ({ ref: i === 0 ? "zero-wire:CVE-2026-55555" : `alert-${i}`, openedBy: i === 1 ? "carol@example.com" : "system" }));
		await setStatus(env.DB, ids[1]!, "awaiting_approval", Date.now());
		await setStatus(env.DB, ids[2]!, "analyzing", Date.now());
		await closeCase(env.DB, ids[3]!, "report_only", "test", Date.now());
		await saveFinding(env.DB, ids[3]!, { classification: "automated_scanning", claims: [], evidenceIds: [], template: null, parameters: {}, recommendedBy: null, candidates: [] }, Date.now());
		const list = async (q: Record<string, unknown>) =>
			(await cases().listCases({ zoneId, ...q })).cases.map((c) => c.id).sort();
		expect(await list({ status: "active" })).toEqual([ids[0], ids[1], ids[2]].sort());
		expect(await list({ status: "awaiting_decision" })).toEqual([ids[1]]);
		expect(await list({ status: "closed", outcome: "report_only" })).toEqual([ids[3]]);
		expect(await list({ classification: "automated_scanning" })).toEqual([ids[3]]);
		expect((await cases().listCases({ zoneId })).cases.find((c) => c.id === ids[3])?.classification).toBe("automated_scanning");
		expect(await list({ trigger: "zero_wire" })).toEqual([]);
		expect(await list({ q: "cve-2026-55555" })).toEqual([ids[0]]);
		expect(await list({ q: "CAROL@" })).toEqual([ids[1]]);
		expect(await list({ q: ids[2]!.slice(0, 8) })).toEqual([ids[2]]);
		// LIKE wildcards in the search are literal characters.
		expect(await list({ q: "%" })).toEqual([]);
		expect(await list({ q: "alert_" })).toEqual([]);
		// A malformed filter is dropped, a malformed cursor lists nothing.
		expect(await list({ status: "nope", trigger: "x" })).toHaveLength(4);
		expect((await cases().listCases({ before: "not-a-case" })).cases).toEqual([]);
		expect((await cases().listCases({ after: "1 OR 1=1" })).cases).toEqual([]);
	});

	it("returns the plan the Workflow runs, so the gateway can show progress", async () => {
		const { params } = await seed("collecting", { trigger: "zero_wire", ref: "zero-wire:CVE-2026-1111", zeroWire: { cveId: "CVE-2026-1111", briefingUrl: "https://radar.cloudflare.com/zero-wire/x" } });
		const view = (await cases().getCase(params.caseId))!;
		expect(view.workflowInstanceId).toBe(params.caseId); // no ID recorded: the case ID is the instance ID
		expect(view.plan?.collectors.map((c) => c.name)).toEqual([
			"security-events",
			"client-signals",
			"traffic-baseline",
			"rules",
			"intel",
			"threat-events",
			"case-history",
			"zero-wire",
			"cve",
			"zero-wire-rules",
			"zero-wire-rule-matches",
		]);
		expect(view.plan?.collectors.find((c) => c.name === "rules")?.evidenceIds).toEqual(["ev-rules-custom", "ev-rules-ratelimit", "ev-rules-managed"]);
		expect(view.plan?.specialists).toEqual(["traffic", "configuration", "intelligence", "exposure"]);
		const expiry = await seed("collecting", { trigger: "expiry", ref: `expire:${crypto.randomUUID()}` });
		expect((await cases().getCase(expiry.params.caseId))!.plan).toEqual({ collectors: [{ name: "rules", evidenceIds: ["ev-rules-custom", "ev-rules-ratelimit", "ev-rules-managed"] }], specialists: [] });
	});
});

describe("open alert cases per zone", () => {
	it("opens no more than three alert cases per zone at once, and still deduplicates repeats", async () => {
		const zoneId = newZone();
		const seeded: string[] = [];
		for (let i = 0; i < 3; i++) {
			const { params } = await seed("collecting", { zoneId, ref: `alert:policy:2026-12-06T0${i}` });
			seeded.push(params.caseId);
		}
		const capped = await cases().openCase({ ...openInput(zoneId), ref: "alert:policy:2026-12-06T03" });
		expect(capped).toEqual({ caseId: seeded[2], created: false, capped: true });
		// A repeat delivery of an open alert still returns its own case.
		expect(await cases().openCase({ ...openInput(zoneId), ref: "alert:policy:2026-12-06T01" })).toEqual({ caseId: seeded[1], created: false });
		// Other zones are not affected, and once a case closes there is room again.
		const other: CaseParams = { ...openInput(newZone()), caseId: crypto.randomUUID() };
		expect(await insertCase(env.DB, other, Date.now(), 3)).toBe(true);
		await closeCase(env.DB, seeded[0]!, "no_action", "test", Date.now());
		expect(await insertCase(env.DB, { ...openInput(zoneId), caseId: crypto.randomUUID(), ref: "alert:policy:2026-12-06T04" }, Date.now(), 3)).toBe(true);
	});

	it("does not cap other triggers", async () => {
		const zoneId = newZone();
		for (let i = 0; i < 4; i++) {
			const params: CaseParams = { ...openInput(zoneId, { trigger: "zero_wire" }), caseId: crypto.randomUUID(), ref: `zw:${i}` };
			expect(await insertCase(env.DB, params, Date.now())).toBe(true);
		}
	});
});

describe("workflow instance link", () => {
	it("falls back to the case ID when the instance ID was not recorded, but not for a case whose Workflow never started", async () => {
		const { params } = await seed("collecting");
		await env.DB.prepare(`UPDATE cases SET workflow_instance_id = NULL WHERE id = ?`).bind(params.caseId).run();
		expect((await cases().getCase(params.caseId))!.workflowInstanceId).toBe(params.caseId);

		const { params: failed } = await seed("open");
		await closeCase(env.DB, failed.caseId, "error", `${WORKFLOW_NOT_STARTED}: quota exceeded`, Date.now());
		expect((await cases().getCase(failed.caseId))!.workflowInstanceId).toBeNull();
	});
});

describe("reconcileOpenCases", () => {
	const backdate = (caseId: string, ms: number) =>
		env.DB.prepare(`UPDATE cases SET updated_at = ? WHERE id = ?`).bind(new Date(Date.now() - ms).toISOString(), caseId).run();

	it("closes a stale open case whose Workflow instance does not exist", async () => {
		const { params } = await seed("awaiting_approval");
		await backdate(params.caseId, 2 * 60 * 60 * 1000);
		const { closed } = await cases().reconcileOpenCases();
		expect(closed).toContain(params.caseId);
		const row = (await getCaseRow(env.DB, params.caseId))!;
		expect(row).toMatchObject({ status: "closed", outcome: "error" });
		expect(row.outcome_reason).toMatch(/Workflow no longer exists.*last status: awaiting_approval/);
		expect((await cases().getCase(params.caseId))!.audit.some((e) => e.actor === "harness" && e.action === "case closed")).toBe(true);
		// The open-case index no longer blocks the same zone, trigger and ref.
		expect((await cases().openCase({ ...openInput(params.zoneId), ref: params.ref })).created).toBe(true);
	});

	it("leaves recently updated cases alone", async () => {
		const { params } = await seed("collecting");
		expect((await cases().reconcileOpenCases()).closed).not.toContain(params.caseId);
		expect((await getCaseRow(env.DB, params.caseId))!.status).toBe("collecting");
	});
});

