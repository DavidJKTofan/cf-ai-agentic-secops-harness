// Deleting cases: everything a case stored goes (D1 rows and R2 evidence), one audit row
// records the deletion, and a case is kept while a live rule or another case depends on it.
import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { HARNESS_PREFIX, type CaseParams, type CaseStatus, type Proposal, type Stage } from "@secops/shared";
import { audit, closeCase, insertApproval, insertCase, insertProposal, saveAnalysis, setApplied, setStatus } from "../src/cases.ts";
import { putOnce, sealPackage, storeItem } from "../src/evidence-store.ts";
import { proposalIdFor } from "../src/propose/index.ts";
import { DELETION_ACTION, evidencePrefix, purgeOldCases } from "../src/retention.ts";
import { parseRetentionDays } from "../src/settings.ts";
import { cases, newZone, openInput } from "./helpers.ts";

const DAY_MS = 86_400_000;
const ADMIN = "admin@example.com";
const db = () => env.DB;
const deps = () => ({ db: env.DB, bucket: env.EVIDENCE });

async function seedCase(opts: { status?: CaseStatus; closedAt?: number; zoneId?: string; overrides?: Partial<CaseParams> } = {}): Promise<CaseParams> {
	const params: CaseParams = { ...openInput(opts.zoneId ?? newZone()), caseId: crypto.randomUUID(), ...opts.overrides };
	await insertCase(db(), params, (opts.closedAt ?? Date.now()) - 60_000);
	const status = opts.status ?? "closed";
	if (status === "closed") await closeCase(db(), params.caseId, "report_only", "test", opts.closedAt ?? Date.now());
	else if (status !== "open") await setStatus(db(), params.caseId, status, Date.now());
	return params;
}

/** Evidence (item, manifest), an analysis with raw output, and an audit event. */
async function seedData(caseId: string) {
	await storeItem(deps(), caseId, 1, {
		id: "ev-security-events",
		source: "security_analytics",
		request: "graphql",
		sourceVersion: null,
		collectedAt: new Date().toISOString(),
		status: "match",
		summary: { clientIP: "203.0.113.7" },
		raw: { clientIP: "203.0.113.7" },
	});
	await sealPackage(deps(), caseId, 1, new Date().toISOString());
	const outputKey = `cases/${caseId}/v1/analyses/traffic.json`;
	await putOnce(env.EVIDENCE, outputKey, "{}");
	await saveAnalysis(
		db(),
		caseId,
		{ specialist: "traffic", promptVersion: "1", model: "m", packageVersion: 1, claims: [], dropped: [], classification: "benign_automation", recommendedTemplate: null, parameters: {} },
		outputKey,
		Date.now(),
	);
	await audit(db(), { caseId, actor: "alice@example.com", action: "case opened", now: Date.now() });
}

async function seedProposal(params: CaseParams, stage: Stage, overrides: Partial<Proposal> = {}): Promise<Proposal> {
	const p: Proposal = {
		id: await proposalIdFor(params.caseId, stage),
		caseId: params.caseId,
		zoneId: params.zoneId,
		phase: "http_ratelimit",
		rulesetId: "1".repeat(32),
		ruleId: null,
		stage,
		operation: stage === "log" ? "create_rule" : "patch_rule",
		template: "T1_ratelimit_fingerprint_path",
		parameters: {},
		body: JSON.stringify({ description: `${HARNESS_PREFIX} case ${params.caseId}`, ref: "secops-x", expression: "true", action: "log" }),
		requestSha256: "a".repeat(64),
		previousJson: null,
		rationale: "test",
		evidenceIds: [],
		expectedImpact: "test",
		baselineVersion: "7",
		dryRunOk: true,
		dryRunError: null,
		expiresAt: new Date(Date.now() + 14 * DAY_MS).toISOString(),
		createdAt: new Date().toISOString(),
		appliedVersion: null,
		appliedRuleId: null,
		...overrides,
	};
	await insertProposal(db(), p);
	return p;
}

/** A closed case whose Log rule was applied on its zone. */
async function caseWithLiveRule(closedAt = Date.now()) {
	const params = await seedCase({ closedAt });
	const ruleId = crypto.randomUUID().replaceAll("-", "");
	const log = await seedProposal(params, "log");
	await setApplied(db(), log.id, "8", ruleId);
	return { params, log, ruleId };
}

async function rollBack(holder: CaseParams, ruleId: string) {
	const rollback = await seedProposal(holder, "rollback", { ruleId });
	await setApplied(db(), rollback.id, "9", ruleId);
	return rollback;
}

async function rowsFor(caseId: string): Promise<Record<string, number>> {
	const counts: Record<string, number> = {};
	for (const table of ["evidence_items", "evidence_packages", "analyses", "proposals", "approvals", "audit_events"]) {
		counts[table] = (await db().prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE case_id = ?`).bind(caseId).first<{ n: number }>())!.n;
	}
	counts.cases = (await db().prepare(`SELECT COUNT(*) AS n FROM cases WHERE id = ?`).bind(caseId).first<{ n: number }>())!.n;
	return counts;
}

const objectsFor = async (caseId: string) => (await env.EVIDENCE.list({ prefix: evidencePrefix(caseId) })).objects.length;
const tombstone = (caseId: string) => db().prepare(`SELECT * FROM audit_events WHERE id = ?`).bind(`deleted:${caseId}`).first<{ case_id: string | null; actor: string; action: string; detail_json: string }>();

describe("deleting a case", () => {
	it("removes every row and evidence object of the case, and records the deletion", async () => {
		const params = await seedCase();
		await seedData(params.caseId);
		const p = await seedProposal(params, "log");
		await insertApproval(
			db(),
			params.caseId,
			{ caseId: params.caseId, proposalId: p.id, stage: "log", decision: "reject", requestSha256: p.requestSha256, approver: "bob@example.com", expiresAt: new Date(Date.now() + 3_600_000).toISOString(), sig: "b".repeat(64) },
			"too broad",
			Date.now(),
		);
		const other = await seedCase();
		await seedData(other.caseId);
		expect(await objectsFor(params.caseId)).toBe(3);

		const preview = await cases().previewDeletion(params.caseId);
		expect(preview).toEqual({
			caseId: params.caseId,
			deletable: true,
			counts: { evidenceItems: 1, evidencePackages: 1, analyses: 1, proposals: 1, approvals: 1, auditEvents: 1 },
		});

		const result = await cases().deleteCase(params.caseId, ADMIN);
		expect(result).toMatchObject({ deleted: true, objects: 3, counts: preview!.counts });
		expect(Object.values(await rowsFor(params.caseId)).every((n) => n === 0)).toBe(true);
		expect(await objectsFor(params.caseId)).toBe(0);
		expect(await cases().getCase(params.caseId)).toBeNull();
		expect(await cases().previewDeletion(params.caseId)).toBeNull();

		const record = await tombstone(params.caseId);
		expect(record).toMatchObject({ case_id: null, actor: ADMIN, action: DELETION_ACTION });
		const detail = JSON.parse(record!.detail_json) as Record<string, unknown>;
		expect(detail).toMatchObject({ caseId: params.caseId, zoneId: params.zoneId, trigger: "alert", outcome: "report_only" });
		// Nothing the case collected or anyone wrote in it.
		expect(record!.detail_json).not.toMatch(/203\.0\.113\.7|alice@|bob@|too broad/);

		// The other case is untouched.
		expect(await rowsFor(other.caseId)).toMatchObject({ cases: 1, evidence_items: 1, analyses: 1 });
		expect(await objectsFor(other.caseId)).toBe(3);
	});

	it("refuses invalid input and unknown cases", async () => {
		expect(await cases().deleteCase("not-a-uuid", ADMIN)).toEqual({ deleted: false, reason: "invalid case ID" });
		expect(await cases().deleteCase(crypto.randomUUID(), "")).toEqual({ deleted: false, reason: "invalid actor" });
		expect(await cases().deleteCase(crypto.randomUUID(), ADMIN)).toMatchObject({ deleted: false, reason: "No such case." });
		expect(await cases().previewDeletion("not-a-uuid")).toBeNull();
	});

	it("refuses a case that is not closed", async () => {
		const params = await seedCase({ status: "awaiting_approval" });
		await seedData(params.caseId);
		const result = await cases().deleteCase(params.caseId, ADMIN);
		expect(result.deleted).toBe(false);
		expect(result.reason).toContain("Only closed cases can be deleted; this case is awaiting approval.");
		expect(await objectsFor(params.caseId)).toBe(3);
		expect((await rowsFor(params.caseId)).cases).toBe(1);
	});

	it("keeps a case while a rule it applied is live, and deletes it once the rule is rolled back", async () => {
		const { params, ruleId } = await caseWithLiveRule();
		const preview = await cases().previewDeletion(params.caseId);
		expect(preview?.deletable).toBe(false);
		expect(preview?.reason).toContain(`Rule ${ruleId} that this case applied is still live on zone ${params.zoneId}`);
		expect((await cases().deleteCase(params.caseId, ADMIN)).deleted).toBe(false);

		await rollBack(params, ruleId);
		expect((await cases().deleteCase(params.caseId, ADMIN)).deleted).toBe(true);
	});

	it("keeps a case while an open expiry case is rolling back one of its rules", async () => {
		const { params, log, ruleId } = await caseWithLiveRule();
		await rollBack(await seedCase({ zoneId: params.zoneId }), ruleId);
		const expiry = await seedCase({ status: "awaiting_approval", zoneId: params.zoneId, overrides: { trigger: "expiry", ref: `expire:${log.id}`, expiryOf: log.id } });
		const result = await cases().deleteCase(params.caseId, ADMIN);
		expect(result).toMatchObject({ deleted: false });
		expect(result.reason).toContain(`Expiry case ${expiry.caseId} is still rolling back a rule from this case`);
	});

	it("keeps the case holding a rollback until the case that created the rule is gone", async () => {
		const { params: original, log, ruleId } = await caseWithLiveRule();
		const expiry = await seedCase({ zoneId: original.zoneId, overrides: { trigger: "expiry", ref: `expire:${log.id}`, expiryOf: log.id } });
		await rollBack(expiry, ruleId);

		const refused = await cases().deleteCase(expiry.caseId, ADMIN);
		expect(refused.deleted).toBe(false);
		expect(refused.reason).toContain(`Delete case ${original.caseId} first`);

		expect((await cases().deleteCase(original.caseId, ADMIN)).deleted).toBe(true);
		expect((await cases().deleteCase(expiry.caseId, ADMIN)).deleted).toBe(true);
	});
});

describe("the retention purge", () => {
	it("deletes closed cases 180 days after they closed, by default", async () => {
		const old = await seedCase({ closedAt: Date.now() - 181 * DAY_MS });
		const recent = await seedCase({ closedAt: Date.now() - 179 * DAY_MS });
		expect((await cases().purgeOldCases()).deleted).toContain(old.caseId);
		expect((await rowsFor(old.caseId)).cases).toBe(0);
		expect((await rowsFor(recent.caseId)).cases).toBe(1);
	});

	it("deletes closed cases older than the setting, skips blocked ones, and expires old deletion records", async () => {
		const now = Date.now();
		const old = await seedCase({ closedAt: now - 40 * DAY_MS });
		await seedData(old.caseId);
		const recent = await seedCase({ closedAt: now - 10 * DAY_MS });
		const running = await seedCase({ status: "collecting", closedAt: now - 40 * DAY_MS });
		const blocked = await caseWithLiveRule(now - 41 * DAY_MS);
		const oldRecord = crypto.randomUUID();
		await audit(db(), { id: oldRecord, caseId: null, actor: "retention", action: DELETION_ACTION, detail: { caseId: crypto.randomUUID() }, now: now - 45 * DAY_MS });

		const result = await purgeOldCases(db(), env.EVIDENCE, 30, now);
		expect(result.deleted).toContain(old.caseId);
		expect(result.deleted).not.toContain(recent.caseId);
		expect(result.deleted).not.toContain(running.caseId);
		expect(result.deleted).not.toContain(blocked.params.caseId);
		expect(result.skipped).toBeGreaterThanOrEqual(1);

		expect(await rowsFor(old.caseId)).toMatchObject({ cases: 0, evidence_items: 0, analyses: 0 });
		expect(await objectsFor(old.caseId)).toBe(0);
		expect((await tombstone(old.caseId))?.actor).toBe("retention");
		for (const kept of [recent.caseId, running.caseId, blocked.params.caseId]) expect((await rowsFor(kept)).cases).toBe(1);
		expect(await db().prepare(`SELECT id FROM audit_events WHERE id = ?`).bind(oldRecord).first()).toBeNull();

		expect(await purgeOldCases(db(), env.EVIDENCE, null, now)).toEqual({ deleted: [], skipped: 0 });
	});

	it("reads SECOPS_RETENTION_DAYS strictly", () => {
		for (const unset of [undefined, "", " "]) expect(parseRetentionDays(unset)).toBe(180);
		expect(parseRetentionDays("0")).toBeNull();
		expect(parseRetentionDays(" 0 ")).toBeNull();
		expect(parseRetentionDays("30")).toBe(30);
		expect(parseRetentionDays(" 3650 ")).toBe(3650);
		for (const bad of ["-1", "abc", "1.5", "3651", "30d"]) expect(() => parseRetentionDays(bad)).toThrow("RETENTION_DAYS");
	});
});
