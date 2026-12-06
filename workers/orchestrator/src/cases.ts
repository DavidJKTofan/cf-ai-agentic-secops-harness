// D1 access for cases, analyses, proposals, approvals and audit events. Every write a
// Workflow step makes is idempotent (ON CONFLICT DO NOTHING, or an UPDATE guarded by
// the current state), so a retried step never duplicates or regresses a row.
import type {
	Approval,
	ApprovalRecord,
	AuditEvent,
	CaseOutcome,
	CaseParams,
	CaseStatus,
	CaseSummary,
	CaseTrigger,
	CaseView,
	Finding,
	Proposal,
	RulesetPhase,
	Stage,
	TemplateId,
	ValidatedAnalysis,
} from "@secops/shared";
import { listItems } from "./evidence-store.ts";

const iso = (ms: number) => new Date(ms).toISOString();

// ── Cases ─────────────────────────────────────────────────────────────────

interface CaseRow {
	id: string;
	zone_id: string;
	trigger: CaseTrigger;
	ref: string;
	opened_by: string;
	status: CaseStatus;
	outcome: CaseOutcome | null;
	outcome_reason: string | null;
	window_start: string;
	window_end: string;
	input_json: string;
	finding_json: string | null;
	workflow_instance_id: string | null;
	created_at: string;
	updated_at: string;
	closed_at: string | null;
}

export type CaseRecord = CaseRow;

/**
 * Inserts a case unless an open one exists for the same zone, trigger and ref, or, with
 * `cap`, unless the zone already has `cap` open cases for this trigger. One statement, so
 * concurrent alerts cannot both pass the count.
 */
export async function insertCase(db: D1Database, params: CaseParams, now: number, cap?: number): Promise<boolean> {
	const input = { zeroWire: params.zeroWire ?? null, alert: params.alert ?? null, expiryOf: params.expiryOf ?? null };
	const values = [
		params.caseId,
		params.zoneId,
		params.trigger,
		params.ref,
		params.openedBy,
		params.window.start,
		params.window.end,
		JSON.stringify(input),
		iso(now),
		iso(now),
	];
	const columns = `INSERT INTO cases (id, zone_id, trigger, ref, opened_by, status, window_start, window_end, input_json, created_at, updated_at)`;
	const stmt =
		cap === undefined
			? db.prepare(`${columns} VALUES (?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`).bind(...values)
			: db
					.prepare(
						`${columns} SELECT ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?
						 WHERE (SELECT COUNT(*) FROM cases WHERE zone_id = ? AND trigger = ? AND status != 'closed') < ?
						 ON CONFLICT DO NOTHING`,
					)
					.bind(...values, params.zoneId, params.trigger, cap);
	const result = await stmt.run();
	return result.meta.changes > 0;
}

/** The newest open case for a zone and trigger. */
export function newestOpenCase(db: D1Database, zoneId: string, trigger: CaseTrigger): Promise<{ id: string } | null> {
	return db
		.prepare(`SELECT id FROM cases WHERE zone_id = ? AND trigger = ? AND status != 'closed' ORDER BY created_at DESC LIMIT 1`)
		.bind(zoneId, trigger)
		.first<{ id: string }>();
}

export function findOpenCase(db: D1Database, zoneId: string, trigger: CaseTrigger, ref: string): Promise<{ id: string } | null> {
	return db
		.prepare(`SELECT id FROM cases WHERE zone_id = ? AND trigger = ? AND ref = ? AND status != 'closed'`)
		.bind(zoneId, trigger, ref)
		.first<{ id: string }>();
}

export function getCaseRow(db: D1Database, caseId: string): Promise<CaseRow | null> {
	return db.prepare(`SELECT * FROM cases WHERE id = ?`).bind(caseId).first<CaseRow>();
}

export async function setWorkflowInstance(db: D1Database, caseId: string, instanceId: string, now: number): Promise<void> {
	await db.prepare(`UPDATE cases SET workflow_instance_id = ?, updated_at = ? WHERE id = ?`).bind(instanceId, iso(now), caseId).run();
}

/** Moves an open case to a new status. A closed case never reopens. */
export async function setStatus(db: D1Database, caseId: string, status: Exclude<CaseStatus, "closed">, now: number): Promise<void> {
	await db
		.prepare(`UPDATE cases SET status = ?, updated_at = ? WHERE id = ? AND status != 'closed'`)
		.bind(status, iso(now), caseId)
		.run();
}

/** Closes a case once; the first outcome wins. */
export async function closeCase(db: D1Database, caseId: string, outcome: CaseOutcome, reason: string, now: number): Promise<void> {
	await db
		.prepare(
			`UPDATE cases SET status = 'closed', outcome = ?, outcome_reason = ?, closed_at = ?, updated_at = ?
			 WHERE id = ? AND status != 'closed'`,
		)
		.bind(outcome, reason.slice(0, 1000), iso(now), iso(now), caseId)
		.run();
}

export async function saveFinding(db: D1Database, caseId: string, finding: Finding, now: number): Promise<void> {
	await db.prepare(`UPDATE cases SET finding_json = ?, updated_at = ? WHERE id = ?`).bind(JSON.stringify(finding), iso(now), caseId).run();
}

function toSummary(row: CaseRow): CaseSummary {
	return {
		id: row.id,
		zoneId: row.zone_id,
		trigger: row.trigger,
		ref: row.ref,
		openedBy: row.opened_by,
		status: row.status,
		outcome: row.outcome,
		outcomeReason: row.outcome_reason,
		createdAt: row.created_at,
		closedAt: row.closed_at,
	};
}

/** Open cases not updated since `updatedBefore`, oldest first. */
export async function staleOpenCases(db: D1Database, updatedBefore: number, limit: number): Promise<Array<{ id: string; workflow_instance_id: string | null; status: CaseStatus }>> {
	const { results } = await db
		.prepare(`SELECT id, workflow_instance_id, status FROM cases WHERE status != 'closed' AND updated_at < ? ORDER BY updated_at LIMIT ?`)
		.bind(iso(updatedBefore), limit)
		.all<{ id: string; workflow_instance_id: string | null; status: CaseStatus }>();
	return results;
}

/** Newest first, keyset-paged on (created_at, id): `before` is the last case ID of the previous page. */
export async function listCases(db: D1Database, limit: number, before?: string): Promise<CaseSummary[]> {
	const stmt =
		before === undefined
			? db.prepare(`SELECT * FROM cases ORDER BY created_at DESC, id DESC LIMIT ?`).bind(limit)
			: db
					.prepare(
						`SELECT * FROM cases WHERE (created_at, id) < (SELECT created_at, id FROM cases WHERE id = ?)
						 ORDER BY created_at DESC, id DESC LIMIT ?`,
					)
					.bind(before, limit);
	const { results } = await stmt.all<CaseRow>();
	return results.map(toSummary);
}

// ── Analyses ──────────────────────────────────────────────────────────────

export async function saveAnalysis(db: D1Database, caseId: string, analysis: ValidatedAnalysis, outputKey: string | null, now: number): Promise<void> {
	await db
		.prepare(
			`INSERT INTO analyses (case_id, package_version, specialist, prompt_version, model, output_r2_key, result_json, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`,
		)
		.bind(caseId, analysis.packageVersion, analysis.specialist, analysis.promptVersion, analysis.model, outputKey, JSON.stringify(analysis), iso(now))
		.run();
}

export async function listAnalyses(db: D1Database, caseId: string, version?: number): Promise<ValidatedAnalysis[]> {
	const stmt =
		version === undefined
			? db.prepare(`SELECT result_json FROM analyses WHERE case_id = ? ORDER BY package_version, specialist`).bind(caseId)
			: db.prepare(`SELECT result_json FROM analyses WHERE case_id = ? AND package_version = ? ORDER BY specialist`).bind(caseId, version);
	const { results } = await stmt.all<{ result_json: string }>();
	return results.map((r) => JSON.parse(r.result_json) as ValidatedAnalysis);
}

// ── Proposals ─────────────────────────────────────────────────────────────

interface ProposalRow {
	id: string;
	case_id: string;
	zone_id: string;
	phase: RulesetPhase;
	ruleset_id: string;
	rule_id: string | null;
	stage: Stage;
	operation: "create_rule" | "patch_rule";
	template: TemplateId;
	parameters_json: string;
	body_json: string;
	request_sha256: string;
	previous_json: string | null;
	rationale: string;
	expected_impact: string;
	evidence_ids: string;
	baseline_version: string;
	dry_run_ok: number;
	dry_run_error: string | null;
	expires_at: string | null;
	applied_version: string | null;
	applied_rule_id: string | null;
	created_at: string;
}

function toProposal(row: ProposalRow): Proposal {
	return {
		id: row.id,
		caseId: row.case_id,
		zoneId: row.zone_id,
		phase: row.phase,
		rulesetId: row.ruleset_id,
		ruleId: row.rule_id,
		stage: row.stage,
		operation: row.operation,
		template: row.template,
		parameters: JSON.parse(row.parameters_json) as Record<string, string>,
		body: row.body_json,
		requestSha256: row.request_sha256,
		previousJson: row.previous_json,
		rationale: row.rationale,
		evidenceIds: JSON.parse(row.evidence_ids) as string[],
		expectedImpact: row.expected_impact,
		baselineVersion: row.baseline_version,
		dryRunOk: row.dry_run_ok === 1,
		dryRunError: row.dry_run_error,
		expiresAt: row.expires_at,
		createdAt: row.created_at,
		appliedVersion: row.applied_version,
		appliedRuleId: row.applied_rule_id,
	};
}

export async function insertProposal(db: D1Database, p: Proposal): Promise<void> {
	await db
		.prepare(
			`INSERT INTO proposals (id, case_id, zone_id, phase, ruleset_id, rule_id, stage, operation, template, parameters_json, body_json,
			   request_sha256, previous_json, rationale, expected_impact, evidence_ids, baseline_version, expires_at, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT (id) DO NOTHING`,
		)
		.bind(
			p.id,
			p.caseId,
			p.zoneId,
			p.phase,
			p.rulesetId,
			p.ruleId,
			p.stage,
			p.operation,
			p.template,
			JSON.stringify(p.parameters),
			p.body,
			p.requestSha256,
			p.previousJson,
			p.rationale,
			p.expectedImpact,
			JSON.stringify(p.evidenceIds),
			p.baselineVersion,
			p.expiresAt,
			p.createdAt,
		)
		.run();
}

export async function getProposal(db: D1Database, id: string): Promise<Proposal | null> {
	const row = await db.prepare(`SELECT * FROM proposals WHERE id = ?`).bind(id).first<ProposalRow>();
	return row ? toProposal(row) : null;
}

export async function listProposals(db: D1Database, caseId: string): Promise<Proposal[]> {
	const { results } = await db.prepare(`SELECT * FROM proposals WHERE case_id = ? ORDER BY created_at, stage`).bind(caseId).all<ProposalRow>();
	return results.map(toProposal);
}

export async function setDryRun(db: D1Database, id: string, ok: boolean, error: string | null): Promise<void> {
	await db
		.prepare(`UPDATE proposals SET dry_run_ok = ?, dry_run_error = ? WHERE id = ? AND applied_version IS NULL`)
		.bind(ok ? 1 : 0, error?.slice(0, 1000) ?? null, id)
		.run();
}

export async function setApplied(db: D1Database, id: string, version: string | null, ruleId: string | null): Promise<void> {
	await db.prepare(`UPDATE proposals SET applied_version = ?, applied_rule_id = ? WHERE id = ?`).bind(version, ruleId, id).run();
}

/** The latest applied body of a harness rule, across the case that created it and its promotion. */
export async function latestAppliedBody(db: D1Database, zoneId: string, ruleId: string): Promise<string | null> {
	const row = await db
		.prepare(
			`SELECT body_json FROM proposals
			 WHERE zone_id = ? AND applied_version IS NOT NULL AND (applied_rule_id = ? OR rule_id = ?)
			 ORDER BY created_at DESC LIMIT 1`,
		)
		.bind(zoneId, ruleId, ruleId)
		.first<{ body_json: string }>();
	return row?.body_json ?? null;
}

/**
 * Applied Log rules past their expiry that were never rolled back. An open expiry case
 * is deduplicated by openCase; a closed, unapproved one is opened again next time.
 */
export async function expiredRules(db: D1Database, now: number, limit = 20): Promise<Proposal[]> {
	const { results } = await db
		.prepare(
			`SELECT p.* FROM proposals p
			 WHERE p.stage = 'log' AND p.applied_rule_id IS NOT NULL AND p.expires_at IS NOT NULL AND p.expires_at <= ?
			   AND NOT EXISTS (
			     SELECT 1 FROM proposals r
			     WHERE r.stage = 'rollback' AND r.applied_version IS NOT NULL AND r.zone_id = p.zone_id AND r.rule_id = p.applied_rule_id
			   )
			 ORDER BY p.expires_at LIMIT ?`,
		)
		.bind(iso(now), limit)
		.all<ProposalRow>();
	return results.map(toProposal);
}

// ── Approvals ─────────────────────────────────────────────────────────────

interface ApprovalRow {
	id: string;
	case_id: string;
	proposal_id: string;
	stage: Stage;
	approver: string;
	decision: "approve" | "reject";
	request_sha256: string;
	expires_at: string;
	sig: string;
	note: string | null;
	decided_at: string;
}

const toApproval = (r: ApprovalRow): ApprovalRecord => ({
	id: r.id,
	proposalId: r.proposal_id,
	stage: r.stage,
	approver: r.approver,
	decision: r.decision,
	requestSha256: r.request_sha256,
	expiresAt: r.expires_at,
	note: r.note,
	decidedAt: r.decided_at,
});

/** Records a decision. Returns false if the proposal already has one. */
export async function insertApproval(db: D1Database, caseId: string, a: Approval, note: string | null, now: number): Promise<string | null> {
	const id = crypto.randomUUID();
	const result = await db
		.prepare(
			`INSERT INTO approvals (id, case_id, proposal_id, stage, approver, decision, request_sha256, expires_at, sig, note, decided_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`,
		)
		.bind(id, caseId, a.proposalId, a.stage, a.approver, a.decision, a.requestSha256, a.expiresAt, a.sig, note, iso(now))
		.run();
	return result.meta.changes > 0 ? id : null;
}

export async function deleteApproval(db: D1Database, id: string): Promise<void> {
	await db.prepare(`DELETE FROM approvals WHERE id = ?`).bind(id).run();
}

export async function listApprovals(db: D1Database, caseId: string): Promise<ApprovalRecord[]> {
	const { results } = await db.prepare(`SELECT * FROM approvals WHERE case_id = ? ORDER BY decided_at`).bind(caseId).all<ApprovalRow>();
	return results.map(toApproval);
}

// ── Audit ─────────────────────────────────────────────────────────────────

export interface AuditInput {
	/** Pass a deterministic ID from Workflow steps so a retry writes the event once. */
	id?: string;
	caseId: string | null;
	actor: string;
	action: string;
	detail?: Record<string, unknown>;
	now: number;
}

export async function audit(db: D1Database, e: AuditInput): Promise<void> {
	await db
		.prepare(`INSERT INTO audit_events (id, case_id, actor, action, detail_json, at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`)
		.bind(e.id ?? crypto.randomUUID(), e.caseId, e.actor, e.action, e.detail ? JSON.stringify(e.detail) : null, iso(e.now))
		.run();
}

export async function listAudit(db: D1Database, caseId: string): Promise<AuditEvent[]> {
	const { results } = await db
		.prepare(`SELECT * FROM audit_events WHERE case_id = ? ORDER BY at, id`)
		.bind(caseId)
		.all<{ id: string; case_id: string | null; actor: string; action: string; detail_json: string | null; at: string }>();
	return results.map((r) => ({
		id: r.id,
		caseId: r.case_id,
		actor: r.actor,
		action: r.action,
		detail: r.detail_json ? (JSON.parse(r.detail_json) as Record<string, unknown>) : null,
		at: r.at,
	}));
}

// ── View ──────────────────────────────────────────────────────────────────

/** Proposals waiting for a decision, given the case status. Only proposals that passed dry run. */
export function pendingOf(
	row: Pick<CaseRow, "status" | "trigger">,
	proposals: Proposal[],
	approvals: ApprovalRecord[],
): Array<{ proposalId: string; stage: Stage }> {
	const decided = new Set(approvals.map((a) => a.proposalId));
	const open = proposals.filter((p) => p.dryRunOk && !decided.has(p.id) && p.appliedVersion === null);
	let stages: Stage[] = [];
	if (row.status === "awaiting_approval") stages = row.trigger === "expiry" ? ["rollback"] : ["log"];
	if (row.status === "awaiting_next_stage" && !approvals.some((a) => a.stage !== "log")) stages = ["block", "rollback"];
	return open.filter((p) => stages.includes(p.stage)).map((p) => ({ proposalId: p.id, stage: p.stage }));
}

export async function caseView(db: D1Database, caseId: string): Promise<CaseView | null> {
	const row = await getCaseRow(db, caseId);
	if (!row) return null;
	const [evidence, analyses, proposals, approvals, auditEvents] = await Promise.all([
		listItems(db, caseId),
		listAnalyses(db, caseId),
		listProposals(db, caseId),
		listApprovals(db, caseId),
		listAudit(db, caseId),
	]);
	const input = JSON.parse(row.input_json) as { zeroWire?: CaseView["zeroWire"] };
	return {
		...toSummary(row),
		window: { start: row.window_start, end: row.window_end },
		zeroWire: input.zeroWire ?? null,
		finding: row.finding_json ? (JSON.parse(row.finding_json) as Finding) : null,
		evidence: evidence.map(({ caseId: _caseId, ...item }) => item),
		analyses,
		proposals,
		approvals,
		audit: auditEvents,
		pending: pendingOf(row, proposals, approvals),
	};
}
