// D1 access for cases, analyses, proposals, approvals and audit events. Every write a
// Workflow step makes is idempotent (ON CONFLICT DO NOTHING, or an UPDATE guarded by
// the current state), so a retried step never duplicates or regresses a row.
import type {
	Approval,
	ApprovalRecord,
	AuditEvent,
	CaseListPage,
	CaseOutcome,
	CaseParams,
	CaseStatus,
	CaseStatusFilter,
	CaseSummary,
	CaseTrigger,
	Classification,
	CaseView,
	Finding,
	Proposal,
	RulesetPhase,
	Stage,
	TemplateId,
	ValidatedAnalysis,
} from "@secops/shared";
import { CASE_LIST_TOTAL_CAP } from "@secops/shared";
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

/** The start of the reason a case closes with when its Workflow instance was never created. */
export const WORKFLOW_NOT_STARTED = "workflow could not start";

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

/** The columns the case list reads: no input or finding JSON beyond the classification. */
type SummaryRow = Pick<CaseRow, "id" | "zone_id" | "trigger" | "ref" | "opened_by" | "status" | "outcome" | "outcome_reason" | "created_at" | "closed_at"> & {
	classification: Classification | null;
};

const SUMMARY_COLUMNS = `id, zone_id, trigger, ref, opened_by, status, outcome, outcome_reason, created_at, closed_at,
	json_extract(finding_json, '$.classification') AS classification`;

function toSummary(row: SummaryRow): CaseSummary {
	return {
		id: row.id,
		zoneId: row.zone_id,
		trigger: row.trigger,
		ref: row.ref,
		openedBy: row.opened_by,
		status: row.status,
		outcome: row.outcome,
		outcomeReason: row.outcome_reason,
		classification: row.classification ?? null,
		createdAt: row.created_at,
		closedAt: row.closed_at,
	};
}

/** Open cases not updated since `updatedBefore`, oldest first. */
/**
 * Open cases not updated recently. Cases in a running stage come first: cases waiting for
 * a decision or observing a rule legitimately stay open for days, and must not fill the
 * batch while an ended instance still holds its zone's open-case slot.
 */
export async function staleOpenCases(db: D1Database, updatedBefore: number, limit: number): Promise<Array<{ id: string; workflow_instance_id: string | null; status: CaseStatus }>> {
	const { results } = await db
		.prepare(
			`SELECT id, workflow_instance_id, status FROM cases WHERE status != 'closed' AND updated_at < ?
			 ORDER BY CASE WHEN status IN ('awaiting_approval', 'awaiting_next_stage', 'logging') THEN 1 ELSE 0 END, updated_at LIMIT ?`,
		)
		.bind(iso(updatedBefore), limit)
		.all<{ id: string; workflow_instance_id: string | null; status: CaseStatus }>();
	return results;
}

/** A validated case-list query: the orchestrator's RPC entrypoint checks every field first. */
export interface CaseListFilter {
	q?: string;
	status?: CaseStatusFilter;
	trigger?: CaseTrigger;
	outcome?: CaseOutcome;
	classification?: Classification;
	zoneId?: string;
}

/** Escapes LIKE wildcards, for use with ESCAPE '\\'. */
const likeEscape = (value: string) => value.replace(/[\\%_]/g, (c) => `\\${c}`);

/** The WHERE clause and its values for a filter. Every value is bound, never interpolated. */
export function filterSql(filter: CaseListFilter): { where: string[]; binds: unknown[] } {
	const where: string[] = [];
	const binds: unknown[] = [];
	if (filter.status === "active") where.push(`status != 'closed'`);
	else if (filter.status === "awaiting_decision") where.push(`status IN ('awaiting_approval', 'awaiting_next_stage')`);
	else if (filter.status) {
		where.push(`status = ?`);
		binds.push(filter.status);
	}
	for (const [column, value] of [
		["trigger", filter.trigger],
		["outcome", filter.outcome],
		["zone_id", filter.zoneId],
	] as const) {
		if (value === undefined) continue;
		where.push(`${column} = ?`);
		binds.push(value);
	}
	if (filter.classification) {
		where.push(`json_extract(finding_json, '$.classification') = ?`);
		binds.push(filter.classification);
	}
	if (filter.q) {
		// Case and zone IDs match by prefix; the reference and the opener anywhere. LIKE is case-insensitive for ASCII.
		const term = likeEscape(filter.q);
		where.push(`(id LIKE ? ESCAPE '\\' OR zone_id LIKE ? ESCAPE '\\' OR ref LIKE ? ESCAPE '\\' OR opened_by LIKE ? ESCAPE '\\')`);
		binds.push(`${term}%`, `${term}%`, `%${term}%`, `%${term}%`);
	}
	return { where, binds };
}

/**
 * Newest first, keyset-paged on (created_at, id): `before` lists the page older than that
 * case, `after` the page newer than it. The total is counted up to CASE_LIST_TOTAL_CAP, so
 * a list never counts an unbounded number of rows.
 */
export async function listCases(
	db: D1Database,
	limit: number,
	filter: CaseListFilter = {},
	cursor: { before?: string; after?: string } = {},
): Promise<CaseListPage> {
	const { where, binds } = filterSql(filter);
	const conditions = [...where];
	const values = [...binds];
	const newerFirst = cursor.after === undefined || cursor.before !== undefined;
	const pivot = cursor.before ?? cursor.after;
	if (pivot !== undefined) {
		conditions.push(`(created_at, id) ${newerFirst ? "<" : ">"} (SELECT created_at, id FROM cases WHERE id = ?)`);
		values.push(pivot);
	}
	const clause = (c: string[]) => (c.length > 0 ? `WHERE ${c.join(" AND ")}` : "");
	const order = newerFirst ? "DESC" : "ASC";
	const [page, count] = await db.batch<SummaryRow | { n: number }>([
		db.prepare(`SELECT ${SUMMARY_COLUMNS} FROM cases ${clause(conditions)} ORDER BY created_at ${order}, id ${order} LIMIT ?`).bind(...values, limit + 1),
		db.prepare(`SELECT COUNT(*) AS n FROM (SELECT 1 FROM cases ${clause(where)} LIMIT ?)`).bind(...binds, CASE_LIST_TOTAL_CAP + 1),
	]);
	const rows = (page!.results as SummaryRow[]).slice(0, limit);
	const more = page!.results.length > limit;
	if (!newerFirst) rows.reverse();
	const n = (count!.results[0] as { n: number } | undefined)?.n ?? 0;
	const first = rows[0]?.id ?? null;
	const last = rows.at(-1)?.id ?? null;
	return {
		cases: rows.map(toSummary),
		total: Math.min(n, CASE_LIST_TOTAL_CAP),
		totalCapped: n > CASE_LIST_TOTAL_CAP,
		// Paging older from the newest page, or from any page reached by paging older.
		older: newerFirst ? (more ? last : null) : last,
		newer: newerFirst ? (pivot !== undefined ? first : null) : more ? first : null,
	};
}

export interface HistoryRow {
	createdAt: string;
	trigger: CaseTrigger;
	ref: string;
	outcome: CaseOutcome | null;
	/** The Log proposal's template, or null when the case proposed nothing. */
	template: TemplateId | null;
	parameters: Record<string, string>;
	decision: "approved" | "rejected" | "none";
	deployed: boolean;
	/** What the rule matched while it was observed in Log; null when that was not checked. */
	matchesInLog: number | null;
}

/**
 * Closed cases on a zone, newest first, with their Log proposal and the decision on it. It
 * selects no classification, claim, note, reason or identity: the result goes to a model.
 */
export async function caseHistory(db: D1Database, query: { caseId: string; zoneId: string; since: string; limit: number }): Promise<HistoryRow[]> {
	const { results } = await db
		.prepare(
			`SELECT c.created_at, c.trigger, c.ref, c.outcome, p.template, p.parameters_json, p.applied_rule_id, a.decision,
			   (SELECT json_extract(i.summary_json, '$.totalMatches') FROM evidence_items i
			    WHERE i.case_id = c.id AND i.package_version = 2 AND i.id = 'ev-impact' AND i.status != 'not_checked') AS matches
			 FROM cases c
			 LEFT JOIN proposals p ON p.case_id = c.id AND p.stage = 'log'
			 LEFT JOIN approvals a ON a.proposal_id = p.id
			 WHERE c.zone_id = ? AND c.id != ? AND c.status = 'closed' AND c.trigger != 'expiry' AND c.created_at >= ?
			 ORDER BY c.created_at DESC, c.id DESC LIMIT ?`,
		)
		.bind(query.zoneId, query.caseId, query.since, query.limit)
		.all<{
			created_at: string;
			trigger: CaseTrigger;
			ref: string;
			outcome: CaseOutcome | null;
			template: TemplateId | null;
			parameters_json: string | null;
			applied_rule_id: string | null;
			decision: "approve" | "reject" | null;
			matches: number | null;
		}>();
	return results.map((r) => ({
		createdAt: r.created_at,
		trigger: r.trigger,
		ref: r.ref,
		outcome: r.outcome,
		template: r.template,
		parameters: r.parameters_json ? (JSON.parse(r.parameters_json) as Record<string, string>) : {},
		decision: r.decision === "approve" ? "approved" : r.decision === "reject" ? "rejected" : "none",
		deployed: r.applied_rule_id !== null,
		matchesInLog: typeof r.matches === "number" ? r.matches : null,
	}));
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

/** Marks a Log proposal's rule as needing no rollback (it is gone or already disabled). */
export async function setResolved(db: D1Database, proposalId: string, now: number): Promise<void> {
	await db.prepare(`UPDATE proposals SET resolved_at = ? WHERE id = ? AND resolved_at IS NULL`).bind(iso(now), proposalId).run();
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
 * Applied Log rules past their expiry that were never rolled back, still need one, and
 * have no expiry case open yet. A closed, unapproved expiry case is opened again next
 * time; a rule an expiry case found already gone or disabled is resolved and skipped.
 */
export async function expiredRules(db: D1Database, now: number, limit = 20): Promise<Proposal[]> {
	const { results } = await db
		.prepare(
			`SELECT p.* FROM proposals p
			 WHERE p.stage = 'log' AND p.applied_rule_id IS NOT NULL AND p.expires_at IS NOT NULL AND p.expires_at <= ?
			   AND p.resolved_at IS NULL
			   AND NOT EXISTS (
			     SELECT 1 FROM proposals r
			     WHERE r.stage = 'rollback' AND r.applied_version IS NOT NULL AND r.zone_id = p.zone_id AND r.rule_id = p.applied_rule_id
			   )
			   AND NOT EXISTS (
			     SELECT 1 FROM cases c
			     WHERE c.zone_id = p.zone_id AND c.trigger = 'expiry' AND c.ref = 'expire:' || p.id AND c.status != 'closed'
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
	const input = JSON.parse(row.input_json) as { zeroWire?: CaseView["zeroWire"]; alert?: CaseView["alert"] };
	const finding = row.finding_json ? (JSON.parse(row.finding_json) as Finding) : null;
	return {
		...toSummary({ ...row, classification: finding?.classification ?? null }),
		window: { start: row.window_start, end: row.window_end },
		zeroWire: input.zeroWire ?? null,
		alert: input.alert ?? null,
		// The instance ID is the case ID. A NULL means recording it failed after the instance
		// started, unless the case closed because the instance was never created.
		workflowInstanceId: row.workflow_instance_id ?? (row.outcome_reason?.startsWith(WORKFLOW_NOT_STARTED) ? null : row.id),
		finding,
		evidence: evidence.map(({ caseId: _caseId, ...item }) => item),
		analyses,
		proposals,
		approvals,
		audit: auditEvents,
		pending: pendingOf(row, proposals, approvals),
	};
}
