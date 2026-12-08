// Deleting cases: on demand by an admin (through the gateway) and by the retention purge
// in the daily upkeep. A deleted case leaves nothing behind but one audit row recording
// the deletion: its D1 rows and every evidence object under cases/<caseId>/ in R2 go.
//
// A case is kept while deleting it would lose track of a rule on a zone, or break another
// case that still depends on it. The checks are in deletionBlocker.
import type { CaseDataCounts, DeleteCaseResult, PurgeResult } from "@secops/shared";
import { log } from "@secops/shared";
import { getCaseRow } from "./cases.ts";

const iso = (ms: number) => new Date(ms).toISOString();
const DAY_MS = 86_400_000;
/** R2 deletes at most 1000 keys per call. */
const R2_DELETE_BATCH = 1000;
/** Cases deleted per purge run; the next daily run continues where this one stopped. */
export const PURGE_BATCH = 25;
/** Old enough cases examined per purge run, including those a blocker keeps. */
const PURGE_SCAN = 200;
export const DELETION_ACTION = "case deleted";
export const RETENTION_ACTOR = "retention";

export const evidencePrefix = (caseId: string) => `cases/${caseId}/`;

/**
 * Why the case cannot be deleted now, or null when it can. Assumes the case exists.
 * - Only closed cases: an open one still has a Workflow writing to it.
 * - Not while a Log rule it applied is still live: the daily expiry check finds such rules
 *   through this case's proposals, so deleting it would leave the rule untracked.
 * - Not while an open expiry case is rolling back one of its rules.
 * - Not while it holds the only applied rollback of a rule another existing case created:
 *   without it, the expiry check would see that rule as live again.
 */
export async function deletionBlocker(db: D1Database, caseId: string): Promise<string | null> {
	const row = await db.prepare(`SELECT status FROM cases WHERE id = ?`).bind(caseId).first<{ status: string }>();
	if (!row) return "No such case.";
	if (row.status !== "closed") return `Only closed cases can be deleted; this case is ${row.status.replaceAll("_", " ")}.`;

	const live = await db
		.prepare(
			`SELECT p.zone_id, p.applied_rule_id FROM proposals p
			 WHERE p.case_id = ? AND p.stage = 'log' AND p.applied_rule_id IS NOT NULL AND p.resolved_at IS NULL
			   AND NOT EXISTS (
			     SELECT 1 FROM proposals r
			     WHERE r.stage = 'rollback' AND r.applied_version IS NOT NULL AND r.zone_id = p.zone_id AND r.rule_id = p.applied_rule_id
			   )
			 LIMIT 1`,
		)
		.bind(caseId)
		.first<{ zone_id: string; applied_rule_id: string }>();
	if (live) {
		return `Rule ${live.applied_rule_id} that this case applied is still live on zone ${live.zone_id}. Roll it back first: the daily check proposes a rollback once the rule expires.`;
	}

	const expiry = await db
		.prepare(
			`SELECT id FROM cases
			 WHERE trigger = 'expiry' AND status != 'closed' AND id != ?
			   AND ref IN (SELECT 'expire:' || id FROM proposals WHERE case_id = ?)
			 LIMIT 1`,
		)
		.bind(caseId, caseId)
		.first<{ id: string }>();
	if (expiry) return `Expiry case ${expiry.id} is still rolling back a rule from this case. Delete this case once that one has closed.`;

	const original = await db
		.prepare(
			`SELECT p.case_id FROM proposals r
			 JOIN proposals p ON p.stage = 'log' AND p.zone_id = r.zone_id AND p.applied_rule_id = r.rule_id AND p.case_id != r.case_id
			 WHERE r.case_id = ? AND r.stage = 'rollback' AND r.applied_version IS NOT NULL
			   AND NOT EXISTS (
			     SELECT 1 FROM proposals o
			     WHERE o.stage = 'rollback' AND o.applied_version IS NOT NULL AND o.zone_id = p.zone_id AND o.rule_id = p.applied_rule_id AND o.case_id != ?
			   )
			 LIMIT 1`,
		)
		.bind(caseId, caseId)
		.first<{ case_id: string }>();
	if (original) {
		return `This case holds the rollback of a rule that case ${original.case_id} created; without it, that rule would look live again. Delete case ${original.case_id} first.`;
	}
	return null;
}

export async function caseCounts(db: D1Database, caseId: string): Promise<CaseDataCounts> {
	const row = await db
		.prepare(
			`SELECT
			   (SELECT COUNT(*) FROM evidence_items WHERE case_id = ?1) AS evidenceItems,
			   (SELECT COUNT(*) FROM evidence_packages WHERE case_id = ?1) AS evidencePackages,
			   (SELECT COUNT(*) FROM analyses WHERE case_id = ?1) AS analyses,
			   (SELECT COUNT(*) FROM proposals WHERE case_id = ?1) AS proposals,
			   (SELECT COUNT(*) FROM approvals WHERE case_id = ?1 OR proposal_id IN (SELECT id FROM proposals WHERE case_id = ?1)) AS approvals,
			   (SELECT COUNT(*) FROM audit_events WHERE case_id = ?1) AS auditEvents`,
		)
		.bind(caseId)
		.first<CaseDataCounts>();
	return row ?? { evidenceItems: 0, evidencePackages: 0, analyses: 0, proposals: 0, approvals: 0, auditEvents: 0 };
}

/** Deletes every object under the case's prefix. Returns how many were deleted. */
async function deleteEvidenceObjects(bucket: R2Bucket, caseId: string): Promise<number> {
	let deleted = 0;
	let cursor: string | undefined;
	do {
		const page = await bucket.list({ prefix: evidencePrefix(caseId), limit: R2_DELETE_BATCH, ...(cursor ? { cursor } : {}) });
		const keys = page.objects.map((o) => o.key);
		for (let i = 0; i < keys.length; i += R2_DELETE_BATCH) await bucket.delete(keys.slice(i, i + R2_DELETE_BATCH));
		deleted += keys.length;
		cursor = page.truncated ? page.cursor : undefined;
	} while (cursor);
	return deleted;
}

/**
 * Deletes a case and everything stored for it. R2 first: if that fails, the case stays and
 * a retry deletes the rest (the evidence view already copes with a missing raw body). Then
 * every D1 row in one batch, which D1 runs as a transaction, together with the audit row
 * that records the deletion. That row holds the case ID, zone, trigger, outcome, dates and
 * counts, and nothing the case collected or anyone wrote in it.
 */
export async function deleteCaseData(db: D1Database, bucket: R2Bucket, caseId: string, actor: string, now: number): Promise<DeleteCaseResult> {
	const blocker = await deletionBlocker(db, caseId);
	if (blocker) return { deleted: false, reason: blocker };
	const row = await getCaseRow(db, caseId);
	if (!row) return { deleted: false, reason: "No such case." };
	const counts = await caseCounts(db, caseId);
	const objects = await deleteEvidenceObjects(bucket, caseId);

	const detail = {
		caseId,
		zoneId: row.zone_id,
		trigger: row.trigger,
		outcome: row.outcome,
		createdAt: row.created_at,
		closedAt: row.closed_at,
		counts: { ...counts, objects },
	};
	const results = await db.batch([
		db.prepare(`DELETE FROM approvals WHERE case_id = ?1 OR proposal_id IN (SELECT id FROM proposals WHERE case_id = ?1)`).bind(caseId),
		db.prepare(`DELETE FROM analyses WHERE case_id = ?`).bind(caseId),
		db.prepare(`DELETE FROM evidence_items WHERE case_id = ?`).bind(caseId),
		db.prepare(`DELETE FROM evidence_packages WHERE case_id = ?`).bind(caseId),
		db.prepare(`DELETE FROM proposals WHERE case_id = ?`).bind(caseId),
		db.prepare(`DELETE FROM audit_events WHERE case_id = ?`).bind(caseId),
		db.prepare(`DELETE FROM cases WHERE id = ? AND status = 'closed'`).bind(caseId),
		db
			.prepare(`INSERT INTO audit_events (id, case_id, actor, action, detail_json, at) VALUES (?, NULL, ?, ?, ?, ?) ON CONFLICT DO NOTHING`)
			.bind(`deleted:${caseId}`, actor, DELETION_ACTION, JSON.stringify(detail), iso(now)),
	]);
	if ((results[6]?.meta.changes ?? 0) === 0) return { deleted: false, reason: "The case changed while it was being deleted; try again." };
	return { deleted: true, counts, objects };
}

/**
 * Deletes closed cases that closed more than `days` ago, oldest first, at most PURGE_BATCH
 * per run, and the deletion records older than that. Cases a blocker keeps are skipped
 * and examined again on the next run.
 */
export async function purgeOldCases(db: D1Database, bucket: R2Bucket, days: number | null, now: number): Promise<PurgeResult> {
	const result: PurgeResult = { deleted: [], skipped: 0 };
	if (days === null) return result;
	const cutoff = iso(now - days * DAY_MS);
	const { results } = await db
		.prepare(`SELECT id FROM cases WHERE status = 'closed' AND closed_at < ? ORDER BY closed_at LIMIT ?`)
		.bind(cutoff, PURGE_SCAN)
		.all<{ id: string }>();
	for (const { id } of results) {
		if (result.deleted.length >= PURGE_BATCH) break;
		const outcome = await deleteCaseData(db, bucket, id, RETENTION_ACTOR, now);
		if (outcome.deleted) result.deleted.push(id);
		else {
			result.skipped++;
			log.info("case kept past retention", { caseId: id, reason: outcome.reason });
		}
	}
	await db.prepare(`DELETE FROM audit_events WHERE case_id IS NULL AND action = ? AND at < ?`).bind(DELETION_ACTION, cutoff).run();
	return result;
}
