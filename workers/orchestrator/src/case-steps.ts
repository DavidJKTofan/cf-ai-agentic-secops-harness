// The bodies of the Workflow's proposal and change steps, as plain functions over
// explicit dependencies. workflow.ts decides the order; these do the work. Each one is
// idempotent, returns a small serializable result, and rethrows only failures worth
// retrying while the step has attempts left.
import {
	errorMessage,
	isRetryableBrokerError,
	type Approval,
	type BrokerRpc,
	type CaseParams,
	type EvidenceItem,
	type Finding,
	type Stage,
	type TemplateCandidate,
	type WriteResult,
	type ZonePlanBody,
} from "@secops/shared";
import type { Attempt } from "./analyze/index.ts";
import { audit, getProposal, insertProposal, latestAppliedBody, setApplied, setDryRun, setResolved } from "./cases.ts";
import { notChecked } from "./collect/common.ts";
import { IMPACT_ID, collectImpact } from "./collect/impact.ts";
import { runCollector } from "./collect/index.ts";
import { RULES_IDS, rules as rulesCollector, type RulesSummary } from "./collect/rules.ts";
import { getItem, storeItem, type EvidenceDraft, type EvidenceRef, type StoreDeps } from "./evidence-store.ts";
import { ProposalError, RENDERERS, buildProposal, promotionOf, rollbackOf, toChange } from "./propose/index.ts";
import type { CaseSettings } from "./settings.ts";

export interface StepDeps extends StoreDeps {
	broker: BrokerRpc;
}

const DAY_MS = 86_400_000;

export type ProposeResult = { ok: true; proposalId: string } | { ok: false; kind: "invalid" | "nothing_to_do"; reason: string };
export type DryRunResult = { ok: true } | { ok: false; reason: string };
export type ApplyResult =
	| { ok: true; ruleId: string | null; version: string | null; appliedAt: string }
	| { ok: false; reason: string; rehearsal?: boolean };
export type DecisionCheck = { ok: true; approval: Approval } | { ok: false; reason: string };

/** Evidence of the current configuration, or null when it was not checked. */
export function usableRules(item: EvidenceItem | null): RulesSummary | null {
	return item && item.status !== "not_checked" ? (item.summary as unknown as RulesSummary) : null;
}

function proposalFailure(err: unknown): ProposeResult {
	if (err instanceof ProposalError) return { ok: false, kind: err.kind, reason: err.message };
	throw err;
}

/**
 * The zone's plan, so templates the plan cannot run are not proposed. Null when it could
 * not be read: then nothing is filtered, and the dry run refuses what the zone cannot run.
 */
export async function readZonePlan(broker: BrokerRpc, zoneId: string, attempt: Attempt): Promise<ZonePlanBody | null> {
	try {
		const result = await broker.zonePlan(zoneId);
		if (!result.available || !result.body) return null;
		return { plan: result.body.plan, enterprise: result.body.enterprise === true };
	} catch (err) {
		if (isRetryableBrokerError(err) && attempt.current < attempt.max) throw err;
		return null;
	}
}

/** Builds and stores the first-stage (Log) proposal for the chosen candidate. */
export async function proposeLog(
	deps: StepDeps,
	params: CaseParams,
	finding: Finding,
	candidate: TemplateCandidate,
	settings: Pick<CaseSettings, "ruleTtlDays" | "prefix" | "t1">,
	now: number,
	plan: ZonePlanBody | null = null,
): Promise<ProposeResult> {
	const phase = RENDERERS[candidate.template].phase;
	try {
		const proposal = await buildProposal({
			caseId: params.caseId,
			zoneId: params.zoneId,
			candidate,
			finding,
			rules: usableRules(await getItem(deps.db, params.caseId, 1, RULES_IDS[phase])),
			now,
			ttlDays: settings.ruleTtlDays,
			prefix: settings.prefix,
			plan,
			t1: settings.t1,
		});
		await insertProposal(deps.db, proposal);
		await audit(deps.db, {
			id: `${params.caseId}:propose:${proposal.id}`,
			caseId: params.caseId,
			actor: "harness",
			action: "proposal created",
			detail: { proposalId: proposal.id, stage: "log", template: candidate.template, recommendedBy: candidate.specialist },
			now,
		});
		return { ok: true, proposalId: proposal.id };
	} catch (err) {
		return proposalFailure(err);
	}
}

/** Sends the exact request to the broker with ?dry_run=true and records the result. */
export async function dryRunProposal(deps: StepDeps, caseId: string, proposalId: string, attempt: Attempt): Promise<DryRunResult> {
	const proposal = await getProposal(deps.db, proposalId);
	if (!proposal) throw new Error(`proposal ${proposalId} not found`);
	let reason: string | null = null;
	try {
		await deps.broker.dryRun(toChange(proposal));
	} catch (err) {
		if (isRetryableBrokerError(err) && attempt.current < attempt.max) throw err;
		reason = errorMessage(err);
	}
	const now = Date.now();
	await setDryRun(deps.db, proposalId, reason === null, reason);
	await audit(deps.db, {
		id: `${caseId}:dry-run:${proposalId}`,
		caseId,
		actor: "harness",
		action: reason === null ? "dry run passed" : "dry run failed",
		detail: { proposalId, stage: proposal.stage, ...(reason ? { reason } : {}) },
		now,
	});
	return reason === null ? { ok: true } : { ok: false, reason };
}

/** The Workflow received a decision: is it an approval of one of the expected proposals? */
export function checkDecision(approval: Approval | null, expected: Array<{ proposalId: string; stage: Stage }>): DecisionCheck {
	if (!approval) return { ok: false, reason: "no decision before the timeout" };
	const match = expected.some((e) => e.proposalId === approval.proposalId && e.stage === approval.stage);
	if (!match) return { ok: false, reason: "the decision does not match a pending proposal" };
	if (approval.decision !== "approve") return { ok: false, reason: `rejected by ${approval.approver}` };
	return { ok: true, approval };
}

/** Applies an approved proposal through the broker, which verifies the signature again. */
export async function applyProposal(deps: StepDeps, caseId: string, proposalId: string, approval: Approval, attempt: Attempt): Promise<ApplyResult> {
	const proposal = await getProposal(deps.db, proposalId);
	if (!proposal) throw new Error(`proposal ${proposalId} not found`);
	let result: WriteResult;
	try {
		result = await deps.broker.apply(toChange(proposal), approval);
	} catch (err) {
		if (isRetryableBrokerError(err) && attempt.current < attempt.max) throw err;
		const reason = errorMessage(err);
		await audit(deps.db, { id: `${caseId}:apply:${proposalId}`, caseId, actor: "harness", action: "apply failed", detail: { proposalId, reason }, now: Date.now() });
		return { ok: false, reason };
	}
	if (result.rehearsal) {
		// The broker is in dry_run mode: it checked the approval like a real write and wrote nothing.
		const reason = `Approved by ${approval.approver}. The broker is in dry_run mode: the signed approval and the exact request passed every check a real write needs, and nothing was written.`;
		await audit(deps.db, { id: `${caseId}:apply:${proposalId}`, caseId, actor: approval.approver, action: `rehearsed ${proposal.stage}`, detail: { proposalId }, now: Date.now() });
		return { ok: false, rehearsal: true, reason };
	}
	const ruleId = result.ruleId ?? proposal.ruleId ?? null;
	const version = result.version ?? null;
	const now = Date.now();
	await setApplied(deps.db, proposalId, version, ruleId);
	await audit(deps.db, {
		id: `${caseId}:apply:${proposalId}`,
		caseId,
		actor: approval.approver,
		action: `applied ${proposal.stage}`,
		detail: { proposalId, ruleId, version },
		now,
	});
	return { ok: true, ruleId, version, appliedAt: new Date(now).toISOString() };
}

/** Stores drafts into a package version and returns their refs. */
export async function storeDrafts(deps: StoreDeps, caseId: string, version: number, drafts: EvidenceDraft[]): Promise<EvidenceRef[]> {
	const refs: EvidenceRef[] = [];
	for (const draft of drafts) refs.push(await storeItem(deps, caseId, version, draft));
	return refs;
}

/**
 * Package v2, after observation: matches of the deployed rule since it was applied, and
 * the current configuration that promotion and rollback are built against.
 */
export async function collectAfterObservation(
	deps: StepDeps,
	params: CaseParams,
	logProposalId: string,
	appliedAt: string,
	attempt: Attempt,
): Promise<EvidenceRef[]> {
	const log = await getProposal(deps.db, logProposalId);
	if (!log?.appliedRuleId) throw new Error(`proposal ${logProposalId} was not applied`);
	const now = Date.now();
	// For T3 the matches carry the managed rule's ID; other templates match on the harness rule.
	const impactRuleId = log.template === "T3_managed_rule_override" ? String(log.parameters.ruleId) : log.appliedRuleId;
	const start = Math.max(Date.parse(appliedAt), now - 7 * DAY_MS + 60_000);
	const window = { start: new Date(start).toISOString(), end: new Date(now).toISOString() };
	let impact: EvidenceDraft;
	try {
		impact = await collectImpact(deps.broker, { zoneId: params.zoneId, ruleId: impactRuleId, window, now });
	} catch (err) {
		if (isRetryableBrokerError(err) && attempt.current < attempt.max) throw err;
		impact = notChecked(IMPACT_ID, "security_analytics", "ruleMatches", `collector failed: ${errorMessage(err)}`, now);
	}
	const rules = await runCollector(rulesCollector, { params, packageVersion: 2, broker: deps.broker, db: deps.db, now }, attempt);
	return storeDrafts(deps, params.caseId, 2, [impact, ...rules]);
}

/** Builds the Block and Rollback options from package v2. Either may be missing, with a note why. */
export async function prepareNextStages(
	deps: StepDeps,
	caseId: string,
	logProposalId: string,
	now: number,
): Promise<{ block: string | null; rollback: string | null; notes: string[] }> {
	const log = await getProposal(deps.db, logProposalId);
	if (!log) throw new Error(`proposal ${logProposalId} not found`);
	const rules = usableRules(await getItem(deps.db, caseId, 2, RULES_IDS[log.phase]));
	const impact = await getItem(deps.db, caseId, 2, IMPACT_ID);
	// T3's matches carry the managed rule's ID, which the team's own deployment logs under too.
	const scope = log.template === "T3_managed_rule_override" ? " of the managed rule on the zone (your own deployment's included)" : "";
	const impactNote =
		impact && impact.status !== "not_checked"
			? `Observed ${String(impact.summary.totalMatches ?? 0)} matches${scope} since the rule was deployed.`
			: "Matches since the rule was deployed were not checked.";
	const notes: string[] = [];
	let block: string | null = null;
	let rollback: string | null = null;
	try {
		const promotion = await promotionOf(log, { rules, now, impactNote });
		if (promotion) {
			await insertProposal(deps.db, promotion);
			block = promotion.id;
		} else notes.push(`${log.template} has no Block stage.`);
	} catch (err) {
		if (!(err instanceof ProposalError)) throw err;
		notes.push(`Block: ${err.message}.`);
	}
	try {
		const back = await rollbackOf(log, { caseId, currentBody: log.body, rules, now, impactNote });
		await insertProposal(deps.db, back);
		rollback = back.id;
	} catch (err) {
		if (!(err instanceof ProposalError)) throw err;
		notes.push(`Rollback: ${err.message}.`);
	}
	await audit(deps.db, { id: `${caseId}:next-stages`, caseId, actor: "harness", action: "next stages prepared", detail: { block, rollback, notes }, now });
	return { block, rollback, notes };
}

/** Expiry case: a proposal that disables an expired harness rule. */
export async function proposeExpiryRollback(deps: StepDeps, params: CaseParams, now: number): Promise<ProposeResult> {
	const original = params.expiryOf ? await getProposal(deps.db, params.expiryOf) : null;
	if (!original || original.stage !== "log" || !original.appliedRuleId || original.zoneId !== params.zoneId) {
		return { ok: false, kind: "invalid", reason: `expiryOf ${params.expiryOf ?? "(missing)"} is not an applied harness rule in this zone` };
	}
	try {
		const currentBody = (await latestAppliedBody(deps.db, original.zoneId, original.appliedRuleId)) ?? original.body;
		const rules = usableRules(await getItem(deps.db, params.caseId, 1, RULES_IDS[original.phase]));
		const proposal = await rollbackOf(original, { caseId: params.caseId, currentBody, rules, now });
		await insertProposal(deps.db, proposal);
		await audit(deps.db, {
			id: `${params.caseId}:propose:${proposal.id}`,
			caseId: params.caseId,
			actor: "harness",
			action: "proposal created",
			detail: { proposalId: proposal.id, stage: "rollback", expiryOf: original.id },
			now,
		});
		return { ok: true, proposalId: proposal.id };
	} catch (err) {
		const failure = proposalFailure(err);
		if (!failure.ok && failure.kind === "nothing_to_do") await setResolved(deps.db, original.id, now);
		return failure;
	}
}
