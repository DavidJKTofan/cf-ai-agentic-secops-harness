// secops-orchestrator: the Cases RPC entrypoint the gateway calls over its service
// binding, and the SecOpsCase Workflow. No routes, no secrets, no fetch to the Internet.
import { WorkerEntrypoint } from "cloudflare:workers";
import {
	SHA256_HEX,
	approvalEventType,
	errorMessage,
	isUuid,
	log,
	type Approval,
	normalizeCaseListQuery,
	type CaseListPage,
	type CaseListQuery,
	type CaseParams,
	type CaseView,
	type CasesRpc,
	type DecideResult,
	type DeleteCaseResult,
	type DeletionPreview,
	type PurgeResult,
	type EvidenceView,
	type CaseTrigger,
	type ManagedZone,
	type OpenCaseInput,
	type OpenCaseResult,
	type RadarBriefingsBody,
	type RadarBriefingsQuery,
	type ReadResult,
} from "@secops/shared";
import { broker } from "./broker.ts";
import { parseOpenCase } from "./case-input.ts";
import {
	audit,
	caseView,
	closeCase,
	deleteApproval,
	expiredRules,
	findOpenCase,
	getCaseRow,
	insertApproval,
	insertCase,
	listApprovals,
	listCases,
	listProposals,
	newestOpenCase,
	pendingOf,
	setWorkflowInstance,
	staleOpenCases,
	WORKFLOW_NOT_STARTED,
} from "./cases.ts";
import { getItem, readRaw } from "./evidence-store.ts";
import { casePlan } from "./plan.ts";
import { caseCounts, deleteCaseData, deletionBlocker, purgeOldCases } from "./retention.ts";
import { parseRetentionDays } from "./settings.ts";

export { SecOpsCase } from "./workflow.ts";

/**
 * Automated triggers can fire many times for one zone during an attack. Each opens its own
 * case, up to this many open at once per zone; past that, alerts are counted in the logs
 * and the open cases carry the investigation.
 */
export const OPEN_CASE_CAP: Partial<Record<CaseTrigger, number>> = { alert: 3, threat_events: 3 };
const MAX_RAW_BYTES = 64 * 1024;
const EXPIRY_LOOKBACK_MS = 60 * 60 * 1000;
/** A case is checked against its Workflow once it has not changed for this long. */
const RECONCILE_AFTER_MS = 60 * 60 * 1000;
const RECONCILE_BATCH = 200;
/** Workflow statuses that mean the instance will never close its case. */
const ENDED = new Set<string>(["errored", "terminated", "complete"]);

export default class Cases extends WorkerEntrypoint<Env> implements CasesRpc {
	/** No HTTP surface: the orchestrator is reachable only over RPC. */
	override async fetch(): Promise<Response> {
		return new Response("Not found", { status: 404 });
	}

	async openCase(input: OpenCaseInput): Promise<OpenCaseResult> {
		const parsed = parseOpenCase(input);
		if (!parsed.ok) throw new Error(`invalid case: ${parsed.error}`);
		const now = Date.now();
		const params: CaseParams = { ...parsed.value, caseId: crypto.randomUUID() };
		const cap = OPEN_CASE_CAP[params.trigger];
		if (!(await insertCase(this.env.DB, params, now, cap))) {
			const existing = await findOpenCase(this.env.DB, params.zoneId, params.trigger, params.ref);
			if (existing) return { caseId: existing.id, created: false };
			const newest = cap === undefined ? null : await newestOpenCase(this.env.DB, params.zoneId, params.trigger);
			if (newest) {
				log.warn("case not opened: the zone has the most open cases this trigger allows", { zoneId: params.zoneId, trigger: params.trigger, ref: params.ref, cap });
				return { caseId: newest.id, created: false, capped: true };
			}
			throw new Error("case could not be opened; retry");
		}
		let instanceId: string;
		try {
			instanceId = (await this.env.SECOPS_CASE.create({ id: params.caseId, params })).id;
		} catch (err) {
			// Close it, so the open-case index does not block the next attempt.
			await closeCase(this.env.DB, params.caseId, "error", `${WORKFLOW_NOT_STARTED}: ${errorMessage(err)}`, Date.now());
			throw err;
		}
		// The Workflow is running from here on, so a failure to record its ID must not close
		// the case. The instance ID is the case ID, and every reader falls back to it.
		try {
			await setWorkflowInstance(this.env.DB, params.caseId, instanceId, now);
		} catch (err) {
			log.warn("workflow instance ID not recorded; readers fall back to the case ID", { caseId: params.caseId, error: errorMessage(err) });
		}
		// Likewise: the case is open and running, so answering with an error would only make
		// the caller retry into the open case. The log line keeps the record instead.
		try {
			await audit(this.env.DB, {
				caseId: params.caseId,
				actor: params.openedBy,
				action: "case opened",
				detail: { trigger: params.trigger, ref: params.ref, zoneId: params.zoneId },
				now,
			});
		} catch (err) {
			log.warn("case opened, but its audit event was not recorded", { caseId: params.caseId, openedBy: params.openedBy, error: errorMessage(err) });
		}
		log.info("case opened", { caseId: params.caseId, trigger: params.trigger });
		return { caseId: params.caseId, created: true };
	}

	async getCase(caseId: string): Promise<CaseView | null> {
		if (!isUuid(caseId)) return null;
		const view = await caseView(this.env.DB, caseId);
		return view ? { ...view, plan: casePlan(view) } : null;
	}

	async listCases(query: CaseListQuery = {}): Promise<CaseListPage> {
		const raw = typeof query === "object" && query !== null ? (query as Record<string, unknown>) : {};
		const { limit = 50, before, after, ...filter } = normalizeCaseListQuery(raw);
		// A malformed cursor lists nothing rather than silently restarting at the newest page.
		if ((raw.before !== undefined && before === undefined) || (raw.after !== undefined && raw.before === undefined && after === undefined)) {
			return { cases: [], total: 0, totalCapped: false, older: null, newer: null };
		}
		return listCases(this.env.DB, limit, filter, { ...(before ? { before } : {}), ...(after ? { after } : {}) });
	}

	async getEvidence(caseId: string, packageVersion: number, evidenceId: string): Promise<EvidenceView | null> {
		if (!isUuid(caseId) || !Number.isInteger(packageVersion) || typeof evidenceId !== "string") return null;
		const item = await getItem(this.env.DB, caseId, packageVersion, evidenceId);
		if (!item) return null;
		const { raw, truncated } = await readRaw(this.env.EVIDENCE, item.r2Key, MAX_RAW_BYTES);
		const { caseId: _caseId, ...rest } = item;
		return { item: rest, raw, truncated };
	}

	/**
	 * Records a signed decision and hands it to the case's Workflow. The orchestrator
	 * cannot verify the signature (it has no key); the broker does, before any write.
	 * These checks keep the Workflow from ever receiving a decision for something else.
	 */
	async decide(caseId: string, approval: Approval, note?: string): Promise<DecideResult> {
		const reject = (reason: string): DecideResult => ({ accepted: false, reason });
		if (!isUuid(caseId) || typeof approval !== "object" || approval === null) return reject("invalid request");
		if (approval.caseId !== caseId) return reject("approval is for another case");
		if (approval.decision !== "approve" && approval.decision !== "reject") return reject("invalid decision");
		if (typeof approval.approver !== "string" || approval.approver.length === 0 || approval.approver.length > 200) return reject("invalid approver");
		if (typeof approval.sig !== "string" || !SHA256_HEX.test(approval.sig)) return reject("approval is not signed");
		const expires = Date.parse(approval.expiresAt);
		const now = Date.now();
		if (Number.isNaN(expires) || expires <= now) return reject("approval has expired");

		const row = await getCaseRow(this.env.DB, caseId);
		if (!row) return reject("case not found");
		if (row.status === "closed") return reject("case is closed");
		const [proposals, approvals] = await Promise.all([listProposals(this.env.DB, caseId), listApprovals(this.env.DB, caseId)]);
		const proposal = proposals.find((p) => p.id === approval.proposalId);
		if (!proposal) return reject("proposal not found in this case");
		if (!pendingOf(row, proposals, approvals).some((p) => p.proposalId === proposal.id)) return reject("proposal is not waiting for a decision");
		if (approval.stage !== proposal.stage) return reject("approval is for another stage");
		if (approval.requestSha256 !== proposal.requestSha256) return reject("request differs from the proposal");
		const fourEyes = this.env.FOUR_EYES !== "false";
		if (fourEyes && approval.decision === "approve" && approval.approver.toLowerCase() === row.opened_by.toLowerCase()) {
			return reject("four-eyes: the person who opened the case cannot approve it");
		}

		const cleanNote = typeof note === "string" && note.trim() ? note.trim().slice(0, 500) : null;
		const approvalId = await insertApproval(this.env.DB, caseId, approval, cleanNote, now);
		if (!approvalId) return reject("a decision was already recorded");
		const type = approvalEventType(approval.stage, { expiryCase: row.trigger === "expiry" });
		try {
			const instance = await this.env.SECOPS_CASE.get(row.workflow_instance_id ?? caseId);
			await instance.sendEvent({ type, payload: approval });
		} catch (err) {
			await deleteApproval(this.env.DB, approvalId);
			log.error("decision not delivered", { caseId, proposalId: proposal.id, error: errorMessage(err) });
			return reject("the decision could not be delivered to the case; try again");
		}
		await audit(this.env.DB, {
			caseId,
			actor: approval.approver,
			action: approval.decision === "approve" ? `approved ${approval.stage}` : `rejected ${approval.stage}`,
			detail: { proposalId: proposal.id, event: type, ...(cleanNote ? { note: cleanNote } : {}) },
			now,
		});
		return { accepted: true };
	}

	/**
	 * Closes open cases whose Workflow instance has ended (errored, terminated, complete)
	 * or no longer exists. A Workflow closes its own case, even on error, but an instance
	 * terminated by hand cannot; without this, its case would block the one-open-case
	 * index for its zone, trigger and ref. Cases still running or waiting are left alone.
	 */
	async reconcileOpenCases(): Promise<{ closed: string[] }> {
		const now = Date.now();
		const closed: string[] = [];
		for (const row of await staleOpenCases(this.env.DB, now - RECONCILE_AFTER_MS, RECONCILE_BATCH)) {
			let state: string;
			try {
				state = (await (await this.env.SECOPS_CASE.get(row.workflow_instance_id ?? row.id)).status()).status;
			} catch (err) {
				// get() throws for an unknown instance; any other failure leaves the case for the next run.
				if (!/not.?found/i.test(errorMessage(err))) {
					log.warn("case not reconciled", { caseId: row.id, error: errorMessage(err) });
					continue;
				}
				state = "missing";
			}
			if (!ENDED.has(state) && state !== "missing") continue;
			const reason = `the case's Workflow ${state === "missing" ? "no longer exists" : `is ${state}`}; closed by the daily check (last status: ${row.status})`;
			await closeCase(this.env.DB, row.id, "error", reason, now);
			await audit(this.env.DB, { id: `${row.id}:reconcile`, caseId: row.id, actor: "harness", action: "case closed", detail: { outcome: "error", reason }, now });
			log.warn("stale case closed", { caseId: row.id, workflow: state });
			closed.push(row.id);
		}
		return { closed };
	}

	/** Opens a rollback case for every applied harness rule past its expiry. */
	async openExpiryCases(): Promise<{ opened: string[] }> {
		const now = Date.now();
		const opened: string[] = [];
		const failures: string[] = [];
		for (const p of await expiredRules(this.env.DB, now)) {
			try {
				const result = await this.openCase({
					zoneId: p.zoneId,
					trigger: "expiry",
					ref: `expire:${p.id}`,
					openedBy: "system",
					window: { start: new Date(now - EXPIRY_LOOKBACK_MS).toISOString(), end: new Date(now).toISOString() },
					expiryOf: p.id,
				});
				if (result.created) opened.push(result.caseId);
			} catch (err) {
				log.error("expiry case not opened", { proposalId: p.id, error: errorMessage(err) });
				failures.push(`${p.id}: ${errorMessage(err)}`);
			}
		}
		// Fail the daily run visibly (Cron events, notifications) instead of reporting success.
		if (failures.length > 0) throw new Error(`${failures.length} expiry case(s) not opened (${opened.length} opened): ${failures.join("; ").slice(0, 500)}`);
		return { opened };
	}

	async previewDeletion(caseId: string): Promise<DeletionPreview | null> {
		if (!isUuid(caseId) || !(await getCaseRow(this.env.DB, caseId))) return null;
		const [blocker, counts] = await Promise.all([deletionBlocker(this.env.DB, caseId), caseCounts(this.env.DB, caseId)]);
		return { caseId, deletable: blocker === null, ...(blocker ? { reason: blocker } : {}), counts };
	}

	async deleteCase(caseId: string, actor: string): Promise<DeleteCaseResult> {
		if (!isUuid(caseId)) return { deleted: false, reason: "invalid case ID" };
		if (typeof actor !== "string" || actor.length === 0 || actor.length > 200) return { deleted: false, reason: "invalid actor" };
		const result = await deleteCaseData(this.env.DB, this.env.EVIDENCE, caseId, actor, Date.now());
		if (result.deleted) log.info("case deleted", { caseId, actor, objects: result.objects });
		else log.warn("case not deleted", { caseId, actor, reason: result.reason });
		return result;
	}

	async purgeOldCases(): Promise<PurgeResult> {
		const days = parseRetentionDays(this.env.RETENTION_DAYS);
		const result = await purgeOldCases(this.env.DB, this.env.EVIDENCE, days, Date.now());
		if (days !== null) log.info("retention purge", { days, deleted: result.deleted.length, skipped: result.skipped });
		return result;
	}

	/** The broker checks the query and every item; the list is for the UI and never reaches a model. */
	listZeroWireBriefings(query: RadarBriefingsQuery): Promise<ReadResult<RadarBriefingsBody>> {
		return broker(this.env).radarBriefings(query);
	}

	managedZones(): Promise<ManagedZone[]> {
		return broker(this.env).managedZones();
	}
}
