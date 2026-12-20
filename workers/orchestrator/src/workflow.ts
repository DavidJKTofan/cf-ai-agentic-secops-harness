// SecOpsCase: the order of stages for one case, and nothing else. The work happens in
// collect/, analyze/, propose/ and case-steps.ts.
//
// Rules of Workflows followed here:
// - Settings are read once, in the first step, so every replay sees the same values.
// - Every side effect is inside a step; step names are deterministic.
// - Steps return small results or refs; evidence and analyses live in R2 and D1.
// - Every step is idempotent: deterministic IDs, ON CONFLICT DO NOTHING, put-once R2.
// - waitForEvent timeouts are "no": nothing is applied without a signed approval.
// - step.sleep covers the observation window; no step waits on its own.
import { WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep, type WorkflowStepContext } from "cloudflare:workers";
import {
	APPROVAL_EVENTS,
	errorMessage,
	log,
	parseDuration,
	type Approval,
	type CaseOutcome,
	type CaseParams,
	type CaseStatus,
	type ClaimCheck,
	type HarnessNotification,
	type NotificationEvent,
	type PendingDecision,
	type Stage,
} from "@secops/shared";
import { caseContext, checkClaims, runSpecialist, synthesizeCase, validateSpecialist, type Attempt } from "./analyze/index.ts";
import { noCandidateReason, type ClaimChecks } from "./analyze/synthesis.ts";
import type { ModelRunner } from "./analyze/model.ts";
import { specialistsFor } from "./analyze/specialists/index.ts";
import { broker } from "./broker.ts";
import {
	applyProposal,
	checkDecision,
	collectAfterObservation,
	dryRunProposal,
	prepareNextStages,
	proposeExpiryRollback,
	proposeLog,
	readZonePlan,
	storeDrafts,
	type StepDeps,
} from "./case-steps.ts";
import { audit, closeCase, setStatus } from "./cases.ts";
import { collectorsFor, runCollector } from "./collect/index.ts";
import { rules as rulesCollector } from "./collect/rules.ts";
import { sealPackage } from "./evidence-store.ts";
import { chooseCandidate } from "./propose/index.ts";
import { readCaseSettings, type CaseSettings } from "./settings.ts";

/** Reads through the broker: rate limits and busy locks back off. */
export const COLLECT_STEP = { retries: { limit: 3, delay: "10 seconds", backoff: "exponential" }, timeout: "2 minutes" } as const;
/** One model call per attempt. */
export const MODEL_STEP = { retries: { limit: 2, delay: "15 seconds", backoff: "exponential" }, timeout: "5 minutes" } as const;
/** The optional claim check: advice, so it gets little time and never holds up a case. */
export const CLAIM_CHECK_STEP = { retries: { limit: 1, delay: "5 seconds" }, timeout: "1 minute" } as const;
/** Dry runs and writes: E_BUSY and E_RETRYABLE retry; policy and approval failures do not. */
export const BROKER_STEP = { retries: { limit: 5, delay: "30 seconds", backoff: "exponential" }, timeout: "2 minutes" } as const;
/** D1 and R2 bookkeeping. */
export const STORE_STEP = { retries: { limit: 5, delay: "5 seconds", backoff: "exponential" }, timeout: "1 minute" } as const;

/** Outcomes a person should hear about: the case needed them and something went wrong. */
const FAILED_OUTCOMES: ReadonlySet<CaseOutcome> = new Set(["deploy_failed", "error", "proposal_invalid"]);
const MAX_REASON = 300;

const attempts = (ctx: WorkflowStepContext, config: { retries: { limit: number } }): Attempt => ({
	current: ctx.attempt,
	max: config.retries.limit + 1,
});

export interface CaseResult {
	caseId: string;
	outcome: CaseOutcome;
	reason: string;
}

async function waitForDecision(step: WorkflowStep, name: string, type: string, timeout: CaseSettings["approvalTimeout"]): Promise<Approval | null> {
	try {
		const event = await step.waitForEvent<Approval>(name, { type, timeout });
		return { ...(event.payload as Approval) };
	} catch {
		// Timeout: treated as "not approved".
		return null;
	}
}

export class SecOpsCase extends WorkflowEntrypoint<Env, CaseParams> {
	/** This run's case, for notifications. Set first in run(); the payload never changes. */
	private caseParams: CaseParams | null = null;

	override async run(event: Readonly<WorkflowEvent<CaseParams>>, step: WorkflowStep): Promise<CaseResult> {
		const params = event.payload;
		this.caseParams = params;
		try {
			const settings = await step.do("settings", { retries: { limit: 0, delay: "1 second" } }, async () => readCaseSettings(this.env));
			return params.trigger === "expiry" ? await this.expiryCase(params, settings, step) : await this.investigate(params, settings, step);
		} catch (err) {
			await this.close(step, params.caseId, "error", `harness error: ${errorMessage(err)}`, "close case after error");
			throw err;
		}
	}

	private get deps(): StepDeps {
		return { db: this.env.DB, bucket: this.env.EVIDENCE, broker: broker(this.env) };
	}

	private async status(step: WorkflowStep, caseId: string, status: Exclude<CaseStatus, "closed">): Promise<void> {
		const name = `status ${status}`;
		await step.do(name, STORE_STEP, async () => {
			const now = Date.now();
			await setStatus(this.env.DB, caseId, status, now);
			await audit(this.env.DB, { id: `${caseId}:${name}`, caseId, actor: "harness", action: name, now });
		});
	}

	private async close(
		step: WorkflowStep,
		caseId: string,
		outcome: CaseOutcome,
		reason: string,
		name = "close case",
		options: { rehearsal?: boolean } = {},
	): Promise<CaseResult> {
		await step.do(name, STORE_STEP, async () => {
			const now = Date.now();
			await closeCase(this.env.DB, caseId, outcome, reason, now);
			await audit(this.env.DB, { id: `${caseId}:${name}`, caseId, actor: "harness", action: "case closed", detail: { outcome, reason }, now });
			log.info("case closed", { caseId, step: name, outcome });
		});
		const event: NotificationEvent | null = options.rehearsal ? "rehearsed" : FAILED_OUTCOMES.has(outcome) ? "case_failed" : null;
		if (event) {
			await this.notify(step, `notify ${name}`, () => ({
				event,
				caseId,
				...(this.caseParams ? { zoneId: this.caseParams.zoneId, trigger: this.caseParams.trigger } : {}),
				outcome,
				// A rehearsal's reason names the approver; a notification never carries an email.
				...(event === "case_failed" ? { reason: reason.slice(0, MAX_REASON) } : {}),
			}));
		}
		return { caseId, outcome, reason };
	}

	/** Tells approvers that a decision is waiting, and until when. */
	private async decisionNeeded(step: WorkflowStep, params: CaseParams, decision: PendingDecision, timeout: string): Promise<void> {
		await this.notify(step, `notify ${decision}`, (now) => ({
			event: "decision_needed",
			caseId: params.caseId,
			zoneId: params.zoneId,
			trigger: params.trigger,
			decision,
			deadline: new Date(now + parseDuration(timeout).ms).toISOString(),
		}));
	}

	/**
	 * Queues a notification for the gateway to post. Best effort: a notification that
	 * cannot be queued is logged and never fails or holds up the case. The message is built
	 * inside the step, so a time it reads (a deadline) is fixed with the step's result.
	 */
	private async notify(step: WorkflowStep, name: string, build: (now: number) => Omit<HarnessNotification, "at">): Promise<void> {
		await step.do(name, STORE_STEP, async () => {
			const now = Date.now();
			const message = build(now);
			try {
				await this.env.NOTIFY.send({ ...message, at: new Date(now).toISOString() } satisfies HarnessNotification);
			} catch (err) {
				log.warn("notification not queued", { caseId: message.caseId, event: message.event, error: errorMessage(err) });
			}
		});
	}

	private async seal(step: WorkflowStep, caseId: string, version: number): Promise<void> {
		await step.do(`seal evidence v${version}`, STORE_STEP, async () => {
			const manifest = await sealPackage(this.deps, caseId, version, new Date().toISOString());
			return manifest.items.length;
		});
	}

	/**
	 * The claim check for one specialist, or nothing when it is off. A step that fails or
	 * times out is logged and the case goes on without it: advice never fails a case.
	 */
	private async claimCheck(step: WorkflowStep, ai: ModelRunner, settings: CaseSettings, params: CaseParams, specialist: string): Promise<ClaimCheck[]> {
		// Settings stored by a case that started before this setting existed have no value.
		const model = settings.aiClaimCheckModel;
		if (!model) return [];
		try {
			return await step.do(`check claims ${specialist}`, CLAIM_CHECK_STEP, (ctx) =>
				checkClaims(ai, this.deps, { gatewayId: settings.aiGatewayId, model }, params, 1, specialist, attempts(ctx, CLAIM_CHECK_STEP)),
			);
		} catch (err) {
			log.warn("claim check skipped", { caseId: params.caseId, specialist, error: errorMessage(err) });
			return [];
		}
	}

	/** Alert, Zero Wire, schedule and threat-events cases: collect, analyze, propose, Log, then Block or roll back. */
	private async investigate(params: CaseParams, settings: CaseSettings, step: WorkflowStep): Promise<CaseResult> {
		const { caseId } = params;
		const deps = this.deps;

		// 1. Collect evidence, one step per source. Order matters: intel reads security events.
		await this.status(step, caseId, "collecting");
		for (const collector of collectorsFor(params)) {
			await step.do(`collect ${collector.name}`, COLLECT_STEP, async (ctx) => {
				const drafts = await runCollector(
					collector,
					{ params, packageVersion: 1, broker: deps.broker, db: deps.db, now: Date.now() },
					attempts(ctx, COLLECT_STEP),
				);
				return storeDrafts(deps, caseId, 1, drafts);
			});
		}
		await this.seal(step, caseId, 1);

		// 2. Specialists in parallel: model call, then validation in code, then (when it is
		// on) a second model's look at the claims that are left.
		await this.status(step, caseId, "analyzing");
		const context = caseContext(params);
		const ai = this.env.AI as unknown as ModelRunner;
		const checked = await Promise.all(
			specialistsFor(params.trigger).map(async (specialist) => {
				const output = await step.do(`model ${specialist.name}`, MODEL_STEP, (ctx) =>
					runSpecialist(
						ai,
						deps.db,
						{ gatewayId: settings.aiGatewayId, model: settings.aiModel, reasoningEffort: settings.aiReasoningEffort },
						specialist,
						context,
						1,
						attempts(ctx, MODEL_STEP),
					),
				);
				await step.do(`validate ${specialist.name}`, STORE_STEP, () =>
					validateSpecialist(deps, caseId, 1, specialist, output, settings.aiModel, Date.now()),
				);
				return [specialist.name, await this.claimCheck(step, ai, settings, params, specialist.name)] as const;
			}),
		);
		const checks: ClaimChecks = Object.fromEntries(checked);
		const finding = await step.do("synthesize", STORE_STEP, () => synthesizeCase(deps.db, caseId, 1, Date.now(), checks));

		// 3. Report, or propose the narrowest allowed change.
		if (finding.claims.length === 0) return this.close(step, caseId, "insufficient_evidence", "no claim survived validation");
		if (!settings.proposalsEnabled) return this.close(step, caseId, "report_only", "proposals are disabled (PROPOSALS_ENABLED is not \"true\")");
		if (finding.candidates.length === 0) return this.close(step, caseId, "no_action", noCandidateReason(finding));
		const plan = await step.do("zone plan", COLLECT_STEP, (ctx) => readZonePlan(deps.broker, params.zoneId, attempts(ctx, COLLECT_STEP)));
		const { candidate, skipped } = chooseCandidate(finding, settings.allowedTemplates, plan);
		if (!candidate) {
			const reason =
				skipped.length > 0
					? `no recommended template can run on this zone: ${skipped.join("; ")}. Act on the findings by hand.`
					: `no recommended template is allowed (ALLOWED_TEMPLATES: ${settings.allowedTemplates.join(", ") || "none"})`;
			return this.close(step, caseId, "no_action", reason);
		}
		const proposed = await step.do("propose", STORE_STEP, () => proposeLog(deps, params, finding, candidate, settings, Date.now(), plan));
		if (!proposed.ok) return this.close(step, caseId, proposed.kind === "nothing_to_do" ? "no_action" : "proposal_invalid", proposed.reason);
		const logId = proposed.proposalId;
		const dryRun = await step.do("dry run log", BROKER_STEP, (ctx) => dryRunProposal(deps, caseId, logId, attempts(ctx, BROKER_STEP)));
		if (!dryRun.ok) return this.close(step, caseId, "proposal_invalid", `dry run failed: ${dryRun.reason}`);

		// 4. A person approves the exact request, or nothing happens.
		await this.status(step, caseId, "awaiting_approval");
		await this.decisionNeeded(step, params, "approve_log", settings.approvalTimeout);
		const decision = checkDecision(await waitForDecision(step, "approve log", APPROVAL_EVENTS.log, settings.approvalTimeout), [
			{ proposalId: logId, stage: "log" },
		]);
		if (!decision.ok) return this.close(step, caseId, "not_approved", decision.reason);
		const applied = await step.do("apply log", BROKER_STEP, (ctx) => applyProposal(deps, caseId, logId, decision.approval, attempts(ctx, BROKER_STEP)));
		if (!applied.ok) return this.close(step, caseId, applied.rehearsal ? "no_action" : "deploy_failed", applied.reason, undefined, { rehearsal: applied.rehearsal });

		// 5. Observe in Log, then collect what the rule matched.
		await this.status(step, caseId, "logging");
		await step.sleep("observe", settings.observationWindow);
		await step.do("collect impact", COLLECT_STEP, (ctx) => collectAfterObservation(deps, params, logId, applied.appliedAt, attempts(ctx, COLLECT_STEP)));
		await this.seal(step, caseId, 2);

		// 6. Block or roll back, each a separate signed decision.
		const next = await step.do("prepare next stages", STORE_STEP, () => prepareNextStages(deps, caseId, logId, Date.now()));
		const options: Array<{ proposalId: string; stage: Stage }> = [];
		if (next.block) {
			const id = next.block;
			const r = await step.do("dry run block", BROKER_STEP, (ctx) => dryRunProposal(deps, caseId, id, attempts(ctx, BROKER_STEP)));
			if (r.ok) options.push({ proposalId: id, stage: "block" });
		}
		if (next.rollback) {
			const id = next.rollback;
			const r = await step.do("dry run rollback", BROKER_STEP, (ctx) => dryRunProposal(deps, caseId, id, attempts(ctx, BROKER_STEP)));
			if (r.ok) options.push({ proposalId: id, stage: "rollback" });
		}
		if (options.length === 0) {
			return this.close(step, caseId, "logging_only", `no next stage passed dry run; the rule stays as deployed until it expires. ${next.notes.join(" ")}`.trim());
		}
		await this.status(step, caseId, "awaiting_next_stage");
		await this.decisionNeeded(step, params, "next_stage", settings.promotionTimeout);
		const choice = checkDecision(await waitForDecision(step, "next stage", APPROVAL_EVENTS.next, settings.promotionTimeout), options);
		if (!choice.ok) return this.close(step, caseId, "logging_only", `${choice.reason}; the rule stays as deployed until it expires`);
		const stage = choice.approval.stage;
		const result = await step.do(`apply ${stage}`, BROKER_STEP, (ctx) =>
			applyProposal(deps, caseId, choice.approval.proposalId, choice.approval, attempts(ctx, BROKER_STEP)),
		);
		if (!result.ok) return this.close(step, caseId, result.rehearsal ? "no_action" : "deploy_failed", result.reason, undefined, { rehearsal: result.rehearsal });
		return stage === "block"
			? this.close(step, caseId, "block", "the rule left Log: it now blocks or challenges, as approved")
			: this.close(step, caseId, "rollback", "the rule was disabled");
	}

	/** Expiry cases: disable an expired harness rule, only after a signed approval. */
	private async expiryCase(params: CaseParams, settings: CaseSettings, step: WorkflowStep): Promise<CaseResult> {
		const { caseId } = params;
		const deps = this.deps;
		await this.status(step, caseId, "collecting");
		await step.do("collect rules", COLLECT_STEP, async (ctx) => {
			const drafts = await runCollector(
				rulesCollector,
				{ params, packageVersion: 1, broker: deps.broker, db: deps.db, now: Date.now() },
				attempts(ctx, COLLECT_STEP),
			);
			return storeDrafts(deps, caseId, 1, drafts);
		});
		await this.seal(step, caseId, 1);

		const proposed = await step.do("propose rollback", STORE_STEP, () => proposeExpiryRollback(deps, params, Date.now()));
		if (!proposed.ok) return this.close(step, caseId, proposed.kind === "nothing_to_do" ? "no_action" : "proposal_invalid", proposed.reason);
		const id = proposed.proposalId;
		const dryRun = await step.do("dry run rollback", BROKER_STEP, (ctx) => dryRunProposal(deps, caseId, id, attempts(ctx, BROKER_STEP)));
		if (!dryRun.ok) return this.close(step, caseId, "proposal_invalid", `dry run failed: ${dryRun.reason}`);

		await this.status(step, caseId, "awaiting_approval");
		await this.decisionNeeded(step, params, "approve_rollback", settings.approvalTimeout);
		const decision = checkDecision(await waitForDecision(step, "approve rollback", APPROVAL_EVENTS.rollback, settings.approvalTimeout), [
			{ proposalId: id, stage: "rollback" },
		]);
		if (!decision.ok) return this.close(step, caseId, "not_approved", decision.reason);
		const applied = await step.do("apply rollback", BROKER_STEP, (ctx) => applyProposal(deps, caseId, id, decision.approval, attempts(ctx, BROKER_STEP)));
		if (!applied.ok) return this.close(step, caseId, applied.rehearsal ? "no_action" : "deploy_failed", applied.reason, undefined, { rehearsal: applied.rehearsal });
		return this.close(step, caseId, "rollback", "the expired rule was disabled");
	}
}
