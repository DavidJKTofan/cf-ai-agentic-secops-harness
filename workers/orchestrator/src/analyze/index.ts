// Analysis, one specialist at a time: pick the evidence it may read, call the model
// (model.ts, the only model call), validate in code (validate.ts), store the result.
// Synthesis is deterministic code over the stored, validated analyses.
import { errorMessage, type CaseParams, type ClaimCheck, type EvidenceItem, type Finding } from "@secops/shared";
import LESSONS from "../../LESSONS.md?raw";
import { listAnalyses, saveAnalysis, saveFinding } from "../cases.ts";
import { listItems, putOnce, toFacts, type StoreDeps } from "../evidence-store.ts";
import { validateOutput } from "../validate.ts";
import { buildClaimCheck, readClaimCheck } from "./claim-check.ts";
import { callClaimCheck, callModel, type CaseContext, type ModelRunner } from "./model.ts";
import type { SpecialistDefinition } from "./specialists/types.ts";
import { synthesize, type ClaimChecks } from "./synthesis.ts";

export { LESSONS };

export interface ModelOutput {
	raw: string | null;
	failure: string | null;
}

export interface Attempt {
	current: number;
	max: number;
}

export const analysisKey = (caseId: string, version: number, specialist: string) => `cases/${caseId}/v${version}/analyses/${specialist}.json`;

export const claimCheckKey = (caseId: string, version: number, specialist: string) => `cases/${caseId}/v${version}/claim-checks/${specialist}.json`;

export function caseContext(params: CaseParams): CaseContext {
	return {
		caseId: params.caseId,
		trigger: params.trigger,
		zoneId: params.zoneId,
		window: params.window,
		...(params.zeroWire ? { cveId: params.zeroWire.cveId } : {}),
		...(params.alert ? { alertName: params.alert.name.slice(0, 200) } : {}),
	};
}

/** The evidence a specialist may read: its sources only. */
export function specialistItems(items: EvidenceItem[], specialist: SpecialistDefinition): EvidenceItem[] {
	return items.filter((i) => specialist.sources.includes(i.source));
}

/**
 * Calls the model for one specialist. Skips the call when the specialist has no checked
 * evidence of this case at all (nothing to ground a claim on; earlier cases are context
 * only). Failures retry with the step; after
 * the last attempt the analysis is recorded as rejected, never guessed.
 */
export async function runSpecialist(
	ai: ModelRunner,
	db: D1Database,
	model: { gatewayId: string; model: string; reasoningEffort?: string },
	specialist: SpecialistDefinition,
	context: CaseContext,
	version: number,
	attempt: Attempt,
): Promise<ModelOutput> {
	const items = specialistItems(await listItems(db, context.caseId, version), specialist);
	if (!items.some((i) => i.status !== "not_checked" && i.source !== "case_history")) {
		return { raw: null, failure: "no checked evidence for this specialist; the model was not called" };
	}
	try {
		const facts = items.map(({ id, source, status, summary }) => ({ id, source, status, summary }));
		return { raw: await callModel(ai, model.gatewayId, model.model, specialist, { context, facts, lessons: LESSONS }, { reasoningEffort: model.reasoningEffort }), failure: null };
	} catch (err) {
		if (attempt.current < attempt.max) throw err;
		return { raw: null, failure: `model call failed: ${errorMessage(err)}` };
	}
}

/** Validates one specialist's output against the evidence it was shown and stores both. */
export async function validateSpecialist(
	deps: StoreDeps,
	caseId: string,
	version: number,
	specialist: SpecialistDefinition,
	output: ModelOutput,
	model: string,
	now: number,
): Promise<{ specialist: string; claims: number; dropped: number; rejected: string | null }> {
	const items = specialistItems(await listItems(deps.db, caseId, version), specialist);
	const analysis = validateOutput({
		raw: output.raw,
		...(output.failure ? { failure: output.failure } : {}),
		items: items.map(({ id, status, summary }) => ({ id, status, summary })),
		specialist,
		meta: { promptVersion: specialist.promptVersion, model, packageVersion: version },
	});
	let key: string | null = null;
	if (output.raw !== null) {
		// Raw model output is kept for replay and comparison across prompt versions.
		key = analysisKey(caseId, version, specialist.name);
		await putOnce(deps.bucket, key, output.raw);
	}
	await saveAnalysis(deps.db, caseId, analysis, key, now);
	return { specialist: specialist.name, claims: analysis.claims.length, dropped: analysis.dropped.length, rejected: analysis.rejected ?? null };
}

/**
 * The claim check for one specialist's validated claims, in their order. Advisory: a check
 * that cannot run says why on each claim, and never throws once its attempts are used up.
 */
export async function checkClaims(
	ai: ModelRunner,
	deps: StoreDeps,
	settings: { gatewayId: string; model: string },
	{ caseId, window }: Pick<CaseParams, "caseId" | "window">,
	version: number,
	specialist: string,
	attempt: Attempt,
): Promise<ClaimCheck[]> {
	const claims = (await listAnalyses(deps.db, caseId, version)).find((a) => a.specialist === specialist)?.claims ?? [];
	if (claims.length === 0) return [];
	const skipped = (reason: string) => claims.map((): ClaimCheck => ({ model: settings.model, supported: null, reason }));
	const request = buildClaimCheck(claims, toFacts(await listItems(deps.db, caseId, version)), window);
	if ("reason" in request) return skipped(request.reason);
	let raw: string;
	try {
		raw = await callClaimCheck(ai, settings.gatewayId, settings.model, { caseId, specialist }, request);
	} catch (err) {
		if (attempt.current < attempt.max) throw err;
		return skipped(`the claim check failed: ${errorMessage(err)}`.slice(0, 300));
	}
	// Kept like a specialist's raw answer: under the case, so deleting the case removes it.
	await putOnce(deps.bucket, claimCheckKey(caseId, version, specialist), raw);
	return readClaimCheck(raw, claims.length).map((supported) => ({
		model: settings.model,
		supported,
		...(supported === null ? { reason: "the model gave no usable answer for this claim" } : {}),
	}));
}

export async function synthesizeCase(db: D1Database, caseId: string, version: number, now: number, checks: ClaimChecks = {}): Promise<Finding> {
	const finding = synthesize(await listAnalyses(db, caseId, version), checks);
	await saveFinding(db, caseId, finding, now);
	return finding;
}
