// Validation in code (build spec 5.3). Pure: model output in, validated analysis out.
// Claims that break a rule are dropped one by one with a reason; output that breaks the
// schema is rejected as a whole. Nothing a model says is used until it passes here.
import type { Claim, DroppedClaim, EvidenceStatus, TemplateId, ValidatedAnalysis } from "@secops/shared";
import { SpecialistEnvelopeSchema, ClaimSchema } from "./analyze/schema.ts";
import { CATALOG, checkParameterFormats } from "./catalog.ts";

export interface ManifestEntry {
	id: string;
	status: EvidenceStatus;
	summary: Record<string, unknown>;
}

export interface ValidateInput {
	/** Raw model output, or null when the model call failed. */
	raw: string | null;
	failure?: string;
	/** The evidence the specialist was shown: the manifest it may cite. */
	items: ManifestEntry[];
	specialist: { name: string; templates: readonly TemplateId[] };
	meta: { promptVersion: string; model: string; packageVersion: number };
}

/** Every string and number in an evidence summary, as strings. */
export function evidenceValues(summary: unknown, out = new Set<string>(), depth = 0): Set<string> {
	if (depth > 16) return out;
	if (typeof summary === "string") out.add(summary);
	else if (typeof summary === "number") out.add(String(summary));
	else if (Array.isArray(summary)) for (const v of summary) evidenceValues(v, out, depth + 1);
	else if (summary && typeof summary === "object") for (const v of Object.values(summary)) evidenceValues(v, out, depth + 1);
	return out;
}

/**
 * Whether one row of `summary` (an object at any depth) holds every value in `values`
 * among its own fields. This is how parameters are shown to occur together.
 */
export function hasRowWith(summary: unknown, values: readonly string[], depth = 0): boolean {
	if (depth > 16 || !summary || typeof summary !== "object") return false;
	if (Array.isArray(summary)) return summary.some((v) => hasRowWith(v, values, depth + 1));
	const own = Object.values(summary).filter((v) => typeof v === "string" || typeof v === "number").map(String);
	if (values.every((v) => own.includes(v))) return true;
	return Object.values(summary).some((v) => hasRowWith(v, values, depth + 1));
}

function checkClaim(candidate: unknown, byId: Map<string, ManifestEntry>): { claim: Claim } | { reason: string } {
	const parsed = ClaimSchema.safeParse(candidate);
	if (!parsed.success) return { reason: "malformed claim" };
	const claim = parsed.data;
	if (claim.evidence_ids.length === 0) return { reason: "cites no evidence" };
	const cited: ManifestEntry[] = [];
	for (const id of claim.evidence_ids) {
		const item = byId.get(id);
		if (!item) return { reason: `cites unknown evidence ID ${id}` };
		if (item.status === "not_checked") return { reason: `relies on not_checked evidence ${id}` };
		cited.push(item);
	}
	if (claim.assertion === "absent" && cited.some((i) => i.status !== "absence_supported")) {
		return { reason: "an absence claim may cite only absence_supported evidence" };
	}
	if (claim.assertion === "present" && !cited.some((i) => i.status === "match")) {
		return { reason: "a presence claim needs at least one match item" };
	}
	return { claim: { ...claim, evidence_ids: [...new Set(claim.evidence_ids)] } };
}

export function validateOutput(input: ValidateInput): ValidatedAnalysis {
	const base: ValidatedAnalysis = {
		specialist: input.specialist.name,
		promptVersion: input.meta.promptVersion,
		model: input.meta.model,
		packageVersion: input.meta.packageVersion,
		claims: [],
		dropped: [],
		classification: "insufficient_evidence",
		recommendedTemplate: null,
		parameters: {},
	};
	if (input.raw === null) return { ...base, rejected: input.failure ?? "no model output" };
	if (input.raw.trim() === "") return { ...base, rejected: "the model returned an empty answer" };

	let json: unknown;
	try {
		json = JSON.parse(input.raw);
	} catch {
		return { ...base, rejected: "output is not valid JSON" };
	}
	const envelope = SpecialistEnvelopeSchema.safeParse(json);
	if (!envelope.success) {
		const issue = envelope.error.issues[0];
		return { ...base, rejected: `output does not match the schema: ${issue?.path.join(".") || "(root)"} ${issue?.message ?? ""}`.trim() };
	}

	const byId = new Map(input.items.map((i) => [i.id, i]));
	const claims: Claim[] = [];
	const dropped: DroppedClaim[] = [];
	for (const candidate of envelope.data.claims) {
		const result = checkClaim(candidate, byId);
		if ("claim" in result) claims.push(result.claim);
		else dropped.push({ claim: candidate, reason: result.reason });
	}
	if (claims.length === 0) return { ...base, dropped };

	const analysis: ValidatedAnalysis = { ...base, claims, dropped, classification: envelope.data.classification };
	const template = envelope.data.recommended_template;
	if (template === null) return analysis;

	const reject = (reason: string): ValidatedAnalysis => ({
		...analysis,
		dropped: [...dropped, { claim: { recommended_template: template, parameters: envelope.data.parameters }, reason }],
	});
	if (!input.specialist.templates.includes(template)) return reject(`specialist ${input.specialist.name} may not recommend ${template}`);
	const parameters = envelope.data.parameters;
	const formatError = checkParameterFormats(template, parameters);
	if (formatError) return reject(`${template} ${formatError}`);

	// Parameters come from evidence: each value must appear in an item a valid claim cites.
	const citedValues = new Set<string>();
	for (const claim of claims) for (const id of claim.evidence_ids) evidenceValues(byId.get(id)?.summary, citedValues);
	for (const [name, spec] of Object.entries(CATALOG[template].parameters)) {
		if (spec.kind === "evidence" && !citedValues.has(parameters[name] ?? "")) {
			return reject(`parameter ${name} does not appear in the cited evidence`);
		}
	}
	const together = CATALOG[template].together;
	if (together) {
		const values = together.map((name) => parameters[name] ?? "");
		const cited = new Set(claims.flatMap((c) => c.evidence_ids));
		if (![...cited].some((id) => hasRowWith(byId.get(id)?.summary, values))) {
			return reject(`parameters ${together.join(", ")} do not occur together in one row of the cited evidence`);
		}
	}
	return { ...analysis, recommendedTemplate: template, parameters };
}
