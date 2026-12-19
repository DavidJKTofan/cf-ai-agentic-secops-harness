// Synthesis: deterministic code, no model call. It merges the specialists' validated
// claims into one finding, picks the classification by priority, and orders template
// candidates from narrowest to broadest. It cannot request new evidence.
import type { ClaimCheck, Classification, Finding, TemplateCandidate, ValidatedAnalysis } from "@secops/shared";
import { NARROWEST_FIRST } from "../catalog.ts";

/** Attack classes first, so a single exploit finding is never hidden behind "benign". */
export const CLASSIFICATION_PRIORITY: readonly Classification[] = [
	"exploit_attempt",
	"credential_attack",
	"api_abuse",
	"automated_scanning",
	"false_positive",
	"benign_automation",
	"insufficient_evidence",
];

const ATTACKS: readonly Classification[] = ["exploit_attempt", "credential_attack", "api_abuse", "automated_scanning"];

/** Which templates make sense for a classification: controls for attacks, exceptions for false positives. */
function fits(classification: Classification, candidate: TemplateCandidate): boolean {
	if (candidate.template === "T4_false_positive_exception") return classification === "false_positive";
	return ATTACKS.includes(classification);
}

/** A dropped claim that was the analysis's template recommendation (validate.ts records those). */
function droppedTemplate(claim: unknown): string | null {
	if (typeof claim !== "object" || claim === null || !("recommended_template" in claim)) return null;
	const template = (claim as { recommended_template: unknown }).recommended_template;
	return typeof template === "string" ? template : null;
}

const MAX_REASON = 500;

/**
 * Why a case with a finding has nothing to propose, in the words the case page shows: no
 * specialist recommended a change, or each recommendation was passed over, and why.
 */
export function noCandidateReason(finding: Pick<Finding, "passedOver">): string {
	const passed = finding.passedOver ?? [];
	if (passed.length === 0) return "no specialist recommended a rule change; the findings are the report";
	const reason = `no recommended rule change could be used: ${passed.join("; ")}`;
	return reason.length > MAX_REASON ? `${reason.slice(0, MAX_REASON - 1)}…` : reason;
}

/** Claim checks by specialist, in the order of that specialist's claims. */
export type ClaimChecks = Record<string, ClaimCheck[]>;

/**
 * `checks` are copied onto the claims they are about, for the reader. Nothing here reads
 * them: the classification, the candidates and the evidence are the same without them.
 */
export function synthesize(analyses: ValidatedAnalysis[], checks: ClaimChecks = {}): Finding {
	const usable = analyses.filter((a) => !a.rejected && a.claims.length > 0);
	const claims = usable.flatMap((a) =>
		a.claims.map((c, i) => {
			const check = checks[a.specialist]?.[i];
			return { ...c, specialist: a.specialist, ...(check ? { check } : {}) };
		}),
	);
	if (claims.length === 0) {
		return { classification: "insufficient_evidence", claims: [], evidenceIds: [], template: null, parameters: {}, recommendedBy: null, candidates: [] };
	}
	const classification = CLASSIFICATION_PRIORITY.find((c) => usable.some((a) => a.classification === c)) ?? "insufficient_evidence";

	const passedOver: string[] = [];
	for (const a of usable) {
		for (const d of a.dropped) {
			const template = droppedTemplate(d.claim);
			if (template) passedOver.push(`${a.specialist} recommended ${template}, dropped by validation: ${d.reason}`);
		}
	}
	const seen = new Set<string>();
	const candidates: TemplateCandidate[] = usable
		.filter((a) => a.recommendedTemplate !== null)
		.map((a) => ({ template: a.recommendedTemplate!, parameters: a.parameters, specialist: a.specialist }))
		.filter((c) => {
			if (fits(classification, c)) return true;
			passedOver.push(`${c.specialist} recommended ${c.template}, which does not fit the classification ${classification}`);
			return false;
		})
		.filter((c) => {
			const key = `${c.template}:${JSON.stringify(Object.entries(c.parameters).sort())}`;
			if (seen.has(key)) return false;
			seen.add(key);
			return true;
		})
		.sort((a, b) => NARROWEST_FIRST.indexOf(a.template) - NARROWEST_FIRST.indexOf(b.template));

	const top = candidates[0];
	return {
		classification,
		claims,
		evidenceIds: [...new Set(claims.flatMap((c) => c.evidence_ids))].sort(),
		template: top?.template ?? null,
		parameters: top?.parameters ?? {},
		recommendedBy: top?.specialist ?? null,
		candidates,
		...(passedOver.length > 0 ? { passedOver } : {}),
	};
}
