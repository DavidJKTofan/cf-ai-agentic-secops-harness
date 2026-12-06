// Synthesis: deterministic code, no model call. It merges the specialists' validated
// claims into one finding, picks the classification by priority, and orders template
// candidates from narrowest to broadest. It cannot request new evidence.
import type { Classification, Finding, TemplateCandidate, ValidatedAnalysis } from "@secops/shared";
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

export function synthesize(analyses: ValidatedAnalysis[]): Finding {
	const usable = analyses.filter((a) => !a.rejected && a.claims.length > 0);
	const claims = usable.flatMap((a) => a.claims.map((c) => ({ ...c, specialist: a.specialist })));
	if (claims.length === 0) {
		return { classification: "insufficient_evidence", claims: [], evidenceIds: [], template: null, parameters: {}, recommendedBy: null, candidates: [] };
	}
	const classification = CLASSIFICATION_PRIORITY.find((c) => usable.some((a) => a.classification === c)) ?? "insufficient_evidence";

	const seen = new Set<string>();
	const candidates: TemplateCandidate[] = usable
		.filter((a) => a.recommendedTemplate !== null)
		.map((a) => ({ template: a.recommendedTemplate!, parameters: a.parameters, specialist: a.specialist }))
		.filter((c) => fits(classification, c))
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
	};
}
