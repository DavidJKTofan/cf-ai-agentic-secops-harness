// The claim check: an optional, advisory second look at the claims that passed validation.
// validate.ts proves that a claim cites a real item with the right status; it cannot tell
// whether the text says what the item says. A decision model can: it answers one yes/no
// question per claim with a probability, and writes no text.
//
// Pure code: this file builds the request and reads the answer. model.ts sends it. What
// comes back only ever marks a claim for the reader. It is not accurate enough for more:
// on this repository's own examples (eval/claims.json) it is sometimes confidently wrong.
// Types only, so scripts/eval-claim-check.mjs can run this file in Node as it is.
import type { CaseWindow, Claim, EvidenceFact } from "@secops/shared";

/** The decision models this request format fits. The value of SECOPS_AI_CLAIM_CHECK_MODEL is one of them. */
export const CLAIM_CHECK_MODELS = ["@cf/cloudflare/clef-2", "@cf/cloudflare/clef"] as const;

/**
 * Largest request, in bytes. Both models read about 65,000 tokens and silently cut the
 * evidence to fit, which would make a supported claim look unsupported. Evidence JSON is
 * dense (IDs, hashes, paths), so this stays well below that.
 */
export const MAX_CHECK_BYTES = 96 * 1024;
/** Questions one request may hold. Validation keeps at most 20 claims per specialist. */
const MAX_QUESTIONS = 64;

/** What the words in the evidence mean. Without them the models misread skips and override levels. */
export const DEFINITIONS = {
	"action skip, bypass or allow": "one of the zone's own rules let the request through on purpose: the team's allowlist, not an attack",
	rule_override: "the team set this one rule",
	tag_override: "the team set every rule with this tag, not this one rule",
	ruleset_override: "the team set the whole ruleset, not this one rule",
	logs_only: "matching requests are recorded and reach the origin; nothing is blocked",
	not_checked: "the source was not read, which says nothing about what it would have shown",
	absence_supported: "checked over a complete window, and nothing was found",
} as const;

export interface ClaimCheckRequest {
	/** The case window, because claims refer to it ("inside the case window") and not every item holds it. */
	state: { case_window: CaseWindow; definitions: typeof DEFINITIONS; evidence: EvidenceFact[] };
	questions: Record<string, unknown>;
}

const questionId = (index: number) => `claim_${index}`;

/**
 * One question per claim, over only the items those claims cite. Returns a reason instead
 * when the request would be too large to be read whole.
 */
export function buildClaimCheck(claims: readonly Claim[], facts: readonly EvidenceFact[], window: CaseWindow): ClaimCheckRequest | { reason: string } {
	if (claims.length > MAX_QUESTIONS) return { reason: `${claims.length} claims are more than one request can ask about (${MAX_QUESTIONS})` };
	const cited = new Set(claims.flatMap((c) => c.evidence_ids));
	const request: ClaimCheckRequest = {
		state: {
			case_window: window,
			definitions: DEFINITIONS,
			evidence: facts.filter((f) => cited.has(f.id)).map(({ id, source, status, summary }) => ({ id, source, status, summary })),
		},
		questions: Object.fromEntries(
			claims.map((c, i) => [
				questionId(i),
				{
					type: "noul",
					instructions: {
						question: "Is this claim fully supported by the evidence items it cites, as written? Judge only from those items.",
						claim: c.text,
						cited_evidence_ids: c.evidence_ids,
					},
					criteria: {
						true: "Every fact in the claim is stated in, or follows directly from, the cited items.",
						false: "The claim contradicts the cited items, adds a fact they do not contain, or claims more than they show.",
					},
				},
			]),
		),
	};
	const bytes = new TextEncoder().encode(JSON.stringify(request)).byteLength;
	return bytes > MAX_CHECK_BYTES ? { reason: `the cited evidence is too large to compare in one request (${bytes} bytes, limit ${MAX_CHECK_BYTES})` } : request;
}

/** The probability for each claim, in order; null where the answer is missing or malformed. */
export function readClaimCheck(raw: string, count: number): Array<number | null> {
	let answers: Record<string, { noul?: unknown } | undefined> = {};
	try {
		const parsed = JSON.parse(raw) as { answers?: unknown } | null;
		if (parsed && typeof parsed.answers === "object" && parsed.answers !== null) answers = parsed.answers as typeof answers;
	} catch {
		// Not JSON: no claim was reviewed.
	}
	return Array.from({ length: count }, (_, i) => {
		const p = answers[questionId(i)]?.noul;
		return typeof p === "number" && p >= 0 && p <= 1 ? p : null;
	});
}
