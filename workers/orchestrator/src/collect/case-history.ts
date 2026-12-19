// What happened to earlier cases on this zone: which change was proposed, whether a person
// approved it, and what it matched while it ran in Log. Read from the harness's own D1,
// never from the broker.
//
// Only outcomes and people's decisions. Never an earlier classification or claim: a model's
// old mistake would come back as evidence for the next one. Never who decided, a note or the
// close reason (it can name the approver).
import type { EvidenceDraft } from "../evidence-store.ts";
import { caseHistory as readHistory } from "../cases.ts";
import type { Collector } from "./common.ts";

export const CASE_HISTORY_ID = "ev-case-history";
const MAX_CASES = 20;
const HISTORY_DAYS = 90;

export const caseHistory: Collector = {
	name: "case-history",
	fallbackIds: [CASE_HISTORY_ID],
	source: "case_history",
	appliesTo: (params) => params.trigger !== "expiry",
	async collect(ctx) {
		const { caseId, zoneId, ref } = ctx.params;
		const since = new Date(ctx.now - HISTORY_DAYS * 86_400_000).toISOString();
		// One more than the limit says whether there are others.
		const rows = await readHistory(ctx.db, { caseId, zoneId, since, limit: MAX_CASES + 1 });
		const cases = rows.slice(0, MAX_CASES).map((r) => ({
			date: r.createdAt.slice(0, 10),
			trigger: r.trigger,
			outcome: r.outcome,
			/** The same alert, CVE or review as this case. */
			sameReference: r.ref === ref,
			proposed: r.template && { template: r.template, parameters: r.parameters, decision: r.decision, deployed: r.deployed, matchesInLog: r.matchesInLog },
		}));
		const draft: EvidenceDraft = {
			id: CASE_HISTORY_ID,
			source: "case_history",
			request: `D1 closed cases of the zone since ${since}`,
			sourceVersion: null,
			collectedAt: new Date(ctx.now).toISOString(),
			status: cases.length > 0 ? "match" : "no_match",
			summary: {
				scope: `closed cases on this zone in the last ${HISTORY_DAYS} days, newest first; what people decided then, not what happened in this case's window`,
				cases,
				moreCases: rows.length > MAX_CASES,
			},
			raw: { cases },
		};
		return [draft];
	},
};
