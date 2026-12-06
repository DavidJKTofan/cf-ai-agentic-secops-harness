// A stand-in for secops-orchestrator, run by Miniflare as an auxiliary Worker named
// "secops-orchestrator", so the gateway's real CASES service binding reaches it over RPC.
// Plain JavaScript with no imports beyond the runtime: it is loaded as-is.
//
// Tests seed case views with __seed(view, raws), read every call with __calls(), make a
// call fail with __fail(key, message) (key: a zone ID for openCase, a case ID otherwise,
// "openExpiryCases" or "reconcileOpenCases"), and set what decide() returns with __decideResult(caseId, result).
import { WorkerEntrypoint } from "cloudflare:workers";

/** caseId → CaseView */
const cases = new Map();
/** caseId → { evidenceId: raw } */
const raws = new Map();
/** Every call, in order. */
const calls = [];
/** key → message; each failure fires once. */
const failures = new Map();
/** caseId → DecideResult */
const decideResults = new Map();

function failOnce(key) {
	const message = failures.get(key);
	if (message === undefined) return;
	failures.delete(key);
	throw new Error(message);
}

function newView(caseId, input) {
	return {
		id: caseId,
		zoneId: input.zoneId,
		trigger: input.trigger,
		ref: input.ref,
		openedBy: input.openedBy,
		status: "open",
		outcome: null,
		outcomeReason: null,
		createdAt: new Date().toISOString(),
		closedAt: null,
		window: input.window,
		zeroWire: input.zeroWire ?? null,
		finding: null,
		evidence: [],
		analyses: [],
		proposals: [],
		approvals: [],
		audit: [],
		pending: [],
	};
}

const summary = (v) => ({
	id: v.id,
	zoneId: v.zoneId,
	trigger: v.trigger,
	ref: v.ref,
	openedBy: v.openedBy,
	status: v.status,
	outcome: v.outcome,
	outcomeReason: v.outcomeReason,
	createdAt: v.createdAt,
	closedAt: v.closedAt,
});

export default class FakeCases extends WorkerEntrypoint {
	async fetch() {
		return new Response("Not found", { status: 404 });
	}

	async openCase(input) {
		calls.push({ method: "openCase", input });
		failOnce(input.zoneId);
		for (const v of cases.values()) {
			if (v.zoneId === input.zoneId && v.trigger === input.trigger && v.ref === input.ref && v.status !== "closed") {
				return { caseId: v.id, created: false };
			}
		}
		const caseId = crypto.randomUUID();
		cases.set(caseId, newView(caseId, input));
		return { caseId, created: true };
	}

	async getCase(caseId) {
		calls.push({ method: "getCase", caseId });
		failOnce(caseId);
		return cases.get(caseId) ?? null;
	}

	async listCases(options = {}) {
		calls.push({ method: "listCases", options });
		const all = [...cases.values()].reverse();
		const start = options.before === undefined ? 0 : all.findIndex((c) => c.id === options.before) + 1;
		return (start === 0 && options.before !== undefined ? [] : all.slice(start)).slice(0, options.limit ?? 50).map(summary);
	}

	async getEvidence(caseId, packageVersion, evidenceId) {
		calls.push({ method: "getEvidence", caseId, packageVersion, evidenceId });
		const item = cases.get(caseId)?.evidence.find((e) => e.id === evidenceId && e.packageVersion === packageVersion);
		if (!item) return null;
		return { item, raw: raws.get(caseId)?.[evidenceId] ?? "{}", truncated: false };
	}

	async decide(caseId, approval, note) {
		calls.push({ method: "decide", caseId, approval, note });
		failOnce(caseId);
		return decideResults.get(caseId) ?? { accepted: true };
	}

	async openExpiryCases() {
		calls.push({ method: "openExpiryCases" });
		failOnce("openExpiryCases");
		return { opened: [] };
	}

	async reconcileOpenCases() {
		calls.push({ method: "reconcileOpenCases" });
		failOnce("reconcileOpenCases");
		return { closed: [] };
	}

	// ── Test controls ──
	async __seed(view, evidenceRaws = {}) {
		cases.set(view.id, view);
		raws.set(view.id, evidenceRaws);
	}

	async __calls() {
		return calls;
	}

	async __fail(key, message) {
		failures.set(key, message);
	}

	async __decideResult(caseId, result) {
		decideResults.set(caseId, result);
	}
}
