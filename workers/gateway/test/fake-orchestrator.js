// A stand-in for secops-orchestrator, run by Miniflare as an auxiliary Worker named
// "secops-orchestrator", so the gateway's real CASES service binding reaches it over RPC.
// Plain JavaScript with no imports beyond the runtime: it is loaded as-is.
//
// Tests seed case views with __seed(view, raws), read every call with __calls(), make a
// call fail with __fail(key, message) (key: a zone ID for openCase, a case ID otherwise,
// "openExpiryCases", "reconcileOpenCases" or "purgeOldCases"), set what decide() returns with
// __decideResult(caseId, result), and what deleteCase() returns with __deleteResult(caseId, result).
// __zeroWire({ briefings, zones }) sets what listZeroWireBriefings() and managedZones() return;
// __zeroWire(null) restores the defaults (two briefings, no zones).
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
/** caseId → DeleteCaseResult */
const deleteResults = new Map();

/** A day `n` days before today (UTC), as Radar dates briefings. Read at call time: the clock is frozen outside a request. */
const daysAgo = (n) => new Date(Date.now() - n * 86_400_000).toISOString().slice(0, 10);

/** Two briefings updated in the last 7 days, as the broker lists them; one title is hostile, as any briefing text may be. */
const briefings = () => [
	{
		slug: "nginx2root",
		title: `nginx <script>alert("x")</script> root`,
		cves: ["CVE-2026-12345"],
		tags: ["nginx"],
		summary: "A flaw in nginx.",
		mainAction: "PATCH",
		mitigationAvailable: true,
		datePublished: daysAgo(20),
		dateModified: daysAgo(2),
	},
	{
		slug: "citrix-netscaler-adc-gateway-memory-flaws",
		title: "Citrix NetScaler memory flaws",
		cves: ["CVE-2026-141110", "CVE-2026-141115", "CVE-2026-141116", "CVE-2026-141117"],
		tags: [],
		summary: "",
		mainAction: null,
		mitigationAvailable: false,
		datePublished: daysAgo(1),
		dateModified: daysAgo(1),
	},
];
const zeroWireDefaults = () => ({ briefings: null, zones: [] });
let zeroWire = zeroWireDefaults();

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
		classification: null,
		createdAt: new Date().toISOString(),
		closedAt: null,
		workflowInstanceId: caseId,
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
	classification: v.finding?.classification ?? v.classification ?? null,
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

	/** Newest first (most recently seeded first), with the same filters and cursors as the real orchestrator. */
	async listCases(options = {}) {
		calls.push({ method: "listCases", options });
		const limit = options.limit ?? 50;
		const q = (options.q ?? "").toLowerCase();
		const matches = [...cases.values()].reverse().filter((c) => {
			if (options.status === "active" && c.status === "closed") return false;
			if (options.status === "awaiting_decision" && c.status !== "awaiting_approval" && c.status !== "awaiting_next_stage") return false;
			if (options.status && options.status !== "active" && options.status !== "awaiting_decision" && c.status !== options.status) return false;
			if (options.trigger && c.trigger !== options.trigger) return false;
			if (options.outcome && c.outcome !== options.outcome) return false;
			if (options.zoneId && c.zoneId !== options.zoneId) return false;
			if (options.classification && (c.finding?.classification ?? null) !== options.classification) return false;
			if (q && !(c.id.startsWith(q) || c.zoneId.startsWith(q) || c.ref.toLowerCase().includes(q) || c.openedBy.toLowerCase().includes(q))) return false;
			return true;
		});
		const at = (id) => matches.findIndex((c) => c.id === id);
		let rows;
		let older = null;
		let newer = null;
		if (options.after !== undefined && options.before === undefined) {
			const end = at(options.after);
			const start = Math.max(0, end - limit);
			rows = end < 0 ? [] : matches.slice(start, end);
			newer = start > 0 && rows.length > 0 ? rows[0].id : null;
			older = rows.length > 0 ? rows[rows.length - 1].id : null;
		} else {
			const start = options.before === undefined ? 0 : at(options.before) + 1;
			rows = options.before !== undefined && start === 0 ? [] : matches.slice(start, start + limit);
			older = start + limit < matches.length && rows.length > 0 ? rows[rows.length - 1].id : null;
			newer = options.before !== undefined && rows.length > 0 ? rows[0].id : null;
		}
		return { cases: rows.map(summary), total: matches.length, totalCapped: false, older, newer };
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

	async previewDeletion(caseId) {
		calls.push({ method: "previewDeletion", caseId });
		const v = cases.get(caseId);
		if (!v) return null;
		const counts = {
			evidenceItems: v.evidence.length,
			evidencePackages: new Set(v.evidence.map((e) => e.packageVersion)).size,
			analyses: v.analyses.length,
			proposals: v.proposals.length,
			approvals: v.approvals.length,
			auditEvents: v.audit.length,
		};
		const blocked = deleteResults.get(caseId);
		if (v.status !== "closed") return { caseId, deletable: false, reason: `Only closed cases can be deleted; this case is ${v.status}.`, counts };
		if (blocked && !blocked.deleted) return { caseId, deletable: false, reason: blocked.reason, counts };
		return { caseId, deletable: true, counts };
	}

	async deleteCase(caseId, actor) {
		calls.push({ method: "deleteCase", caseId, actor });
		failOnce(caseId);
		const result = deleteResults.get(caseId);
		if (result) return result;
		if (!cases.has(caseId)) return { deleted: false, reason: "No such case." };
		cases.delete(caseId);
		return { deleted: true, objects: 0 };
	}

	async purgeOldCases() {
		calls.push({ method: "purgeOldCases" });
		failOnce("purgeOldCases");
		return { deleted: [], skipped: 0 };
	}

	async listZeroWireBriefings(query) {
		calls.push({ method: "listZeroWireBriefings", query });
		if (zeroWire.briefings) return zeroWire.briefings;
		// Like Radar: a CVE filters to the briefings that cover it, a query searches the titles.
		const matches = briefings().filter((b) => (!query?.cve || b.cves.includes(query.cve)) && (!query?.query || b.title.includes(query.query)));
		const request = "GET /radar/zero_wire/briefings";
		return { request, sourceVersion: null, collectedAt: new Date().toISOString(), available: true, body: { briefings: matches, totalCount: matches.length } };
	}

	async managedZones() {
		calls.push({ method: "managedZones" });
		failOnce("managedZones");
		return zeroWire.zones;
	}

	// ── Test controls ──
	async __zeroWire(config) {
		zeroWire = { ...zeroWireDefaults(), ...config };
	}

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

	async __deleteResult(caseId, result) {
		deleteResults.set(caseId, result);
	}
}
