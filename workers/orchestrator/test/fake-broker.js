// A stand-in for secops-cf-api, run by Miniflare as an auxiliary Worker named
// "secops-cf-api", so the orchestrator's real CF_API service binding reaches it over
// RPC. Plain JavaScript with no imports: it is loaded as-is, without a build step.
//
// State is kept per zone, so test files can run in parallel: each test uses its own
// zone ID. Tests drive it with __configure(zoneId, scenario), read __calls(zoneId)
// and inspect __ruleset(zoneId, phase).
import { WorkerEntrypoint } from "cloudflare:workers";

const PHASES = ["http_request_firewall_custom", "http_ratelimit", "http_request_firewall_managed"];
const CLOUDFLARE_MANAGED_RULESET = "efb7b8c949ac4650a09736fc376e9aee";
const RULESET_IDS = {
	http_request_firewall_custom: "2".repeat(32),
	http_ratelimit: "1".repeat(32),
	http_request_firewall_managed: "3".repeat(32),
};
const MANAGED_EXECUTE_RULE = "4".repeat(32);
/** What managedRules returns for the Cloudflare Managed Ruleset unless a test sets scenario.managedRules. */
const DEFAULT_MANAGED_RULES = [{ id: "6".repeat(32), description: "Generic Rules - Command Execution - Body", categories: ["generic", "rce"], action: "block", enabled: true }];

// Thrown like the real broker's BrokerError (same class name), so the error crosses the
// RPC boundary in the same shape as in production: "BrokerError: [E_CODE] message".
class BrokerError extends Error {
	constructor(message) {
		super(message);
		this.name = "BrokerError";
	}
}
/** Coded failures ("[E_...] ...") are BrokerErrors; anything else is a plain Error, like a network failure. */
const fail = (message) => (/^\[E_[A-Z_]+\]/.test(message) ? new BrokerError(message) : new Error(message));

/** zoneId → { scenario, rulesets, calls, readFailures, nextRule } */
const zones = new Map();

function defaultRulesets() {
	return {
		http_request_firewall_custom: { id: RULESET_IDS.http_request_firewall_custom, version: "7", rules: [] },
		http_ratelimit: { id: RULESET_IDS.http_ratelimit, version: "7", rules: [] },
		http_request_firewall_managed: {
			id: RULESET_IDS.http_request_firewall_managed,
			version: "7",
			rules: [
				{
					id: MANAGED_EXECUTE_RULE,
					ref: "deploy-cloudflare-managed",
					description: "Cloudflare Managed Ruleset",
					action: "execute",
					enabled: true,
					expression: "true",
					action_parameters: { id: CLOUDFLARE_MANAGED_RULESET },
				},
			],
		},
	};
}

function zone(zoneId) {
	let z = zones.get(zoneId);
	if (!z) {
		z = { scenario: {}, rulesets: defaultRulesets(), calls: [], readFailures: 0, nextRule: 1 };
		zones.set(zoneId, z);
	}
	return z;
}

const global = () => zone("global");
const now = () => new Date().toISOString();

function read(request, body, sourceVersion = null) {
	if (body === "unavailable") return { request, sourceVersion, collectedAt: now(), available: false, reason: "not entitled (fake)", body: null };
	return { request, sourceVersion, collectedAt: now(), available: true, body };
}

const EVENT_DIMENSIONS = ["action", "source", "ruleId", "clientIP", "clientAsn", "clientCountryName", "clientRequestHTTPHost", "clientRequestPath", "ja4"];

/** Dimensions read in a top list's rows besides its own, as in SECURITY_EVENT_TOP_DETAILS. */
const TOP_DETAILS = { ruleId: ["source"] };

/** The client signal groupings, as in CLIENT_SIGNAL_GROUPS, and the events each one counts. */
const SIGNAL_GROUPS = {
	bots: {
		lowScore: { dims: ["clientRequestHTTPHost", "clientRequestPath", "ja4", "action"], has: (d) => d.botScore >= 1 && d.botScore < 30 && !d.verifiedBotCategory },
		verifiedBots: { dims: ["clientRequestHTTPHost", "clientRequestPath", "verifiedBotCategory", "action"], has: (d) => Boolean(d.verifiedBotCategory) },
	},
	waf_attack: { attackScore: { dims: ["clientRequestHTTPHost", "clientRequestPath", "action"], has: (d) => d.wafAttackScoreClass === "attack" } },
};

/** The joint groupings, as in SECURITY_EVENT_JOINT_GROUPS. */
const JOINT_GROUPS = {
	hostPathJa4: ["clientRequestHTTPHost", "clientRequestPath", "ja4", "action"],
	hostPathRule: ["clientRequestHTTPHost", "clientRequestPath", "ruleId", "source", "action"],
};

/** The dimensions ruleMatches groups by, as in RULE_MATCHES_QUERY. */
const RULE_MATCH_DIMENSIONS = ["action", "clientAsn", "clientCountryName", "clientRequestPath"];

/** The top `limit` combinations of `dims` in scenario rows, most events first. */
function groupBy(rows, dims, limit) {
	const counts = new Map();
	for (const r of rows) {
		const key = JSON.stringify(dims.map((d) => r.dimensions?.[d] ?? null));
		counts.set(key, (counts.get(key) ?? 0) + r.count);
	}
	return [...counts]
		.sort((a, b) => b[1] - a[1])
		.slice(0, limit)
		.map(([key, count]) => {
			const values = JSON.parse(key);
			return { count, dimensions: Object.fromEntries(dims.map((d, i) => [d, values[i]])) };
		});
}

/**
 * Turns scenario rows (all dimensions per row) into the broker's securityEvents body: the
 * total, a top 10 per dimension, and a top 10 per joint grouping.
 */
function eventsBody(rows) {
	const total = rows.reduce((sum, r) => sum + r.count, 0);
	const top = {};
	for (const d of EVENT_DIMENSIONS) {
		const present = rows.filter((r) => (r.dimensions?.[d] ?? "") !== "");
		top[d] = groupBy(present, [d, ...(TOP_DETAILS[d] ?? [])], 10);
	}
	const joint = {};
	for (const [name, dims] of Object.entries(JOINT_GROUPS)) joint[name] = groupBy(rows, dims, 10);
	return { total, top, joint };
}

/** The broker's clientSignals body for one signal, from the scenario's events. */
function signalsBody(rows, signal) {
	const count = (list) => list.reduce((sum, r) => sum + r.count, 0);
	const groups = Object.entries(SIGNAL_GROUPS[signal]).map(([name, g]) => {
		const matching = rows.filter((r) => g.has(r.dimensions ?? {}));
		return [name, { total: count(matching), rows: groupBy(matching, g.dims, 10) }];
	});
	return { events: count(rows), groups: Object.fromEntries(groups) };
}

/**
 * One rule's matches, taken from the scenario's events: the real broker reads both from
 * the same dataset, so a rule that the events show cannot have zero matches. The events
 * carry no time, so the query's window is not applied.
 */
function matchesFromEvents(rows, ruleId) {
	return groupBy(rows.filter((r) => r.dimensions?.ruleId === ruleId), RULE_MATCH_DIMENSIONS, 100);
}

/**
 * Like the real query: the true total over every row, and only the top 100 rows as
 * groups. scenario.baselineTotal overrides the total (null: the aggregate is missing).
 */
function baselineBody(rows, total) {
	const groups = [...rows].sort((a, b) => b.count - a.count).slice(0, 100);
	return { total: total === undefined ? rows.reduce((sum, r) => sum + r.count, 0) : total, groups };
}

function maybeFail(z, what) {
	const failure = z.scenario.fail?.[what];
	if (failure) {
		if (typeof failure === "string") throw fail(failure);
		if (failure.times > 0) {
			failure.times -= 1;
			throw fail(failure.message);
		}
	}
}

async function digest(change) {
	const bytes = new TextEncoder().encode(JSON.stringify([change.zoneId, change.rulesetId, change.ruleId ?? "new", change.baseVersion, change.body]));
	const hash = await crypto.subtle.digest("SHA-256", bytes);
	return [...new Uint8Array(hash)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function phaseOf(z, rulesetId) {
	return PHASES.find((p) => z.rulesets[p]?.id === rulesetId);
}

function checkChange(z, change) {
	const phase = phaseOf(z, change.rulesetId);
	if (!phase) throw new BrokerError(`[E_POLICY] ruleset ${change.rulesetId} is not an entry point`);
	const ruleset = z.rulesets[phase];
	if (String(ruleset.version) !== change.baseVersion) {
		throw new BrokerError(`[E_DRIFT] ruleset version is ${ruleset.version}, proposal was built on ${change.baseVersion}`);
	}
	if (change.ruleId && !ruleset.rules.some((r) => r.id === change.ruleId)) throw new BrokerError(`[E_POLICY] rule ${change.ruleId} does not exist`);
	return ruleset;
}

export default class FakeBroker extends WorkerEntrypoint {
	async fetch() {
		return new Response("Not found", { status: 404 });
	}

	// ── Test controls ────────────────────────────────────────────────────

	async __configure(zoneId, scenario) {
		const z = zone(zoneId);
		z.scenario = scenario ?? {};
		if (scenario?.rulesets) {
			z.rulesets = { ...defaultRulesets(), ...scenario.rulesets };
		}
	}

	async __calls(zoneId) {
		return zone(zoneId).calls;
	}

	async __ruleset(zoneId, phase) {
		return zone(zoneId).rulesets[phase] ?? null;
	}

	/** Makes every ipIntel lookup of `ip` fail with `message`. */
	async __failIntel(ip, message) {
		const g = global();
		g.intelFailures ??= new Map();
		g.intelFailures.set(ip, message);
	}

	/** Changes a ruleset behind the harness's back, to simulate drift. */
	async __bumpVersion(zoneId, phase) {
		const ruleset = zone(zoneId).rulesets[phase];
		ruleset.version = String(Number(ruleset.version) + 1);
	}

	// ── BrokerRpc ────────────────────────────────────────────────────────

	async zonePlan(zoneId) {
		const z = zone(zoneId);
		z.calls.push({ method: "zonePlan" });
		// scenario.plan: a plan name (default "enterprise") or "unavailable".
		const plan = z.scenario.plan ?? "enterprise";
		return read(`GET /zones/${zoneId}`, plan === "unavailable" ? plan : { plan, enterprise: plan === "enterprise" });
	}

	async getPhaseEntrypoint(zoneId, phase) {
		const z = zone(zoneId);
		z.calls.push({ method: "getPhaseEntrypoint", phase });
		maybeFail(z, "rules");
		const ruleset = z.rulesets[phase];
		const request = `GET /zones/${zoneId}/rulesets/phases/${phase}/entrypoint`;
		if (ruleset === null) {
			return { request, sourceVersion: null, collectedAt: now(), available: false, reason: "no entry point ruleset exists for this phase", body: null };
		}
		return read(request, structuredClone(ruleset), String(ruleset.version));
	}

	async managedRules(zoneId, rulesetId) {
		const z = zone(zoneId);
		z.calls.push({ method: "managedRules", rulesetId });
		maybeFail(z, "managedRules");
		// scenario.managedRules: rules by managed ruleset ID, or "unavailable" for one ruleset.
		const rules = z.scenario.managedRules?.[rulesetId] ?? (rulesetId === CLOUDFLARE_MANAGED_RULESET ? DEFAULT_MANAGED_RULES : "unavailable");
		const body = rules === "unavailable" ? rules : { rulesetId, name: "Managed ruleset (fake)", version: "88", rules: structuredClone(rules) };
		return read(`GET /zones/${zoneId}/rulesets/${rulesetId}`, body, "88");
	}

	async securityEvents(query) {
		const z = zone(query.zoneId);
		z.calls.push({ method: "securityEvents", window: query.window });
		maybeFail(z, "events");
		return read("graphql:firewallEventsAdaptiveGroups", eventsBody(z.scenario.events ?? []));
	}

	async trafficBaseline(query) {
		const z = zone(query.zoneId);
		z.calls.push({ method: "trafficBaseline", window: query.window });
		// The collector reads two windows: the 7 days before the case window, and the case window.
		const isBaseline = Date.parse(query.window.end) - Date.parse(query.window.start) === 7 * 86_400_000;
		maybeFail(z, isBaseline ? "baseline" : "windowTraffic");
		const body = isBaseline ? baselineBody(z.scenario.baseline ?? [], z.scenario.baselineTotal) : baselineBody(z.scenario.windowTraffic ?? []);
		return read("graphql:httpRequestsAdaptiveGroups", body);
	}

	async clientSignals(query) {
		const z = zone(query.zoneId);
		z.calls.push({ method: "clientSignals", signal: query.signal, window: query.window });
		maybeFail(z, query.signal);
		return read(`graphql:firewallEventsAdaptiveGroups(${query.signal})`, signalsBody(z.scenario.events ?? [], query.signal));
	}

	async ruleMatches(query) {
		const z = zone(query.zoneId);
		z.calls.push({ method: "ruleMatches", ruleId: query.ruleId, window: query.window });
		maybeFail(z, "matches");
		// scenario.matches: the rows to return for any rule. Default: that rule's share of scenario.events.
		return read("graphql:firewallEventsAdaptiveGroups(ruleId)", z.scenario.matches ?? matchesFromEvents(z.scenario.events ?? [], query.ruleId));
	}

	async ipIntel(ip) {
		global().calls.push({ method: "ipIntel", ip });
		// Global, so keyed by IP: each test that fails a lookup uses its own address.
		const failure = global().intelFailures?.get(ip);
		if (failure) throw fail(failure);
		return read(`GET /intel/ip?ip=${ip}`, [{ ip, belongs_to_ref: { value: 64496, description: "EXAMPLE-NET", country: "US", type: "hosting_provider" }, risk_types: [] }]);
	}

	async asnIntel(asn) {
		global().calls.push({ method: "asnIntel", asn });
		return read(`GET /intel/asn/${asn}`, { asn, description: "EXAMPLE-NET", country: "US", type: "hosting_provider" });
	}

	async threatEvents() {
		global().calls.push({ method: "threatEvents" });
		return read("GET /cloudforce-one/events", "unavailable");
	}

	async radarBriefings(query) {
		global().calls.push({ method: "radarBriefings", query });
		// scenario.briefings: a radarBriefings body, or "unavailable". Default: no briefings.
		return read("GET /radar/zero_wire/briefings", global().scenario.briefings ?? { briefings: [], totalCount: 0 });
	}

	async radarBriefing(slug) {
		global().calls.push({ method: "radarBriefing", slug });
		// scenario.briefing is a briefing as the Radar API returns it.
		return read(`GET /radar/zero_wire/briefings/${slug}`, global().scenario.briefing ?? "unavailable", "sha256:fake");
	}

	async radarCve(cveId) {
		global().calls.push({ method: "radarCve", cveId });
		// scenario.cve is a CVE record as the Radar API returns it.
		return read(`GET /radar/cves/${cveId}`, global().scenario.cve ?? "unavailable", global().scenario.cve?.updated ?? null);
	}

	async managedZones() {
		global().calls.push({ method: "managedZones" });
		return global().scenario.managedZones ?? [];
	}

	async dryRun(change) {
		const z = zone(change.zoneId);
		z.calls.push({ method: "dryRun", stage: change.stage, proposalId: change.proposalId, ruleId: change.ruleId ?? null, body: change.body });
		const error = z.scenario.dryRunErrors?.[change.stage];
		if (error) throw fail(error);
		checkChange(z, change);
		return { dryRun: true };
	}

	async apply(change, approval) {
		const z = zone(change.zoneId);
		z.calls.push({ method: "apply", stage: change.stage, proposalId: change.proposalId, ruleId: change.ruleId ?? null, body: change.body });
		const error = z.scenario.applyErrors?.[change.stage];
		if (error) throw fail(error);
		// The real broker verifies the HMAC; the fake checks the binding to this exact request.
		if (approval?.decision !== "approve" || approval.proposalId !== change.proposalId || approval.stage !== change.stage) {
			throw new BrokerError("[E_APPROVAL] approval is for another request");
		}
		if (approval.requestSha256 !== (await digest(change))) throw new BrokerError("[E_APPROVAL] request differs from the approved request");
		const ruleset = checkChange(z, change);
		// BROKER_MODE=dry_run: every check passed, nothing is written.
		if (z.scenario.rehearse) return { dryRun: true, rehearsal: true };
		const body = JSON.parse(change.body);
		let ruleId = change.ruleId;
		if (ruleId) {
			const index = ruleset.rules.findIndex((r) => r.id === ruleId);
			ruleset.rules[index] = { ...body, id: ruleId, enabled: body.enabled !== false };
		} else {
			ruleId = (z.nextRule++).toString(16).padStart(32, "e");
			const { position, ...rule } = body;
			const index = position?.before ? Math.max(0, ruleset.rules.findIndex((r) => r.id === position.before)) : ruleset.rules.length;
			ruleset.rules.splice(index, 0, { ...rule, id: ruleId, enabled: rule.enabled !== false });
		}
		ruleset.version = String(Number(ruleset.version) + 1);
		return { dryRun: false, version: ruleset.version, ruleId };
	}
}
