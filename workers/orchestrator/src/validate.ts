// Validation in code (build spec 5.3). Pure: model output in, validated analysis out.
// Claims that break a rule are dropped one by one with a reason; output that breaks the
// schema is rejected as a whole. Nothing a model says is used until it passes here.
import type { Claim, DroppedClaim, EvidenceStatus, TemplateId, ValidatedAnalysis } from "@secops/shared";
import { SpecialistEnvelopeSchema, ClaimSchema } from "./analyze/schema.ts";
import { CATALOG, T2_SIGNAL_EVIDENCE, checkParameterFormats, type T2Signal } from "./catalog.ts";
import { CASE_HISTORY_ID } from "./collect/case-history.ts";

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

/**
 * Security event actions by which the zone's own rules let traffic through on purpose:
 * `skip` (and `bypass`, its older name) and `allow`. That traffic is the team's allowlist.
 */
export const ALLOWLIST_ACTIONS: readonly string[] = ["skip", "bypass", "allow"];
/** A T1 or T2 is dropped when at least this share of its traffic's events is allowlisted. */
export const ALLOWLISTED_SHARE = 0.5;
/** Templates that rate limit or block traffic on one host and path. */
const TRAFFIC_CONTROLS: readonly TemplateId[] = ["T1_ratelimit_fingerprint_path", "T2_custom_rule_path_signal"];

export interface AllowlistedTraffic {
	/** Events seen for the host and path (and JA4). */
	total: number;
	/** Of those, events with an allowlist action. */
	allowlisted: number;
	/** The allowlist actions seen, and the rules that took them where the rows name one. */
	actions: string[];
	ruleIds: string[];
}

type Row = Record<string, unknown>;

/** Every array of rows (objects) in a summary, at any depth. */
function rowArrays(summary: unknown, out: Row[][] = [], depth = 0): Row[][] {
	if (depth > 16 || !summary || typeof summary !== "object") return out;
	if (Array.isArray(summary)) {
		const rows = summary.filter((v): v is Row => !!v && typeof v === "object" && !Array.isArray(v));
		if (rows.length > 0) out.push(rows);
		for (const v of summary) rowArrays(v, out, depth + 1);
	} else for (const v of Object.values(summary)) rowArrays(v, out, depth + 1);
	return out;
}

/**
 * How many of the security events the evidence shows for one host and path (and JA4, when
 * given) had an allowlist action. Only rows with host, path, action and count are read
 * (the joint rows of ev-security-events-joint). One array of rows is one grouping, and two
 * groupings count the same events, so they are never added together: the grouping that
 * accounts for the most events is used. Null when no row has an action for this traffic.
 */
export function allowlistedTraffic(items: readonly ManifestEntry[], target: { host: string; path: string; ja4?: string }): AllowlistedTraffic | null {
	let best: AllowlistedTraffic | null = null;
	const ruleIds = new Set<string>();
	for (const item of items) {
		for (const rows of rowArrays(item.summary)) {
			const found: AllowlistedTraffic = { total: 0, allowlisted: 0, actions: [], ruleIds: [] };
			for (const r of rows) {
				if (r.host !== target.host || r.path !== target.path || typeof r.action !== "string" || typeof r.count !== "number") continue;
				const allowlisted = ALLOWLIST_ACTIONS.includes(r.action);
				// Rule IDs name who skipped the host and path, whatever grouping they come from.
				if (allowlisted && typeof r.ruleId === "string") ruleIds.add(r.ruleId);
				if (target.ja4 !== undefined && r.ja4 !== target.ja4) continue;
				found.total += r.count;
				if (allowlisted) {
					found.allowlisted += r.count;
					if (!found.actions.includes(r.action)) found.actions.push(r.action);
				}
			}
			if (found.total > 0 && (!best || found.total > best.total)) best = found;
		}
	}
	return best && { ...best, ruleIds: [...ruleIds] };
}

/**
 * Why a T1 or T2 must not be proposed because the zone's own rules let most of its traffic
 * through, or null. Reads every item the specialist was shown, cited or not: leaving the
 * joint item out of a claim must not hide that the traffic is skipped.
 */
export function allowlistedReason(template: TemplateId, parameters: Record<string, string>, items: readonly ManifestEntry[]): string | null {
	if (!TRAFFIC_CONTROLS.includes(template)) return null;
	const host = parameters.host ?? "";
	const path = parameters.path ?? "";
	const ja4 = template === "T1_ratelimit_fingerprint_path" ? parameters.fingerprint : undefined;
	const traffic = allowlistedTraffic(items, { host, path, ...(ja4 !== undefined ? { ja4 } : {}) });
	if (!traffic || traffic.allowlisted / traffic.total < ALLOWLISTED_SHARE) return null;
	const percent = Math.round((traffic.allowlisted / traffic.total) * 1000) / 10;
	const target = `host ${host}, path ${path}${ja4 !== undefined ? `, JA4 ${ja4}` : ""}`;
	const rules = traffic.ruleIds.length > 0 ? ` by rule${traffic.ruleIds.length > 1 ? "s" : ""} ${traffic.ruleIds.slice(0, 3).join(", ")}` : "";
	return (
		`${template} targets traffic the zone's own rules let through: ${traffic.allowlisted} of ${traffic.total} events (${percent}%) for ${target} ` +
		`have action ${traffic.actions.join(" or ")}${rules}. That traffic is the team's allowlist, not an attack`
	);
}

/**
 * The source (the Cloudflare product) of a managed rule's security events. Any other source
 * is another product's rule: firewallCustom is a custom rule, ratelimit a rate limiting rule.
 */
export const MANAGED_RULE_SOURCE = "firewallManaged";
/** Templates that change what one managed rule does. */
const MANAGED_RULE_TEMPLATES: readonly TemplateId[] = ["T3_managed_rule_override", "T4_false_positive_exception"];

/**
 * The sources the evidence shows for one rule ID: rows that name the rule (`ruleId`, or
 * `value` in topRuleIds) and a source. Empty when no row does, which says nothing.
 */
export function ruleSources(items: readonly ManifestEntry[], ruleId: string): string[] {
	const sources = new Set<string>();
	for (const item of items) {
		for (const rows of rowArrays(item.summary)) {
			for (const r of rows) if ((r.ruleId === ruleId || r.value === ruleId) && typeof r.source === "string") sources.add(r.source);
		}
	}
	return [...sources];
}

/**
 * Why a T3 or T4 must not be proposed because its rule is not a managed rule, or null.
 * Account-level custom rules are in none of the zone's rule lists, so the source of their
 * events is what tells them from managed rules. Reads every item, cited or not.
 */
export function notManagedReason(template: TemplateId, parameters: Record<string, string>, items: readonly ManifestEntry[]): string | null {
	if (!MANAGED_RULE_TEMPLATES.includes(template)) return null;
	const ruleId = parameters.ruleId ?? "";
	const sources = ruleSources(items, ruleId);
	if (sources.length === 0 || sources.includes(MANAGED_RULE_SOURCE)) return null;
	return `${template} changes a managed rule, but the security events show rule ${ruleId} with source ${sources.join(", ")}, not ${MANAGED_RULE_SOURCE}`;
}

/**
 * Why a T2's signal is not shown by the cited evidence for its host and path, or null. The
 * signal is a choice, not a value to copy, so it is checked against the rows that count it.
 */
function signalReason(parameters: Record<string, string>, cited: ReadonlyMap<string, ManifestEntry>): string | null {
	const signal = parameters.signal as T2Signal;
	const { item, rows } = T2_SIGNAL_EVIDENCE[signal];
	const entry = cited.get(item);
	if (entry && hasRowWith(entry.summary[rows], [parameters.host ?? "", parameters.path ?? ""])) return null;
	return `signal ${signal} is not shown for host ${parameters.host} and path ${parameters.path} in a cited ${item}`;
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
	// Earlier cases are context: they say nothing about this case's window on their own.
	if (cited.every((i) => i.id === CASE_HISTORY_ID)) return { reason: `cites only ${CASE_HISTORY_ID}, which says nothing about this case's window` };
	if (claim.assertion === "absent" && cited.some((i) => i.status !== "absence_supported")) {
		return { reason: "an absence claim may cite only absence_supported evidence" };
	}
	if (claim.assertion === "present" && !cited.some((i) => i.status === "match" && i.id !== CASE_HISTORY_ID)) {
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

	// Parameters come from this case's evidence: each value must appear in an item a valid
	// claim cites. Never from an earlier case, whose proposal holds a ready-made set of them.
	const cited = new Map(claims.flatMap((c) => c.evidence_ids).filter((id) => id !== CASE_HISTORY_ID).map((id) => [id, byId.get(id)!]));
	const citedValues = new Set<string>();
	for (const item of cited.values()) evidenceValues(item.summary, citedValues);
	for (const [name, spec] of Object.entries(CATALOG[template].parameters)) {
		if (spec.kind === "evidence" && !citedValues.has(parameters[name] ?? "")) {
			return reject(`parameter ${name} does not appear in the cited evidence`);
		}
	}
	const together = CATALOG[template].together;
	if (together) {
		const values = together.map((name) => parameters[name] ?? "");
		if (![...cited.values()].some((item) => hasRowWith(item.summary, values))) {
			return reject(`parameters ${together.join(", ")} do not occur together in one row of the cited evidence`);
		}
	}
	const notManaged = notManagedReason(template, parameters, input.items);
	if (notManaged) return reject(notManaged);
	const allowlisted = allowlistedReason(template, parameters, input.items);
	if (allowlisted) return reject(allowlisted);
	const signal = template === "T2_custom_rule_path_signal" ? signalReason(parameters, cited) : null;
	if (signal) return reject(signal);
	return { ...analysis, recommendedTemplate: template, parameters };
}
