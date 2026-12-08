// Policy checks for every broker call. They are pure functions over the change, the
// settings and (for ownership) the live ruleset, so each rule has a direct unit test.
// A failed check throws a BrokerError with E_POLICY or E_APPROVAL; nothing falls back.
import {
	BROKER_ERROR_CODES,
	BrokerError,
	HEX32,
	RULESET_PHASES,
	STAGES,
	isRuleId,
	isUuid,
	isZoneId,
	requestDigest,
	verifyApproval,
	type Approval,
	type RuleChange,
	type RulesetPhase,
} from "@secops/shared";
import type { LiveRule, LiveRuleset } from "./read.ts";
import type { BrokerMode, BrokerSettings } from "./settings.ts";

const policy = (message: string) => new BrokerError(BROKER_ERROR_CODES.policy, message);
const approvalError = (message: string) => new BrokerError(BROKER_ERROR_CODES.approval, message);

export function assertManagedZone(settings: BrokerSettings, zoneId: string): void {
	if (!isZoneId(zoneId)) throw new BrokerError(BROKER_ERROR_CODES.invalid, "zoneId must be 32 hex characters");
	if (!settings.managedZones.has(zoneId)) throw policy(`zone ${zoneId} is not in MANAGED_ZONES`);
}

export function assertPhase(phase: string): asserts phase is RulesetPhase {
	if (!(RULESET_PHASES as readonly string[]).includes(phase)) throw policy(`phase ${phase} is not allowed`);
}

/**
 * read_only refuses dry runs and writes. dry_run allows dry runs; apply() then rehearses
 * (every check, no write) instead of writing, see applyChange.
 */
export function assertMode(mode: BrokerMode, needed: "dry_run" | "apply"): void {
	if (mode === "read_only") throw policy("broker is in read_only mode");
	if (needed === "apply" && mode !== "apply" && mode !== "dry_run") throw policy(`broker is in ${mode} mode: apply is disabled`);
}

/** The only top-level keys a harness rule body may contain. */
const BODY_KEYS = new Set([
	"description",
	"ref",
	"expression",
	"action",
	"action_parameters",
	"enabled",
	"ratelimit",
	"logging",
	"position",
]);

/** Actions per phase. `execute` and `skip` are further restricted to the T3 and T4 shapes. */
const PHASE_ACTIONS: Record<RulesetPhase, readonly string[]> = {
	http_request_firewall_custom: ["log", "block", "managed_challenge"],
	http_ratelimit: ["log", "block", "managed_challenge"],
	http_request_firewall_managed: ["execute", "skip"],
};

/** What a promotion may switch a Log rule to. */
const ENFORCING_ACTIONS = ["block", "managed_challenge"];

export interface RuleBody {
	description: string;
	ref: string;
	expression: string;
	action: string;
	enabled?: boolean;
	action_parameters?: Record<string, unknown>;
	ratelimit?: Record<string, unknown>;
	logging?: { enabled?: boolean };
	position?: { before?: string; after?: string; index?: number };
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const keysAre = (o: Record<string, unknown>, allowed: string[]) => Object.keys(o).every((k) => allowed.includes(k));

export function parseBody(body: string): RuleBody {
	let parsed: unknown;
	try {
		parsed = JSON.parse(body);
	} catch {
		throw policy("body is not valid JSON");
	}
	if (!isObject(parsed)) throw policy("body must be a JSON object");
	// Bodies are rendered with JSON.stringify. Requiring that exact form refuses duplicate
	// keys (which parsers may resolve differently from JSON.parse) and any other ambiguity.
	if (JSON.stringify(parsed) !== body) throw policy("body must be canonical JSON, without duplicate keys or extra whitespace");
	for (const key of Object.keys(parsed)) if (!BODY_KEYS.has(key)) throw policy(`body key ${key} is not allowed`);
	const { description, ref, expression, action } = parsed;
	if (typeof description !== "string" || typeof ref !== "string" || typeof expression !== "string" || typeof action !== "string") {
		throw policy("body needs string description, ref, expression and action");
	}
	if (expression.length === 0 || expression.length > 4096) throw policy("expression is empty or too long");
	if ("enabled" in parsed && typeof parsed.enabled !== "boolean") throw policy("enabled must be a boolean");
	return parsed as unknown as RuleBody;
}

/** The managed-rule override (T3): run one managed rule, nothing else, with one action. */
function managedOverrideAction(body: RuleBody): "log" | "block" {
	const ap = body.action_parameters;
	if (!isObject(ap) || !keysAre(ap, ["id", "overrides"]) || typeof ap.id !== "string" || !HEX32.test(ap.id)) {
		throw policy("execute rule must name one managed ruleset ID and overrides only");
	}
	const ov = ap.overrides;
	if (!isObject(ov) || !keysAre(ov, ["enabled", "rules"]) || ov.enabled !== false || !Array.isArray(ov.rules) || ov.rules.length !== 1) {
		throw policy("execute rule must disable the ruleset and override exactly one rule");
	}
	const rule = ov.rules[0];
	if (!isObject(rule) || !keysAre(rule, ["id", "enabled", "action"]) || typeof rule.id !== "string" || !HEX32.test(rule.id) || rule.enabled !== true) {
		throw policy("the rule override must enable one managed rule by ID");
	}
	if (rule.action !== "log" && rule.action !== "block") throw policy("the rule override action must be log or block");
	return rule.action;
}

/** The false-positive exception (T4): skip one rule ID of one managed ruleset. */
function assertSkipShape(body: RuleBody): void {
	const ap = body.action_parameters;
	if (!isObject(ap) || !keysAre(ap, ["rules"]) || !isObject(ap.rules)) throw policy("skip rule may only skip managed rules");
	const entries = Object.entries(ap.rules);
	const [rulesetId, ruleIds] = entries[0] ?? [];
	if (entries.length !== 1 || !HEX32.test(rulesetId ?? "") || !Array.isArray(ruleIds) || ruleIds.length !== 1 || !isRuleId(ruleIds[0])) {
		throw policy("skip rule must skip exactly one rule ID of one managed ruleset");
	}
}

/** Whether the rendered rule would act on traffic: block it, or challenge it. */
export function isEnforcing(phase: RulesetPhase, body: RuleBody): boolean {
	if (body.enabled === false) return false;
	if (phase === "http_request_firewall_managed") return body.action === "execute" && managedOverrideAction(body) === "block";
	return ENFORCING_ACTIONS.includes(body.action);
}

/**
 * Static checks that need no API call: zone, phase, IDs, harness naming, body shape and
 * the stage rules (new rules start in Log; only promotion may block).
 */
export function assertAllowed(change: RuleChange, settings: BrokerSettings): RuleBody {
	assertManagedZone(settings, change.zoneId);
	assertPhase(change.phase);
	if (!isUuid(change.caseId) || !isUuid(change.proposalId)) throw policy("caseId and proposalId must be UUIDs");
	if (!HEX32.test(change.rulesetId ?? "")) throw policy("rulesetId must be 32 hex characters");
	if (change.ruleId !== undefined && !isRuleId(change.ruleId)) throw policy("ruleId must be 32 hex characters");
	if (!STAGES.includes(change.stage)) throw policy(`stage ${String(change.stage)} is not allowed`);
	if (typeof change.baseVersion !== "string" || change.baseVersion.length === 0) throw policy("baseVersion is required");

	const body = parseBody(change.body);
	if (!body.description.startsWith(settings.prefix)) throw policy("description must start with the harness prefix");
	if (!body.description.includes(change.caseId)) throw policy("description must include the case ID");
	if (!/^secops-[0-9a-f-]{36}$/.test(body.ref)) throw policy("ref must be secops-<proposalId>");

	if (!PHASE_ACTIONS[change.phase].includes(body.action)) throw policy(`action ${body.action} is not allowed in ${change.phase}`);
	if (change.phase === "http_ratelimit" && !isObject(body.ratelimit)) throw policy("rate limiting rules need ratelimit");
	if (change.phase !== "http_ratelimit" && body.ratelimit !== undefined) throw policy("ratelimit is only allowed in http_ratelimit");
	if (body.action === "execute") managedOverrideAction(body);
	else if (body.action === "skip") assertSkipShape(body);
	else if (body.action_parameters !== undefined) throw policy(`${body.action} rules take no action_parameters`);

	if (change.ruleId === undefined) {
		// Creating a rule: only in the first stage, never blocking, and named after this proposal.
		if (change.stage !== "log") throw policy("new rules are only created in the log stage");
		if (body.ref !== `secops-${change.proposalId}`) throw policy("ref must be secops-<proposalId> for a new rule");
		if (isEnforcing(change.phase, body)) throw policy("a new rule must not block or challenge; it starts in Log");
	} else {
		if (change.stage === "log") throw policy("the log stage only creates rules");
		if (body.position !== undefined) throw policy("position is only allowed when creating a rule");
		if (change.stage === "rollback" && isEnforcing(change.phase, body)) throw policy("a rollback must not block or challenge");
	}
	return body;
}

const isHarness = (rule: LiveRule, settings: BrokerSettings) => Boolean(rule.description?.startsWith(settings.prefix) && /^secops-/.test(rule.ref ?? ""));

/**
 * A new rule is refused once the phase already holds MAX_ACTIVE_RULES_PER_PHASE enabled
 * harness rules: plans cap rules per phase, and the team's own rules need the room. Promotion
 * and rollback change an existing rule, so they are never refused here.
 */
export function assertRuleCap(change: RuleChange, live: LiveRuleset, settings: BrokerSettings): void {
	if (change.ruleId !== undefined) return;
	const active = (live.rules ?? []).filter((r) => r.enabled !== false && isHarness(r, settings)).length;
	if (active >= settings.maxActiveRulesPerPhase) {
		throw policy(
			`the ${change.phase} phase already holds ${active} enabled harness rules (MAX_ACTIVE_RULES_PER_PHASE is ${settings.maxActiveRulesPerPhase}); roll one back first`,
		);
	}
}

export function findRule(ruleset: LiveRuleset, predicate: (rule: LiveRule) => boolean): LiveRule | undefined {
	return (ruleset.rules ?? []).find(predicate);
}

/**
 * Checks against the live ruleset: it is the phase's entry point, and a PATCH only
 * touches a rule the harness created, keeping its ref.
 */
export function assertOwnership(change: RuleChange, body: RuleBody, live: LiveRuleset, settings: BrokerSettings): void {
	if (live.id !== change.rulesetId) throw policy(`ruleset ${change.rulesetId} is not the ${change.phase} entry point`);
	if (change.ruleId === undefined) return;
	const rule = findRule(live, (r) => r.id === change.ruleId);
	if (!rule) throw policy(`rule ${change.ruleId} does not exist in the ruleset`);
	if (!isHarness(rule, settings)) {
		throw policy(`rule ${change.ruleId} was not created by the harness`);
	}
	if (rule.ref !== body.ref) throw policy("a PATCH must keep the rule's ref");
	assertPatchShape(change, body, rule);
}

/** True when every value `requested` sets is set the same way in `live` (arrays must match exactly). */
export function covers(requested: unknown, live: unknown): boolean {
	if (Array.isArray(requested)) return Array.isArray(live) && requested.length === live.length && requested.every((v, i) => covers(v, live[i]));
	if (typeof requested === "object" && requested !== null) {
		if (typeof live !== "object" || live === null || Array.isArray(live)) return false;
		return Object.entries(requested).every(([key, value]) => covers(value, (live as Record<string, unknown>)[key]));
	}
	return requested === live;
}

/** The T3 override action inside an execute rule, or null for other rules. */
function overrideAction(rule: { action: string; action_parameters?: Record<string, unknown> }): unknown {
	if (rule.action !== "execute") return null;
	const rules = (rule.action_parameters?.overrides as { rules?: Array<{ action?: unknown }> } | undefined)?.rules;
	return rules?.[0]?.action ?? null;
}

/** action_parameters with the T3 override action removed, so the rest can be compared. */
function withoutOverrideAction(ap: Record<string, unknown> | undefined): unknown {
	if (!ap || !isObject(ap.overrides)) return ap;
	const ov = ap.overrides;
	const rules = Array.isArray(ov.rules)
		? ov.rules.map((r) => {
				if (!isObject(r)) return r;
				const { action: _action, ...rest } = r;
				return rest;
			})
		: ov.rules;
	return { ...ap, overrides: { ...ov, rules } };
}

/**
 * A PATCH replaces the whole rule, so the broker pins it to the live rule: the match
 * (expression, rate limit, what an execute or skip rule targets, logging) stays exactly
 * as it is, and only the stage's one change is allowed. Block switches Log to Block (the
 * rule action, or the T3 override action); a rollback disables the rule as it is now,
 * and may only append to its description. Anything else needs a new case and a new rule.
 */
export function assertPatchShape(change: RuleChange, body: RuleBody, live: LiveRule): void {
	// Already in the requested state (an earlier attempt wrote it): the PATCH changes nothing.
	const { position: _position, ...fields } = body;
	if (covers(fields, live)) return;
	if (body.expression !== live.expression) throw policy("a PATCH must keep the rule's expression");
	// Each value the PATCH sets must equal the live value; the API may add defaults the
	// body does not repeat. A body cannot drop what an execute or skip rule targets.
	if (body.ratelimit !== undefined && !covers(body.ratelimit, live.ratelimit)) throw policy("a PATCH must keep the rule's rate limit");
	if (body.logging !== undefined && !covers(body.logging, live.logging)) throw policy("a PATCH must keep the rule's logging");
	if (live.action_parameters !== undefined && body.action_parameters === undefined) throw policy("a PATCH must keep the rule's action parameters");
	if (body.action_parameters !== undefined && !covers(withoutOverrideAction(body.action_parameters), withoutOverrideAction(live.action_parameters))) {
		throw policy("a PATCH must keep the rule's action parameters");
	}
	if (change.stage === "block") {
		if (body.enabled === false) throw policy("a promotion must keep the rule enabled");
		if (body.description !== live.description) throw policy("a promotion must keep the rule's description");
		if (body.action === "execute") {
			if (live.action !== "execute" || overrideAction(live) !== "log" || overrideAction(body) !== "block") {
				throw policy("a promotion may only change the managed rule override from log to block");
			}
		} else if (live.action !== "log" || !ENFORCING_ACTIONS.includes(body.action)) {
			throw policy("a promotion may only change the action from log to block or managed_challenge");
		}
		return;
	}
	// rollback
	if (body.enabled !== false) throw policy("a rollback must disable the rule");
	if (body.action !== live.action || overrideAction(body) !== overrideAction(live)) throw policy("a rollback must keep the rule's action");
	if (!body.description.startsWith(live.description ?? "")) throw policy("a rollback may only append to the rule's description");
}

/**
 * Verifies a signed approval for exactly this change: signature, decision, case,
 * proposal, stage and request hash. Expiry is checked separately, after the retry
 * check, so a retried step can still read its recorded result.
 */
export async function assertApprovalBinding(key: string | undefined, change: RuleChange, approval: Approval): Promise<void> {
	if (!isObject(approval)) throw approvalError("approval is missing");
	let valid = false;
	try {
		valid = await verifyApproval(key ?? "", approval);
	} catch {
		throw approvalError("APPROVAL_KEY is not configured");
	}
	if (!valid) throw approvalError("invalid signature");
	if (approval.decision !== "approve") throw approvalError("decision is not approve");
	if (approval.caseId !== change.caseId) throw approvalError("approval is for another case");
	if (approval.proposalId !== change.proposalId) throw approvalError("approval is for another proposal");
	if (approval.stage !== change.stage) throw approvalError("approval is for another stage");
	if (approval.requestSha256 !== (await requestDigest(change))) throw approvalError("request differs from the approved request");
}

export function assertNotExpired(approval: Approval, now: number): void {
	const expires = Date.parse(approval.expiresAt);
	if (Number.isNaN(expires) || expires <= now) throw approvalError("approval has expired");
}

/**
 * The ruleset must be at the version the proposal was built on. Rollbacks are exempt:
 * assertPatchShape pins a rollback to the live rule as it is (it only disables it), so an
 * unrelated change elsewhere in the ruleset must not keep a rule live.
 */
export function assertNoDrift(change: RuleChange, live: LiveRuleset): void {
	if (change.stage === "rollback") return;
	if (String(live.version) !== change.baseVersion) {
		throw new BrokerError(
			BROKER_ERROR_CODES.drift,
			`ruleset version is ${live.version}, proposal was built on ${change.baseVersion}`,
		);
	}
}
