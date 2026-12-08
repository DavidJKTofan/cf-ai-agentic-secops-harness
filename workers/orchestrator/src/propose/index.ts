// From a validated finding to an exact Rulesets API request. The model picked a
// template and parameters; code renders the rule, from evidence-checked values and
// template defaults only. The first stage is always Log (or, for T4, a logged
// exception). Promotion and rollback reuse the same rule.
import {
	requestDigest,
	sha256Hex,
	type Finding,
	type Proposal,
	type RuleChange,
	type Stage,
	type TemplateCandidate,
	type TemplateId,
	type ZonePlanBody,
} from "@secops/shared";
import type { RulesSummary } from "../collect/rules.ts";
import { ExpressionError } from "./expression.ts";
import { t1 } from "./templates/t1.ts";
import { t2 } from "./templates/t2.ts";
import { t3 } from "./templates/t3.ts";
import { t4 } from "./templates/t4.ts";
import { TemplateError, type RateLimitSettings, type TemplateRenderer } from "./templates/types.ts";
import { T1_DEFAULTS } from "./templates/t1.ts";

export const RENDERERS: Record<TemplateId, TemplateRenderer> = {
	T1_ratelimit_fingerprint_path: t1,
	T2_custom_rule_path_signal: t2,
	T3_managed_rule_override: t3,
	T4_false_positive_exception: t4,
};

const DAY_MS = 86_400_000;

/** "invalid": the proposal cannot be built. "nothing_to_do": the change is already in place. */
export class ProposalError extends Error {
	constructor(
		message: string,
		readonly kind: "invalid" | "nothing_to_do" = "invalid",
	) {
		super(message);
		this.name = "ProposalError";
	}
}

/** Deterministic per case and stage, so a retried step writes the same proposal row. */
export async function proposalIdFor(caseId: string, stage: Stage): Promise<string> {
	const h = await sha256Hex(`secops-proposal:${caseId}:${stage}`);
	return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
}

export interface CandidateChoice {
	candidate: TemplateCandidate | null;
	/** Allowed templates passed over because the zone's plan cannot run their first stage. */
	skipped: string[];
}

/**
 * The narrowest candidate whose template is allowed and whose first stage the zone's plan
 * supports. Candidates arrive narrowest first. With no plan (it could not be read), no
 * template is skipped: the dry run still refuses what the zone cannot run.
 */
export function chooseCandidate(finding: Finding, allowed: readonly TemplateId[], plan: ZonePlanBody | null = null): CandidateChoice {
	const skipped = new Set<string>();
	for (const candidate of finding.candidates) {
		if (!allowed.includes(candidate.template)) continue;
		const needs = RENDERERS[candidate.template].needsEnterprise;
		if (needs && plan && !plan.enterprise) {
			skipped.add(`${candidate.template} ${needs}, which needs an Enterprise plan (zone plan: ${plan.plan})`);
			continue;
		}
		return { candidate, skipped: [...skipped] };
	}
	return { candidate: null, skipped: [...skipped] };
}

function liveRuleset(rules: RulesSummary | null, phase: string): { rulesetId: string; version: string } {
	if (!rules) throw new ProposalError(`the ${phase} configuration was not checked, so no rule can be built against it`);
	if ((rules as { truncated?: boolean }).truncated) {
		throw new ProposalError(`the ${phase} configuration was too large to keep in the evidence summary, so no rule can be built against it`);
	}
	if (!rules.exists || !rules.rulesetId || !rules.version) {
		throw new ProposalError(`zone has no ${phase} entry point ruleset; create it once in the dashboard (the broker never creates rulesets)`);
	}
	return { rulesetId: rules.rulesetId, version: rules.version };
}

/** Removes `position`: it is only allowed when a rule is created. */
function withoutPosition(body: Record<string, unknown>): Record<string, unknown> {
	const { position: _position, ...rest } = body;
	return rest;
}

function rationaleOf(finding: Finding): string {
	const lines = finding.claims
		.slice(0, 6)
		.map((c) => `- ${c.text.slice(0, 300)} (${c.specialist}; ${c.evidence_ids.join(", ")})`);
	return [`Classification: ${finding.classification}.`, ...lines].join("\n");
}

export interface BuildInput {
	caseId: string;
	zoneId: string;
	candidate: TemplateCandidate;
	finding: Finding;
	/** Current configuration for the template's phase, or null if it was not checked. */
	rules: RulesSummary | null;
	now: number;
	ttlDays: number;
	prefix: string;
	/** The zone's plan, or null when it could not be read. */
	plan?: ZonePlanBody | null;
	/** T1's rate limit; T1_DEFAULTS when absent. */
	t1?: RateLimitSettings;
}

/** The first-stage proposal: create one rule, in Log. */
export async function buildProposal(input: BuildInput): Promise<Proposal> {
	const renderer = RENDERERS[input.candidate.template];
	const { rulesetId, version } = liveRuleset(input.rules, renderer.phase);
	const proposalId = await proposalIdFor(input.caseId, "log");
	let rendered;
	try {
		rendered = renderer.render({
			caseId: input.caseId,
			proposalId,
			parameters: input.candidate.parameters,
			rules: input.rules!,
			prefix: input.prefix,
			plan: input.plan ?? null,
			t1: input.t1 ?? T1_DEFAULTS,
		});
	} catch (err) {
		if (err instanceof TemplateError || err instanceof ExpressionError) throw new ProposalError(err.message);
		throw err;
	}
	// The same rule is already live (another case created it): nothing to propose. T3
	// checks its own target; its execute expression is shared by every override.
	if (renderer.phase !== "http_request_firewall_managed") {
		const same = input.rules!.rules?.find((r) => r.harness && r.enabled && r.expression === rendered.body.expression);
		if (same) throw new ProposalError(`an enabled harness rule with the same expression already exists (rule ${same.id})`, "nothing_to_do");
	}
	const body = JSON.stringify(rendered.body);
	return {
		id: proposalId,
		caseId: input.caseId,
		zoneId: input.zoneId,
		phase: renderer.phase,
		rulesetId,
		ruleId: null,
		stage: "log",
		operation: "create_rule",
		template: renderer.id,
		parameters: { ...input.candidate.parameters },
		body,
		requestSha256: await requestDigest({ zoneId: input.zoneId, rulesetId, baseVersion: version, body }),
		previousJson: null,
		rationale: rationaleOf(input.finding),
		evidenceIds: input.finding.evidenceIds,
		expectedImpact: rendered.expectedImpact,
		baselineVersion: version,
		dryRunOk: false,
		dryRunError: null,
		expiresAt: new Date(input.now + input.ttlDays * DAY_MS).toISOString(),
		createdAt: new Date(input.now).toISOString(),
		appliedVersion: null,
		appliedRuleId: null,
	};
}

function requireLiveHarnessRule(rules: RulesSummary, ruleId: string) {
	const live = rules.rules?.find((r) => r.id === ruleId);
	if (!live) throw new ProposalError(`rule ${ruleId} no longer exists in the ruleset`, "nothing_to_do");
	if (!live.harness) throw new ProposalError(`rule ${ruleId} is no longer a harness rule`);
	return live;
}

export interface NextStageInput {
	/** Current configuration for the rule's phase (re-read after observation). */
	rules: RulesSummary | null;
	now: number;
	/** Impact evidence, summarized for the approver. */
	impactNote?: string;
}

/**
 * Block stage: the same rule, PATCHed to enforce (block, or Managed Challenge for T2's bot
 * score signal). Null for templates without a second stage (T4).
 */
export async function promotionOf(log: Proposal, input: NextStageInput): Promise<Proposal | null> {
	const renderer = RENDERERS[log.template];
	if (!renderer.promote) return null;
	if (!log.appliedRuleId) throw new ProposalError("the Log rule was not applied");
	const { rulesetId, version } = liveRuleset(input.rules, log.phase);
	if (rulesetId !== log.rulesetId) throw new ProposalError("the entry point ruleset changed since the Log stage");
	requireLiveHarnessRule(input.rules!, log.appliedRuleId);
	const logBody = withoutPosition(JSON.parse(log.body) as Record<string, unknown>);
	const promoted = renderer.promote(logBody, log.parameters);
	const body = JSON.stringify(promoted);
	return {
		...log,
		id: await proposalIdFor(log.caseId, "block"),
		ruleId: log.appliedRuleId,
		stage: "block",
		operation: "patch_rule",
		body,
		requestSha256: await requestDigest({ zoneId: log.zoneId, rulesetId, ruleId: log.appliedRuleId, baseVersion: version, body }),
		previousJson: JSON.stringify(logBody),
		expectedImpact: [renderer.promotedImpact?.(promoted, log.parameters) ?? "Blocks matching requests.", input.impactNote].filter(Boolean).join(" "),
		baselineVersion: version,
		dryRunOk: false,
		dryRunError: null,
		createdAt: new Date(input.now).toISOString(),
		appliedVersion: null,
		appliedRuleId: null,
	};
}

export interface RollbackInput extends NextStageInput {
	/** The case that rolls back: the same case, or an expiry case. */
	caseId: string;
	/** The rule as it is now (the latest applied body), kept as previous_json. */
	currentBody: string;
}

/**
 * Rollback: disable the rule the harness created, keeping everything else. The rule as
 * it was is stored as previous_json, so the rollback itself can be undone by hand.
 */
export async function rollbackOf(created: Proposal, input: RollbackInput): Promise<Proposal> {
	if (created.operation !== "create_rule" || !created.appliedRuleId) throw new ProposalError("only an applied harness rule can be rolled back");
	const { rulesetId, version } = liveRuleset(input.rules, created.phase);
	if (rulesetId !== created.rulesetId) throw new ProposalError("the entry point ruleset changed since the rule was created");
	const live = requireLiveHarnessRule(input.rules!, created.appliedRuleId);
	if (!live.enabled) throw new ProposalError(`rule ${created.appliedRuleId} is already disabled`, "nothing_to_do");
	const current = withoutPosition(JSON.parse(input.currentBody) as Record<string, unknown>);
	const description = String(current.description ?? "");
	// The broker requires the acting case ID in the description.
	const body = JSON.stringify({
		...current,
		description: description.includes(input.caseId) ? description : `${description} (expired; case ${input.caseId})`,
		enabled: false,
	});
	return {
		...created,
		id: await proposalIdFor(input.caseId, "rollback"),
		caseId: input.caseId,
		ruleId: created.appliedRuleId,
		stage: "rollback",
		operation: "patch_rule",
		body,
		requestSha256: await requestDigest({ zoneId: created.zoneId, rulesetId, ruleId: created.appliedRuleId, baseVersion: version, body }),
		previousJson: JSON.stringify(current),
		rationale: input.caseId === created.caseId ? "Roll back: disable the rule this case created." : `Rule expired on ${created.expiresAt}: disable it.`,
		expectedImpact: ["Disables the rule; traffic is handled as before the case.", input.impactNote].filter(Boolean).join(" "),
		baselineVersion: version,
		dryRunOk: false,
		dryRunError: null,
		expiresAt: null,
		createdAt: new Date(input.now).toISOString(),
		appliedVersion: null,
		appliedRuleId: null,
	};
}

/** The broker request for a proposal: exactly what dry run and apply send. */
export function toChange(p: Proposal): RuleChange {
	return {
		caseId: p.caseId,
		proposalId: p.id,
		stage: p.stage,
		zoneId: p.zoneId,
		phase: p.phase,
		rulesetId: p.rulesetId,
		...(p.ruleId ? { ruleId: p.ruleId } : {}),
		baseVersion: p.baselineVersion,
		body: p.body,
	};
}
