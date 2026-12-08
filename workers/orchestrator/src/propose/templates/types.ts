import type { RulesetPhase, TemplateId, ZonePlanBody } from "@secops/shared";
import type { RulesSummary } from "../../collect/rules.ts";

/** Rate limit of T1, from build variables (never from a model). */
export interface RateLimitSettings {
	requestsPerPeriod: number;
	/** Seconds. */
	period: number;
	/** Seconds the action lasts once the rate is exceeded. */
	mitigationTimeout: number;
}

export interface RenderInput {
	caseId: string;
	proposalId: string;
	parameters: Record<string, string>;
	/** The current entry point ruleset for the template's phase, from evidence. */
	rules: RulesSummary;
	prefix: string;
	/** The zone's plan, or null when it could not be read. */
	plan: ZonePlanBody | null;
	t1: RateLimitSettings;
}

export interface RenderedRule {
	/** The exact Rulesets API body, first stage (Log or an exception). */
	body: Record<string, unknown>;
	label: string;
	expectedImpact: string;
}

/** A proposal's parameters as stored. */
export type StoredParameters = Readonly<Record<string, string | number>>;

/** What a Log rule becomes when promoted. */
export type PromoteAction = "block" | "managed_challenge";

export interface TemplateRenderer {
	id: TemplateId;
	phase: RulesetPhase;
	render(input: RenderInput): RenderedRule;
	/**
	 * The same rule, enforcing: blocking, or challenging. Absent for templates without a
	 * second stage. Takes the proposal's parameters, which decide the action for T2.
	 */
	promote?(body: Record<string, unknown>, parameters: StoredParameters): Record<string, unknown>;
	/** What the promoted rule does, for the approver. */
	promotedImpact?(body: Record<string, unknown>, parameters: StoredParameters): string;
	/**
	 * Why the first stage needs an Enterprise zone, if it does. The Log action is
	 * Enterprise-only for custom, rate limiting and managed rules.
	 */
	needsEnterprise?: string;
}

export class TemplateError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "TemplateError";
	}
}

export const describe = (prefix: string, caseId: string, label: string) => `${prefix} case ${caseId} – ${label}`;
export const ref = (proposalId: string) => `secops-${proposalId}`;

/** A human-readable duration in seconds, minutes or hours. */
export function seconds(s: number): string {
	if (s % 3600 === 0) return `${s / 3600} hour${s === 3600 ? "" : "s"}`;
	if (s % 60 === 0) return `${s / 60} minute${s === 60 ? "" : "s"}`;
	return `${s} seconds`;
}
