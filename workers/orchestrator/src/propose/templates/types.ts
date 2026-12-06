import type { RulesetPhase, TemplateId } from "@secops/shared";
import type { RulesSummary } from "../../collect/rules.ts";

export interface RenderInput {
	caseId: string;
	proposalId: string;
	parameters: Record<string, string>;
	/** The current entry point ruleset for the template's phase, from evidence. */
	rules: RulesSummary;
	prefix: string;
}

export interface RenderedRule {
	/** The exact Rulesets API body, first stage (Log or an exception). */
	body: Record<string, unknown>;
	label: string;
	expectedImpact: string;
}

export interface TemplateRenderer {
	id: TemplateId;
	phase: RulesetPhase;
	render(input: RenderInput): RenderedRule;
	/** The same rule, blocking. Absent for templates without a second stage. */
	promote?(body: Record<string, unknown>): Record<string, unknown>;
	promotedImpact?: string;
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
