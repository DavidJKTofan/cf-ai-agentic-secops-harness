// Case settings, read from variables once per case in the Workflow's first step, so
// every later step (and every replay) sees the same values. Invalid values fail that
// step loudly instead of surfacing later at step.sleep() or waitForEvent().
import { HARNESS_PREFIX, TEMPLATE_IDS, parseDuration, type DurationString, type TemplateId } from "@secops/shared";

export interface CaseSettings {
	proposalsEnabled: boolean;
	allowedTemplates: TemplateId[];
	observationWindow: DurationString;
	observationWindowMs: number;
	approvalTimeout: DurationString;
	promotionTimeout: DurationString;
	ruleTtlDays: number;
	fourEyes: boolean;
	aiGatewayId: string;
	aiModel: string;
	/** `reasoning_effort` for reasoning models; "" leaves the model's default. */
	aiReasoningEffort: string;
	prefix: string;
}

export interface CaseEnvVars {
	PROPOSALS_ENABLED?: string;
	ALLOWED_TEMPLATES?: string;
	OBSERVATION_WINDOW?: string;
	APPROVAL_TIMEOUT?: string;
	PROMOTION_TIMEOUT?: string;
	RULE_TTL_DAYS?: string;
	FOUR_EYES?: string;
	AI_GATEWAY_ID?: string;
	AI_MODEL?: string;
	AI_REASONING_EFFORT?: string;
}

const DAY_MS = 86_400_000;
// The levels and aliases Workers AI reasoning models accept; each model maps the ones it lacks.
const REASONING_EFFORTS = ["none", "minimal", "low", "medium", "high", "xhigh", "max"];

export function readCaseSettings(env: CaseEnvVars): CaseSettings {
	const observation = parseDuration(env.OBSERVATION_WINDOW ?? "1 hour");
	// The broker reads at most 7 days per query, so the observation window must fit.
	if (observation.ms > 7 * DAY_MS) throw new Error("OBSERVATION_WINDOW must be at most 7 days");
	const ttl = Number.parseInt(env.RULE_TTL_DAYS ?? "14", 10);
	if (!Number.isInteger(ttl) || ttl < 1 || ttl > 90) throw new Error("RULE_TTL_DAYS must be between 1 and 90");
	const listed = (env.ALLOWED_TEMPLATES ?? "")
		.split(",")
		.map((t) => t.trim())
		.filter(Boolean);
	// A misspelled ID must fail loudly, not quietly turn every case into no_action.
	const unknown = listed.filter((t) => !(TEMPLATE_IDS as readonly string[]).includes(t));
	if (unknown.length > 0) throw new Error(`ALLOWED_TEMPLATES has unknown template IDs: ${unknown.join(", ")} (known: ${TEMPLATE_IDS.join(", ")})`);
	const allowed = listed as TemplateId[];
	const approvalTimeout = parseDuration(env.APPROVAL_TIMEOUT ?? "24 hours");
	const promotionTimeout = parseDuration(env.PROMOTION_TIMEOUT ?? "72 hours");
	// The broker keeps a dry run for 7 days; an approval after that could never be applied.
	if (approvalTimeout.ms > 7 * DAY_MS) throw new Error("APPROVAL_TIMEOUT must be at most 7 days");
	if (promotionTimeout.ms > 7 * DAY_MS) throw new Error("PROMOTION_TIMEOUT must be at most 7 days");
	const reasoningEffort = env.AI_REASONING_EFFORT?.trim() ?? "";
	if (reasoningEffort && !REASONING_EFFORTS.includes(reasoningEffort)) {
		throw new Error(`AI_REASONING_EFFORT must be empty or one of: ${REASONING_EFFORTS.join(", ")}`);
	}
	return {
		proposalsEnabled: env.PROPOSALS_ENABLED === "true",
		allowedTemplates: [...new Set(allowed)],
		observationWindow: observation.text,
		observationWindowMs: observation.ms,
		approvalTimeout: approvalTimeout.text,
		promotionTimeout: promotionTimeout.text,
		ruleTtlDays: ttl,
		// Fails closed: only an explicit "false" turns four-eyes off.
		fourEyes: env.FOUR_EYES !== "false",
		aiGatewayId: env.AI_GATEWAY_ID?.trim() || "secops",
		aiModel: env.AI_MODEL?.trim() || "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
		aiReasoningEffort: reasoningEffort,
		prefix: HARNESS_PREFIX,
	};
}

/**
 * SECOPS_RETENTION_DAYS: closed cases older than this many days are deleted by the daily
 * upkeep. Empty or "0" turns retention off (the default: nothing is deleted automatically).
 * An invalid value throws, so the daily run fails loudly instead of deleting the wrong cases.
 */
export function parseRetentionDays(raw: string | undefined): number | null {
	const text = raw?.trim() ?? "";
	if (text === "" || text === "0") return null;
	const days = /^\d+$/.test(text) ? Number.parseInt(text, 10) : Number.NaN;
	if (!Number.isInteger(days) || days < 1 || days > 3650) throw new Error("RETENTION_DAYS must be empty, 0 (off), or a whole number of days between 1 and 3650");
	return days;
}
