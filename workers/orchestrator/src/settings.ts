// Case settings, read from variables once per case in the Workflow's first step, so
// every later step (and every replay) sees the same values. Invalid values fail that
// step loudly instead of surfacing later at step.sleep() or waitForEvent().
import { HARNESS_PREFIX, TEMPLATE_IDS, parseDuration, type DurationString, type TemplateId } from "@secops/shared";
import { CLAIM_CHECK_MODELS } from "./analyze/claim-check.ts";
import { T1_DEFAULTS } from "./propose/templates/t1.ts";
import type { RateLimitSettings } from "./propose/templates/types.ts";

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
	/** The decision model that looks at validated claims again; "" turns the claim check off. */
	aiClaimCheckModel: string;
	prefix: string;
	/** T1's rate limit: requests per period, the period and the mitigation timeout. */
	t1: RateLimitSettings;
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
	AI_CLAIM_CHECK_MODEL?: string;
	T1_REQUESTS?: string;
	T1_PERIOD?: string;
	T1_TIMEOUT?: string;
}

const DAY_MS = 86_400_000;

/**
 * Counting periods and mitigation timeouts rate limiting rules accept, in seconds
 * (https://developers.cloudflare.com/waf/rate-limiting-rules/#availability). Not every
 * value is available on every plan; the dry run refuses one the zone cannot use.
 */
export const RATE_LIMIT_PERIODS = [10, 15, 20, 30, 40, 45, 60, 90, 120, 180, 240, 300, 480, 600, 900, 1200, 1800, 2400, 3600, 65535, 86400] as const;

function readT1(env: CaseEnvVars): RateLimitSettings {
	const int = (raw: string | undefined, fallback: number) => {
		const text = raw?.trim() ?? "";
		return text === "" ? fallback : /^\d+$/.test(text) ? Number.parseInt(text, 10) : Number.NaN;
	};
	const requestsPerPeriod = int(env.T1_REQUESTS, T1_DEFAULTS.requestsPerPeriod);
	const period = int(env.T1_PERIOD, T1_DEFAULTS.period);
	const mitigationTimeout = int(env.T1_TIMEOUT, T1_DEFAULTS.mitigationTimeout);
	if (!Number.isInteger(requestsPerPeriod) || requestsPerPeriod < 1 || requestsPerPeriod > 1_000_000) {
		throw new Error("T1_REQUESTS must be a whole number of requests between 1 and 1000000");
	}
	const allowed = RATE_LIMIT_PERIODS as readonly number[];
	if (!allowed.includes(period)) throw new Error(`T1_PERIOD must be one of these numbers of seconds: ${RATE_LIMIT_PERIODS.join(", ")}`);
	if (!allowed.includes(mitigationTimeout)) throw new Error(`T1_TIMEOUT must be one of these numbers of seconds: ${RATE_LIMIT_PERIODS.join(", ")}`);
	return { requestsPerPeriod, period, mitigationTimeout };
}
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
	const t1 = readT1(env);
	const reasoningEffort = env.AI_REASONING_EFFORT?.trim() ?? "";
	if (reasoningEffort && !REASONING_EFFORTS.includes(reasoningEffort)) {
		throw new Error(`AI_REASONING_EFFORT must be empty or one of: ${REASONING_EFFORTS.join(", ")}`);
	}
	const claimCheckModel = env.AI_CLAIM_CHECK_MODEL?.trim() ?? "";
	if (claimCheckModel && !(CLAIM_CHECK_MODELS as readonly string[]).includes(claimCheckModel)) {
		throw new Error(`AI_CLAIM_CHECK_MODEL must be empty (off) or one of: ${CLAIM_CHECK_MODELS.join(", ")}`);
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
		aiClaimCheckModel: claimCheckModel,
		prefix: HARNESS_PREFIX,
		t1,
	};
}

/** SECOPS_RETENTION_DAYS when it is unset or empty. */
export const DEFAULT_RETENTION_DAYS = 180;

/**
 * SECOPS_RETENTION_DAYS: closed cases older than this many days are deleted by the daily
 * upkeep. Unset or empty means DEFAULT_RETENTION_DAYS (180); "0" turns retention off.
 * An invalid value throws, so the daily run fails loudly instead of deleting the wrong cases.
 */
export function parseRetentionDays(raw: string | undefined): number | null {
	const text = raw?.trim() ?? "";
	if (text === "") return DEFAULT_RETENTION_DAYS;
	if (text === "0") return null;
	const days = /^\d+$/.test(text) ? Number.parseInt(text, 10) : Number.NaN;
	if (!Number.isInteger(days) || days < 1 || days > 3650) throw new Error(`RETENTION_DAYS must be empty (${DEFAULT_RETENTION_DAYS}), 0 (off), or a whole number of days between 1 and 3650`);
	return days;
}
