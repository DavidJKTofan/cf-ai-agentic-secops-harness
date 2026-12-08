// Builders for rule changes and signed approvals, shaped like what propose/ renders.
import { env } from "cloudflare:workers";
import { APPROVAL_TTL_MS, requestDigest, signApproval, type Approval, type RuleChange, type Stage } from "@secops/shared";

export const RULESET_RL = "1".repeat(32);
export const RULESET_CUSTOM = "2".repeat(32);
export const RULESET_MANAGED = "3".repeat(32);
export const CLOUDFLARE_MANAGED_RULESET = "efb7b8c949ac4650a09736fc376e9aee";
export const MANAGED_RULE = "5de7edfa648c4d6891dc3e7f84534ffa";
export const JA4 = "t13d1516h2_8daaf6152771_e5627efa2ab1";

export const uuid = () => crypto.randomUUID();

export function rateLimitBody(caseId: string, proposalId: string, action: "log" | "block" | "managed_challenge" = "log", extra: Record<string, unknown> = {}) {
	return JSON.stringify({
		description: `[secops-harness] case ${caseId} – RL by JA4 on /api/`,
		ref: `secops-${proposalId}`,
		expression: `(starts_with(http.request.uri.path, "/api/") and cf.bot_management.ja4 eq "${JA4}")`,
		action,
		ratelimit: {
			characteristics: ["cf.colo.id", "cf.bot_management.ja4"],
			period: 60,
			requests_per_period: 30,
			mitigation_timeout: 600,
		},
		...extra,
	});
}

export function createChange(zoneId: string, overrides: Partial<RuleChange> = {}): RuleChange {
	const caseId = overrides.caseId ?? uuid();
	const proposalId = overrides.proposalId ?? uuid();
	return {
		caseId,
		proposalId,
		stage: "log",
		zoneId,
		phase: "http_ratelimit",
		rulesetId: RULESET_RL,
		baseVersion: "7",
		body: rateLimitBody(caseId, proposalId),
		...overrides,
	};
}

export async function approve(
	change: RuleChange,
	overrides: Partial<Omit<Approval, "sig">> & { key?: string } = {},
): Promise<Approval> {
	const { key = env.APPROVAL_KEY, ...fields } = overrides;
	return signApproval(key, {
		caseId: change.caseId,
		proposalId: change.proposalId,
		stage: change.stage as Stage,
		decision: "approve",
		requestSha256: await requestDigest(change),
		approver: "alice@example.com",
		expiresAt: new Date(Date.now() + APPROVAL_TTL_MS).toISOString(),
		...fields,
	});
}
