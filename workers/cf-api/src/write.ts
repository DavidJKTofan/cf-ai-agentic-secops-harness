// rulesetsRequest: the one function in the harness that sends a write to the Cloudflare
// API. It creates a rule (POST) or changes one (PATCH), sends the approved body byte for
// byte, and never uses PUT or DELETE. Callers run policy and approval checks first.
import { BROKER_ERROR_CODES, BrokerError, type RuleChange } from "@secops/shared";
import { cfApi, describeErrors, type Method } from "./http.ts";
import type { LiveRuleset } from "./read.ts";

export interface RulesetsResponse {
	version?: string;
	ruleId?: string;
}

export function writeTarget(change: RuleChange, dryRun: boolean): { method: Extract<Method, "POST" | "PATCH">; path: string } {
	const base = `/zones/${change.zoneId}/rulesets/${change.rulesetId}/rules`;
	const query = dryRun ? "?dry_run=true" : "";
	return change.ruleId === undefined
		? { method: "POST", path: `${base}${query}` }
		: { method: "PATCH", path: `${base}/${change.ruleId}${query}` };
}

export async function rulesetsRequest(
	token: string | undefined,
	change: RuleChange,
	options: { dryRun: boolean },
): Promise<RulesetsResponse> {
	if (!token) throw new BrokerError(BROKER_ERROR_CODES.policy, "CF_WRITE_TOKEN is not configured");
	const { method, path } = writeTarget(change, options.dryRun);
	const { status, envelope } = await cfApi<LiveRuleset>(token, method, path, change.body);
	if (status < 200 || status >= 300 || envelope?.success === false) {
		throw new BrokerError(BROKER_ERROR_CODES.upstream, `${method} ${path}: ${describeErrors(envelope, status)}`);
	}
	// A dry run validates without persisting and returns `result: null`.
	if (options.dryRun) return {};

	const ruleset = envelope?.result;
	if (!ruleset) throw new BrokerError(BROKER_ERROR_CODES.upstream, `${method} ${path}: empty result`);
	const ref = (JSON.parse(change.body) as { ref?: string }).ref;
	const rule =
		change.ruleId !== undefined
			? ruleset.rules?.find((r) => r.id === change.ruleId)
			: ruleset.rules?.find((r) => r.ref === ref);
	return { version: String(ruleset.version), ruleId: rule?.id ?? change.ruleId };
}
