// Collector registry. Adding a source is one file and one line here. Order matters:
// intel enriches the clients found by security-events, and zero-wire-rules matches the
// briefing's rule names against the managed rulesets that rules found deployed, and
// zero-wire-rule-matches counts the matches of the rule IDs zero-wire-rules found. cve
// reads the record of a Zero Wire case's CVE. case-history reads D1, not the broker.
import { errorMessage, isRetryableBrokerError } from "@secops/shared";
import type { EvidenceDraft } from "../evidence-store.ts";
import { caseHistory } from "./case-history.ts";
import { clientSignals } from "./client-signals.ts";
import { notChecked, type CollectContext, type Collector } from "./common.ts";
import { cve } from "./cve.ts";
import { intel } from "./intel.ts";
import { rules } from "./rules.ts";
import { securityEvents } from "./security-events.ts";
import { threatEvents } from "./threat-events.ts";
import { trafficBaseline } from "./traffic-baseline.ts";
import { zeroWireRuleMatches } from "./zero-wire-rule-matches.ts";
import { zeroWireRules } from "./zero-wire-rules.ts";
import { zeroWire } from "./zero-wire.ts";

export type { CollectContext, Collector } from "./common.ts";

export const COLLECTORS: readonly Collector[] = [
	securityEvents,
	clientSignals,
	trafficBaseline,
	rules,
	intel,
	threatEvents,
	caseHistory,
	zeroWire,
	cve,
	zeroWireRules,
	zeroWireRuleMatches,
];

export function collectorsFor(params: CollectContext["params"]): Collector[] {
	return COLLECTORS.filter((c) => c.appliesTo(params));
}

/**
 * Runs one collector. Retryable failures (rate limits, busy, network) are rethrown while
 * the Workflow step has attempts left; after that, or for any other failure, the source
 * is recorded as not_checked with the reason. Nothing is dropped silently.
 */
export async function runCollector(
	collector: Collector,
	ctx: CollectContext,
	attempt: { current: number; max: number },
): Promise<EvidenceDraft[]> {
	try {
		return await collector.collect({ ...ctx, finalAttempt: attempt.current >= attempt.max });
	} catch (err) {
		if (isRetryableBrokerError(err) && attempt.current < attempt.max) throw err;
		const reason = `collector failed: ${errorMessage(err)}`;
		return collector.fallbackIds.map((id) => notChecked(id, collector.source, "-", reason, ctx.now));
	}
}
