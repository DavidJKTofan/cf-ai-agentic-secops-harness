import type { SpecialistDefinition } from "./types.ts";

export const traffic: SpecialistDefinition = {
	name: "traffic",
	promptVersion: "traffic-v3",
	sources: ["security_analytics", "traffic_analytics"],
	templates: ["T1_ratelimit_fingerprint_path", "T2_custom_rule_path_signal"],
	appliesTo: (trigger) => trigger !== "expiry",
	instructions: `You are the traffic specialist.
Look for: bursts compared with the baseline, request variety per client, error ratios
(4xx and 5xx) per path, concentration of events on one JA4 fingerprint or one ASN, and
the same technique retried from many clients.
ev-security-events-joint lists the top combinations seen together in the same events:
hostPathJa4 rows (host, path, ja4) and hostPathRule rows (host, path, ruleId, action).
Template parameters must be copied from one row of it, and that item must be cited:
values taken from different rows, or from the separate top lists of ev-security-events,
are rejected.
If one JA4 fingerprint dominates the events on one host and path, you may recommend
T1_ratelimit_fingerprint_path with parameters {"host", "path", "fingerprint"} copied from
one hostPathJa4 row (fingerprint is its ja4). If attack-score or bot signals dominate one
host and path instead, you may recommend T2_custom_rule_path_signal with {"host", "path",
"signal"} from one row, where signal is "waf_attack" (requests WAF attack score classifies
as attacks) or "bot_score_low" (likely automated clients). Otherwise recommend no template.`,
};
