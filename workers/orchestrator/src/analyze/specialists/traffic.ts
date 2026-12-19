import type { SpecialistDefinition } from "./types.ts";

export const traffic: SpecialistDefinition = {
	name: "traffic",
	promptVersion: "traffic-v5",
	sources: ["security_analytics", "traffic_analytics"],
	templates: ["T1_ratelimit_fingerprint_path", "T2_custom_rule_path_signal"],
	appliesTo: (trigger) => trigger !== "expiry",
	instructions: `You are the traffic specialist.
Look for: bursts compared with the baseline, request variety per client, error ratios
(4xx and 5xx) per path, concentration of events on one JA4 fingerprint or one ASN, and
the same technique retried from many clients.
ev-security-events-joint lists the top combinations seen together in the same events:
hostPathJa4 rows (host, path, ja4, action) and hostPathRule rows (host, path, ruleId,
source, action), where source is the product the rule belongs to.
Template parameters must be copied from one row of it, and that item must be cited:
values taken from different rows, or from the separate top lists of ev-security-events,
are rejected.
Events with action "skip" (or "allow") are traffic the zone's own rules let through on
purpose: the team's allowlist, not an attack. Do not classify them as scanning or abuse,
and never recommend T1 or T2 for a host and path (and JA4) whose events are mostly skip or
allow; validation drops such a recommendation. Judge only the events the zone blocked,
challenged or logged.
If one JA4 fingerprint dominates the events on one host and path, you may recommend
T1_ratelimit_fingerprint_path with parameters {"host", "path", "fingerprint"} copied from
one hostPathJa4 row (fingerprint is its ja4). If attack-score or bot signals dominate one
host and path instead, you may recommend T2_custom_rule_path_signal with {"host", "path",
"signal"} from one row, where signal is "waf_attack" (requests WAF attack score classifies
as attacks) or "bot_score_low" (likely automated clients). Otherwise recommend no template.`,
};
