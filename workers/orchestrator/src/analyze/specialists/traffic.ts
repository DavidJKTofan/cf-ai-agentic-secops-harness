import type { SpecialistDefinition } from "./types.ts";

export const traffic: SpecialistDefinition = {
	name: "traffic",
	promptVersion: "traffic-v2",
	sources: ["security_analytics", "traffic_analytics"],
	templates: ["T1_ratelimit_fingerprint_path", "T2_custom_rule_path_signal"],
	appliesTo: (trigger) => trigger !== "expiry",
	instructions: `You are the traffic specialist.
Look for: bursts compared with the baseline, request variety per client, error ratios
(4xx and 5xx) per path, concentration of events on one JA4 fingerprint or one ASN, and
the same technique retried from many clients.
If one JA4 fingerprint dominates the events on one path, you may recommend
T1_ratelimit_fingerprint_path with parameters {"path", "fingerprint"} copied exactly from
the evidence. If attack-score or bot signals dominate one path instead, you may recommend
T2_custom_rule_path_signal with {"path", "signal"} where signal is "waf_attack_score" or
"bot_score_low". Otherwise recommend no template.`,
};
