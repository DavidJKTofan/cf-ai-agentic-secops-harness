// GET /glossary: short definitions of the terms a case page uses, each with an anchor so
// other pages can link to one term (/glossary#ev-traffic-baseline).
import { html, type SafeHtml } from "./html.ts";
import { ext } from "./links.ts";

interface Term {
	id: string;
	term: string;
	body: SafeHtml;
}

interface Section {
	id: string;
	title: string;
	terms: Term[];
}

const DOCS = "https://developers.cloudflare.com";

const SECTIONS: Section[] = [
	{
		id: "cases",
		title: "Cases",
		terms: [
			{ id: "case", term: "Case", body: html`<p>One investigation of one zone over one time window, run by a SecOpsCase Workflow. It collects evidence, asks specialists for claims, and may propose one narrow rule change that a person must approve.</p>` },
			{ id: "trigger", term: "Trigger", body: html`<p>What opened the case: <strong>alert</strong> (Cloudflare Notifications webhook), <strong>zero_wire</strong> (a Radar Zero Wire briefing an analyst picks), <strong>schedule</strong> (weekly review), <strong>threat_events</strong>, or <strong>expiry</strong> (a harness rule reached its expiry and should be disabled).</p>` },
			{ id: "window", term: "Window", body: html`<p>The time range the collectors read. Evidence outside it is not considered, except the traffic baseline, which covers the seven days before the window, and earlier cases.</p>` },
			{ id: "status", term: "Status", body: html`<p><code>open</code> → <code>collecting</code> → <code>analyzing</code> → <code>awaiting_approval</code> → <code>logging</code> → <code>awaiting_next_stage</code> → <code>blocking</code> → <code>closed</code>. Most cases close right after analysis.</p>` },
			{
				id: "outcome",
				term: "Outcome",
				body: html`<p>Why the case closed. <strong>report_only</strong>: proposals are disabled (<code>PROPOSALS_ENABLED</code> is not "true"), so the harness only reports. <strong>insufficient_evidence</strong>: no claim survived validation. <strong>no_action</strong>: no allowed template fits. <strong>proposal_invalid</strong>: the rule failed validation or dry run. <strong>not_approved</strong>: rejected or timed out. <strong>logging_only</strong>, <strong>block</strong>, <strong>rollback</strong>: what happened to a deployed rule. <strong>deploy_failed</strong> and <strong>error</strong>: something broke; nothing was changed by that outcome.</p>`,
			},
			{ id: "workflow", term: "Workflow instance", body: html`<p>The durable run behind a case, with the case ID as its instance ID. The dashboard shows each step, its retries and its output. ${ext(`${DOCS}/workflows/`, "Workflows docs")}</p>` },
			{ id: "zero-wire", term: "Zero Wire", body: html`<p>Cloudflare Radar's briefings on newly exploited vulnerabilities: affected technology, CVE, and which WAF managed rules cover it. The harness reads the briefing and its CVE record once from the Radar API and treats them as untrusted evidence. ${ext("https://radar.cloudflare.com/zero-wire", "Zero Wire on Radar")}</p>` },
			{
				id: "delete",
				term: "Deleting a case",
				body: html`<p>Admins listed in the gateway's <code>ADMINS</code> secret can delete a closed case from its page. This removes the case, its evidence (including the stored raw evidence), analyses, proposals, decisions and audit events. One record remains: the case ID, zone, trigger, outcome and dates, who deleted it and when, and how much was removed. Rules on the zone are not changed. A case stays while a rule it applied is still live, while an open expiry case is rolling back one of its rules, or while it holds the rollback of another case's rule; the delete page says which.</p>`,
			},
			{
				id: "retention",
				term: "Retention",
				body: html`<p>The daily upkeep deletes closed cases that closed more than <code>SECOPS_RETENTION_DAYS</code> days ago (180 by default; <code>0</code> turns it off), the same way an admin would, and the deletion records older than that. Cases kept for the reasons above are retried each day.</p>`,
			},
			{ id: "live-refresh", term: "Live refresh", body: html`<p>While a case is collecting or analyzing, its page reloads every few seconds (the case list every ten) and fills in as evidence and analyses arrive. Pages waiting for your decision never reload, so a note you are typing is never lost.</p>` },
		],
	},
	{
		id: "evidence",
		title: "Evidence",
		terms: [
			{ id: "evidence-item", term: "Evidence item", body: html`<p>One read from a Cloudflare API, stored twice: the redacted raw response in R2 (never sent to a model) and a compact summary in D1 (the only part models read). Models must cite items by ID.</p>` },
			{ id: "evidence-status", term: "match · no_match · absence_supported · not_checked", body: html`<p><strong>match</strong>: checked, data found. <strong>no_match</strong>: checked, nothing found. <strong>absence_supported</strong>: checked, and the data supports a claim that something is absent. <strong>not_checked</strong>: not collected (no entitlement, an error, nothing to look up). <em>Not checked is never the same as nothing found.</em></p>` },
			{ id: "package", term: "Package version", body: html`<p>Evidence is sealed in numbered packages with a manifest and SHA-256 per item. v1 is collected before analysis; v2 after a rule was observed in Log.</p>` },
			{ id: "sha256", term: "SHA-256", body: html`<p>The hash of the stored raw response, so anyone can verify the evidence an approver saw has not changed.</p>` },
			{
				id: "ev-security-events",
				term: "ev-security-events",
				body: html`<p>Security events in the window from Security Analytics (GraphQL <code>firewallEventsAdaptiveGroups</code>): the true total, and the top values of each dimension on its own (action, source, rule ID, client IP, ASN, country, host, path, JA4). Each rule ID comes with its source, the product the rule belongs to: <code>firewallManaged</code> for managed rules, <code>firewallCustom</code> for custom rules. Shares are taken against the total. One request can produce several events. ${ext(`${DOCS}/waf/analytics/security-analytics/`, "Security Analytics docs")}</p>`,
			},
			{
				id: "ev-security-events-joint",
				term: "ev-security-events-joint",
				body: html`<p>The same security events, as the top combinations of a few dimensions seen together: host, path, JA4 and action (<code>hostPathJa4</code>), and host, path, rule ID, its source and action (<code>hostPathRule</code>). A template's parameters must come from one row of it: separate top lists show that a JA4 and a path were each common, not that the JA4 was seen on that path. A rate limit or custom rule (T1, T2) is dropped when at least half the events for its host and path (and JA4) were let through by the zone's own rules (action <code>skip</code>, <code>bypass</code> or <code>allow</code>): that traffic is the team's allowlist, not an attack. A managed rule change (T3, T4) is dropped when the events show its rule with a source other than <code>firewallManaged</code>.</p>`,
			},
			{
				id: "ev-traffic-baseline",
				term: "ev-traffic-baseline",
				body: html`<p>End-user (eyeball) HTTP requests of the seven days before the case window, from GraphQL <code>httpRequestsAdaptiveGroups</code>: the true total of requests, requests by status class (2xx, 4xx, 5xx) and the top paths with their 4xx and 5xx ratios. It shows what normal looks like and which paths fail. Status classes and paths come from the top 100 path-and-status groups; their shares are taken against the total, and the requests in those groups are reported apart, never as the total. <code>windowVsBaseline</code> compares the case window with it, worked out by code: requests per hour in each, for all traffic and for the window's top paths, and <code>timesBaseline</code>, one divided by the other. A path outside the baseline's top groups has an unknown normal rate (<code>null</code>), not zero. It counts requests, not security events. ${ext(`${DOCS}/analytics/graphql-api/`, "GraphQL Analytics docs")}</p>`,
			},
			{
				id: "ev-client-bots",
				term: "ev-client-bots",
				body: html`<p>Which security events came from verified bots (<code>verifiedBots</code>, with their category, such as search engines or monitoring) and which from likely automated clients that are not verified (<code>lowScore</code>: bot score 1 to 29), by host, path and action. Verified bots are not an attack. Needs Bot Management. ${ext(`${DOCS}/bots/concepts/bot-score/`, "Bot score docs")}</p>`,
			},
			{
				id: "ev-waf-attack-score",
				term: "ev-waf-attack-score",
				body: html`<p>The security events whose request WAF attack score classifies as an attack (score 1 to 20), by host, path and action. A custom rule (T2) on this signal, or on the bot score, is only proposed for a host and path that these items show it on. Needs a Business plan or higher. ${ext(`${DOCS}/waf/detections/attack-score/`, "WAF attack score docs")}</p>`,
			},
			{
				id: "ev-case-history",
				term: "ev-case-history",
				body: html`<p>Up to 20 closed cases on the same zone from the last 90 days: the outcome, the rule change proposed, whether a person approved or rejected it, and what the rule matched in Log. Context only: a claim cannot rest on it alone, and no template parameter is taken from it. It never holds an earlier classification or claim, a note, or who decided.</p>`,
			},
			{ id: "ev-rules", term: "ev-rules-custom · ev-rules-ratelimit · ev-rules-managed", body: html`<p>The zone's entry-point rulesets for custom rules, rate limiting rules and managed rules, from the Rulesets API, with the ruleset version the proposal is built on. ${ext(`${DOCS}/ruleset-engine/rulesets-api/`, "Rulesets API docs")}</p>` },
			{ id: "ev-intel", term: "ev-intel-ip-N · ev-intel-asn-N", body: html`<p>IP and ASN intelligence for the top clients in the security events: owning ASN, network type (ISP, hosting, organization), risk types and PTR record. ${ext(`${DOCS}/security-center/investigate/investigate-threats/`, "Investigate docs")}</p>` },
			{ id: "ev-threat-events", term: "ev-threat-events", body: html`<p>Cloudforce One threat events dated in the window. They are global context (actors, campaigns), not events against this zone. <code>mayHaveMore</code> means the page limit was reached. ${ext(`${DOCS}/security-center/cloudforce-one/`, "Cloudforce One docs")}</p>` },
			{ id: "ev-zero-wire", term: "ev-zero-wire", body: html`<p>The Zero Wire briefing as the Radar API returned it: CVEs, affected technology, risk, recommended actions, assessment prompt and the WAF managed rules it names. Untrusted text.</p>` },
			{
				id: "ev-cve",
				term: "ev-cve",
				body: html`<p>The record of the case's CVE from the Radar API: severity and CVSS score, whether it is in CISA's Known Exploited Vulnerabilities catalog, its EPSS exploitation probability, CISA's SSVC exploitation status, and the affected products and versions. Not checked when Radar has not published the CVE. Untrusted data. ${ext("https://radar.cloudflare.com/zero-wire/cves", "CVEs on Radar")}</p>`,
			},
			{
				id: "ev-zero-wire-rules",
				term: "ev-zero-wire-rules",
				body: html`<p>The briefing's managed-rule names matched, in code, to rule IDs in the managed rulesets the zone deploys. For each rule: the briefing's default action, the rule's own default, and <code>onZone</code>, what it actually does on this zone, worked out from your deployment's rule, tag and ruleset overrides (a ruleset-wide Log override makes every rule log). Not checked when the briefing names no rule.</p>`,
			},
			{
				id: "ev-zero-wire-rule-matches",
				term: "ev-zero-wire-rule-matches",
				body: html`<p>How often each matched rule ID matched in the case window, and with which action, counted for that rule ID on its own. A rule missing from the zone's top rule IDs may still have matched; this says whether it did. Not checked when no rule ID was matched.</p>`,
			},
			{ id: "ev-impact", term: "ev-impact", body: html`<p>What a harness rule matched while it ran in Log, collected after the observation window. It decides between Block and roll back. For T3 it counts every match of the managed rule on the zone, the team's own deployment included.</p>` },
		],
	},
	{
		id: "analysis",
		title: "Analysis",
		terms: [
			{ id: "specialist", term: "Specialist", body: html`<p>One model call with a narrow brief that reads only its own evidence sources: <strong>traffic</strong> (security events, client signals, baseline), <strong>configuration</strong> (rules, events, client signals), <strong>intelligence</strong> (intel, threat events) and <strong>exposure</strong> (Zero Wire cases only). All but intelligence also read earlier cases. The model gets no tools and never sees who opened the case.</p>` },
			{ id: "claim", term: "Claim", body: html`<p>A statement a specialist makes, citing evidence IDs. Code validates every claim: a "present" claim must cite a <em>match</em> item, an "absent" claim only <em>absence_supported</em> items, and every parameter must be copied exactly from cited evidence, and parameters that belong together (host, path and JA4, say) from one row of it. Claims that fail are dropped, with the reason shown.</p>` },
			{ id: "claim-check", term: "Claim check", body: html`<p>An optional second look at the validated claims, off by default. Validation proves that a claim cites a real item; it cannot tell whether the text says what the item says. A decision model (Clef) reads each claim with the evidence it cites and gives the probability that the evidence supports it. Below 50% the claim is marked <em>Check this claim</em>. It is advice: it never drops a claim or changes the classification, a proposal or the outcome, and it is sometimes wrong. A claim without a mark is not confirmed. ${ext(`${DOCS}/workers-ai/concepts/decision-models/`, "Decision models docs")}</p>` },
			{ id: "classification", term: "Classification", body: html`<p>The finding's label, chosen by code from the specialists' validated outputs, attacks first: exploit_attempt, credential_attack, api_abuse, automated_scanning, false_positive, benign_automation, insufficient_evidence.</p>` },
			{ id: "insufficient-evidence", term: "insufficient_evidence", body: html`<p>As a classification: the evidence did not support any attack pattern. As an outcome: no claim survived validation. Neither means the zone is safe.</p>` },
			{ id: "synthesis", term: "Synthesis", body: html`<p>Deterministic code, not a model, that merges validated claims into one finding and orders template candidates from narrowest to broadest.</p>` },
			{ id: "ja4", term: "JA4", body: html`<p>A TLS client fingerprint. Many requests from one JA4 usually mean one tool or bot, even across many IPs. ${ext(`${DOCS}/bots/additional-configurations/ja3-ja4-fingerprint/`, "JA3/JA4 docs")}</p>` },
			{ id: "asn", term: "ASN", body: html`<p>Autonomous System Number: the network an IP belongs to. Type <em>hosting</em> often means automation; <em>isp</em> usually means end users or VPN egress.</p>` },
		],
	},
	{
		id: "changes",
		title: "Proposals and approvals",
		terms: [
			{ id: "template", term: "Template (T1–T4)", body: html`<p>The only rule shapes the harness can propose. <strong>T1</strong>: rate limit likely automated requests from one JA4 on one host and path. <strong>T2</strong>: custom rule for one host and path and one signal (WAF attack score class attack, or a low bot score). <strong>T3</strong>: run one Cloudflare Managed Ruleset rule in Log, then Block, where the zone already runs that ruleset. <strong>T4</strong>: skip one managed rule on one host and exact path (false positive). Only templates in <code>ALLOWED_TEMPLATES</code> are proposed.</p>` },
			{ id: "dry-run", term: "Dry run", body: html`<p>The Rulesets API validates the exact request without deploying it. A proposal that fails dry run cannot be approved. ${ext(`${DOCS}/ruleset-engine/rulesets-api/dry-run/`, "Dry run docs")}</p>` },
			{ id: "stages", term: "Log → Block / Roll back", body: html`<p>Every new rule starts in Log. After the observation window a person chooses to promote it or roll it back. Promotion blocks, except for T2's bot score signal, which gets a Managed Challenge so a person wrongly scored can still pass. Each step needs its own signed approval.</p>` },
			{ id: "four-eyes", term: "Four-eyes", body: html`<p>On by default: whoever opened a case may reject its proposals but not approve them.</p>` },
			{ id: "request-sha256", term: "Request SHA-256", body: html`<p>The hash of the exact request body. The approval signature covers it, and the broker refuses any request whose hash differs from what was approved.</p>` },
		],
	},
];

export function glossaryPage(): SafeHtml {
	return html`<div class="page-head"><h1>Glossary</h1></div>
<p class="muted">Short definitions of the terms used on case pages. Link to a term with <code>/glossary#term</code>, for example <a href="#ev-traffic-baseline"><code>#ev-traffic-baseline</code></a>.</p>
<ul class="toc">${SECTIONS.map((s) => html`<li><a href="${`#${s.id}`}">${s.title}</a></li>`)}</ul>
${SECTIONS.map(
	(s) => html`<h2 id="${s.id}">${s.title}</h2>
<div class="card"><dl class="glossary">${s.terms.map((t) => html`<dt id="${t.id}">${t.term}</dt><dd>${t.body}</dd>`)}</dl></div>`,
)}`;
}
