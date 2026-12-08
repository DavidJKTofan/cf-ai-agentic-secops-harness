// "What happened, and what do I do now?" for a Security Engineer, written by code from the
// case's status, outcome, finding and evidence: no model text decides what is suggested.
// Model-written claims are shown elsewhere on the page, always next to their evidence.
import type { CaseView, Classification, TemplateId } from "@secops/shared";
import { html, path, when, type SafeHtml } from "./html.ts";
import { CLASSIFICATION_LABELS, OUTCOME_LABELS, STATUS_LABELS, isAwaitingDecision, isWorking, type Tone } from "./labels.ts";
import { briefingLink, dashZone, ext, sourceLinks, workflowInstanceUrl, type LinkContext } from "./links.ts";

export const TEMPLATE_LABELS: Record<TemplateId, string> = {
	T1_ratelimit_fingerprint_path: "Rate limit by JA4 on one path",
	T2_custom_rule_path_signal: "Custom rule for one path and one signal",
	T3_managed_rule_override: "Run one managed rule in Log, then Block",
	T4_false_positive_exception: "Skip one managed rule on one path (false positive)",
};

export interface Step {
	text: SafeHtml;
	why?: SafeHtml | string;
}

export interface OutcomeSummary {
	tone: Tone;
	title: string;
	headline: SafeHtml;
	steps: Step[];
}

const CLASSIFICATION_HINTS: Partial<Record<Classification, Step>> = {
	exploit_attempt: {
		text: html`Confirm the targeted software and its patch level at the origin, and check that the managed rules covering it run in Block.`,
		why: "The WAF reduces exposure; patching removes it.",
	},
	credential_attack: {
		text: html`Review the login path in Security Analytics and consider leaked-credentials detection and rate limiting by JA4 (template T1).`,
	},
	api_abuse: { text: html`Review the abused API paths and consider rate limiting or API Shield schema validation.` },
	automated_scanning: {
		text: html`Check that scanned paths (for example <code>/.env</code>, <code>/.git/config</code>) never answer 200, and consider Bot Management or a custom rule for the scanner's JA4 or ASN.`,
		why: "Scanning that only receives 4xx is noise; a single 200 on a secrets path is an incident.",
	},
	false_positive: { text: html`Consider a narrow exception for the one managed rule on the one path (template T4) instead of disabling the rule.` },
	benign_automation: { text: html`No mitigation needed. If the automation is yours or a partner's, document its JA4 or IP so later cases recognise it.` },
};

function viewWorkflow(v: CaseView, ctx: LinkContext): Step | null {
	if (!v.workflowInstanceId) return null;
	return { text: html`Open the ${ext(workflowInstanceUrl(ctx, v.workflowInstanceId), "Workflow instance")} to see every step, its retries, inputs and output.` };
}

/** Up to this many not-checked items get a step each; more are grouped into one step. */
const SEPARATE_NOT_CHECKED = 2;

/** "a, b and c" */
function and(items: Array<string | SafeHtml>): SafeHtml {
	if (items.length <= 1) return html`${items}`;
	return html`${items.slice(0, -1).map((item, i) => html`${i > 0 ? ", " : ""}${item}`)} and ${items.at(-1)}`;
}

/** Groups items that share a reason, so a common root cause (one missing setting) reads once. */
function byReason<T>(items: T[], reason: (item: T) => string): Array<{ reason: string; items: T[] }> {
	const groups = new Map<string, T[]>();
	for (const item of items) {
		const key = reason(item);
		groups.set(key, [...(groups.get(key) ?? []), item]);
	}
	return [...groups].map(([r, list]) => ({ reason: r, items: list }));
}

/**
 * Where to check by hand what the harness could not. A few items get a step each; more are
 * grouped into one step, with their reasons grouped, so the list stays short.
 */
function notCheckedSteps(v: CaseView, ctx: LinkContext): Step[] {
	const items = v.evidence.filter((e) => e.status === "not_checked");
	const evLink = (e: (typeof items)[number]) => html`<a href="${path("cases", v.id, "evidence", e.packageVersion, e.id)}"><code>${e.id}</code></a>`;
	if (items.length <= SEPARATE_NOT_CHECKED) {
		return items.map((e) => {
			const dash = sourceLinks(ctx, e.source).dash[0];
			return {
				text: html`Check ${evLink(e)} by hand${dash ? html` in ${ext(dash.href, dash.label)}` : ""}: it was <strong>not checked</strong>.`,
				why: html`Reason: ${e.reason ?? "unknown"}. Not checked is not the same as nothing found.`,
			};
		});
	}
	const dashboards = new Map<string, string>();
	for (const e of items) for (const d of sourceLinks(ctx, e.source).dash) dashboards.set(d.href, d.label);
	return [
		{
			text: html`<strong>${items.length} evidence items were not checked</strong>, so the finding rests on partial data. Check them by hand in ${and([...dashboards].map(([href, label]) => ext(href, label)))}.`,
			why: html`<ul class="reasons">${byReason(items, (e) => e.reason ?? "unknown").map((g) => html`<li>${and(g.items.map(evLink))}: ${g.reason}</li>`)}</ul>Not checked is not the same as nothing found.`,
		},
	];
}

function zeroWireSteps(v: CaseView): Step[] {
	if (v.trigger !== "zero_wire" || !v.zeroWire) return [];
	const briefing = briefingLink(v);
	const steps: Step[] = [
		{
			text: html`Confirm whether this zone's origin runs the technology named in the ${briefing ? html`briefing (${briefing})` : "briefing"} for <strong>${v.zeroWire.cveId}</strong>, and patch or mitigate it there.`,
			why: "The harness sees traffic and WAF configuration, not your origin's software versions.",
		},
	];
	const rules = v.evidence.find((e) => e.id === "ev-zero-wire-rules");
	const matches = Array.isArray(rules?.summary.matches) ? rules.summary.matches.length : 0;
	if (!rules || rules.status === "not_checked" || matches === 0) {
		steps.push({
			text: html`No managed rule ID was matched to ${v.zeroWire.cveId}. Look for a rule covering it in the Cloudflare Managed Ruleset (${ext(dashZone("security/settings"), "Security settings")}), or write a custom rule for the affected path in ${ext(dashZone("security/security-rules"), "Security rules")}.`,
			why: "Without a matched rule ID the harness cannot propose a managed-rule override (T3). Re-open a case when Cloudflare ships a rule.",
		});
	}
	return steps;
}

function rejectedSteps(v: CaseView): Step[] {
	const rejected = v.analyses.filter((a) => a.rejected);
	if (rejected.length === 0) return [];
	const [a] = rejected;
	if (rejected.length === 1 && a) {
		return [{ text: html`The <strong>${a.specialist}</strong> specialist's output was rejected, so its view is missing from the finding.`, why: html`${a.rejected}` }];
	}
	const groups = byReason(rejected, (a) => a.rejected ?? "");
	return [
		{
			text: html`The ${and(rejected.map((a) => html`<strong>${a.specialist}</strong>`))} specialists' outputs were rejected, so their views are missing from the finding.`,
			why:
				groups.length === 1 && groups[0]
					? html`${groups[0].reason}`
					: html`<ul class="reasons">${groups.map((g) => html`<li>${and(g.items.map((a) => a.specialist))}: ${g.reason}</li>`)}</ul>`,
		},
	];
}

function securityAnalytics(): Step {
	return { text: html`Explore the window in ${ext(dashZone("security/analytics"), "Security Analytics")}: filter by the top JA4, client IP, ASN and path cited in the claims.` };
}

/** Who is looking at the case page, and what they may do. */
export interface Viewer {
	email: string;
	/** APPROVERS is empty or lists them. */
	canDecide: boolean;
	/** FOUR_EYES as deployed. */
	fourEyes: boolean;
}

/** A decision was recorded and the Workflow has not yet moved the case on. */
export function isApplyingDecision(v: Pick<CaseView, "status" | "pending">): boolean {
	return isAwaitingDecision(v.status) && v.pending.length === 0;
}

/** The outcome card's content for any case, open or closed. */
export function outcomeSummary(v: CaseView, ctx: LinkContext, viewer: Viewer): OutcomeSummary {
	const f = v.finding;
	const classification = f ? CLASSIFICATION_LABELS[f.classification].label : null;
	const claimCount = f?.claims.length ?? 0;
	const wf = viewWorkflow(v, ctx);
	const tail = (steps: Array<Step | null | undefined>) => steps.filter((s): s is Step => Boolean(s));

	if (isWorking(v.status)) {
		return {
			tone: "info",
			title: "Investigation in progress",
			headline: html`${STATUS_LABELS[v.status]}. This page refreshes on its own and fills in as evidence and analyses arrive.`,
			steps: tail([{ text: html`Nothing to do yet. Nothing on the zone changes without a signed approval.` }, wf]),
		};
	}
	if (isApplyingDecision(v)) {
		const last = [...v.approvals].sort((a, b) => a.decidedAt.localeCompare(b.decidedAt)).at(-1);
		return {
			tone: "info",
			title: "Decision recorded: applying",
			headline: last
				? html`<strong>${last.approver}</strong> chose to ${last.decision} ${when(last.decidedAt)}. The harness is acting on it; this page refreshes on its own.`
				: html`A decision was recorded. The harness is acting on it; this page refreshes on its own.`,
			steps: tail([{ text: html`Nothing to do now.` }, wf]),
		};
	}
	if (v.status === "awaiting_approval") {
		const p = v.proposals.find((x) => v.pending.some((q) => q.proposalId === x.id));
		const own = viewer.fourEyes && v.openedBy.toLowerCase() === viewer.email.toLowerCase();
		return {
			tone: "warn",
			title: viewer.canDecide ? "Your decision is needed" : "Waiting for an approver",
			headline:
				v.trigger === "expiry"
					? html`An expired harness rule waits for approval to be disabled.`
					: html`${p ? html`A <strong>${TEMPLATE_LABELS[p.template]}</strong> rule` : "A rule"} passed its dry run and waits for approval to deploy in <strong>Log</strong> (it logs, it does not block).`,
			steps: tail([
				{ text: html`Read the claims below and open the evidence each one cites.` },
				{ text: html`Check the <a href="#proposals">exact request body and its diff</a>: that is what the broker will send, byte for byte.` },
				viewer.canDecide
					? {
							text: html`<a href="#proposals">Approve or reject</a> the proposal.`,
							why: own ? "You opened this case: with four-eyes on you can reject but not approve." : p?.expiresAt ? `The rule would expire ${when(p.expiresAt)}.` : undefined,
						}
					: { text: html`An approver decides; only the people this deployment lists as approvers can.` },
				wf,
			]),
		};
	}
	if (v.status === "logging") {
		return {
			tone: "info",
			title: "Rule deployed in Log: observing",
			headline: html`The rule logs matching requests without blocking them. After the observation window the harness collects what it matched and asks whether to promote it to Block or roll it back.`,
			steps: tail([{ text: html`Watch the rule's matches in ${ext(dashZone("security/analytics"), "Security Analytics")}; nothing else is needed now.` }, wf]),
		};
	}
	if (v.status === "awaiting_next_stage") {
		const impact = v.evidence.find((e) => e.id === "ev-impact");
		return {
			tone: "warn",
			title: "Decide: promote to Block or roll back",
			headline: html`The Log rule was observed. Promote it if it matched only attack traffic; roll it back if it would block legitimate users.`,
			steps: tail([
				impact
					? { text: html`Review what the rule matched in <a href="${path("cases", v.id, "evidence", impact.packageVersion, impact.id)}"><code>ev-impact</code></a>.` }
					: { text: html`Review the rule's matches in ${ext(dashZone("security/analytics"), "Security Analytics")}.` },
				viewer.canDecide
					? { text: html`<a href="#proposals">Choose Block or Roll back</a>. Rejecting keeps the rule in Log until it expires.` }
					: { text: html`An approver chooses Block or Roll back; rejecting keeps the rule in Log until it expires.` },
				wf,
			]),
		};
	}
	if (isAwaitingDecision(v.status) || v.status !== "closed" || !v.outcome) {
		return { tone: "info", title: STATUS_LABELS[v.status], headline: html`The case is ${STATUS_LABELS[v.status].toLowerCase()}.`, steps: tail([wf]) };
	}

	const o = OUTCOME_LABELS[v.outcome];
	const reason = v.outcomeReason ?? "";
	const common = [...notCheckedSteps(v, ctx), ...rejectedSteps(v)];
	const hint = f ? CLASSIFICATION_HINTS[f.classification] : undefined;
	const found = classification ? html`Classification <strong>${classification}</strong> with ${claimCount} validated claim(s).` : html`No finding was recorded.`;

	switch (v.outcome) {
		case "report_only": {
			const recommended = f?.template ?? null;
			return {
				tone: o.tone,
				title: "Report only: nothing was changed",
				headline: html`${found} Proposals are disabled on this deployment, so the harness reports and stops.`,
				steps: tail([
					f?.classification === "insufficient_evidence"
						? {
								text: html`Read this as <strong>no confirmed attack</strong>, not as "safe": the specialists found facts but could not tie them to an attack pattern.`,
								why: "Review the claims below; the traffic facts are still useful context.",
							}
						: hint,
					...zeroWireSteps(v),
					...common,
					recommended
						? {
								text: html`A specialist recommended <strong>${TEMPLATE_LABELS[recommended]}</strong>. To get a dry-run-tested proposal, set <code>SECOPS_PROPOSALS_ENABLED=true</code> and allow it in <code>SECOPS_ALLOWED_TEMPLATES</code>, redeploy, and open a new case.`,
							}
						: {
								text: html`No template was recommended, so enabling proposals would not change this case (it would close as <em>no action</em>). Act on the claims by hand if needed.`,
							},
					securityAnalytics(),
				]),
			};
		}
		case "insufficient_evidence":
			return {
				tone: o.tone,
				title: "No claim survived validation",
				headline: html`Every specialist claim was dropped or none was made, so there is nothing to act on. That is not evidence of safety.`,
				steps: tail([...zeroWireSteps(v), ...common, { text: html`Open the specialist analyses below to see why claims were dropped.` }, securityAnalytics(), { text: html`If you expect activity, open a new case with a longer look-back window.` }]),
			};
		case "no_action":
			return {
				tone: o.tone,
				title: "No change proposed",
				headline: html`${found} ${reason}`,
				steps: tail([
					hint,
					...zeroWireSteps(v),
					...common,
					/ALLOWED_TEMPLATES/.test(reason) ? { text: html`To let the harness propose this kind of rule, add the template to <code>SECOPS_ALLOWED_TEMPLATES</code> and redeploy.` } : null,
					securityAnalytics(),
				]),
			};
		case "proposal_invalid":
			return {
				tone: o.tone,
				title: "The proposed rule was refused",
				headline: html`${reason}`,
				steps: tail([{ text: html`Review the proposal and its dry-run error below; the ruleset may have changed since the evidence was collected.` }, ...common, wf, { text: html`Open a new case to rebuild the proposal against the current rules.` }]),
			};
		case "not_approved":
			return {
				tone: o.tone,
				title: "Not approved: nothing was changed",
				headline: html`${reason}`,
				steps: tail([{ text: html`No action needed. Open a new case if the activity continues.` }, ...common]),
			};
		case "logging_only": {
			const log = v.proposals.find((p) => p.stage === "log" && p.appliedVersion);
			return {
				tone: o.tone,
				title: "Rule stays in Log",
				headline: html`${reason}`,
				steps: tail([
					{ text: html`Review the rule in ${ext(dashZone("security/security-rules"), "Security rules")}${log?.appliedRuleId ? html` (rule <code>${log.appliedRuleId}</code>)` : ""}.` },
					log?.expiresAt ? { text: html`It expires ${when(log.expiresAt)}; the daily check then opens a case to disable it.` } : null,
					securityAnalytics(),
				]),
			};
		}
		case "block":
			return {
				tone: o.tone,
				title: "Rule is blocking",
				headline: html`${reason}.`,
				steps: tail([
					{ text: html`Watch for false positives in ${ext(dashZone("security/analytics"), "Security Analytics")} over the next hours.` },
					{ text: html`The rule expires on its own; an expiry case then asks whether to disable it.` },
					hint,
				]),
			};
		case "rollback":
			return { tone: o.tone, title: "Rule rolled back", headline: html`${reason}.`, steps: tail([{ text: html`No action needed. The rule is disabled and kept for the record.` }]) };
		case "deploy_failed":
			return {
				tone: o.tone,
				title: "The approved change could not be applied",
				headline: html`${reason}`,
				steps: tail([wf, { text: html`Check ${ext(dashZone("security/security-rules"), "Security rules")} to confirm what is deployed now.` }, { text: html`Check the broker's logs (secops-cf-api) for the API error, then open a new case.` }]),
			};
		case "error":
			return {
				tone: o.tone,
				title: "The harness failed on this case",
				headline: html`${reason}. Nothing was changed by this outcome.`,
				steps: tail([wf, { text: html`Check the orchestrator's logs (secops-orchestrator) for the failing step, fix the cause, then open a new case.` }, ...common]),
			};
	}
}
