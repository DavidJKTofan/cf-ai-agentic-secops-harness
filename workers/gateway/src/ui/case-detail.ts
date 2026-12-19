// GET /cases/:id: everything an approver needs before deciding. The outcome and next steps
// first, then progress (live while the Workflow works), the finding and its validated
// claims, links to every cited evidence item, each rendered rule exactly as it will be
// sent, its dry-run result and a diff against the current rule. Items that were not
// checked are highlighted, because "not checked" never means "nothing found".
import type { AuditEvent, CaseView, ClaimCheck, EvidenceItem, EvidenceView, Proposal } from "@secops/shared";
import { decisionForm } from "./approvals.ts";
import { prettyJson, renderDiff } from "./diff.ts";
import { html, path, shortHash, when, type SafeHtml } from "./html.ts";
import { ago, CLASSIFICATION_LABELS, classificationBadge, duration, evidenceBadge, isAwaitingDecision, isDoubtful, isWorking, OUTCOME_LABELS, outcomeBadge, promotionTarget, statusBadge, TRIGGER_LABELS } from "./labels.ts";
import { listHref } from "./cases.ts";
import { briefingLink, cveLink, dashZone, ext, itemLinks, linkify, sourceLinkList, sourceLinks, workflowInstanceUrl, workflowUrl, type LinkContext } from "./links.ts";
import { isApplyingDecision, outcomeSummary, TEMPLATE_LABELS, type Viewer } from "./next-steps.ts";

export interface DetailOptions {
	email: string;
	notice?: { kind: "good" | "bad"; message: string };
	links?: LinkContext;
	now?: number;
	/** The viewer is an admin (the ADMINS secret): closed cases offer a Delete link. */
	canDelete?: boolean;
	/** The viewer may decide (APPROVERS is empty or lists them). Default true. */
	canDecide?: boolean;
	/** FOUR_EYES as deployed: the case opener cannot approve. Default true. */
	fourEyes?: boolean;
}

/**
 * How often a case page reloads: quickly while the Workflow works or applies a recorded
 * decision, slowly while a rule is observed in Log.
 */
export function caseRefreshSeconds(view: Pick<CaseView, "status" | "pending">): number | undefined {
	if (isWorking(view.status) || isApplyingDecision(view)) return 4;
	if (view.status === "logging") return 60;
	return undefined;
}

/** Evidence longer than this many lines starts collapsed. */
const FOLD_LINES = 40;
const NO_LINKS: LinkContext = { accountId: null };

export function caseDetail(view: CaseView, opts: DetailOptions): SafeHtml {
	const ctx = opts.links ?? NO_LINKS;
	const now = opts.now ?? Date.now();
	const pending = new Set(view.pending.map((p) => p.proposalId));
	const viewer: Viewer = { email: opts.email, canDecide: opts.canDecide ?? true, fourEyes: opts.fourEyes ?? true };
	return html`<p class="crumbs"><a href="/cases">← Cases</a></p>
<div class="page-head">
<h1>Case <code>${view.id.slice(0, 8)}</code> ${statusBadge(view.status)}</h1>
<div class="actions">
${view.workflowInstanceId ? ext(workflowInstanceUrl(ctx, view.workflowInstanceId), "View Workflow in dashboard", "btn") : ext(workflowUrl(ctx), "Workflows in dashboard", "btn")}
${ext(dashZone("security/analytics"), "Security Analytics", "btn")}
${opts.canDelete && view.status === "closed" ? html`<a class="btn danger" href="${path("cases", view.id, "delete")}">Delete case</a>` : ""}
</div>
</div>
${opts.notice ? html`<div class="banner ${opts.notice.kind}">${opts.notice.message}</div>` : ""}
${outcome(view, ctx, viewer)}
${progress(view, now)}
${summary(view, ctx, now)}
${alertCard(view, now)}
${finding(view)}
${proposals(view, pending, viewer)}
${evidence(view, ctx)}
${analyses(view)}
${decisions(view)}
${auditTrail(view)}`;
}

// ── Outcome and next steps ────────────────────────────────────────────────

function outcome(v: CaseView, ctx: LinkContext, viewer: Viewer): SafeHtml {
	const s = outcomeSummary(v, ctx, viewer);
	const f = v.finding;
	const checked = v.evidence.filter((e) => e.status !== "not_checked").length;
	const notChecked = v.evidence.length - checked;
	const valid = v.analyses.reduce((n, a) => n + a.claims.length, 0);
	const dropped = v.analyses.reduce((n, a) => n + a.dropped.length, 0);
	return html`<section class="card outcome ${`tone-${s.tone}`}" aria-labelledby="outcome-title">
<div class="outcome-head"><h2 id="outcome-title">${isWorking(v.status) ? html`<span class="spinner" aria-hidden="true"></span>` : ""}${s.title}</h2>${outcomeBadge(v.outcome)}${f && !(v.outcome && OUTCOME_LABELS[v.outcome].label === CLASSIFICATION_LABELS[f.classification].label) ? classificationBadge(f.classification) : ""}</div>
<p class="headline">${s.headline}</p>
<ul class="facts">
<li><strong>${f ? f.claims.length : "–"}</strong><span>claims in the finding</span></li>
<li><strong>${v.analyses.length}${v.plan ? html` / ${v.plan.specialists.length}` : ""}</strong><span>specialists reported</span></li>
<li><strong>${checked}</strong><span>evidence items checked</span></li>
<li><strong class="${notChecked > 0 ? "warn" : ""}">${notChecked}</strong><span>not checked</span></li>
<li><strong>${valid}</strong><span>valid claims · ${dropped} dropped</span></li>
${v.closedAt ? html`<li><strong>${duration(v.createdAt, v.closedAt)}</strong><span>open to closed</span></li>` : ""}
</ul>
${
	s.steps.length > 0
		? html`<h3>Next steps</h3><ol class="next">${s.steps.map((step) => html`<li>${step.text}${step.why ? html`<div class="why">${step.why}</div>` : ""}</li>`)}</ol>`
		: ""
}
</section>`;
}

// ── Progress ──────────────────────────────────────────────────────────────

type StepState = "done" | "current" | "waiting" | "failed" | "todo" | "skipped";

function reached(audit: AuditEvent[], action: string): AuditEvent | undefined {
	return audit.find((e) => e.action === action);
}

/** Which collectors of the plan have stored evidence: an exact ID, or `<id>-…` for numbered items no other collector owns. */
export function collectorsDone(v: CaseView): Set<string> {
	const done = new Set<string>();
	const plan = v.plan;
	if (!plan) return done;
	const exact = new Set(plan.collectors.flatMap((c) => c.evidenceIds));
	const items = v.evidence.filter((e) => e.packageVersion === 1);
	for (const c of plan.collectors) {
		const owns = (id: string) => c.evidenceIds.includes(id) || (!exact.has(id) && c.evidenceIds.some((p) => id.startsWith(`${p}-`)));
		if (items.some((e) => owns(e.id))) done.add(c.name);
	}
	return done;
}

function progress(v: CaseView, now: number): SafeHtml {
	const order = ["open", "collecting", "analyzing", "awaiting_approval", "logging", "awaiting_next_stage", "blocking", "closed"];
	const at = order.indexOf(v.status);
	const audit = v.audit;
	const tOpened = v.createdAt;
	const tCollect = reached(audit, "status collecting")?.at;
	const tAnalyze = reached(audit, "status analyzing")?.at;
	const tApproval = reached(audit, "status awaiting_approval")?.at;
	const tLogging = reached(audit, "status logging")?.at;
	const tNext = reached(audit, "status awaiting_next_stage")?.at;
	const tClosed = v.closedAt ?? reached(audit, "case closed")?.at;
	const closed = v.status === "closed";
	const failed = v.outcome === "error" || v.outcome === "deploy_failed";

	const doneCollectors = collectorsDone(v);
	const plan = v.plan;
	const collectTotal = plan?.collectors.length ?? 0;
	const specialistsTotal = plan?.specialists.length ?? 0;
	const specialistsDone = v.analyses.length;

	const stateOf = (started: string | undefined, index: number): StepState =>
		closed ? (started ? "done" : "skipped") : at === index ? "current" : at > index ? "done" : "todo";

	const collectState = stateOf(tCollect, 1);
	const analyzeState = stateOf(tAnalyze, 2);
	const decisionState: StepState = closed ? (tApproval ? "done" : "skipped") : at === 3 ? "waiting" : at > 3 ? "done" : "todo";
	const observeRelevant = Boolean(tLogging) || at >= 4;
	const observeState: StepState = closed ? (tLogging ? "done" : "skipped") : at === 4 ? "current" : at === 5 ? "waiting" : at > 5 ? "done" : "todo";

	const span = (from: string | undefined, to: string | undefined) => (from ? (to ? duration(from, to) : `${duration(from, new Date(now).toISOString())} so far`) : "");
	const step = (name: string, state: StepState, detail: SafeHtml | string) =>
		html`<li class="${state === "skipped" ? "todo" : state}"><span class="step-name">${state === "current" ? html`<span class="spinner" aria-hidden="true"></span>` : ""}${name}</span><span class="step-detail">${detail}</span></li>`;

	const steps = [
		step("Opened", "done", html`${when(tOpened)} · ${TRIGGER_LABELS[v.trigger]}`),
		step(
			"Evidence",
			collectState,
			collectState === "skipped"
				? "not reached"
				: html`${collectTotal ? `${doneCollectors.size}/${collectTotal} sources · ` : ""}${v.evidence.length} item(s)${tCollect ? html` · ${span(tCollect, tAnalyze ?? tClosed)}` : ""}`,
		),
		step(
			"Analysis",
			analyzeState,
			analyzeState === "skipped" ? "not reached" : html`${specialistsTotal ? `${specialistsDone}/${specialistsTotal} specialists` : `${specialistsDone} specialist(s)`}${tAnalyze ? html` · ${span(tAnalyze, tApproval ?? tClosed)}` : ""}`,
		),
		step("Decision", decisionState, decisionState === "skipped" ? "not needed: nothing was proposed" : decisionState === "waiting" ? "waiting for an approver" : tApproval ? `asked ${when(tApproval)}` : "after a proposal passes dry run"),
		...(observeRelevant ? [step("Log, then Block", observeState, observeState === "waiting" ? "waiting for Block or roll back" : tLogging ? html`in Log since ${when(tLogging)}${tNext ? html` · decided after ${duration(tLogging, tNext)}` : ""}` : "")] : []),
		step("Closed", closed ? (failed ? "failed" : "done") : "todo", closed ? html`${when(tClosed)}${v.outcome ? html` · ${v.outcome}` : ""}` : "when the Workflow ends"),
	];

	const working = isWorking(v.status);
	const pendingCollectors = plan?.collectors.filter((c) => !doneCollectors.has(c.name)) ?? [];
	const pendingSpecialists = plan?.specialists.filter((s) => !v.analyses.some((a) => a.specialist === s)) ?? [];
	const chips =
		plan && (working || v.status === "closed")
			? html`<ul class="chips" aria-label="Sources and specialists">
${plan.collectors.map((c) => html`<li class="${doneCollectors.has(c.name) ? "done" : working && v.status !== "analyzing" ? "pending" : "missed"}">${!doneCollectors.has(c.name) && working && v.status !== "analyzing" ? html`<span class="spinner" aria-hidden="true"></span>` : ""}${c.name}</li>`)}
${plan.specialists.map((s) => {
	const done = v.analyses.some((a) => a.specialist === s);
	const busy = !done && v.status === "analyzing";
	return html`<li class="${done ? "done" : busy ? "pending" : "missed"}">${busy ? html`<span class="spinner" aria-hidden="true"></span>` : ""}${s} specialist</li>`;
})}
</ul>`
			: "";
	const total = collectTotal + specialistsTotal;
	const pct = total > 0 ? Math.round(((doneCollectors.size + Math.min(specialistsDone, specialistsTotal)) / total) * 100) : 0;
	return html`<section class="card" aria-labelledby="progress-title">
<h2 id="progress-title" class="flush">Progress ${working ? html`<span class="live"><span class="pulse" aria-hidden="true"></span>Live · refreshes every ${caseRefreshSeconds(v)}s</span>` : v.status === "logging" ? html`<span class="live">Refreshes every minute</span>` : ""}</h2>
${working && total > 0 ? html`<progress class="bar" max="100" value="${pct}" aria-label="Collection and analysis">${pct}%</progress>` : ""}
<ol class="steps">${steps}</ol>
${chips}
${working && (pendingCollectors.length > 0 || pendingSpecialists.length > 0) ? html`<p class="small muted">Waiting for: ${[...pendingCollectors.map((c) => c.name), ...pendingSpecialists.map((s) => `${s} specialist`)].join(", ")}.</p>` : ""}
</section>`;
}

// ── Case details ──────────────────────────────────────────────────────────

function summary(v: CaseView, ctx: LinkContext, now: number): SafeHtml {
	const briefing = briefingLink(v);
	return html`<details class="fold card" open>
<summary>Case details <span class="hint">${TRIGGER_LABELS[v.trigger]} · ${v.ref}</span></summary>
<dl class="meta">
<dt>Case ID</dt><dd><code>${v.id}</code></dd>
<dt>Zone</dt><dd><code>${v.zoneId}</code> · <a href="${listHref({ zoneId: v.zoneId })}">all cases for this zone</a></dd>
<dt>Trigger</dt><dd>${TRIGGER_LABELS[v.trigger]} <span class="muted">(${v.trigger})</span> · <code>${v.ref}</code></dd>
<dt>Opened by</dt><dd>${v.openedBy} · ${when(v.createdAt)} <span class="muted">(${ago(v.createdAt, now)})</span></dd>
<dt>Window</dt><dd>${when(v.window.start)} → ${when(v.window.end)} <span class="muted">(${duration(v.window.start, v.window.end)})</span></dd>
${v.zeroWire ? html`<dt>Zero Wire</dt><dd>${cveLink(v) ?? v.zeroWire.cveId} · ${briefing ?? html`<code>${v.zeroWire.briefingUrl}</code>`}</dd>` : ""}
<dt>Status</dt><dd>${statusBadge(v.status)}</dd>
<dt>Outcome</dt><dd>${outcomeBadge(v.outcome)}${v.outcomeReason ? html` <span class="muted">${v.outcomeReason}</span>` : ""}</dd>
${v.closedAt ? html`<dt>Closed</dt><dd>${when(v.closedAt)}</dd>` : ""}
<dt>Workflow</dt><dd>${v.workflowInstanceId ? html`<code>${v.workflowInstanceId}</code> · ${ext(workflowInstanceUrl(ctx, v.workflowInstanceId), "open instance")}` : html`<span class="muted">no instance recorded</span>`}</dd>
</dl>
</details>`;
}

// ── Alert ─────────────────────────────────────────────────────────────────

/** The Notifications alert that opened the case, as delivered. Untrusted text: escaped, only trusted URLs linked. */
function alertCard(v: CaseView, now: number): SafeHtml {
	const a = v.alert;
	if (!a) return html``;
	return html`<section class="card" aria-labelledby="alert-title">
<h2 id="alert-title" class="flush">Alert</h2>
<dl class="meta">
<dt>Name</dt><dd><strong>${a.name}</strong></dd>
${a.type ? html`<dt>Type</dt><dd><code>${a.type}</code></dd>` : ""}
${a.policyName ? html`<dt>Policy</dt><dd>${a.policyName}</dd>` : ""}
${a.firedAt ? html`<dt>Fired</dt><dd>${when(a.firedAt)} <span class="muted">(${ago(a.firedAt, now)})</span></dd>` : ""}
</dl>
${a.text ? html`<pre class="short">${linkify(a.text)}</pre>` : html`<p class="muted">The alert carried no text.</p>`}
${a.data ? html`<details class="fold"><summary>Alert data <span class="hint">as delivered by Notifications</span></summary><pre class="short">${a.data}</pre></details>` : ""}
</section>`;
}

function evidenceLink(v: CaseView, id: string): SafeHtml {
	const item = v.evidence.find((e) => e.id === id);
	if (!item) return html`<code>${id}</code>`;
	return html`<a href="${path("cases", v.id, "evidence", item.packageVersion, item.id)}"><code>${id}</code></a>`;
}

function skeleton(label: string): SafeHtml {
	return html`<div class="card"><p class="live"><span class="spinner" aria-hidden="true"></span>${label}</p><div class="skeleton" aria-hidden="true"><span></span><span></span><span></span></div></div>`;
}

// ── Finding ───────────────────────────────────────────────────────────────

/** The claim's doubt, if the claim check has one. Nothing is shown otherwise: no doubt is not a confirmation. */
function doubt(claim: { check?: ClaimCheck }): SafeHtml {
	if (!isDoubtful(claim)) return html``;
	const percent = Math.floor((claim.check?.supported ?? 0) * 100);
	return html`<span class="sub"><span class="badge warn">Check this claim</span> <span class="muted small">a second model gives ${percent}% that the cited evidence says this</span></span>`;
}

/** What the claim check covered, and what its silence does not mean. Empty when it is off. */
function claimCheckNote(claims: NonNullable<CaseView["finding"]>["claims"]): SafeHtml {
	const checked = claims.filter((c) => c.check);
	if (checked.length === 0) return html``;
	const missed = checked.filter((c) => c.check?.supported === null);
	const reasons = [...new Set(missed.map((c) => c.check?.reason ?? "unknown reason"))];
	return html`<p class="muted small"><a href="/glossary#claim-check">Claim check</a>: <code>${checked[0]!.check!.model}</code> compared ${checked.length - missed.length} of ${claims.length} claim(s) with the evidence they cite and doubts ${claims.filter(isDoubtful).length}. It only marks doubts and is sometimes wrong: a claim without a mark is not confirmed.${
		missed.length > 0 ? html` ${missed.length} claim(s) were not reviewed: ${reasons.join("; ")}.` : ""
	}</p>`;
}

function finding(v: CaseView): SafeHtml {
	const f = v.finding;
	if (!f) {
		if (isWorking(v.status)) return html`<h2>Finding</h2>${skeleton(v.status === "analyzing" ? "Specialists are analyzing the evidence…" : "Waiting for evidence before analysis starts…")}`;
		return html`<h2>Finding</h2><div class="card"><p class="muted">No finding was recorded.</p></div>`;
	}
	return html`<h2>Finding ${classificationBadge(f.classification)}</h2>
<div class="card"><dl class="meta">
<dt>Classification</dt><dd><strong>${f.classification}</strong></dd>
<dt>Template</dt><dd>${f.template ? html`${TEMPLATE_LABELS[f.template]} <code>${f.template}</code>` : "none"}${f.recommendedBy ? html` <span class="muted">(recommended by ${f.recommendedBy})</span>` : ""}</dd>
</dl></div>
${
	f.claims.length === 0
		? html`<div class="card"><p class="muted">No claim survived validation.</p></div>`
		: html`<div class="table-wrap"><table class="stack-table"><thead><tr><th scope="col">Claim</th><th scope="col">Assertion</th><th scope="col">Confidence</th><th scope="col">Specialist</th><th scope="col">Evidence</th></tr></thead><tbody>
${f.claims.map(
	(c) =>
		html`<tr><td class="claim-text full" data-label="Claim">${linkify(c.text)}${doubt(c)}</td><td data-label="Assertion">${c.assertion}</td><td data-label="Confidence"><span class="${`badge ${c.confidence === "high" ? "good" : c.confidence === "medium" ? "info" : ""}`}">${c.confidence}</span></td><td data-label="Specialist">${c.specialist}</td><td data-label="Evidence">${c.evidence_ids.map((id) => html`${evidenceLink(v, id)} `)}</td></tr>`,
)}
</tbody></table></div>${claimCheckNote(f.claims)}`
}`;
}

// ── Proposals ─────────────────────────────────────────────────────────────

function proposals(v: CaseView, pending: Set<string>, viewer: Viewer): SafeHtml {
	if (v.proposals.length === 0) return html``;
	return html`<h2 id="proposals">Proposed changes</h2>${v.proposals.map((p) => proposal(v, p, pending.has(p.id), viewer))}`;
}

function proposal(v: CaseView, p: Proposal, isPending: boolean, viewer: Viewer): SafeHtml {
	const dryRun = p.dryRunOk
		? html`<span class="badge good">passed</span>`
		: p.dryRunError
			? html`<span class="badge bad">failed</span> <span class="bad">${p.dryRunError}</span>`
			: html`<span class="muted">not run</span>`;
	return html`<section class="proposal" id="${`proposal-${p.id}`}">
<h3>${p.stage === "log" ? "Deploy in Log" : p.stage === "block" ? `Promote to ${promotionTarget(p)}` : "Roll back"} · ${TEMPLATE_LABELS[p.template]} <code>${p.template}</code>${isPending ? html` <span class="badge warn">waiting for a decision</span>` : ""}</h3>
<dl class="meta">
<dt>Operation</dt><dd>${p.operation === "create_rule" ? "POST a new rule" : "PATCH an existing rule"} in <code>${p.phase}</code></dd>
<dt>Ruleset</dt><dd><code>${p.rulesetId}</code> at version ${p.baselineVersion}</dd>
${p.ruleId ? html`<dt>Rule</dt><dd><code>${p.ruleId}</code></dd>` : ""}
<dt>Dry run</dt><dd>${dryRun}</dd>
<dt>Expires</dt><dd>${when(p.expiresAt)}</dd>
<dt>Applied</dt><dd>${p.appliedVersion ? html`version ${p.appliedVersion}, rule <code>${p.appliedRuleId ?? "–"}</code>` : "no"}</dd>
<dt>Request SHA-256</dt><dd><code>${p.requestSha256}</code></dd>
</dl>
<p><strong>Why:</strong> ${p.rationale}</p>
<p><strong>Expected impact:</strong> ${p.expectedImpact}</p>
<p>Evidence: ${p.evidenceIds.map((id) => html`${evidenceLink(v, id)} `)}</p>
<details class="fold" open><summary>Exact request body</summary><pre>${prettyJson(p.body)}</pre></details>
<details class="fold"${p.previousJson ? html` open` : html``}><summary>Change against the current rule</summary>${
		p.previousJson ? renderDiff(p.previousJson, p.body) : html`<p class="muted">New rule; nothing exists yet.</p>${renderDiff(null, p.body)}`
	}</details>
${isPending ? (viewer.canDecide ? decisionForm(v, p, viewer) : html`<p class="muted">Waiting for a decision. Only the approvers this deployment lists can decide.</p>`) : ""}
</section>`;
}

// ── Evidence ──────────────────────────────────────────────────────────────

function lineCount(text: string): number {
	return text.split("\n").length;
}

/** A JSON block that starts collapsed when long. URLs on trusted hosts become links. */
export function foldJson(title: string, text: string, opts: { open?: boolean; hint?: string } = {}): SafeHtml {
	const lines = lineCount(text);
	const open = opts.open ?? lines <= FOLD_LINES;
	const size = text.length >= 1024 ? `${(text.length / 1024).toFixed(1)} KB` : `${text.length} chars`;
	return html`<details class="fold"${open ? html` open` : ""}><summary>${title} <span class="hint">${lines.toLocaleString("en-US")} lines · ${size}${opts.hint ? ` · ${opts.hint}` : ""}${open ? "" : " · select to expand"}</span></summary><pre>${linkify(text)}</pre></details>`;
}

function evidenceRow(v: CaseView, e: Omit<EvidenceItem, "caseId">, ctx: LinkContext): SafeHtml {
	const summaryText = JSON.stringify(e.summary, null, 2);
	const extra = itemLinks(e);
	return html`<tr>
<td data-label="ID">${evidenceLink(v, e.id)}</td>
<td data-label="Source">${e.source}<span class="sub muted small">${sourceLinks(ctx, e.source).label}</span></td>
<td data-label="Status" class="${`status-${e.status}`}">${evidenceBadge(e.status)}${e.reason ? html`<br><span class="muted small">${e.reason}</span>` : ""}</td>
<td data-label="Collected">${when(e.collectedAt)}<span class="sub muted small">package v${e.packageVersion}</span></td>
<td data-label="SHA-256"><code title="${e.sha256}">${shortHash(e.sha256)}</code></td>
<td data-label="Links">${sourceLinkList(ctx, e.source)}${extra.length ? html` ${extra.map((l) => ext(l.href, l.label))}` : ""}</td>
</tr>
<tr class="detail"><td colspan="6" class="full">${foldJson(`Summary of ${e.id} (what models read)`, summaryText, { open: false })}</td></tr>`;
}

function evidence(v: CaseView, ctx: LinkContext): SafeHtml {
	const working = isWorking(v.status);
	const done = collectorsDone(v);
	const pendingCollectors = working && v.status !== "analyzing" ? (v.plan?.collectors.filter((c) => !done.has(c.name)) ?? []) : [];
	if (v.evidence.length === 0) {
		return html`<h2>Evidence</h2>${working ? skeleton("Collecting evidence from the Cloudflare APIs…") : html`<div class="card"><p class="muted">No evidence collected.</p></div>`}`;
	}
	const notChecked = v.evidence.filter((e) => e.status === "not_checked").length;
	return html`<h2>Evidence <span class="badge outline">${v.evidence.length} item(s)</span></h2>
${notChecked > 0 ? html`<div class="banner warn"><span class="warn">${notChecked} item(s) were not checked. Not checked is not the same as nothing found.</span></div>` : ""}
<div class="table-wrap"><table class="stack-table evidence-table"><thead><tr><th scope="col">ID</th><th scope="col">Source</th><th scope="col">Status</th><th scope="col">Collected</th><th scope="col">SHA-256</th><th scope="col">Dashboard and docs</th></tr></thead><tbody>
${v.evidence.map((e) => evidenceRow(v, e, ctx))}
${pendingCollectors.map((c) => html`<tr><td colspan="6" class="full"><span class="live"><span class="spinner" aria-hidden="true"></span>Collecting <strong>${c.name}</strong> (${c.evidenceIds.join(", ")})…</span></td></tr>`)}
</tbody></table></div>`;
}

// ── Analyses, decisions, audit ────────────────────────────────────────────

function analyses(v: CaseView): SafeHtml {
	const pendingSpecialists = v.status === "analyzing" ? (v.plan?.specialists.filter((s) => !v.analyses.some((a) => a.specialist === s)) ?? []) : [];
	if (v.analyses.length === 0 && pendingSpecialists.length === 0) return html``;
	return html`<h2>Specialist analyses</h2>
<div class="table-wrap"><table class="stack-table"><thead><tr><th scope="col">Specialist</th><th scope="col">Model</th><th scope="col">Classification</th><th scope="col">Valid claims</th><th scope="col">Dropped</th></tr></thead><tbody>
${v.analyses.map(
	(a) => html`<tr>
<td data-label="Specialist">${a.specialist} <span class="muted">${a.promptVersion}</span></td>
<td data-label="Model"><code>${a.model}</code></td>
<td data-label="Classification">${classificationBadge(a.classification)}${a.recommendedTemplate ? html`<br><span class="muted">${a.recommendedTemplate}</span>` : ""}</td>
<td data-label="Valid claims" class="num">${a.claims.length}</td>
<td data-label="Dropped">${a.rejected ? html`<span class="bad">output rejected: ${a.rejected}</span>` : ""}${
		a.dropped.length === 0
			? a.rejected
				? ""
				: html`<span class="muted">none</span>`
			: a.dropped.length <= 2
				? a.dropped.map((d) => html`<div>${d.reason}</div>`)
				: html`<details class="fold"><summary>${a.dropped.length} dropped <span class="hint">select to see why</span></summary><div>${a.dropped.map((d) => html`<div>${d.reason}</div>`)}</div></details>`
	}</td>
</tr>`,
)}
${pendingSpecialists.map((s) => html`<tr><td colspan="5" class="full"><span class="live"><span class="spinner" aria-hidden="true"></span>The <strong>${s}</strong> specialist is analyzing…</span></td></tr>`)}
</tbody></table></div>`;
}

function decisions(v: CaseView): SafeHtml {
	if (v.approvals.length === 0) return html``;
	return html`<h2>Decisions</h2>
<div class="table-wrap"><table class="stack-table"><thead><tr><th scope="col">When</th><th scope="col">Stage</th><th scope="col">Decision</th><th scope="col">By</th><th scope="col">Note</th></tr></thead><tbody>
${v.approvals.map((a) => html`<tr><td data-label="When">${when(a.decidedAt)}</td><td data-label="Stage">${a.stage}</td><td data-label="Decision"><span class="${`badge ${a.decision === "approve" ? "good" : ""}`}">${a.decision}</span></td><td data-label="By">${a.approver}</td><td data-label="Note">${a.note ?? ""}</td></tr>`)}
</tbody></table></div>`;
}

function auditDetail(e: AuditEvent): SafeHtml | string {
	if (!e.detail) return "";
	const compact = JSON.stringify(e.detail);
	if (compact.length <= 160) return html`<code>${compact}</code>`;
	return html`<details class="fold"><summary>Detail <span class="hint">${compact.length} chars</span></summary><pre class="short">${JSON.stringify(e.detail, null, 2)}</pre></details>`;
}

function auditTrail(v: CaseView): SafeHtml {
	if (v.audit.length === 0) return html``;
	return html`<details class="fold card"${isAwaitingDecision(v.status) ? "" : html` open`}><summary>Audit trail <span class="hint">${v.audit.length} event(s)</span></summary>
<div class="table-wrap"><table class="stack-table"><thead><tr><th scope="col">When</th><th scope="col">Actor</th><th scope="col">Action</th><th scope="col">Detail</th></tr></thead><tbody>
${v.audit.map((e) => html`<tr><td data-label="When">${when(e.at)}</td><td data-label="Actor">${e.actor}</td><td data-label="Action">${e.action}</td><td data-label="Detail">${auditDetail(e)}</td></tr>`)}
</tbody></table></div>
</details>`;
}

// ── Evidence detail page ──────────────────────────────────────────────────

export function evidenceDetail(caseId: string, view: EvidenceView, ctx: LinkContext = NO_LINKS): SafeHtml {
	const item = view.item;
	const links = sourceLinks(ctx, item.source);
	const extra = itemLinks(item);
	const raw = prettyJson(view.raw);
	return html`<p class="crumbs"><a href="${path("cases", caseId)}">← Back to the case</a></p>
<div class="page-head"><h1>Evidence <code>${item.id}</code> ${evidenceBadge(item.status)}</h1>
<div class="actions">${[...links.dash, ...extra].map((l) => ext(l.href, l.label, "btn"))}</div></div>
<div class="card"><dl class="meta">
<dt>Source</dt><dd>${item.source} <span class="muted">(${links.label})</span></dd>
<dt>Status</dt><dd class="${`status-${item.status}`}">${item.status}${item.reason ? html` (${item.reason})` : ""}</dd>
<dt>Request</dt><dd><code>${item.request}</code></dd>
<dt>Source version</dt><dd>${item.sourceVersion ?? "–"}</dd>
<dt>Collected</dt><dd>${when(item.collectedAt)}</dd>
<dt>Package</dt><dd>v${item.packageVersion}</dd>
<dt>Stored object</dt><dd><code>${item.r2Key}</code></dd>
<dt>SHA-256</dt><dd><code>${item.sha256}</code></dd>
<dt>Docs</dt><dd><span class="links">${links.docs.map((l) => ext(l.href, l.label))}</span></dd>
</dl></div>
<h2>Summary (what models read)</h2>
${foldJson("Summary", JSON.stringify(item.summary, null, 2))}
<h2>Stored response (redacted)${view.truncated ? html` <span class="badge warn">truncated</span>` : ""}</h2>
${foldJson("Stored response", raw, view.truncated ? { hint: "truncated for display" } : {})}`;
}
