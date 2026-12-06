// GET /cases/:id: everything an approver needs before deciding. The finding and its
// validated claims, links to every cited evidence item, each rendered rule exactly as it
// will be sent, its dry-run result and a diff against the current rule. Items that were
// not checked are highlighted, because "not checked" never means "nothing found".
import type { CaseView, EvidenceView, Proposal } from "@secops/shared";
import { decisionForm } from "./approvals.ts";
import { prettyJson, renderDiff } from "./diff.ts";
import { html, path, shortHash, when, type SafeHtml } from "./html.ts";

export interface DetailOptions {
	email: string;
	notice?: { kind: "good" | "bad"; message: string };
}

export function caseDetail(view: CaseView, opts: DetailOptions): SafeHtml {
	const pending = new Set(view.pending.map((p) => p.proposalId));
	return html`<h1>Case <code>${view.id}</code></h1>
${opts.notice ? html`<div class="banner ${opts.notice.kind}">${opts.notice.message}</div>` : ""}
${summary(view)}
${finding(view)}
${proposals(view, pending, opts.email)}
${evidence(view)}
${analyses(view)}
${decisions(view)}
${auditTrail(view)}`;
}

function summary(v: CaseView): SafeHtml {
	return html`<dl>
<dt>Zone</dt><dd><code>${v.zoneId}</code></dd>
<dt>Trigger</dt><dd>${v.trigger} · ${v.ref}</dd>
<dt>Opened by</dt><dd>${v.openedBy} · ${when(v.createdAt)}</dd>
<dt>Window</dt><dd>${when(v.window.start)} → ${when(v.window.end)}</dd>
${v.zeroWire ? html`<dt>Zero Wire</dt><dd>${v.zeroWire.cveId} · <code>${v.zeroWire.briefingUrl}</code></dd>` : ""}
<dt>Status</dt><dd>${v.status}</dd>
<dt>Outcome</dt><dd>${v.outcome ?? "–"}${v.outcomeReason ? html` <span class="muted">(${v.outcomeReason})</span>` : ""}</dd>
${v.closedAt ? html`<dt>Closed</dt><dd>${when(v.closedAt)}</dd>` : ""}
</dl>`;
}

function evidenceLink(v: CaseView, id: string): SafeHtml {
	const item = v.evidence.find((e) => e.id === id);
	if (!item) return html`<code>${id}</code>`;
	return html`<a href="${path("cases", v.id, "evidence", item.packageVersion, item.id)}"><code>${id}</code></a>`;
}

function finding(v: CaseView): SafeHtml {
	const f = v.finding;
	if (!f) return html`<h2>Finding</h2><p class="muted">No finding yet.</p>`;
	return html`<h2>Finding</h2>
<dl>
<dt>Classification</dt><dd><strong>${f.classification}</strong></dd>
<dt>Template</dt><dd>${f.template ?? "none"}${f.recommendedBy ? html` <span class="muted">(recommended by ${f.recommendedBy})</span>` : ""}</dd>
</dl>
${
	f.claims.length === 0
		? html`<p class="muted">No claim survived validation.</p>`
		: html`<table><thead><tr><th>Claim</th><th>Assertion</th><th>Confidence</th><th>Specialist</th><th>Evidence</th></tr></thead><tbody>
${f.claims.map(
	(c) => html`<tr><td>${c.text}</td><td>${c.assertion}</td><td>${c.confidence}</td><td>${c.specialist}</td><td>${c.evidence_ids.map((id) => html`${evidenceLink(v, id)} `)}</td></tr>`,
)}
</tbody></table>`
}`;
}

function proposals(v: CaseView, pending: Set<string>, email: string): SafeHtml {
	if (v.proposals.length === 0) return html``;
	return html`<h2>Proposed changes</h2>${v.proposals.map((p) => proposal(v, p, pending.has(p.id), email))}`;
}

function proposal(v: CaseView, p: Proposal, isPending: boolean, email: string): SafeHtml {
	const dryRun = p.dryRunOk
		? html`<span class="good">passed</span>`
		: p.dryRunError
			? html`<span class="bad">failed: ${p.dryRunError}</span>`
			: html`<span class="muted">not run</span>`;
	return html`<section class="proposal" id="${`proposal-${p.id}`}">
<h3>${p.stage === "log" ? "Deploy in Log" : p.stage === "block" ? "Promote to Block" : "Roll back"} · ${p.template}</h3>
<dl>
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
<details open><summary>Exact request body</summary><pre>${prettyJson(p.body)}</pre></details>
<details${p.previousJson ? html` open` : html``}><summary>Change against the current rule</summary>${
		p.previousJson ? renderDiff(p.previousJson, p.body) : html`<p class="muted">New rule; nothing exists yet.</p>${renderDiff(null, p.body)}`
	}</details>
${isPending ? decisionForm(v, p, email) : ""}
</section>`;
}

function evidence(v: CaseView): SafeHtml {
	if (v.evidence.length === 0) return html`<h2>Evidence</h2><p class="muted">No evidence collected yet.</p>`;
	const notChecked = v.evidence.filter((e) => e.status === "not_checked").length;
	return html`<h2>Evidence</h2>
${notChecked > 0 ? html`<p class="warn">${notChecked} item(s) were not checked. Not checked is not the same as nothing found.</p>` : ""}
<table><thead><tr><th>ID</th><th>Package</th><th>Source</th><th>Status</th><th>Collected</th><th>SHA-256</th></tr></thead><tbody>
${v.evidence.map(
	(e) => html`<tr>
<td>${evidenceLink(v, e.id)}</td>
<td>v${e.packageVersion}</td>
<td>${e.source}</td>
<td class="${`status-${e.status}`}">${e.status}${e.reason ? html`<br><span class="muted">${e.reason}</span>` : ""}</td>
<td>${when(e.collectedAt)}</td>
<td><code>${shortHash(e.sha256)}</code></td>
</tr>`,
)}
</tbody></table>`;
}

function analyses(v: CaseView): SafeHtml {
	if (v.analyses.length === 0) return html``;
	return html`<h2>Specialist analyses</h2>
<table><thead><tr><th>Specialist</th><th>Model</th><th>Classification</th><th>Valid claims</th><th>Dropped</th></tr></thead><tbody>
${v.analyses.map(
	(a) => html`<tr>
<td>${a.specialist} <span class="muted">${a.promptVersion}</span></td>
<td><code>${a.model}</code></td>
<td>${a.classification}${a.recommendedTemplate ? html`<br><span class="muted">${a.recommendedTemplate}</span>` : ""}</td>
<td>${a.claims.length}</td>
<td>${a.rejected ? html`<span class="bad">output rejected: ${a.rejected}</span>` : ""}${a.dropped.map((d) => html`<div>${d.reason}</div>`)}</td>
</tr>`,
)}
</tbody></table>`;
}

function decisions(v: CaseView): SafeHtml {
	if (v.approvals.length === 0) return html``;
	return html`<h2>Decisions</h2>
<table><thead><tr><th>When</th><th>Stage</th><th>Decision</th><th>By</th><th>Note</th></tr></thead><tbody>
${v.approvals.map((a) => html`<tr><td>${when(a.decidedAt)}</td><td>${a.stage}</td><td>${a.decision}</td><td>${a.approver}</td><td>${a.note ?? ""}</td></tr>`)}
</tbody></table>`;
}

function auditTrail(v: CaseView): SafeHtml {
	if (v.audit.length === 0) return html``;
	return html`<h2>Audit trail</h2>
<table><thead><tr><th>When</th><th>Actor</th><th>Action</th><th>Detail</th></tr></thead><tbody>
${v.audit.map((e) => html`<tr><td>${when(e.at)}</td><td>${e.actor}</td><td>${e.action}</td><td>${e.detail ? html`<code>${JSON.stringify(e.detail)}</code>` : ""}</td></tr>`)}
</tbody></table>`;
}

export function evidenceDetail(caseId: string, view: EvidenceView): SafeHtml {
	const item = view.item;
	return html`<h1>Evidence <code>${item.id}</code></h1>
<p><a href="${path("cases", caseId)}">Back to the case</a></p>
<dl>
<dt>Source</dt><dd>${item.source}</dd>
<dt>Status</dt><dd class="${`status-${item.status}`}">${item.status}${item.reason ? html` (${item.reason})` : ""}</dd>
<dt>Request</dt><dd><code>${item.request}</code></dd>
<dt>Source version</dt><dd>${item.sourceVersion ?? "–"}</dd>
<dt>Collected</dt><dd>${when(item.collectedAt)}</dd>
<dt>Package</dt><dd>v${item.packageVersion}</dd>
<dt>Stored object</dt><dd><code>${item.r2Key}</code></dd>
<dt>SHA-256</dt><dd><code>${item.sha256}</code></dd>
</dl>
<h2>Summary (what models read)</h2>
<pre>${JSON.stringify(item.summary, null, 2)}</pre>
<h2>Stored response (redacted)${view.truncated ? " – truncated" : ""}</h2>
<pre>${prettyJson(view.raw)}</pre>`;
}
