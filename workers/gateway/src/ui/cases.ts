// GET /cases: the most recent cases, a page at a time. ?before=<case ID> shows the page
// of cases older than that one.
import type { CaseSummary } from "@secops/shared";
import { html, path, when, type SafeHtml } from "./html.ts";

export const CASES_PAGE = 100;

export interface CasesPage {
	/** Up to CASES_PAGE + 1 cases: one more than shown means there is an older page. */
	list: CaseSummary[];
	/** True on any page after the first. */
	older: boolean;
}

export function casesList({ list, older }: CasesPage): SafeHtml {
	if (list.length === 0) {
		return older
			? html`<h1>Cases</h1><p class="muted">No older cases. <a href="/cases">Back to the newest</a>.</p>`
			: html`<h1>Cases</h1><p class="muted">No cases yet. Cases open from alerts, the weekly schedule, or a <a href="/cases/new">Zero Wire case</a>.</p>`;
	}
	const shown = list.slice(0, CASES_PAGE);
	const next = list.length > CASES_PAGE ? shown[shown.length - 1]!.id : null;
	return html`<h1>Cases</h1>
<table>
<thead><tr><th>Case</th><th>Zone</th><th>Trigger</th><th>Reference</th><th>Status</th><th>Outcome</th><th>Opened by</th><th>Opened</th></tr></thead>
<tbody>
${shown.map(
	(c) => html`<tr>
<td><a href="${path("cases", c.id)}"><code>${c.id.slice(0, 8)}</code></a></td>
<td><code>${c.zoneId.slice(0, 8)}…</code></td>
<td>${c.trigger}</td>
<td>${c.ref}</td>
<td>${c.status === "awaiting_approval" || c.status === "awaiting_next_stage" ? html`<strong>${c.status}</strong>` : c.status}</td>
<td>${c.outcome ?? "–"}</td>
<td>${c.openedBy}</td>
<td>${when(c.createdAt)}</td>
</tr>`,
)}
</tbody>
</table>
<p>${older ? html`<a href="/cases">Newest cases</a>` : ""}${older && next ? " · " : ""}${next ? html`<a href="/cases?before=${next}">Older cases</a>` : ""}</p>`;
}
