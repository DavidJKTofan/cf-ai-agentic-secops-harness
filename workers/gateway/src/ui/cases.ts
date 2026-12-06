// GET /cases: the most recent cases.
import type { CaseSummary } from "@secops/shared";
import { html, path, when, type SafeHtml } from "./html.ts";

export function casesList(list: CaseSummary[]): SafeHtml {
	if (list.length === 0) {
		return html`<h1>Cases</h1><p class="muted">No cases yet. Cases open from alerts, the weekly schedule, or a <a href="/cases/new">Zero Wire case</a>.</p>`;
	}
	return html`<h1>Cases</h1>
<table>
<thead><tr><th>Case</th><th>Zone</th><th>Trigger</th><th>Reference</th><th>Status</th><th>Outcome</th><th>Opened by</th><th>Opened</th></tr></thead>
<tbody>
${list.map(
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
</table>`;
}
