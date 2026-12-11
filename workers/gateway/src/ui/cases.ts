// GET /cases: search, filter and page through cases, newest first. Everything is in the
// query string (a GET form, keyset cursors), so a filtered view can be bookmarked or shared,
// and the page reloads itself while a case on it is still being collected or analyzed.
import {
	CASE_LIST_TOTAL_CAP,
	CASE_OUTCOMES,
	CASE_STATUSES,
	CASE_TRIGGERS,
	CLASSIFICATIONS,
	type CaseListPage,
	type CaseListQuery,
	type CaseSummary,
} from "@secops/shared";
import { html, path, when, type SafeHtml } from "./html.ts";
import { ago, classificationBadge, CLASSIFICATION_LABELS, isWorking, OUTCOME_LABELS, outcomeBadge, STATUS_LABELS, statusBadge, TRIGGER_LABELS } from "./labels.ts";

export const PAGE_SIZES = [25, 50, 100] as const;
export const DEFAULT_PAGE_SIZE = 50;
/** How often the list reloads while a case on it is collecting or analyzing. */
export const LIST_REFRESH_SECONDS = 10;

export interface CasesView {
	page: CaseListPage;
	/** The filters and cursor the page was listed with (already validated). */
	query: CaseListQuery;
	/** The viewer paused automatic reloads (?live=0). */
	paused: boolean;
	/** A one-off message, for example after a case was deleted. */
	notice?: { kind: "good" | "bad"; message: string };
	now?: number;
}

type FilterKey = "q" | "status" | "trigger" | "outcome" | "classification" | "zoneId";
const FILTER_KEYS: FilterKey[] = ["q", "status", "trigger", "outcome", "classification", "zoneId"];

/** A link to the list with these filters, page size and cursor. Defaults are left out. */
export function listHref(query: CaseListQuery, opts: { paused?: boolean; cursor?: { before?: string; after?: string } } = {}): string {
	const params = new URLSearchParams();
	for (const key of FILTER_KEYS) {
		const value = query[key];
		if (value) params.set(key, value);
	}
	if (query.limit && query.limit !== DEFAULT_PAGE_SIZE) params.set("limit", String(query.limit));
	if (opts.cursor?.before) params.set("before", opts.cursor.before);
	else if (opts.cursor?.after) params.set("after", opts.cursor.after);
	if (opts.paused) params.set("live", "0");
	const qs = params.toString();
	return qs ? `/cases?${qs}` : "/cases";
}

const filtersOf = (q: CaseListQuery): CaseListQuery => {
	const out: CaseListQuery = {};
	for (const key of FILTER_KEYS) if (q[key]) (out as Record<string, string>)[key] = q[key]!;
	if (q.limit) out.limit = q.limit;
	return out;
};

const hasFilters = (q: CaseListQuery) => FILTER_KEYS.some((k) => q[k]);

function option(value: string, label: string, selected: string | undefined): SafeHtml {
	return html`<option value="${value}"${value === (selected ?? "") ? html` selected` : ""}>${label}</option>`;
}

function filterForm(q: CaseListQuery, paused: boolean): SafeHtml {
	return html`<form class="filters" method="get" action="/cases" role="search">
<label class="search">Search <input type="search" name="q" value="${q.q ?? ""}" maxlength="100" placeholder="Case ID, zone ID, CVE or reference, opener" autocomplete="off"></label>
<label>Status <select name="status">
${option("", "Any status", q.status)}
${option("active", "Active (not closed)", q.status)}
${option("awaiting_decision", "Waiting for a decision", q.status)}
<optgroup label="Exact status">${CASE_STATUSES.map((s) => option(s, STATUS_LABELS[s], q.status))}</optgroup>
</select></label>
<label>Trigger <select name="trigger">${option("", "Any trigger", q.trigger)}${CASE_TRIGGERS.map((t) => option(t, TRIGGER_LABELS[t], q.trigger))}</select></label>
<label>Classification <select name="classification">${option("", "Any classification", q.classification)}${CLASSIFICATIONS.map((c) => option(c, CLASSIFICATION_LABELS[c].label, q.classification))}</select></label>
<label>Outcome <select name="outcome">${option("", "Any outcome", q.outcome)}${CASE_OUTCOMES.map((o) => option(o, OUTCOME_LABELS[o].label, q.outcome))}</select></label>
<div class="filter-actions">
<label class="sr-only" for="limit">Page size</label>
<select id="limit" name="limit" aria-label="Cases per page">${PAGE_SIZES.map((n) => option(String(n), `${n} / page`, String(q.limit ?? DEFAULT_PAGE_SIZE)))}</select>
${q.zoneId ? html`<input type="hidden" name="zoneId" value="${q.zoneId}">` : ""}
${paused ? html`<input type="hidden" name="live" value="0">` : ""}
<button type="submit">Apply</button>
${hasFilters(q) ? html`<a class="btn" href="/cases">Reset</a>` : ""}
</div>
</form>`;
}

function quickFilters(q: CaseListQuery): SafeHtml {
	const chips: Array<{ label: string; query: CaseListQuery }> = [
		{ label: "All cases", query: {} },
		{ label: "Active", query: { status: "active" } },
		{ label: "Waiting for a decision", query: { status: "awaiting_decision" } },
		{ label: "Closed", query: { status: "closed" } },
		{ label: "Zero Wire", query: { trigger: "zero_wire" } },
		{ label: "Attacks found", query: { classification: "exploit_attempt" } },
	];
	const current = JSON.stringify(Object.fromEntries(FILTER_KEYS.filter((k) => q[k]).map((k) => [k, q[k]])));
	return html`<nav class="quick" aria-label="Quick filters">${chips.map((c) => {
		const isCurrent = JSON.stringify(c.query) === current;
		return html`<a href="${listHref({ ...c.query, ...(q.limit ? { limit: q.limit } : {}) })}"${isCurrent ? html` aria-current="true"` : ""}>${c.label}</a>`;
	})}</nav>`;
}

function row(c: CaseSummary, now: number): SafeHtml {
	return html`<tr>
<td data-label="Case"><a href="${path("cases", c.id)}"><code>${c.id.slice(0, 8)}</code></a><span class="sub" title="${c.ref}">${c.ref}</span></td>
<td data-label="Status">${statusBadge(c.status)}</td>
<td data-label="Finding">${classificationBadge(c.classification)}</td>
<td data-label="Outcome">${outcomeBadge(c.outcome)}</td>
<td data-label="Trigger" class="nowrap">${TRIGGER_LABELS[c.trigger]}</td>
<td data-label="Zone"><a href="${listHref({ zoneId: c.zoneId })}" title="${`All cases for zone ${c.zoneId}`}"><code>${c.zoneId.slice(0, 8)}…</code></a></td>
<td data-label="Opened by" class="opener" title="${c.openedBy}">${c.openedBy}</td>
<td data-label="Opened" class="nowrap"><span title="${when(c.createdAt)}">${ago(c.createdAt, now)}</span><span class="sub">${c.createdAt.slice(0, 16).replace("T", " ")} UTC</span></td>
</tr>`;
}

function pager(view: CasesView): SafeHtml {
	const { page, query, paused } = view;
	const filters = filtersOf(query);
	const onFirst = page.newer === null;
	return html`<nav class="pager" aria-label="Pages">
<div class="actions">
${onFirst ? html`<span class="btn" aria-disabled="true">← Newest</span>` : html`<a class="btn" href="${listHref(filters, { paused })}">« Newest</a>`}
${page.newer ? html`<a class="btn" rel="prev" href="${listHref(filters, { paused, cursor: { after: page.newer } })}">← Newer</a>` : ""}
</div>
${page.older ? html`<a class="btn" rel="next" href="${listHref(filters, { paused, cursor: { before: page.older } })}">Older →</a>` : html`<span class="btn" aria-disabled="true">Older →</span>`}
</nav>`;
}

/** The list page, and how soon it should reload (undefined: it should not). */
export function casesList(view: CasesView): { content: SafeHtml; refreshSeconds?: number } {
	const { page, query, paused } = view;
	const now = view.now ?? Date.now();
	const working = page.cases.filter((c) => isWorking(c.status)).length;
	const live = working > 0 && !paused;
	const total = page.totalCapped ? `${CASE_LIST_TOTAL_CAP.toLocaleString("en-US")}+` : page.total.toLocaleString("en-US");
	const filtered = hasFilters(query);
	const liveNote =
		working === 0
			? ""
			: paused
				? html`<span>Automatic refresh paused. <a href="${listHref(filtersOf(query), { cursor: query })}">Resume</a></span>`
				: html`<span class="live"><span class="pulse" aria-hidden="true"></span>Live: ${working} case(s) in progress, refreshing every ${LIST_REFRESH_SECONDS}s. <a href="${listHref(filtersOf(query), { paused: true, cursor: query })}">Pause</a></span>`;

	const body =
		page.cases.length === 0
			? html`<div class="card empty">${
					filtered
						? html`<p>No cases match these filters.</p><p><a class="btn" href="/cases">Clear filters</a></p>`
						: query.before || query.after
							? html`<p>No more cases.</p><p><a class="btn" href="/cases">Back to the newest</a></p>`
							: html`<p>No cases yet.</p><p>Cases open from alerts, the weekly schedule, or a Zero Wire briefing you pick.</p><p><a class="btn primary" href="/cases/new">Open a Zero Wire case</a></p>`
				}</div>`
			: html`<div class="table-wrap"><table class="cases-table stack-table">
<thead><tr><th scope="col">Case</th><th scope="col">Status</th><th scope="col">Finding</th><th scope="col">Outcome</th><th scope="col">Trigger</th><th scope="col">Zone</th><th scope="col">Opened by</th><th scope="col">Opened</th></tr></thead>
<tbody>${page.cases.map((c) => row(c, now))}</tbody>
</table></div>
${pager(view)}`;

	const content = html`<div class="page-head"><h1>Cases</h1><a class="btn primary" href="/cases/new">+ New Zero Wire case</a></div>
${view.notice ? html`<div class="banner ${view.notice.kind}">${view.notice.message}</div>` : ""}
<div class="card">${filterForm(query, paused)}${quickFilters(query)}</div>
${query.zoneId ? html`<div class="banner info">Showing cases for zone <code>${query.zoneId}</code>. <a href="${listHref({ ...filtersOf(query), zoneId: undefined })}">Show every zone</a></div>` : ""}
<div class="list-meta"><span>${page.cases.length > 0 ? html`Showing ${page.cases.length} of ${total} ${filtered ? "matching " : ""}case(s)` : html`${total} ${filtered ? "matching " : ""}case(s)`}</span>${liveNote}</div>
${body}`;
	return { content, ...(live ? { refreshSeconds: LIST_REFRESH_SECONDS } : {}) };
}
