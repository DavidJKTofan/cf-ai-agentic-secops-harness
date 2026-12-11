// GET/POST /cases/new: an analyst opens a Zero Wire case. The page lists the briefings
// from the Radar API (searchable by CVE ID or keywords) and the managed zones, both read
// by the broker through the orchestrator. The analyst picks a briefing and the zones; the
// orchestrator then snapshots that briefing and its CVE record as untrusted evidence.
//
// The list stays short. Without a search it shows only the briefings updated in the last
// RECENT_DAYS days, PAGE_SIZE to a page, newest update first, and links to Zero Wire for
// the rest. A search covers every date, so an older briefing can still open a case.
import {
	CVE_ID,
	errorMessage,
	isZeroWireBriefingSlug,
	isZoneId,
	log,
	ZERO_WIRE_PREFIX,
	zeroWireBriefingUrl,
	type ManagedZone,
	type OpenCaseInput,
	type RadarBriefingListItem,
	type RadarBriefingsBody,
	type RadarBriefingsQuery,
} from "@secops/shared";
import type { Identity } from "../access.ts";
import { cases } from "../cases-client.ts";
import { isSameOrigin, readForm, redirect } from "../http.ts";
import { html, path, type SafeHtml } from "../ui/html.ts";
import { errorPage, page } from "../ui/layout.ts";
import { ext } from "../ui/links.ts";

const MAX_FORM_BYTES = 8 * 1024;
const MAX_ZONES = 10;
const MAX_HOURS = 7 * 24;
const MINUTE_MS = 60_000;
const DAY_MS = 86_400_000;
/** Radar lists at most 100 briefings per request. The page reads them once, newest update first, then filters and pages them. */
const LIST_LIMIT = 100;
const MAX_QUERY = 200;
/** Without a search, the list shows briefings updated in the last 7 days: today and the 6 days before (UTC). */
export const RECENT_DAYS = 7;
export const PAGE_SIZE = 5;
const MAX_PAGE = Math.ceil(LIST_LIMIT / PAGE_SIZE);
const SHOWN_CVES = 3;
const DATE = /^\d{4}-\d{2}-\d{2}$/;

export interface ZeroWireValues {
	/** The picked radio: "<slug> <CVE ID>". */
	briefing: string;
	zones: string[];
	hours: string;
	/** The search the list was filtered by, kept across a failed submission. */
	q: string;
	/** The page of the list, kept across a failed submission. */
	page: number;
}

export type ZeroWireParse = { ok: true; inputs: OpenCaseInput[] } | { ok: false; errors: string[]; values: ZeroWireValues };

/** The search box as a Radar query: a CVE ID filters by CVE, other text (2–200 characters) searches by meaning and keywords. */
export function briefingQuery(q: string): RadarBriefingsQuery {
	const text = q.trim();
	const cve = text.toUpperCase();
	if (CVE_ID.test(cve)) return { cve, limit: LIST_LIMIT };
	if (text.length >= 2 && text.length <= MAX_QUERY) return { query: text, limit: LIST_LIMIT };
	return { limit: LIST_LIMIT };
}

/** A 1-based page number from the query string or the form. Anything else is page 1. */
export function pageNumber(raw: string | null | undefined): number {
	const n = Number(raw);
	return Number.isInteger(n) && n >= 1 ? Math.min(n, MAX_PAGE) : 1;
}

/** The CVE a case on this briefing is about: the one searched for, if the briefing lists it, else the briefing's first. */
export function caseCve(briefing: Pick<RadarBriefingListItem, "cves">, searched: string | undefined): string | null {
	if (searched && briefing.cves.includes(searched)) return searched;
	return briefing.cves.find((c) => CVE_ID.test(c)) ?? null;
}

/** The day a briefing was last updated (YYYY-MM-DD), or published if it was never updated. */
function lastUpdate(briefing: RadarBriefingListItem): string | null {
	const date = briefing.dateModified ?? briefing.datePublished;
	return date && DATE.test(date) ? date : null;
}

/** The first day (YYYY-MM-DD, UTC) a briefing must have been updated on to be listed without a search. */
export function recentSince(now: number): string {
	return new Date(now - (RECENT_DAYS - 1) * DAY_MS).toISOString().slice(0, 10);
}

/** The briefings to page through: valid slugs, newest update first, and without a search only those updated since `recentSince`. */
export function briefingsToShow(briefings: RadarBriefingListItem[], searching: boolean, now: number): RadarBriefingListItem[] {
	const since = recentSince(now);
	return briefings
		.filter((b) => isZeroWireBriefingSlug(b.slug) && (searching || (lastUpdate(b) ?? "") >= since))
		.sort((a, b) => (lastUpdate(b) ?? "").localeCompare(lastUpdate(a) ?? ""));
}

export function readValues(form: URLSearchParams): ZeroWireValues {
	return {
		briefing: (form.get("briefing") ?? "").trim(),
		zones: form
			.getAll("zone")
			.map((z) => z.trim().toLowerCase())
			.filter(Boolean),
		hours: (form.get("hours") ?? "24").trim(),
		q: (form.get("q") ?? "").trim().slice(0, MAX_QUERY),
		page: pageNumber(form.get("page")),
	};
}

export function parseZeroWireForm(form: URLSearchParams, openedBy: string, now: number): ZeroWireParse {
	const values = readValues(form);
	const errors: string[] = [];
	const [slug = "", cve = "", ...rest] = values.briefing.split(" ");
	const cveId = cve.toUpperCase();
	if (values.briefing === "") errors.push("Pick a briefing.");
	else if (rest.length > 0 || !isZeroWireBriefingSlug(slug) || !CVE_ID.test(cveId)) errors.push("That briefing choice is not valid. Pick a briefing from the list.");
	const zones = [...new Set(values.zones)];
	const badZones = zones.filter((z) => !isZoneId(z));
	if (zones.length === 0) errors.push("Pick at least one zone.");
	else if (badZones.length > 0) errors.push(`Not a zone ID (32 hex characters): ${badZones.slice(0, 3).join(", ")}.`);
	else if (zones.length > MAX_ZONES) errors.push(`At most ${MAX_ZONES} zones per submission.`);
	const hours = Number(values.hours);
	if (!Number.isInteger(hours) || hours < 1 || hours > MAX_HOURS) errors.push(`Look back between 1 and ${MAX_HOURS} hours.`);
	if (errors.length > 0) return { ok: false, errors, values };

	const end = Math.floor(now / MINUTE_MS) * MINUTE_MS;
	const window = { start: new Date(end - hours * 3_600_000).toISOString(), end: new Date(end).toISOString() };
	const briefingUrl = zeroWireBriefingUrl(slug);
	return {
		ok: true,
		inputs: zones.map((zoneId) => ({
			zoneId,
			trigger: "zero_wire",
			ref: `zero-wire:${cveId}`,
			openedBy,
			window,
			zeroWire: { cveId, briefingUrl },
		})),
	};
}

export type Loaded<T> = { ok: true; value: T } | { ok: false; reason: string };

export interface ZeroWireChoices {
	briefings: Loaded<RadarBriefingsBody>;
	zones: Loaded<ManagedZone[]>;
}

export interface ZeroWireFormView extends ZeroWireChoices {
	q: string;
	/** The requested page of the list; the page clamps it to the pages there are. */
	page: number;
	/** The clock the 7-day window is counted from. */
	now: number;
	values?: Partial<ZeroWireValues>;
	errors?: string[];
}

/** The briefings and the managed zones, read together. A failure of either is shown on the page, never thrown. */
export async function loadChoices(env: Env, q: string): Promise<ZeroWireChoices> {
	const rpc = cases(env);
	const [briefings, zones] = await Promise.allSettled([rpc.listZeroWireBriefings(briefingQuery(q)), rpc.managedZones()]);
	return {
		briefings:
			briefings.status === "rejected"
				? { ok: false, reason: errorMessage(briefings.reason) }
				: briefings.value.available && briefings.value.body
					? { ok: true, value: briefings.value.body }
					: { ok: false, reason: briefings.value.reason ?? "the briefing list is unavailable" },
		zones: zones.status === "rejected" ? { ok: false, reason: errorMessage(zones.reason) } : { ok: true, value: zones.value },
	};
}

/** The list's URL for a search and a page. */
export function newCaseHref(q: string, pageNo: number): string {
	const params = new URLSearchParams();
	if (q) params.set("q", q);
	if (pageNo > 1) params.set("page", String(pageNo));
	const query = params.toString();
	return query ? `/cases/new?${query}` : "/cases/new";
}

function daysAgo(date: string, now: number): string {
	const days = Math.round((Date.parse(`${new Date(now).toISOString().slice(0, 10)}T00:00:00Z`) - Date.parse(`${date}T00:00:00Z`)) / DAY_MS);
	if (!Number.isFinite(days) || days <= 0) return "today";
	return days === 1 ? "yesterday" : `${days} days ago`;
}

function actionLabel(action: string): string {
	return action.charAt(0).toUpperCase() + action.slice(1).toLowerCase();
}

function stepHead(n: number, title: string, id: string): SafeHtml {
	return html`<div class="step-head"><span class="step-num" aria-hidden="true">${n}</span><h2 id="${id}">${title}</h2></div>`;
}

function cveChips(cves: string[], caseCveId: string | null): SafeHtml {
	if (cves.length === 0) return html`<span class="muted">No CVE listed</span>`;
	const more = cves.length - SHOWN_CVES;
	return html`<span class="cve-list">${cves.slice(0, SHOWN_CVES).map((c) => html`<code${c === caseCveId && cves.length > 1 ? html` class="case-cve"` : ""}>${c}</code>`)}${more > 0 ? html`<span class="muted">+${more} more</span>` : ""}</span>`;
}

function briefingChoice(briefing: RadarBriefingListItem, searched: string | undefined, selected: string | undefined, only: boolean, now: number): SafeHtml {
	const cve = caseCve(briefing, searched);
	const value = cve ? `${briefing.slug} ${cve}` : "";
	const checked = cve !== null && (selected === undefined ? only : selected === value);
	const date = lastUpdate(briefing);
	return html`<label class="briefing${cve ? "" : " disabled"}"><input type="radio" name="briefing" form="open-case" value="${value}" required${checked ? html` checked` : ""}${cve ? "" : html` disabled`}>
<span class="briefing-body">
<span class="briefing-head"><span class="briefing-title">${briefing.title}</span>${date ? html`<span class="briefing-date">Updated <time datetime="${date}">${date}</time>, ${daysAgo(date, now)}</span>` : ""}</span>
${briefing.summary ? html`<span class="briefing-summary">${briefing.summary}</span>` : ""}
<span class="briefing-tags">${cveChips(briefing.cves, cve)}${briefing.mainAction ? html`<span class="badge outline">${actionLabel(briefing.mainAction)}</span>` : ""}${
		briefing.mitigationAvailable ? html`<span class="badge good">Cloudflare mitigation</span>` : html`<span class="badge outline">No Cloudflare mitigation yet</span>`
	}${ext(zeroWireBriefingUrl(briefing.slug), "On Radar")}</span>
${cve && briefing.cves.length > 1 ? html`<span class="briefing-note">The case will be about <strong>${cve}</strong>${searched ? "" : html`, the first CVE listed. Search for another CVE to pick it`}.</span>` : ""}
${cve ? "" : html`<span class="briefing-note">A case needs a CVE ID, so this briefing cannot open one.</span>`}</span></label>`;
}

function briefingPager(q: string, pageNo: number, pages: number): SafeHtml | "" {
	if (pages <= 1) return "";
	return html`<nav class="pager" aria-label="Briefing pages">
${pageNo > 1 ? html`<a class="btn" rel="prev" href="${newCaseHref(q, pageNo - 1)}">← Newer</a>` : html`<span class="btn" aria-disabled="true">← Newer</span>`}
<span class="muted small">Page ${pageNo} of ${pages}</span>
${pageNo < pages ? html`<a class="btn" rel="next" href="${newCaseHref(q, pageNo + 1)}">Older →</a>` : html`<span class="btn" aria-disabled="true">Older →</span>`}
</nav>`;
}

/** Step 1: the search, then one page of briefings. */
function briefingStep(view: ZeroWireFormView): { content: SafeHtml; usable: boolean; page: number } {
	const search = briefingQuery(view.q);
	const searching = search.cve !== undefined || search.query !== undefined;
	const zeroWire = ext(ZERO_WIRE_PREFIX, "every briefing on Zero Wire", "ext inline");
	const head = html`${stepHead(1, "Pick a briefing", "pick-briefing")}
<form class="search" method="get" action="/cases/new" role="search"><label>Search briefings <input name="q" type="search" maxlength="${MAX_QUERY}" placeholder="A CVE ID, or keywords such as nginx" value="${view.q}"></label><button type="submit">Search</button>${view.q ? html`<a class="btn" href="/cases/new">Clear</a>` : ""}</form>
<p class="step-note muted">${
		searching
			? html`Briefings matching <strong>${view.q}</strong>, from every date, newest update first.`
			: html`Only briefings updated in the last ${RECENT_DAYS} days are shown, newest first. To find an older one, search by CVE ID or keyword, or browse ${zeroWire}.`
	}</p>`;

	if (!view.briefings.ok) {
		return {
			content: html`${head}<div class="banner bad"><div>Could not list the Zero Wire briefings: ${view.briefings.reason}</div><div class="muted">The broker reads them from the Radar API with its read token, which needs <strong>Account › Radar: Read</strong>. See API tokens in DEPLOYMENT.md.</div></div>`,
			usable: false,
			page: 1,
		};
	}
	const fetched = view.briefings.value.briefings;
	const shown = briefingsToShow(fetched, searching, view.now);
	if (shown.length === 0) {
		return {
			content: html`${head}<div class="banner info">${
				searching
					? html`No Zero Wire briefing matches <strong>${view.q}</strong>. <a href="/cases/new">Show recent briefings</a>.`
					: html`No Zero Wire briefing was updated in the last ${RECENT_DAYS} days. Search by CVE ID or keyword to find an older one, or browse ${zeroWire}.`
			}</div>`,
			usable: false,
			page: 1,
		};
	}

	const pages = Math.ceil(shown.length / PAGE_SIZE);
	const pageNo = Math.min(Math.max(view.page, 1), pages);
	const onPage = shown.slice((pageNo - 1) * PAGE_SIZE, pageNo * PAGE_SIZE);
	const from = (pageNo - 1) * PAGE_SIZE + 1;
	const to = from + onPage.length - 1;
	// Radar returned its limit and more match: say the list is cut, rather than imply it is complete.
	const since = recentSince(view.now);
	const cut = view.briefings.value.totalCount > fetched.length && (searching || fetched.every((b) => (lastUpdate(b) ?? "") >= since));
	const selectable = shown.filter((b) => caseCve(b, search.cve) !== null);
	return {
		content: html`${head}
<p class="list-meta">Showing ${from}–${to} of ${shown.length} ${shown.length === 1 ? "briefing" : "briefings"}${cut ? html`, the ${LIST_LIMIT} most recently updated. Narrow the search to see others` : ""}.</p>
<fieldset class="briefings"><legend class="sr-only">Briefing</legend>
${onPage.map((b) => briefingChoice(b, search.cve, view.values?.briefing || undefined, selectable.length === 1 && onPage.includes(selectable[0]!), view.now))}
</fieldset>
${briefingPager(view.q, pageNo, pages)}`,
		usable: selectable.length > 0,
		page: pageNo,
	};
}

/** Step 2: the managed zones, and how to add one. */
function zoneStep(view: ZeroWireFormView): { content: SafeHtml; usable: boolean } {
	const head = html`${stepHead(2, "Choose zones", "pick-zones")}
<p class="step-note muted">The list holds the zones in <code>SECOPS_MANAGED_ZONES</code>: the broker reads and changes no other zone. To add one, add its zone ID to that setting and redeploy, and make sure the broker's API tokens cover it. One case per zone, at most ${MAX_ZONES} at once.</p>`;
	if (!view.zones.ok) return { content: html`${head}<div class="banner bad">Could not list the managed zones: ${view.zones.reason}</div>`, usable: false };
	const zones = view.zones.value.filter((z) => isZoneId(z.id));
	if (zones.length === 0) {
		return {
			content: html`${head}<div class="banner warn">No managed zones. Set <code>SECOPS_MANAGED_ZONES</code> on the broker: the harness reads and changes only those zones.</div>`,
			usable: false,
		};
	}
	const picked = view.values?.zones;
	const tick = (id: string) => (picked ? picked.includes(id) : zones.length <= MAX_ZONES);
	return {
		content: html`${head}
<fieldset class="pick"><legend class="sr-only">Zones</legend>
${zones.map(
	(z) =>
		html`<label class="choice"><input type="checkbox" name="zone" value="${z.id}"${tick(z.id) ? html` checked` : ""}><span class="choice-body"><span class="choice-title">${z.name ?? z.id}</span>${z.name ? html`<code class="muted">${z.id}</code>` : ""}</span></label>`,
)}
</fieldset>`,
		usable: true,
	};
}

export function zeroWireForm(view: ZeroWireFormView): SafeHtml {
	const errors = view.errors ?? [];
	const briefings = briefingStep(view);
	const zones = zoneStep(view);
	const usable = briefings.usable && zones.usable;
	return html`<p class="crumbs"><a href="/cases">← Cases</a></p>
<h1>New Zero Wire case</h1>
<p class="muted lede">Pick a briefing from ${ext(ZERO_WIRE_PREFIX, "Zero Wire")} on Cloudflare Radar and the zones to check. The harness reads the briefing and its CVE record from the Radar API, stores them as untrusted evidence and checks each zone for exposure. Nothing changes until a proposal is approved.</p>
${errors.length > 0 ? html`<div class="banner bad" role="alert">${errors.map((e) => html`<div>${e}</div>`)}</div>` : ""}
<div class="new-case">
<section class="card step" aria-labelledby="pick-briefing">
${briefings.content}
</section>
<form id="open-case" class="card step step-side" method="post" action="/cases/new" aria-labelledby="pick-zones">
<input type="hidden" name="q" value="${view.q}"><input type="hidden" name="page" value="${briefings.page}">
${zones.content}
${stepHead(3, "Look back", "pick-window")}
<label>Hours of traffic to check (1–${MAX_HOURS}) <input name="hours" type="number" min="1" max="${MAX_HOURS}" value="${view.values?.hours ?? "24"}"></label>
<div class="actions"><button type="submit"${usable ? "" : html` disabled`}>Open case</button><a class="btn" href="/cases">Cancel</a></div>
<p class="muted small flush">After you submit, the case page follows collection and analysis live.</p>
</form>
</div>`;
}

export async function handleZeroWire(request: Request, env: Env, identity: Identity): Promise<Response> {
	const email = identity.email;
	if (request.method === "GET") {
		const params = new URL(request.url).searchParams;
		const q = (params.get("q") ?? "").trim().slice(0, MAX_QUERY);
		const view = { q, page: pageNumber(params.get("page")), now: Date.now(), ...(await loadChoices(env, q)) };
		return page("New Zero Wire case", zeroWireForm(view), { email, nav: "new" });
	}
	if (!isSameOrigin(request)) return errorPage(403, "Forbidden", "Forms must be submitted from this site.", email);
	const form = await readForm(request, MAX_FORM_BYTES);
	if (!form) return errorPage(400, "Bad request", "Expected a form submission.", email);
	const parsed = parseZeroWireForm(form, email, Date.now());
	if (!parsed.ok) {
		const { q, page: pageNo } = parsed.values;
		const view = { q, page: pageNo, now: Date.now(), ...(await loadChoices(env, q)), values: parsed.values, errors: parsed.errors };
		return page("New Zero Wire case", zeroWireForm(view), { status: 400, email, nav: "new" });
	}

	const rpc = cases(env);
	const opened: string[] = [];
	try {
		for (const input of parsed.inputs) opened.push((await rpc.openCase(input)).caseId);
	} catch (err) {
		log.error("could not open a Zero Wire case", { worker: "gateway", error: errorMessage(err), opened: opened.length });
		const message = `Could not open every case (${opened.length} of ${parsed.inputs.length} opened): ${errorMessage(err)}`;
		const values = readValues(form);
		const view = { q: values.q, page: values.page, now: Date.now(), ...(await loadChoices(env, values.q)), values, errors: [message] };
		return page("New Zero Wire case", zeroWireForm(view), { status: 502, email, nav: "new" });
	}
	log.info("Zero Wire cases opened", { worker: "gateway", openedBy: email, cases: opened });
	// One zone: its case page. Several: the list, filtered to this CVE, which follows them live.
	return redirect(opened.length === 1 ? path("cases", opened[0]!) : `/cases?q=${encodeURIComponent(parsed.inputs[0]!.ref)}`);
}
