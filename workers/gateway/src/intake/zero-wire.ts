// GET/POST /cases/new: an analyst opens a Zero Wire case. The page lists the briefings
// from the Radar API (searchable by CVE ID or keywords) and the managed zones, both read
// by the broker through the orchestrator. The analyst picks a briefing and the zones; the
// orchestrator then snapshots that briefing and its CVE record as untrusted evidence.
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
/** Radar lists at most 100 at once; 50 covers every briefing today, newest update first. */
const LIST_LIMIT = 50;
const MAX_QUERY = 200;

export interface ZeroWireValues {
	/** The picked radio: "<slug> <CVE ID>". */
	briefing: string;
	zones: string[];
	hours: string;
	/** The search the list was filtered by, kept across a failed submission. */
	q: string;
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

/** The CVE a case on this briefing is about: the one searched for, if the briefing lists it, else the briefing's first. */
export function caseCve(briefing: Pick<RadarBriefingListItem, "cves">, searched: string | undefined): string | null {
	if (searched && briefing.cves.includes(searched)) return searched;
	return briefing.cves.find((c) => CVE_ID.test(c)) ?? null;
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

function cveList(cves: string[]): string {
	if (cves.length === 0) return "No CVE listed";
	return cves.length > 3 ? `${cves.slice(0, 3).join(", ")} and ${cves.length - 3} more` : cves.join(", ");
}

function briefingChoice(briefing: RadarBriefingListItem, searched: string | undefined, selected: string | undefined, only: boolean): SafeHtml {
	const cve = caseCve(briefing, searched);
	const value = cve ? `${briefing.slug} ${cve}` : "";
	const checked = cve !== null && (selected === undefined ? only : selected === value);
	return html`<label class="choice${cve ? "" : " disabled"}"><input type="radio" name="briefing" value="${value}" required${checked ? html` checked` : ""}${cve ? "" : html` disabled`}>
<span class="choice-body"><span class="choice-title">${briefing.title}</span>
<span class="muted">${cveList(briefing.cves)}${briefing.dateModified ? ` · updated ${briefing.dateModified}` : ""}</span>
<span class="choice-tags">${briefing.mainAction ? html`<span class="badge outline">${briefing.mainAction}</span>` : ""}${
		briefing.mitigationAvailable ? html`<span class="badge good">Cloudflare mitigation</span>` : html`<span class="badge outline">No Cloudflare mitigation yet</span>`
	}${ext(zeroWireBriefingUrl(briefing.slug), "On Radar")}</span>
${briefing.summary ? html`<span class="muted">${briefing.summary}</span>` : ""}
${cve && briefing.cves.length > 1 ? html`<span class="muted">The case will be about <strong>${cve}</strong>${searched ? "" : html`, the first CVE listed; search for another CVE to pick it`}.</span>` : ""}
${cve ? "" : html`<span class="muted">A case needs a CVE ID, so this briefing cannot open one.</span>`}</span></label>`;
}

function briefingPicker(view: ZeroWireFormView): { content: SafeHtml; usable: boolean } {
	if (!view.briefings.ok) {
		return {
			content: html`<div class="banner bad"><div>Could not list the Zero Wire briefings: ${view.briefings.reason}</div><div class="muted">The broker reads them from the Radar API with its read token, which needs <strong>Account › Radar: Read</strong>. See API tokens in the README.</div></div>`,
			usable: false,
		};
	}
	const { briefings, totalCount } = view.briefings.value;
	const shown = briefings.filter((b) => isZeroWireBriefingSlug(b.slug));
	if (shown.length === 0) {
		return {
			content: html`<div class="banner info">${view.q ? html`No Zero Wire briefing matches <strong>${view.q}</strong>. <a href="/cases/new">Show all briefings</a>.` : "Radar lists no Zero Wire briefing."}</div>`,
			usable: false,
		};
	}
	const searched = briefingQuery(view.q).cve;
	const selectable = shown.filter((b) => caseCve(b, searched) !== null);
	const count = totalCount > shown.length ? ` (${shown.length} of ${totalCount})` : "";
	return {
		content: html`<fieldset class="pick"><legend>Briefing${view.q ? html` matching <strong>${view.q}</strong>` : ", newest update first"}${count}</legend>
${shown.map((b) => briefingChoice(b, searched, view.values?.briefing || undefined, selectable.length === 1))}
</fieldset>`,
		usable: selectable.length > 0,
	};
}

function zonePicker(view: ZeroWireFormView): { content: SafeHtml; usable: boolean } {
	if (!view.zones.ok) return { content: html`<div class="banner bad">Could not list the managed zones: ${view.zones.reason}</div>`, usable: false };
	const zones = view.zones.value.filter((z) => isZoneId(z.id));
	if (zones.length === 0) {
		return {
			content: html`<div class="banner warn">No managed zones. Set <code>SECOPS_MANAGED_ZONES</code> on the broker: the harness reads and changes only those zones.</div>`,
			usable: false,
		};
	}
	const picked = view.values?.zones;
	const tick = (id: string) => (picked ? picked.includes(id) : zones.length <= MAX_ZONES);
	return {
		content: html`<fieldset class="pick"><legend>Zones (at most ${MAX_ZONES} per case submission)</legend>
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
	const briefings = briefingPicker(view);
	const zones = zonePicker(view);
	const usable = briefings.usable && zones.usable;
	return html`<p class="crumbs"><a href="/cases">← Cases</a></p>
<h1>New Zero Wire case</h1>
<p class="muted">Pick a briefing from ${ext(ZERO_WIRE_PREFIX, "Zero Wire")} on Cloudflare Radar and the zones to check. The harness reads the briefing and its CVE record from the Radar API, stores them as untrusted evidence and checks each zone for exposure. Nothing changes until a proposal is approved. After you submit, the case page follows collection and analysis live.</p>
${errors.length > 0 ? html`<div class="banner bad">${errors.map((e) => html`<div>${e}</div>`)}</div>` : ""}
<form class="search" method="get" action="/cases/new"><label>Search briefings <input name="q" type="search" maxlength="${MAX_QUERY}" placeholder="A CVE ID, or keywords such as nginx" value="${view.q}"></label><button type="submit">Search</button>${view.q ? html`<a class="btn" href="/cases/new">Clear</a>` : ""}</form>
<div class="card"><form class="stack" method="post" action="/cases/new">
<input type="hidden" name="q" value="${view.q}">
${briefings.content}
${zones.content}
<label>Look back (hours) <input name="hours" type="number" min="1" max="${MAX_HOURS}" value="${view.values?.hours ?? "24"}"></label>
<div class="actions"><button type="submit"${usable ? "" : html` disabled`}>Open case</button><a class="btn" href="/cases">Cancel</a></div>
</form></div>`;
}

export async function handleZeroWire(request: Request, env: Env, identity: Identity): Promise<Response> {
	const email = identity.email;
	if (request.method === "GET") {
		const q = (new URL(request.url).searchParams.get("q") ?? "").trim().slice(0, MAX_QUERY);
		return page("New Zero Wire case", zeroWireForm({ q, ...(await loadChoices(env, q)) }), { email, nav: "new" });
	}
	if (!isSameOrigin(request)) return errorPage(403, "Forbidden", "Forms must be submitted from this site.", email);
	const form = await readForm(request, MAX_FORM_BYTES);
	if (!form) return errorPage(400, "Bad request", "Expected a form submission.", email);
	const parsed = parseZeroWireForm(form, email, Date.now());
	if (!parsed.ok) {
		const { q } = parsed.values;
		return page("New Zero Wire case", zeroWireForm({ q, ...(await loadChoices(env, q)), values: parsed.values, errors: parsed.errors }), { status: 400, email, nav: "new" });
	}

	const rpc = cases(env);
	const opened: string[] = [];
	try {
		for (const input of parsed.inputs) opened.push((await rpc.openCase(input)).caseId);
	} catch (err) {
		log.error("could not open a Zero Wire case", { worker: "gateway", error: errorMessage(err), opened: opened.length });
		const message = `Could not open every case (${opened.length} of ${parsed.inputs.length} opened): ${errorMessage(err)}`;
		const values = readValues(form);
		return page("New Zero Wire case", zeroWireForm({ q: values.q, ...(await loadChoices(env, values.q)), values, errors: [message] }), { status: 502, email, nav: "new" });
	}
	log.info("Zero Wire cases opened", { worker: "gateway", openedBy: email, cases: opened });
	// One zone: its case page. Several: the list, filtered to this CVE, which follows them live.
	return redirect(opened.length === 1 ? path("cases", opened[0]!) : `/cases?q=${encodeURIComponent(parsed.inputs[0]!.ref)}`);
}
