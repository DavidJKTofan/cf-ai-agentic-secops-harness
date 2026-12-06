// GET/POST /cases/new: an analyst opens a Zero Wire case. A person pastes the CVE ID and
// the briefing URL, and the orchestrator snapshots that briefing once, from Radar's Zero
// Wire JSON Feed, as untrusted evidence.
import { CVE_ID, errorMessage, isZoneId, log, ZERO_WIRE_PREFIX, zeroWireSlug, type OpenCaseInput } from "@secops/shared";
import type { Identity } from "../access.ts";
import { cases } from "../cases-client.ts";
import { isSameOrigin, readForm, redirect } from "../http.ts";
import { html, path, type SafeHtml } from "../ui/html.ts";
import { errorPage, page } from "../ui/layout.ts";

const MAX_FORM_BYTES = 8 * 1024;
const MAX_ZONES = 10;
const MAX_HOURS = 7 * 24;
const MINUTE_MS = 60_000;

export interface ZeroWireValues {
	cveId: string;
	briefingUrl: string;
	zones: string;
	hours: string;
}

export type ZeroWireParse = { ok: true; inputs: OpenCaseInput[] } | { ok: false; errors: string[]; values: ZeroWireValues };

export function parseZeroWireForm(form: URLSearchParams, openedBy: string, now: number): ZeroWireParse {
	const values: ZeroWireValues = {
		cveId: (form.get("cveId") ?? "").trim().toUpperCase(),
		briefingUrl: (form.get("briefingUrl") ?? "").trim(),
		zones: (form.get("zones") ?? "").trim(),
		hours: (form.get("hours") ?? "24").trim(),
	};
	const errors: string[] = [];
	if (!CVE_ID.test(values.cveId)) errors.push("The CVE ID must look like CVE-2026-12345.");
	if (!zeroWireSlug(values.briefingUrl)) errors.push(`The briefing URL must name one Zero Wire briefing, such as ${ZERO_WIRE_PREFIX}/nginx2root.`);
	const zones = [...new Set(values.zones.toLowerCase().split(/[\s,]+/).filter(Boolean))];
	const badZones = zones.filter((z) => !isZoneId(z));
	if (zones.length === 0) errors.push("Enter at least one zone ID.");
	else if (badZones.length > 0) errors.push(`Not a zone ID (32 hex characters): ${badZones.slice(0, 3).join(", ")}.`);
	else if (zones.length > MAX_ZONES) errors.push(`At most ${MAX_ZONES} zones per submission.`);
	const hours = Number(values.hours);
	if (!Number.isInteger(hours) || hours < 1 || hours > MAX_HOURS) errors.push(`Look back between 1 and ${MAX_HOURS} hours.`);
	if (errors.length > 0) return { ok: false, errors, values };

	const end = Math.floor(now / MINUTE_MS) * MINUTE_MS;
	const window = { start: new Date(end - hours * 3_600_000).toISOString(), end: new Date(end).toISOString() };
	return {
		ok: true,
		inputs: zones.map((zoneId) => ({
			zoneId,
			trigger: "zero_wire",
			ref: `zero-wire:${values.cveId}`,
			openedBy,
			window,
			zeroWire: { cveId: values.cveId, briefingUrl: values.briefingUrl },
		})),
	};
}

export function zeroWireForm(values: Partial<ZeroWireValues> = {}, errors: string[] = []): SafeHtml {
	return html`<p class="crumbs"><a href="/cases">← Cases</a></p>
<h1>New Zero Wire case</h1>
<p class="muted">Paste a briefing from <a class="ext" href="${ZERO_WIRE_PREFIX}" target="_blank" rel="noopener noreferrer">${ZERO_WIRE_PREFIX}</a>. The harness reads that briefing once from the Zero Wire JSON Feed, stores it as untrusted evidence and checks your zones for exposure. Nothing changes until a proposal is approved. After you submit, the case page follows collection and analysis live.</p>
${errors.length > 0 ? html`<div class="banner bad">${errors.map((e) => html`<div>${e}</div>`)}</div>` : ""}
<div class="card"><form class="stack" method="post" action="/cases/new">
<label>CVE ID <input name="cveId" required pattern="CVE-\\d{4}-\\d{4,7}" placeholder="CVE-2026-12345" value="${values.cveId ?? ""}"></label>
<label>Briefing URL <input name="briefingUrl" type="url" required placeholder="${`${ZERO_WIRE_PREFIX}/…`}" value="${values.briefingUrl ?? ""}"></label>
<label>Zone IDs (comma or newline separated, at most ${MAX_ZONES}) <textarea name="zones" rows="3" required>${values.zones ?? ""}</textarea></label>
<label>Look back (hours) <input name="hours" type="number" min="1" max="${MAX_HOURS}" value="${values.hours ?? "24"}"></label>
<div class="actions"><button type="submit">Open case</button><a class="btn" href="/cases">Cancel</a></div>
</form></div>`;
}

export async function handleZeroWire(request: Request, env: Env, identity: Identity): Promise<Response> {
	const email = identity.email;
	if (request.method === "GET") return page("New Zero Wire case", zeroWireForm(), { email, nav: "new" });
	if (!isSameOrigin(request)) return errorPage(403, "Forbidden", "Forms must be submitted from this site.", email);
	const form = await readForm(request, MAX_FORM_BYTES);
	if (!form) return errorPage(400, "Bad request", "Expected a form submission.", email);
	const parsed = parseZeroWireForm(form, email, Date.now());
	if (!parsed.ok) return page("New Zero Wire case", zeroWireForm(parsed.values, parsed.errors), { status: 400, email, nav: "new" });

	const rpc = cases(env);
	const opened: string[] = [];
	try {
		for (const input of parsed.inputs) opened.push((await rpc.openCase(input)).caseId);
	} catch (err) {
		log.error("could not open a Zero Wire case", { worker: "gateway", error: errorMessage(err), opened: opened.length });
		const message = `Could not open every case (${opened.length} of ${parsed.inputs.length} opened): ${errorMessage(err)}`;
		return page("New Zero Wire case", zeroWireForm(Object.fromEntries(form) as Partial<ZeroWireValues>, [message]), { status: 502, email, nav: "new" });
	}
	log.info("Zero Wire cases opened", { worker: "gateway", openedBy: email, cases: opened });
	// One zone: its case page. Several: the list, filtered to this briefing, which follows them live.
	return redirect(opened.length === 1 ? path("cases", opened[0]!) : `/cases?q=${encodeURIComponent(parsed.inputs[0]!.ref)}`);
}
