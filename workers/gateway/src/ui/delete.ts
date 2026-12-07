// GET and POST /cases/:id/delete: an admin deletes a closed case and everything stored for
// it. GET shows what will go and asks the admin to type the case's short ID; POST checks
// the origin, the admin list and that confirmation, then asks the orchestrator to delete.
// The orchestrator decides whether the case may go (closed, no live rule depends on it)
// and records who deleted it, taken from Access, never from the form.
import { log, type CaseView, type DeletionPreview } from "@secops/shared";
import type { Identity } from "../access.ts";
import { cases } from "../cases-client.ts";
import { isSameOrigin, readForm, redirect } from "../http.ts";
import { approverList } from "./approvals.ts";
import { html, path, when, type SafeHtml } from "./html.ts";
import { OUTCOME_LABELS, statusBadge, TRIGGER_LABELS } from "./labels.ts";
import { errorPage, page } from "./layout.ts";

const MAX_FORM_BYTES = 1024;

/** ADMINS (a secret): comma-separated emails allowed to delete cases. Missing or empty: nobody. */
export function isAdmin(env: Pick<Env, "ADMINS">, email: string): boolean {
	return approverList(env.ADMINS).includes(email.toLowerCase());
}

export const shortId = (caseId: string) => caseId.slice(0, 8);

interface Notice {
	kind: "bad";
	message: string;
}

function plural(n: number, one: string, many = `${one}s`): string {
	return `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;
}

export function deletePage(view: CaseView, preview: DeletionPreview, notice?: Notice): SafeHtml {
	const id8 = shortId(view.id);
	const c = preview.counts;
	return html`<p class="crumbs"><a href="${path("cases", view.id)}">← Case ${id8}</a></p>
<div class="page-head"><h1>Delete case <code>${id8}</code> ${statusBadge(view.status)}</h1></div>
${notice ? html`<div class="banner ${notice.kind}">${notice.message}</div>` : ""}
<div class="card">
<dl class="meta">
<dt>Case</dt><dd><code>${view.id}</code></dd>
<dt>Trigger</dt><dd>${TRIGGER_LABELS[view.trigger]}</dd>
<dt>Zone</dt><dd><code>${view.zoneId}</code></dd>
<dt>Outcome</dt><dd>${view.outcome ? OUTCOME_LABELS[view.outcome].label : "–"}</dd>
<dt>Opened</dt><dd>${when(view.createdAt)}</dd>
<dt>Closed</dt><dd>${when(view.closedAt)}</dd>
</dl>
<h2>What is deleted</h2>
<ul>
<li>The case, its finding and the input it was opened with</li>
<li>${plural(c.evidenceItems, "evidence item")} in ${plural(c.evidencePackages, "evidence package")}, and their stored raw evidence</li>
<li>${plural(c.analyses, "specialist analysis", "specialist analyses")}</li>
<li>${plural(c.proposals, "proposal")} and ${plural(c.approvals, "decision")}</li>
<li>${plural(c.auditEvents, "audit event")}</li>
</ul>
<p>This cannot be undone. One record remains: the case ID, zone, trigger, outcome and dates, who deleted it and when, and these counts. Rules on the zone are not changed.</p>
${
	preview.deletable
		? html`<form class="delete stack" method="post" action="${path("cases", view.id, "delete")}">
<label><span>Type <code>${id8}</code> to confirm</span> <input name="confirm" required autocomplete="off" spellcheck="false" maxlength="36" size="12"></label>
<div class="actions"><button type="submit" class="danger">Delete permanently</button><a class="btn" href="${path("cases", view.id)}">Cancel</a></div>
</form>`
		: html`<div class="banner warn">${preview.reason ?? "This case cannot be deleted now."}</div>
<p><a class="btn" href="${path("cases", view.id)}">Back to the case</a></p>`
}
</div>`;
}

export async function handleDelete(request: Request, env: Env, caseId: string, identity: Identity): Promise<Response> {
	const email = identity.email;
	if (request.method === "POST" && !isSameOrigin(request)) return errorPage(403, "Forbidden", "Deletions must be submitted from this site.", email);
	if (!isAdmin(env, email)) {
		if (request.method === "POST") log.warn("deletion refused: not an admin", { worker: "gateway", caseId, actor: email });
		return errorPage(403, "Forbidden", "Deleting cases is limited to the admins listed in the gateway's ADMINS secret.", email);
	}

	const rpc = cases(env);
	const [view, preview] = await Promise.all([rpc.getCase(caseId), rpc.previewDeletion(caseId)]);
	if (!view || !preview) return errorPage(404, "Not found", "No such case.", email);
	const show = (status: number, notice?: Notice) => page(`Delete case ${shortId(caseId)}`, deletePage(view, preview, notice), { status, email, nav: "cases" });
	if (request.method === "GET") return show(200);

	const form = await readForm(request, MAX_FORM_BYTES);
	const confirm = form?.get("confirm")?.trim().toLowerCase() ?? "";
	if (confirm !== shortId(caseId) && confirm !== caseId) {
		return show(400, { kind: "bad", message: `Type ${shortId(caseId)} in the box to confirm the deletion.` });
	}
	const result = await rpc.deleteCase(caseId, email);
	log.info("deletion submitted", { worker: "gateway", caseId, actor: email, deleted: result.deleted, ...(result.reason ? { reason: result.reason } : {}) });
	if (!result.deleted) {
		const fresh = await rpc.previewDeletion(caseId);
		if (!fresh) return redirect("/cases");
		return page(`Delete case ${shortId(caseId)}`, deletePage(view, fresh, { kind: "bad", message: `The case was not deleted: ${result.reason ?? "unknown reason"}` }), {
			status: 409,
			email,
			nav: "cases",
		});
	}
	return redirect(`/cases?deleted=${shortId(caseId)}`);
}
