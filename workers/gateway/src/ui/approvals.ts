// Decisions. The form carries only what identifies the proposal the approver looked at;
// the gateway re-reads the case, refuses if the stored request changed since, takes the
// approver from Access, signs with APPROVAL_KEY and hands the signed decision to the
// orchestrator. The broker verifies the signature again before any write.
import {
	APPROVAL_TTL_MS,
	errorMessage,
	isUuid,
	log,
	SHA256_HEX,
	signApproval,
	STAGES,
	type CaseView,
	type Decision,
	type Proposal,
	type Stage,
} from "@secops/shared";
import type { Identity } from "../access.ts";
import { cases } from "../cases-client.ts";
import { isSameOrigin, readForm, redirect } from "../http.ts";
import { caseDetail } from "./case-detail.ts";
import { html, path, type SafeHtml } from "./html.ts";
import { errorPage, page } from "./layout.ts";
import { promotionTarget } from "./labels.ts";
import { linkContext } from "./links.ts";
import type { Viewer } from "./next-steps.ts";

const MAX_FORM_BYTES = 8 * 1024;
const MAX_NOTE = 500;

function approveLabel(view: CaseView, p: Proposal): string {
	const stage: Stage = p.stage;
	if (stage === "log") return "Approve: deploy in Log";
	if (stage === "block") return `Approve: promote to ${promotionTarget(p)}`;
	return view.trigger === "expiry" ? "Approve: disable the expired rule" : "Approve: roll back";
}

export function decisionForm(view: CaseView, p: Proposal, viewer: Viewer): SafeHtml {
	const own = viewer.fourEyes && view.openedBy.toLowerCase() === viewer.email.toLowerCase();
	return html`<form class="decide" method="post" action="${path("cases", view.id, "decide")}">
<input type="hidden" name="proposalId" value="${p.id}">
<input type="hidden" name="stage" value="${p.stage}">
<input type="hidden" name="requestSha256" value="${p.requestSha256}">
<label>Note <input name="note" maxlength="${MAX_NOTE}" size="40"></label>
<button type="submit" name="decision" value="approve"${p.dryRunOk ? html`` : html` disabled`}>${approveLabel(view, p)}</button>
<button type="submit" name="decision" value="reject">${p.stage === "log" || view.trigger === "expiry" ? "Reject" : "Reject (keep in Log)"}</button>
</form>
${own ? html`<p class="muted">You opened this case. With four-eyes on, you can reject but not approve.</p>` : ""}`;
}

/** Whether this person may decide: anyone Access lets in when APPROVERS is empty. */
export function isApprover(env: Pick<Env, "APPROVERS">, email: string): boolean {
	const approvers = approverList(env.APPROVERS);
	return approvers.length === 0 || approvers.includes(email.toLowerCase());
}

/** What the case page shows this person: decision forms, and the four-eyes note. */
export function viewerOf(env: Pick<Env, "APPROVERS" | "FOUR_EYES">, email: string): { canDecide: boolean; fourEyes: boolean } {
	return { canDecide: isApprover(env, email), fourEyes: env.FOUR_EYES?.trim() !== "false" };
}

/** Comma-separated emails; empty means anyone Access lets in may decide. */
export function approverList(value: string | undefined): string[] {
	return (value ?? "")
		.split(",")
		.map((e) => e.trim().toLowerCase())
		.filter(Boolean);
}

interface DecisionForm {
	proposalId: string;
	stage: Stage;
	decision: Decision;
	requestSha256: string;
	note?: string;
}

function parseDecision(form: URLSearchParams): DecisionForm | null {
	const proposalId = form.get("proposalId") ?? "";
	const stage = form.get("stage") ?? "";
	const decision = form.get("decision") ?? "";
	const requestSha256 = form.get("requestSha256") ?? "";
	const note = (form.get("note") ?? "").trim().slice(0, MAX_NOTE);
	if (!isUuid(proposalId) || !(STAGES as readonly string[]).includes(stage) || !SHA256_HEX.test(requestSha256)) return null;
	if (decision !== "approve" && decision !== "reject") return null;
	return { proposalId, stage: stage as Stage, decision, requestSha256, ...(note ? { note } : {}) };
}

export async function handleDecide(request: Request, env: Env, caseId: string, identity: Identity): Promise<Response> {
	const email = identity.email;
	if (!isSameOrigin(request)) return errorPage(403, "Forbidden", "Decisions must be submitted from this site.", email);
	if (!isApprover(env, email)) {
		log.warn("decision refused: not an approver", { worker: "gateway", caseId, approver: email });
		return errorPage(403, "Forbidden", "You are not on the approver list.", email);
	}
	const form = await readForm(request, MAX_FORM_BYTES);
	const input = form && parseDecision(form);
	if (!input) return errorPage(400, "Bad request", "The decision form is incomplete or malformed.", email);

	const rpc = cases(env);
	const view = await rpc.getCase(caseId);
	if (!view) return errorPage(404, "Not found", "No such case.", email);
	const again = (status: number, message: string) =>
		page("Case", caseDetail(view, { email, notice: { kind: "bad", message }, links: linkContext(env), ...viewerOf(env, email) }), { status, email, nav: "cases" });

	const proposal = view.proposals.find((p) => p.id === input.proposalId);
	if (!proposal || proposal.stage !== input.stage || !view.pending.some((q) => q.proposalId === proposal.id)) {
		return again(409, "This proposal is no longer waiting for a decision. The page below shows the current state.");
	}
	// The approver may only approve the exact request they were shown.
	if (proposal.requestSha256 !== input.requestSha256) {
		return again(409, "The proposed request changed after you loaded the page. Review it again before deciding.");
	}
	if (input.decision === "approve" && !proposal.dryRunOk) return again(409, "This proposal did not pass its dry run and cannot be approved.");

	let approval;
	try {
		approval = await signApproval(env.APPROVAL_KEY, {
			caseId,
			proposalId: proposal.id,
			stage: proposal.stage,
			decision: input.decision,
			requestSha256: proposal.requestSha256,
			approver: email,
			expiresAt: new Date(Date.now() + APPROVAL_TTL_MS).toISOString(),
		});
	} catch (err) {
		log.error("cannot sign decisions", { worker: "gateway", caseId, error: errorMessage(err) });
		return errorPage(503, "Approvals unavailable", "APPROVAL_KEY is not configured on the gateway.", email);
	}

	const result = await rpc.decide(caseId, approval, input.note);
	log.info("decision submitted", { worker: "gateway", caseId, proposalId: proposal.id, stage: proposal.stage, decision: input.decision, accepted: result.accepted });
	if (!result.accepted) return again(409, `The decision was not accepted: ${result.reason ?? "unknown reason"}.`);
	return redirect(`${path("cases", caseId)}?decided=${input.decision}`);
}
