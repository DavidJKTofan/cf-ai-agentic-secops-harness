// secops-gateway entry point: routing only. The webhook is the one path outside Access;
// every other path needs a verified Access identity before anything else happens.
import { errorMessage, isUuid, log } from "@secops/shared";
import { identify, teamHost } from "./access.ts";
import { cases } from "./cases-client.ts";
import { redirect, text } from "./http.ts";
import { runSchedule } from "./intake/schedule.ts";
import { handleWebhook, WEBHOOK_PATH } from "./intake/webhook.ts";
import { handleZeroWire } from "./intake/zero-wire.ts";
import { withSecurityHeaders } from "./security-headers.ts";
import { handleDecide } from "./ui/approvals.ts";
import { caseDetail, evidenceDetail } from "./ui/case-detail.ts";
import { CASES_PAGE, casesList } from "./ui/cases.ts";
import { errorPage, page, STYLESHEET } from "./ui/layout.ts";

const EVIDENCE_ID = /^ev-[a-z0-9-]{1,60}$/;

function onlyMethods(request: Request, methods: string[]): Response | null {
	return methods.includes(request.method) ? null : text("Method not allowed", 405, { Allow: methods.join(", ") });
}

async function route(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
	const { pathname, searchParams } = new URL(request.url);
	if (pathname === WEBHOOK_PATH) return handleWebhook(request, env);

	const who = await identify(request, env, ctx);
	if (!who.ok) {
		log.warn("access denied", { worker: "gateway", path: pathname, reason: who.reason });
		return errorPage(403, "Access required", "Sign in through Cloudflare Access to use the SecOps harness.");
	}
	const identity = who.identity;
	const email = identity.email;

	if (pathname === "/style.css") {
		return onlyMethods(request, ["GET"]) ?? new Response(STYLESHEET, { headers: { "Content-Type": "text/css; charset=utf-8", "Cache-Control": "private, max-age=3600" } });
	}
	if (pathname === "/") return onlyMethods(request, ["GET"]) ?? redirect("/cases");
	if (pathname === "/cases") {
		const blocked = onlyMethods(request, ["GET"]);
		if (blocked) return blocked;
		const before = searchParams.get("before");
		if (before !== null && !isUuid(before)) return errorPage(400, "Bad request", "before must be a case ID.", email);
		const list = await cases(env).listCases({ limit: CASES_PAGE + 1, ...(before ? { before } : {}) });
		return page("Cases", casesList({ list, older: before !== null }), { email });
	}
	if (pathname === "/cases/new") return onlyMethods(request, ["GET", "POST"]) ?? handleZeroWire(request, env, identity);

	const [first, caseId, action, version, evidenceId, ...rest] = pathname.split("/").slice(1);
	if (first === "cases" && isUuid(caseId) && rest.length === 0) {
		if (action === undefined) {
			const blocked = onlyMethods(request, ["GET"]);
			if (blocked) return blocked;
			const view = await cases(env).getCase(caseId);
			if (!view) return errorPage(404, "Not found", "No such case.", email);
			const decided = searchParams.get("decided");
			const notice =
				decided === "approve" || decided === "reject"
					? { kind: "good" as const, message: `Your decision (${decided}) was recorded. The case continues in the background; reload to follow it.` }
					: undefined;
			return page(`Case ${caseId.slice(0, 8)}`, caseDetail(view, { email, notice }), { email });
		}
		if (action === "decide" && version === undefined) return onlyMethods(request, ["POST"]) ?? handleDecide(request, env, caseId, identity);
		if (action === "evidence" && evidenceId !== undefined && /^[1-9]\d{0,2}$/.test(version ?? "") && EVIDENCE_ID.test(evidenceId)) {
			const blocked = onlyMethods(request, ["GET"]);
			if (blocked) return blocked;
			const item = await cases(env).getEvidence(caseId, Number(version), evidenceId);
			if (!item) return errorPage(404, "Not found", "No such evidence item.", email);
			return page(`Evidence ${evidenceId}`, evidenceDetail(caseId, item), { email });
		}
	}
	return errorPage(404, "Not found", "No such page.", email);
}

export default {
	async fetch(request, env, ctx): Promise<Response> {
		const accessTeamHost = teamHost(env.TEAM_DOMAIN);
		try {
			return withSecurityHeaders(await route(request, env, ctx), accessTeamHost);
		} catch (err) {
			log.error("request failed", { worker: "gateway", path: new URL(request.url).pathname, error: errorMessage(err) });
			return withSecurityHeaders(text("Something went wrong. The error was logged.", 500), accessTeamHost);
		}
	},

	async scheduled(controller, env): Promise<void> {
		const result = await runSchedule(controller, env);
		// Failing the invocation marks the Cron event as failed in the dashboard.
		if (result.failures.length > 0) throw new Error(`schedule ${controller.cron} had ${result.failures.length} failure(s): ${result.failures.join("; ")}`);
	},
} satisfies ExportedHandler<Env>;
