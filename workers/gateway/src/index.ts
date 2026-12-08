// secops-gateway entry point: routing only. The webhook is the one path outside Access;
// every other path needs a verified Access identity before anything else happens.
import { errorMessage, isUuid, log, normalizeCaseListQuery } from "@secops/shared";
import { identify, teamHost } from "./access.ts";
import { cases } from "./cases-client.ts";
import { redirect, text } from "./http.ts";
import { runSchedule } from "./intake/schedule.ts";
import { handleWebhook, WEBHOOK_PATH } from "./intake/webhook.ts";
import { handleZeroWire } from "./intake/zero-wire.ts";
import { handleNotifications, postNotification } from "./notify.ts";
import { withSecurityHeaders } from "./security-headers.ts";
import { handleDecide, viewerOf } from "./ui/approvals.ts";
import { caseDetail, caseRefreshSeconds, evidenceDetail } from "./ui/case-detail.ts";
import { handleDelete, isAdmin } from "./ui/delete.ts";
import { casesList, DEFAULT_PAGE_SIZE, PAGE_SIZES } from "./ui/cases.ts";
import { glossaryPage } from "./ui/glossary.ts";
import { errorPage, page, STYLE_VERSION, STYLESHEET } from "./ui/layout.ts";
import { linkContext } from "./ui/links.ts";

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
		// The versioned URL pages link to can be cached for good; any other URL is revalidated.
		const cache = searchParams.get("v") === STYLE_VERSION ? "private, max-age=31536000, immutable" : "private, no-cache";
		return onlyMethods(request, ["GET"]) ?? new Response(STYLESHEET, { headers: { "Content-Type": "text/css; charset=utf-8", "Cache-Control": cache } });
	}
	if (pathname === "/") return onlyMethods(request, ["GET"]) ?? redirect("/cases");
	if (pathname === "/glossary") return onlyMethods(request, ["GET"]) ?? page("Glossary", glossaryPage(), { email, nav: "glossary" });
	if (pathname === "/cases") {
		const blocked = onlyMethods(request, ["GET"]);
		if (blocked) return blocked;
		const raw = Object.fromEntries(searchParams);
		for (const cursor of ["before", "after"] as const) {
			if (raw[cursor] !== undefined && !isUuid(raw[cursor])) return errorPage(400, "Bad request", `${cursor} must be a case ID.`, email);
		}
		const query = normalizeCaseListQuery(raw);
		const limit = (PAGE_SIZES as readonly number[]).includes(query.limit ?? 0) ? query.limit! : DEFAULT_PAGE_SIZE;
		const list = await cases(env).listCases({ ...query, limit });
		const deleted = searchParams.get("deleted");
		const notice = deleted && /^[0-9a-f]{8}$/.test(deleted) ? { kind: "good" as const, message: `Case ${deleted} and everything stored for it were deleted.` } : undefined;
		const view = casesList({ page: list, query: { ...query, limit }, paused: searchParams.get("live") === "0", ...(notice ? { notice } : {}) });
		return page("Cases", view.content, { email, nav: "cases", refreshSeconds: view.refreshSeconds });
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
					? { kind: "good" as const, message: `Your decision (${decided}) was recorded. The case continues in the background; this page follows it.` }
					: undefined;
			return page(`Case ${caseId.slice(0, 8)}`, caseDetail(view, { email, notice, links: linkContext(env), canDelete: isAdmin(env, email), ...viewerOf(env, email) }), {
				email,
				nav: "cases",
				refreshSeconds: caseRefreshSeconds(view),
			});
		}
		if (action === "decide" && version === undefined) return onlyMethods(request, ["POST"]) ?? handleDecide(request, env, caseId, identity);
		if (action === "delete" && version === undefined) return onlyMethods(request, ["GET", "POST"]) ?? handleDelete(request, env, caseId, identity);
		if (action === "evidence" && evidenceId !== undefined && /^[1-9]\d{0,2}$/.test(version ?? "") && EVIDENCE_ID.test(evidenceId)) {
			const blocked = onlyMethods(request, ["GET"]);
			if (blocked) return blocked;
			const item = await cases(env).getEvidence(caseId, Number(version), evidenceId);
			if (!item) return errorPage(404, "Not found", "No such evidence item.", email);
			return page(`Evidence ${evidenceId}`, evidenceDetail(caseId, item, linkContext(env)), { email, nav: "cases" });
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
		if (result.failures.length === 0) return;
		const summary = `schedule ${controller.cron} had ${result.failures.length} failure(s): ${result.failures.join("; ")}`;
		await postNotification(env, { event: "upkeep_failed", reason: summary.slice(0, 300), at: new Date().toISOString() }).catch((err: unknown) => {
			log.warn("upkeep failure not notified", { worker: "gateway", error: errorMessage(err) });
		});
		// Failing the invocation marks the Cron event as failed in the dashboard.
		throw new Error(summary);
	},

	async queue(batch, env): Promise<void> {
		await handleNotifications(batch, env);
	},
} satisfies ExportedHandler<Env>;
