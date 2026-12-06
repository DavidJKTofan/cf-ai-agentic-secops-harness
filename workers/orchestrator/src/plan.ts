// What the Workflow runs for a case, for the gateway's progress view. Read from the same
// registries the Workflow uses, so the progress view cannot drift from what actually runs.
import type { CaseParams, CasePlan, CaseView } from "@secops/shared";
import { specialistsFor } from "./analyze/specialists/index.ts";
import { COLLECTORS, collectorsFor } from "./collect/index.ts";

/** Expiry cases collect rules only (workflow.ts, expiryCase) and run no specialist. */
const EXPIRY_COLLECTORS = new Set(["rules"]);

export function casePlan(view: Pick<CaseView, "id" | "zoneId" | "trigger" | "ref" | "openedBy" | "window" | "zeroWire">): CasePlan {
	const params: CaseParams = {
		caseId: view.id,
		zoneId: view.zoneId,
		trigger: view.trigger,
		ref: view.ref,
		openedBy: view.openedBy,
		window: view.window,
		...(view.zeroWire ? { zeroWire: view.zeroWire } : {}),
	};
	const collectors = view.trigger === "expiry" ? COLLECTORS.filter((c) => EXPIRY_COLLECTORS.has(c.name)) : collectorsFor(params);
	return {
		collectors: collectors.map((c) => ({ name: c.name, evidenceIds: [...c.fallbackIds] })),
		specialists: specialistsFor(view.trigger).map((s) => s.name),
	};
}
