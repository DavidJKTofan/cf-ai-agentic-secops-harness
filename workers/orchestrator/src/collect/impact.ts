// Post-deploy matches of a harness rule over the observation window. Zero matches over
// a complete window, for a rule that exists, is affirmative evidence of absence.
import type { BrokerRpc, CaseWindow } from "@secops/shared";
import type { EvidenceDraft } from "../evidence-store.ts";
import { asGroupRows, fromRead, isWindowComplete, sum, topBy } from "./common.ts";

export const IMPACT_ID = "ev-impact";

export async function collectImpact(
	broker: BrokerRpc,
	input: { zoneId: string; ruleId: string; window: CaseWindow; now: number },
): Promise<EvidenceDraft> {
	const result = await broker.ruleMatches({ zoneId: input.zoneId, ruleId: input.ruleId, window: input.window });
	return fromRead(IMPACT_ID, "security_analytics", result, (body) => {
		const rows = asGroupRows(body);
		const total = sum(rows);
		const complete = isWindowComplete(input.window.end, input.now);
		return {
			status: total > 0 ? "match" : complete ? "absence_supported" : "no_match",
			summary: {
				ruleId: input.ruleId,
				window: input.window,
				windowComplete: complete,
				totalMatches: total,
				byAction: topBy(rows, "action"),
				topPaths: topBy(rows, "clientRequestPath"),
				topAsns: topBy(rows, "clientAsn"),
				topCountries: topBy(rows, "clientCountryName", 3),
			},
		};
	});
}
