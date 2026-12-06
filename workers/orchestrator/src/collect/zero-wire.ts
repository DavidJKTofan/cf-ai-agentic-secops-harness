// The Zero Wire briefing snapshot for analyst-opened cases. The raw page is stored in
// R2; the model sees plain text plus the rule IDs and paths it mentions. The content is
// untrusted: its ready-made prompt is input for the exposure specialist, not an order.
import { HEX32 } from "@secops/shared";
import { htmlToText } from "../redact.ts";
import { fromRead, type Collector } from "./common.ts";

export const ZERO_WIRE_ID = "ev-zero-wire";

const unique = (values: string[], n: number) => [...new Set(values)].slice(0, n);

export function summarizeBriefing(cveId: string, url: string, html: string): Record<string, unknown> {
	const title = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html)?.[1]?.trim() ?? null;
	const text = htmlToText(html, 4000);
	const ruleIds = unique((htmlToText(html, 200_000).match(/\b[0-9a-f]{32}\b/g) ?? []).filter((v) => HEX32.test(v)), 10);
	const paths = unique(text.match(/(?<=[\s"'(])\/[A-Za-z0-9._~\-/]{1,100}/g) ?? [], 10);
	return { cveId, url, title: title ? htmlToText(title, 200) : null, excerpt: text, ruleIdsMentioned: ruleIds, pathsMentioned: paths };
}

export const zeroWire: Collector = {
	name: "zero-wire",
	fallbackId: ZERO_WIRE_ID,
	source: "zero_wire",
	appliesTo: (params) => params.trigger === "zero_wire" && params.zeroWire !== undefined,
	async collect(ctx) {
		const { cveId, briefingUrl } = ctx.params.zeroWire!;
		const result = await ctx.broker.zeroWireBriefing(briefingUrl);
		return [
			fromRead(ZERO_WIRE_ID, "zero_wire", result, (html) => ({
				status: "match",
				summary: summarizeBriefing(cveId, briefingUrl, html),
			})),
		];
	},
};
