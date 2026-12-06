// IP and ASN context for the top clients in the security events. Reads the stored
// security-events item, so the clients it enriches are exactly the ones in the package.
// The lookups run in parallel; one that fails is one not_checked item.
import { errorMessage, isIp, isRetryableBrokerError, type ReadResult } from "@secops/shared";
import type { EvidenceDraft } from "../evidence-store.ts";
import { getItem } from "../evidence-store.ts";
import { fromRead, notChecked, truncate, type Collector, type Top } from "./common.ts";
import { SECURITY_EVENTS_ID } from "./security-events.ts";

const MAX_LOOKUPS = 3;

function ipSummary(ip: string, body: unknown): Record<string, unknown> {
	const entry = (Array.isArray(body) ? body[0] : body) as Record<string, unknown> | undefined;
	const belongs = (entry?.belongs_to_ref ?? {}) as Record<string, unknown>;
	const risks = Array.isArray(entry?.risk_types) ? (entry.risk_types as Array<{ name?: string }>).map((r) => r.name).filter(Boolean) : [];
	return {
		ip,
		asn: belongs.value ?? null,
		asnName: truncate(belongs.description ?? null, 100),
		country: belongs.country ?? null,
		asnType: belongs.type ?? null,
		riskTypes: risks.slice(0, 10),
		ptr: truncate(Array.isArray(entry?.ptr_lookup) ? (entry.ptr_lookup as string[])[0] : (entry?.ptr_lookup ?? null), 120),
	};
}

function asnSummary(asn: number, body: unknown): Record<string, unknown> {
	const entry = (body ?? {}) as Record<string, unknown>;
	return {
		asn,
		description: truncate(entry.description ?? null, 120),
		country: entry.country ?? null,
		type: entry.type ?? null,
		riskScore: entry.risk_score ?? null,
		domainCount: entry.domain_count ?? null,
	};
}

export const intel: Collector = {
	name: "intel",
	fallbackIds: ["ev-intel"],
	source: "intel",
	appliesTo: (params) => params.trigger !== "expiry",
	async collect(ctx) {
		const events = await getItem(ctx.db, ctx.params.caseId, ctx.packageVersion, SECURITY_EVENTS_ID);
		const now = ctx.now;
		if (!events || events.status !== "match") {
			return [notChecked("ev-intel", "intel", "-", "no security events to enrich", now)];
		}
		const ips = ((events.summary.topClientIps ?? []) as Top[]).map((t) => t.value).filter(isIp).slice(0, MAX_LOOKUPS);
		const asns = ((events.summary.topAsns ?? []) as Top[])
			.map((t) => Number(t.value))
			.filter((n) => Number.isInteger(n) && n > 0)
			.slice(0, MAX_LOOKUPS);

		const lookups: Array<{ id: string; request: string; read: () => Promise<ReadResult>; summarize: (body: unknown) => Record<string, unknown> }> = [
			...ips.map((ip, i) => ({ id: `ev-intel-ip-${i + 1}`, request: `ipIntel ${ip}`, read: () => ctx.broker.ipIntel(ip), summarize: (b: unknown) => ipSummary(ip, b) })),
			...asns.map((asn, i) => ({ id: `ev-intel-asn-${i + 1}`, request: `asnIntel ${asn}`, read: () => ctx.broker.asnIntel(asn), summarize: (b: unknown) => asnSummary(asn, b) })),
		];
		if (lookups.length === 0) return [notChecked("ev-intel", "intel", "-", "no client IPs or ASNs in the security events", now)];

		const settled = await Promise.allSettled(lookups.map((l) => l.read()));
		// A rate limit or network failure retries the step while it has attempts left.
		const retry = settled.find((s): s is PromiseRejectedResult => s.status === "rejected" && isRetryableBrokerError(s.reason));
		if (retry && !ctx.finalAttempt) throw retry.reason;
		return settled.map((s, i): EvidenceDraft => {
			const l = lookups[i]!;
			if (s.status === "rejected") return notChecked(l.id, "intel", l.request, `lookup failed: ${errorMessage(s.reason)}`, now);
			return fromRead(l.id, "intel", s.value, (body) => ({ status: "match", summary: l.summarize(body) }));
		});
	},
};
