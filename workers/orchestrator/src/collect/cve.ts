// The CVE record of a Zero Wire case's CVE, from the Radar API (GET /radar/cves/{cve_id}):
// how severe it is, whether it is exploited (CISA KEV, EPSS, SSVC) and which products and
// versions it affects. The raw record is stored in R2; the model sees only the facts
// below, checked and capped here. Untrusted data, never a source of rule IDs.
import { CVE_ID, type RadarCve } from "@secops/shared";
import { fromRead, notChecked, type Collector } from "./common.ts";
import { list, record, text } from "./zero-wire.ts";

export const CVE_EVIDENCE_ID = "ev-cve";

/** A finite number in [min, max], or null. */
function num(value: unknown, min: number, max: number): number | null {
	return typeof value === "number" && Number.isFinite(value) && value >= min && value <= max ? value : null;
}

/** The lead CVSS vector: the first primary score, else the first score. */
function leadVector(cvss: unknown): string | null {
	const scores = list(cvss, 20).map(record);
	const lead = scores.find((s) => s.type === "PRIMARY") ?? scores[0];
	return lead ? text(lead.vector, 120) : null;
}

/** Each affected product with at most five version ranges, as the CNA recorded them. */
function affected(value: unknown): Array<Record<string, unknown>> {
	return list(value, 10).flatMap((entry) => {
		const a = record(entry);
		const product = text(a.product, 100);
		if (!product) return [];
		const versions = list(a.versions, 5).flatMap((v) => {
			const r = record(v);
			const version = text(r.version, 60);
			if (!version) return [];
			return [
				{
					status: text(r.status, 20),
					version,
					...(text(r.lessThan, 60) ? { lessThan: text(r.lessThan, 60) } : {}),
					...(text(r.lessThanOrEqual, 60) ? { lessThanOrEqual: text(r.lessThanOrEqual, 60) } : {}),
				},
			];
		});
		return [{ vendor: text(a.vendor, 100), product, versions }];
	});
}

/** The CVE record as compact facts. See https://developers.cloudflare.com/api/radar/cves/methods/get/. */
export function summarizeCve(cveId: string, cve: RadarCve): Record<string, unknown> {
	const kev = record(cve.kev);
	const epss = record(cve.epss);
	const ssvc = record(cve.ssvc);
	return {
		id: text(cve.id, 30)?.toUpperCase() ?? cveId,
		title: text(cve.title, 200),
		state: text(cve.state, 20),
		published: text(cve.published, 30),
		severity: text(cve.severity, 20),
		score: num(cve.score, 0, 10),
		cvssVersion: text(cve.cvssVersion, 10),
		vector: leadVector(cve.cvss),
		fixAvailable: cve.fixAvailable === true,
		// In CISA's Known Exploited Vulnerabilities catalog, and since when.
		kev: text(kev.dateAdded, 10)
			? { dateAdded: text(kev.dateAdded, 10), dueDate: text(kev.dueDate, 10), ransomware: typeof kev.ransomware === "boolean" ? kev.ransomware : null }
			: false,
		// FIRST's probability of exploitation in the next 30 days.
		epss: num(epss.score, 0, 1) !== null ? { score: num(epss.score, 0, 1), percentile: num(epss.percentile, 0, 1), date: text(epss.date, 10) } : null,
		// CISA's SSVC: exploitation NONE, POC or ACTIVE.
		ssvc: text(ssvc.exploitation, 10)
			? { exploitation: text(ssvc.exploitation, 10), automatable: typeof ssvc.automatable === "boolean" ? ssvc.automatable : null, technicalImpact: text(ssvc.technicalImpact, 10) }
			: null,
		affected: affected(cve.affected),
		weaknesses: list(cve.weaknesses, 5).flatMap((w) => {
			const id = text(record(w).id, 30);
			return id ? [{ id, name: text(record(w).name, 120) }] : [];
		}),
		description: text(cve.description, 600),
	};
}

export const cve: Collector = {
	name: "cve",
	fallbackIds: [CVE_EVIDENCE_ID],
	source: "zero_wire",
	appliesTo: (params) => params.trigger === "zero_wire" && params.zeroWire !== undefined,
	async collect(ctx) {
		const { cveId } = ctx.params.zeroWire!;
		if (!CVE_ID.test(cveId)) return [notChecked(CVE_EVIDENCE_ID, "zero_wire", "-", "the case has no valid CVE ID", ctx.now)];
		const result = await ctx.broker.radarCve(cveId);
		return [fromRead(CVE_EVIDENCE_ID, "zero_wire", result, (record) => ({ status: "match", summary: summarizeCve(cveId, record) }))];
	},
};
