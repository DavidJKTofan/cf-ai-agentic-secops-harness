// Helpers shared by the collectors: turning broker read results into evidence drafts
// with explicit status rules, and compact top-N summaries.
import type { BrokerRpc, CaseParams, EvidenceSource, EvidenceStatus, ReadResult } from "@secops/shared";
import type { EvidenceDraft } from "../evidence-store.ts";

export interface CollectContext {
	params: CaseParams;
	packageVersion: number;
	broker: BrokerRpc;
	db: D1Database;
	now: number;
	/** The Workflow step's last attempt: retryable failures are recorded, not rethrown. */
	finalAttempt?: boolean;
}

export interface Collector {
	/** Used in the Workflow step name: `collect <name>`. */
	name: string;
	/** Recorded as not_checked if the collector fails as a whole: every fixed item ID it produces. */
	fallbackIds: readonly string[];
	source: EvidenceSource;
	appliesTo(params: CaseParams): boolean;
	collect(ctx: CollectContext): Promise<EvidenceDraft[]>;
}

export function notChecked(id: string, source: EvidenceSource, request: string, reason: string, now: number): EvidenceDraft {
	return {
		id,
		source,
		request,
		sourceVersion: null,
		collectedAt: new Date(now).toISOString(),
		status: "not_checked",
		reason: reason.slice(0, 500),
		summary: { status: "not_checked", reason: reason.slice(0, 200) },
		raw: null,
	};
}

/** Builds a draft from a read result. Unavailable sources become not_checked, never no_match. */
export function fromRead<T>(
	id: string,
	source: EvidenceSource,
	result: ReadResult<T>,
	decide: (body: T) => { status: Exclude<EvidenceStatus, "not_checked">; summary: Record<string, unknown> },
): EvidenceDraft {
	if (!result.available || result.body === null) {
		return {
			id,
			source,
			request: result.request,
			sourceVersion: result.sourceVersion,
			collectedAt: result.collectedAt,
			status: "not_checked",
			reason: result.reason ?? "source unavailable",
			summary: { status: "not_checked", reason: (result.reason ?? "source unavailable").slice(0, 200) },
			raw: null,
		};
	}
	const { status, summary } = decide(result.body);
	return {
		id,
		source,
		request: result.request,
		sourceVersion: result.sourceVersion,
		collectedAt: result.collectedAt,
		status,
		summary,
		raw: result.body,
	};
}

export interface GroupRow {
	count: number;
	dimensions: Record<string, string | number | null | undefined>;
}

export function asGroupRows(body: unknown): GroupRow[] {
	if (!Array.isArray(body)) return [];
	return body.filter(
		(r): r is GroupRow => typeof r === "object" && r !== null && typeof (r as GroupRow).count === "number" && typeof (r as GroupRow).dimensions === "object",
	);
}

export interface Top {
	value: string;
	count: number;
	share: number;
}

/**
 * Top values of one dimension by count, with their share of the total. Pass `total` when
 * the rows are themselves a top list, so shares are taken against the true total.
 */
export function topBy(rows: GroupRow[], dimension: string, n = 5, total?: number): Top[] {
	const totals = new Map<string, number>();
	let all = 0;
	for (const row of rows) {
		all += row.count;
		const raw = row.dimensions[dimension];
		if (raw === null || raw === undefined || raw === "") continue;
		const value = String(raw);
		totals.set(value, (totals.get(value) ?? 0) + row.count);
	}
	return [...totals.entries()]
		.sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
		.slice(0, n)
		.map(([value, count]) => {
			const of = total ?? all;
			return { value, count, share: of ? Math.round((count / of) * 1000) / 1000 : 0 };
		});
}

export const sum = (rows: GroupRow[]) => rows.reduce((total, r) => total + r.count, 0);

/** One rule's matches (broker.ruleMatches rows), summarized: total and top values per dimension. */
export function summarizeRuleMatches(rows: GroupRow[]) {
	return {
		totalMatches: sum(rows),
		byAction: topBy(rows, "action"),
		topPaths: topBy(rows, "clientRequestPath"),
		topAsns: topBy(rows, "clientAsn"),
		topCountries: topBy(rows, "clientCountryName", 3),
	};
}

export function isWindowComplete(end: string, now: number): boolean {
	return Date.parse(end) <= now;
}

export const truncate = (value: unknown, max: number) => (typeof value === "string" ? value.slice(0, max) : value);
