// The case-list query, checked the same way where it enters (the gateway, from the URL) and
// where it is used (the orchestrator, over RPC). Anything malformed is dropped, never passed on.
import { isUuid, isZoneId } from "./formats.ts";
import {
	CASE_OUTCOMES,
	CASE_STATUS_GROUPS,
	CASE_STATUSES,
	CASE_TRIGGERS,
	CLASSIFICATIONS,
	type CaseListQuery,
	type CaseStatusFilter,
} from "./types.ts";

export const CASE_LIST_MAX_LIMIT = 200;
export const CASE_SEARCH_MAX_CHARS = 100;

const STATUS_FILTERS: readonly string[] = [...CASE_STATUS_GROUPS, ...CASE_STATUSES];
const oneOf = <T extends string>(list: readonly T[], value: unknown): T | undefined =>
	typeof value === "string" && (list as readonly string[]).includes(value) ? (value as T) : undefined;

/** Search text: trimmed, control characters removed, at most CASE_SEARCH_MAX_CHARS. */
export function cleanSearch(value: unknown): string | undefined {
	if (typeof value !== "string") return undefined;
	// eslint-disable-next-line no-control-regex
	const text = value.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, CASE_SEARCH_MAX_CHARS);
	return text || undefined;
}

/** Returns only the well-formed fields of `raw`. */
export function normalizeCaseListQuery(raw: Record<string, unknown>): CaseListQuery {
	const out: CaseListQuery = {};
	const limit = typeof raw.limit === "number" ? raw.limit : typeof raw.limit === "string" ? Number(raw.limit) : NaN;
	if (Number.isInteger(limit)) out.limit = Math.min(Math.max(limit, 1), CASE_LIST_MAX_LIMIT);
	if (isUuid(raw.before)) out.before = raw.before;
	else if (isUuid(raw.after)) out.after = raw.after;
	const q = cleanSearch(raw.q);
	if (q) out.q = q;
	const status = oneOf(STATUS_FILTERS, raw.status) as CaseStatusFilter | undefined;
	if (status) out.status = status;
	const trigger = oneOf(CASE_TRIGGERS, raw.trigger);
	if (trigger) out.trigger = trigger;
	const outcome = oneOf(CASE_OUTCOMES, raw.outcome);
	if (outcome) out.outcome = outcome;
	const classification = oneOf(CLASSIFICATIONS, raw.classification);
	if (classification) out.classification = classification;
	const zoneId = typeof raw.zoneId === "string" ? raw.zoneId.trim().toLowerCase() : undefined;
	if (isZoneId(zoneId)) out.zoneId = zoneId;
	return out;
}
