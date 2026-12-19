// RPC contracts between the Workers. The real entrypoints `implements` these
// interfaces, and the test doubles are checked against the method lists, so a
// renamed method breaks the build or a test instead of production.
import type { Approval } from "./approval.ts";
import type {
	CaseListPage,
	CaseListQuery,
	CaseView,
	CaseWindow,
	EvidenceView,
	OpenCaseInput,
	RuleChange,
	RulesetPhase,
	WriteResult,
} from "./types.ts";

/** What every broker read method returns. Collectors turn it into an evidence item. */
export interface ReadResult<T = unknown> {
	/** Exact endpoint or query, for replay. Never contains a token. */
	request: string;
	/** For example, a ruleset version. */
	sourceVersion: string | null;
	collectedAt: string;
	/** False when the input does not exist for this account or zone (for example, no entitlement). */
	available: boolean;
	/** Why it is unavailable. */
	reason?: string;
	body: T | null;
}

/** The dimensions securityEvents reports a top list for, in this order. */
export const SECURITY_EVENT_DIMENSIONS = [
	"action",
	"source",
	"ruleId",
	"clientIP",
	"clientAsn",
	"clientCountryName",
	"clientRequestHTTPHost",
	"clientRequestPath",
	"ja4",
] as const;
export type SecurityEventDimension = (typeof SECURITY_EVENT_DIMENSIONS)[number];

/**
 * Dimensions read in the same rows as a top list's own, because they say what its values
 * are: each rule ID comes with its source, the Cloudflare product the rule belongs to, so a
 * custom rule is not taken for a managed rule. A rule has one source, so no row is split.
 */
export const SECURITY_EVENT_TOP_DETAILS: Partial<Record<SecurityEventDimension, readonly SecurityEventDimension[]>> = {
	ruleId: ["source"],
};

/**
 * Joint groupings securityEvents also reports: the top combinations of these dimensions
 * together. A template that takes several parameters (a host, a path and a JA4, say) needs
 * them to occur in one row, which separate top lists cannot show. Both carry the action,
 * so validation can tell traffic the zone's own rules skip from traffic they block or log.
 * hostPathRule carries the rule's source too, as the top rule IDs do.
 */
export const SECURITY_EVENT_JOINT_GROUPS = {
	hostPathJa4: ["clientRequestHTTPHost", "clientRequestPath", "ja4", "action"],
	hostPathRule: ["clientRequestHTTPHost", "clientRequestPath", "ruleId", "source", "action"],
} as const satisfies Record<string, readonly SecurityEventDimension[]>;
export type SecurityEventJointGroup = keyof typeof SECURITY_EVENT_JOINT_GROUPS;

/**
 * securityEvents: the true number of events in the window, and the top values of each
 * dimension on its own. Shares are taken against `total`, not against the top rows. A
 * broker deployed before rule rows had a `source` leaves it out: treat it as optional.
 */
export interface SecurityEventsBody {
	total: number;
	top: Record<SecurityEventDimension, Array<{ count: number; dimensions: Record<string, string | number | null> }>>;
	/** The top combinations of each joint grouping. */
	joint: Record<SecurityEventJointGroup, Array<{ count: number; dimensions: Record<string, string | number | null> }>>;
}

export interface SecurityEventsQuery {
	zoneId: string;
	window: CaseWindow;
	limit?: number;
}

export interface TrafficBaselineQuery {
	zoneId: string;
	window: CaseWindow;
	limit?: number;
}

/**
 * trafficBaseline: end-user (eyeball) HTTP requests in the window. `total` is the true
 * count, from an aggregate with no dimensions, or null when the response carried no usable
 * aggregate. `groups` are only the top (path, status) groups by count, so their sum is a
 * part of `total`, never a substitute for it.
 */
export interface TrafficBaselineBody {
	total: number | null;
	groups: Array<{ count: number; dimensions: Record<string, string | number | null> }>;
}

/**
 * clientSignals: what Cloudflare's own detections said about the clients in the security
 * events. One signal per call, so a zone without the product behind one of them loses only
 * that one. Each signal has its own groupings; each counts only the events it names:
 * - `lowScore`: bot score 1–29 and not a verified bot (0 means "not scored"), as T2's
 *   `bot_score_low` signal.
 * - `verifiedBots`: verified bots, with their category.
 * - `attackScore`: WAF attack score class "attack" (1–20), as T2's `waf_attack` signal.
 */
export const CLIENT_SIGNAL_GROUPS = {
	bots: {
		lowScore: ["clientRequestHTTPHost", "clientRequestPath", "ja4", "action"],
		verifiedBots: ["clientRequestHTTPHost", "clientRequestPath", "verifiedBotCategory", "action"],
	},
	waf_attack: {
		attackScore: ["clientRequestHTTPHost", "clientRequestPath", "action"],
	},
} as const satisfies Record<string, Record<string, readonly string[]>>;
export type ClientSignal = keyof typeof CLIENT_SIGNAL_GROUPS;

export interface ClientSignalsQuery {
	zoneId: string;
	window: CaseWindow;
	signal: ClientSignal;
	limit?: number;
}

/**
 * `events` is the number of security events in the window. Each grouping has the number of
 * events it names (`total`, from an aggregate with no dimensions) and its top rows. A count
 * is null when the response carried no usable aggregate.
 */
export interface ClientSignalsBody {
	events: number | null;
	groups: Record<string, { total: number | null; rows: Array<{ count: number; dimensions: Record<string, string | number | null> }> }>;
}

export interface RuleMatchesQuery {
	zoneId: string;
	ruleId: string;
	window: CaseWindow;
}

/**
 * radarBriefings: which Zero Wire briefings to list. `cve` keeps the briefings that cover
 * that CVE; `query` searches their text and tags by meaning and keywords (2–200
 * characters). Without either, the newest are listed. `limit` is 1–100 (default 50).
 */
export interface RadarBriefingsQuery {
	cve?: string;
	query?: string;
	limit?: number;
}

/**
 * One briefing in the list, checked and capped by the broker: shown to analysts, never
 * sent to a model. Every string is still untrusted text.
 */
export interface RadarBriefingListItem {
	slug: string;
	title: string;
	cves: string[];
	tags: string[];
	summary: string;
	/** PATCH, ASSESS, UPDATE or REVIEW; null when the briefing sets none. */
	mainAction: string | null;
	/** Whether Cloudflare ships a mitigation, such as a WAF managed rule. */
	mitigationAvailable: boolean;
	/** YYYY-MM-DD. */
	datePublished: string | null;
	/** YYYY-MM-DD, the latest update. The list is sorted by it, newest first. */
	dateModified: string | null;
}

/** radarBriefings: the briefings that match, newest update first. */
export interface RadarBriefingsBody {
	briefings: RadarBriefingListItem[];
	/** How many briefings match in all; more than `briefings` when the limit cut the list. */
	totalCount: number;
}

/**
 * One Zero Wire briefing exactly as the Radar API returns it (`GET
 * /radar/zero_wire/briefings/{slug}`, `result.briefing`). Untrusted: the collector checks
 * every field it uses.
 */
export interface RadarBriefing {
	[field: string]: unknown;
}

/**
 * One CVE record exactly as the Radar API returns it (`GET /radar/cves/{cve_id}`,
 * `result.cve`). Untrusted: the collector checks every field it uses.
 */
export interface RadarCve {
	[field: string]: unknown;
}

/** A zone the broker may read and change (SECOPS_MANAGED_ZONES), with its name when the read token can see it. */
export interface ManagedZone {
	id: string;
	name: string | null;
}

export interface ThreatEventsQuery {
	window: CaseWindow;
	limit?: number;
}

/**
 * threatEvents: events dated inside the window, newest first, from the account's default
 * Cloudforce One dataset. They are global, not tied to a zone. `pageFull` means the page
 * limit was reached, so the window may hold more events than `events`.
 */
export interface ThreatEventsBody {
	events: unknown[];
	pageFull: boolean;
}

/**
 * zonePlan: the zone's plan, from GET /zones/{zone_id} (`plan.legacy_id`, for example
 * "free", "pro", "business" or "enterprise"). Templates that start in Log need Enterprise.
 */
export interface ZonePlanBody {
	plan: string;
	enterprise: boolean;
}

/** One rule of a managed ruleset. Managed rules come without expressions. */
export interface ManagedRuleInfo {
	id: string;
	/** The rule's name in the dashboard, for example "PHP-FPM - CVE:CVE-2026-129289". */
	description: string;
	/** Tags such as "php" or "cve-2026-129289". */
	categories: string[];
	/**
	 * The issuer's default action, for example "block" or "log"; "" when the API gave none.
	 * Not what the zone runs: the zone's execute rules may override it.
	 */
	action: string;
	/** Whether the issuer enables the rule by default. Overrides may change it too. */
	enabled: boolean;
}

/**
 * managedRules: the rules of one WAF managed ruleset as the zone sees it, from
 * GET /zones/{zone_id}/rulesets/{ruleset_id}. Each rule carries only its ID, description,
 * categories, default action and whether it is enabled by default.
 */
export interface ManagedRulesBody {
	rulesetId: string;
	name: string;
	version: string;
	rules: ManagedRuleInfo[];
}

/** secops-cf-api: the only path to the Cloudflare API. */
export interface BrokerRpc {
	zonePlan(zoneId: string): Promise<ReadResult<ZonePlanBody>>;
	getPhaseEntrypoint(zoneId: string, phase: RulesetPhase): Promise<ReadResult>;
	managedRules(zoneId: string, rulesetId: string): Promise<ReadResult<ManagedRulesBody>>;
	securityEvents(query: SecurityEventsQuery): Promise<ReadResult<SecurityEventsBody>>;
	trafficBaseline(query: TrafficBaselineQuery): Promise<ReadResult<TrafficBaselineBody>>;
	/** Bot Management and WAF attack score signals of the clients in the security events. */
	clientSignals(query: ClientSignalsQuery): Promise<ReadResult<ClientSignalsBody>>;
	ruleMatches(query: RuleMatchesQuery): Promise<ReadResult>;
	ipIntel(ip: string): Promise<ReadResult>;
	asnIntel(asn: number): Promise<ReadResult>;
	threatEvents(query: ThreatEventsQuery): Promise<ReadResult<ThreatEventsBody>>;
	/** Zero Wire briefings from the Radar API, newest update first. */
	radarBriefings(query: RadarBriefingsQuery): Promise<ReadResult<RadarBriefingsBody>>;
	/** One Zero Wire briefing from the Radar API, by its slug. */
	radarBriefing(slug: string): Promise<ReadResult<RadarBriefing>>;
	/** One CVE record from the Radar API. */
	radarCve(cveId: string): Promise<ReadResult<RadarCve>>;
	/** The zones in SECOPS_MANAGED_ZONES, named where the read token can see them. */
	managedZones(): Promise<ManagedZone[]>;
	dryRun(change: RuleChange): Promise<WriteResult>;
	apply(change: RuleChange, approval: Approval): Promise<WriteResult>;
}

export const BROKER_METHODS = [
	"zonePlan",
	"getPhaseEntrypoint",
	"managedRules",
	"securityEvents",
	"trafficBaseline",
	"clientSignals",
	"ruleMatches",
	"ipIntel",
	"asnIntel",
	"threatEvents",
	"radarBriefings",
	"radarBriefing",
	"radarCve",
	"managedZones",
	"dryRun",
	"apply",
] as const satisfies ReadonlyArray<keyof BrokerRpc>;

export interface DecideResult {
	accepted: boolean;
	reason?: string;
}

export interface OpenCaseResult {
	caseId: string;
	created: boolean;
	capped?: boolean;
}

/** What deleting a case removes from D1; its stored evidence objects in R2 go with it. */
export interface CaseDataCounts {
	evidenceItems: number;
	evidencePackages: number;
	analyses: number;
	proposals: number;
	approvals: number;
	auditEvents: number;
}

export interface DeletionPreview {
	caseId: string;
	/** False when a rule the case tracks is still live, or another case depends on it. */
	deletable: boolean;
	reason?: string;
	counts: CaseDataCounts;
}

export interface DeleteCaseResult {
	deleted: boolean;
	reason?: string;
	counts?: CaseDataCounts;
	/** Evidence objects removed from R2. */
	objects?: number;
}

export interface PurgeResult {
	/** Case IDs deleted because they were closed longer ago than the retention setting. */
	deleted: string[];
	/** Old enough cases kept because a live rule or another case still depends on them. */
	skipped: number;
}

/** secops-orchestrator: cases and the Workflow behind them. */
export interface CasesRpc {
	/**
	 * Opens a case, or returns the open case for the same zone, trigger and ref. `capped`:
	 * the zone already has the most open cases this trigger allows, so none was opened and
	 * `caseId` is the newest of them.
	 */
	openCase(input: OpenCaseInput): Promise<OpenCaseResult>;
	getCase(caseId: string): Promise<CaseView | null>;
	/**
	 * Newest first, filtered, a page at a time. Keyset-paged: `before` lists the cases older
	 * than that case ID (the next page), `after` the cases newer than it (the previous page).
	 */
	listCases(query?: CaseListQuery): Promise<CaseListPage>;
	getEvidence(caseId: string, packageVersion: number, evidenceId: string): Promise<EvidenceView | null>;
	decide(caseId: string, approval: Approval, note?: string): Promise<DecideResult>;
	openExpiryCases(): Promise<{ opened: string[] }>;
	/** Closes open cases whose Workflow instance ended or no longer exists. */
	reconcileOpenCases(): Promise<{ closed: string[] }>;
	/** What deleting the case would remove, and whether it may be deleted now. */
	previewDeletion(caseId: string): Promise<DeletionPreview | null>;
	/**
	 * Deletes a closed case and everything stored for it (D1 rows, R2 evidence), leaving one
	 * audit row that records the deletion. `actor` is the Access identity of the admin.
	 */
	deleteCase(caseId: string, actor: string): Promise<DeleteCaseResult>;
	/** Deletes closed cases older than the retention setting; does nothing when it is off. */
	purgeOldCases(): Promise<PurgeResult>;
	/** Zero Wire briefings to pick from when opening a case: the broker's Radar API read, passed through. */
	listZeroWireBriefings(query: RadarBriefingsQuery): Promise<ReadResult<RadarBriefingsBody>>;
	/** The zones a case can be opened on: the broker's managed zones, passed through. */
	managedZones(): Promise<ManagedZone[]>;
}

export const CASES_METHODS = [
	"openCase",
	"getCase",
	"listCases",
	"getEvidence",
	"decide",
	"openExpiryCases",
	"reconcileOpenCases",
	"previewDeletion",
	"deleteCase",
	"purgeOldCases",
	"listZeroWireBriefings",
	"managedZones",
] as const satisfies ReadonlyArray<keyof CasesRpc>;
