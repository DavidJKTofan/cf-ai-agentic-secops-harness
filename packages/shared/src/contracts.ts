// RPC contracts between the Workers. The real entrypoints `implements` these
// interfaces, and the test doubles are checked against the method lists, so a
// renamed method breaks the build or a test instead of production.
import type { Approval } from "./approval.ts";
import type {
	CaseSummary,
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

export interface RuleMatchesQuery {
	zoneId: string;
	ruleId: string;
	window: CaseWindow;
}

export interface ThreatEventsQuery {
	window: CaseWindow;
	limit?: number;
}

/** secops-cf-api: the only path to the Cloudflare API. */
export interface BrokerRpc {
	getPhaseEntrypoint(zoneId: string, phase: RulesetPhase): Promise<ReadResult>;
	securityEvents(query: SecurityEventsQuery): Promise<ReadResult>;
	trafficBaseline(query: TrafficBaselineQuery): Promise<ReadResult>;
	ruleMatches(query: RuleMatchesQuery): Promise<ReadResult>;
	ipIntel(ip: string): Promise<ReadResult>;
	asnIntel(asn: number): Promise<ReadResult>;
	threatEvents(query: ThreatEventsQuery): Promise<ReadResult>;
	zeroWireBriefing(url: string): Promise<ReadResult<string>>;
	dryRun(change: RuleChange): Promise<WriteResult>;
	apply(change: RuleChange, approval: Approval): Promise<WriteResult>;
}

export const BROKER_METHODS = [
	"getPhaseEntrypoint",
	"securityEvents",
	"trafficBaseline",
	"ruleMatches",
	"ipIntel",
	"asnIntel",
	"threatEvents",
	"zeroWireBriefing",
	"dryRun",
	"apply",
] as const satisfies ReadonlyArray<keyof BrokerRpc>;

export interface DecideResult {
	accepted: boolean;
	reason?: string;
}

/** secops-orchestrator: cases and the Workflow behind them. */
export interface CasesRpc {
	openCase(input: OpenCaseInput): Promise<{ caseId: string; created: boolean }>;
	getCase(caseId: string): Promise<CaseView | null>;
	listCases(options?: { limit?: number }): Promise<CaseSummary[]>;
	getEvidence(caseId: string, packageVersion: number, evidenceId: string): Promise<EvidenceView | null>;
	decide(caseId: string, approval: Approval, note?: string): Promise<DecideResult>;
	openExpiryCases(): Promise<{ opened: string[] }>;
}

export const CASES_METHODS = [
	"openCase",
	"getCase",
	"listCases",
	"getEvidence",
	"decide",
	"openExpiryCases",
] as const satisfies ReadonlyArray<keyof CasesRpc>;
