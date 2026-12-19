// Types shared by the gateway, the orchestrator and the broker.
// They define what the analysis may use and what the broker may send.

// ── Cases ──────────────────────────────────────────────────────────────────

export const CASE_TRIGGERS = ["alert", "zero_wire", "schedule", "threat_events", "expiry"] as const;
export type CaseTrigger = (typeof CASE_TRIGGERS)[number];

export const CASE_STATUSES = [
	"open",
	"collecting",
	"analyzing",
	"awaiting_approval",
	"logging",
	"awaiting_next_stage",
	"blocking",
	"closed",
] as const;
export type CaseStatus = (typeof CASE_STATUSES)[number];

export const CASE_OUTCOMES = [
	"report_only",
	"insufficient_evidence",
	"no_action",
	"proposal_invalid",
	"not_approved",
	"logging_only",
	"block",
	"rollback",
	"deploy_failed",
	/** The harness itself failed (configuration or a bug); the reason says why. Nothing was changed by this outcome. */
	"error",
] as const;
export type CaseOutcome = (typeof CASE_OUTCOMES)[number];

/** ISO 8601 time window the collectors look at. */
export interface CaseWindow {
	start: string;
	end: string;
}

export interface ZeroWireInput {
	cveId: string;
	briefingUrl: string;
}

/** A Notifications alert as delivered. Every field is untrusted: shown to people, never executed. */
export interface AlertInput {
	/** Alert name or type as delivered by Notifications. */
	name: string;
	/** Free text from the alert. Shown to people on the case page; never sent to a model. */
	text?: string;
	/** `alert_type`, for example `clickhouse_alert_fw_ent_anomaly`. */
	type?: string;
	/** The Notifications policy that sent it. */
	policyName?: string;
	/** When it fired, ISO 8601 (from `ts`, clamped to the last 7 days). */
	firedAt?: string;
	/** The alert-specific `data` object as indented JSON, capped. */
	data?: string;
}

/** What the gateway asks the orchestrator to open. */
export interface OpenCaseInput {
	zoneId: string;
	trigger: CaseTrigger;
	/** Alert ID, CVE ID, schedule name or `expire:<proposalId>`. Deduplicates open cases. */
	ref: string;
	/** "system" or the analyst's Access identity. */
	openedBy: string;
	window: CaseWindow;
	zeroWire?: ZeroWireInput;
	alert?: AlertInput;
	/** For expiry cases: the deployed proposal whose rule should be disabled. */
	expiryOf?: string;
}

/** Workflow parameters: the opened case, with its ID. */
export interface CaseParams extends OpenCaseInput {
	caseId: string;
}

// ── Evidence ───────────────────────────────────────────────────────────────

export type EvidenceStatus =
	| "match" // checked: the data supports the finding
	| "no_match" // checked: nothing found
	| "absence_supported" // checked: the data supports absence
	| "not_checked"; // not collected – never read as "no match"

export const EVIDENCE_STATUSES: readonly EvidenceStatus[] = ["match", "no_match", "absence_supported", "not_checked"];

export type EvidenceSource =
	| "security_analytics"
	| "traffic_analytics"
	| "rulesets_api"
	| "intel"
	| "threat_events"
	| "zero_wire"
	| "case_history"; // the harness's own closed cases, from D1

export interface EvidenceItem {
	/** Short, deterministic ID such as `ev-security-events`; models cite this ID. */
	id: string;
	caseId: string;
	packageVersion: number;
	source: EvidenceSource;
	/** Exact query or endpoint, so it can be replayed. */
	request: string;
	/** For example, the ruleset version at collection time. */
	sourceVersion: string | null;
	/** ISO 8601. */
	collectedAt: string;
	status: EvidenceStatus;
	/** Why the item is `not_checked`, if it is. */
	reason?: string;
	/** Compact, redacted facts: the only part a model reads. */
	summary: Record<string, unknown>;
	/** Raw (redacted) response in R2, never sent to a model. */
	r2Key: string;
	/** SHA-256 of the stored object. */
	sha256: string;
}

/** What a model sees of an evidence item. */
export type EvidenceFact = Pick<EvidenceItem, "id" | "source" | "status" | "summary">;

export interface EvidenceManifest {
	caseId: string;
	packageVersion: number;
	createdAt: string;
	items: Array<Pick<EvidenceItem, "id" | "source" | "status" | "sha256" | "collectedAt" | "r2Key">>;
}

// ── Analysis ───────────────────────────────────────────────────────────────

export const CLASSIFICATIONS = [
	"automated_scanning",
	"credential_attack",
	"exploit_attempt",
	"api_abuse",
	"benign_automation",
	"false_positive",
	"insufficient_evidence",
] as const;
export type Classification = (typeof CLASSIFICATIONS)[number];

export const TEMPLATE_IDS = [
	"T1_ratelimit_fingerprint_path",
	"T2_custom_rule_path_signal",
	"T3_managed_rule_override",
	"T4_false_positive_exception",
] as const;
export type TemplateId = (typeof TEMPLATE_IDS)[number];

export type Confidence = "low" | "medium" | "high";

export interface Claim {
	text: string;
	/** "absent" claims may cite only `absence_supported` evidence. */
	assertion: "present" | "absent";
	evidence_ids: string[];
	confidence: Confidence;
}

/** The JSON shape every specialist must return. Untrusted until validated. */
export interface SpecialistOutput {
	claims: Claim[];
	classification: Classification;
	recommended_template: TemplateId | null;
	parameters: Record<string, string>;
}

export interface DroppedClaim {
	claim: unknown;
	reason: string;
}

export interface ValidatedAnalysis {
	specialist: string;
	promptVersion: string;
	model: string;
	packageVersion: number;
	claims: Claim[];
	dropped: DroppedClaim[];
	classification: Classification;
	recommendedTemplate: TemplateId | null;
	parameters: Record<string, string>;
	/** Set when the whole output was rejected (schema, allow-lists). */
	rejected?: string;
}

/** A template recommendation that survived validation, with the specialist that made it. */
export interface TemplateCandidate {
	template: TemplateId;
	parameters: Record<string, string>;
	specialist: string;
}

/**
 * An optional second look at one claim: does the evidence it cites say what its text says?
 * Advice for the reader only. It never changes the finding, a proposal or the outcome.
 */
export interface ClaimCheck {
	/** The decision model that judged the claim. */
	model: string;
	/** Probability (0 to 1) that the cited evidence supports the claim as written; null when it was not reviewed. */
	supported: number | null;
	/** Why the claim was not reviewed. */
	reason?: string;
}

/**
 * Below this, a claim is shown as doubtful. Above it nothing is shown: the probability is
 * not calibrated on this harness's cases, and no doubt is not a confirmation.
 */
export const CLAIM_DOUBT_BELOW = 0.5;

export interface Finding {
	classification: Classification;
	/** `check` is set only when the claim check is on (SECOPS_AI_CLAIM_CHECK_MODEL). */
	claims: Array<Claim & { specialist: string; check?: ClaimCheck }>;
	evidenceIds: string[];
	/** The narrowest candidate overall; propose/ picks the narrowest *allowed* one. */
	template: TemplateId | null;
	parameters: Record<string, string>;
	/** Which specialist's recommendation was chosen. */
	recommendedBy: string | null;
	/** Every validated recommendation, narrowest first. */
	candidates: TemplateCandidate[];
	/**
	 * Recommendations that did not become candidates, each with why: dropped by validation,
	 * or not fitting the classification. Absent when there were none (and on older findings).
	 */
	passedOver?: string[];
}

// ── Rule changes ───────────────────────────────────────────────────────────

export type Stage = "log" | "block" | "rollback";
export const STAGES: readonly Stage[] = ["log", "block", "rollback"];

export const RULESET_PHASES = [
	"http_request_firewall_custom",
	"http_ratelimit",
	"http_request_firewall_managed",
] as const;
export type RulesetPhase = (typeof RULESET_PHASES)[number];

export type Operation = "create_rule" | "patch_rule";

/**
 * A Rulesets API write, prepared by propose/ and shown to the approver
 * exactly as it will be sent.
 */
export interface RuleChange {
	caseId: string;
	proposalId: string;
	stage: Stage;
	zoneId: string;
	/** Claimed phase; the broker checks it against the live ruleset. */
	phase: RulesetPhase;
	rulesetId: string;
	/** Set: PATCH this rule. Unset: POST a new rule. */
	ruleId?: string;
	/** Ruleset version the proposal was built on. */
	baseVersion: string;
	/** Exact JSON, with ref "secops-<proposalId>" and a description that starts with the harness prefix. */
	body: string;
}

export interface WriteResult {
	dryRun: boolean;
	version?: string;
	ruleId?: string;
	/**
	 * Set by apply() when the broker is in dry_run mode: the approval and the request passed
	 * every check a real write would, and nothing was written.
	 */
	rehearsal?: boolean;
}

export interface Proposal {
	id: string;
	caseId: string;
	zoneId: string;
	phase: RulesetPhase;
	rulesetId: string;
	ruleId: string | null;
	stage: Stage;
	operation: Operation;
	template: TemplateId;
	parameters: Record<string, string | number>;
	body: string;
	requestSha256: string;
	/** The rule as it was, for rollback; null for a new rule. */
	previousJson: string | null;
	rationale: string;
	evidenceIds: string[];
	expectedImpact: string;
	baselineVersion: string;
	dryRunOk: boolean;
	dryRunError: string | null;
	expiresAt: string | null;
	createdAt: string;
	/** Set once applied. */
	appliedVersion: string | null;
	appliedRuleId: string | null;
}

// ── Views returned to the gateway ──────────────────────────────────────────

export interface CaseSummary {
	id: string;
	zoneId: string;
	trigger: CaseTrigger;
	ref: string;
	openedBy: string;
	status: CaseStatus;
	outcome: CaseOutcome | null;
	/** Why the case closed with this outcome. */
	outcomeReason: string | null;
	/** The finding's classification, once synthesis ran. */
	classification: Classification | null;
	createdAt: string;
	closedAt: string | null;
}

/** Status filters beyond a single status: every case not closed, or every case waiting for a person. */
export const CASE_STATUS_GROUPS = ["active", "awaiting_decision"] as const;
export type CaseStatusFilter = CaseStatus | (typeof CASE_STATUS_GROUPS)[number];

/** Statuses in which a person must decide before the Workflow continues. */
export const AWAITING_DECISION: readonly CaseStatus[] = ["awaiting_approval", "awaiting_next_stage"];

/** Search, filters and a keyset cursor for the case list. Every field is optional. */
export interface CaseListQuery {
	/** Page size, 1–200. */
	limit?: number;
	/** A case ID: list cases older than it (the next page). */
	before?: string;
	/** A case ID: list cases newer than it (the previous page). Ignored when `before` is set. */
	after?: string;
	/** Free text: a case ID or zone ID prefix, or part of the reference or the opener. */
	q?: string;
	status?: CaseStatusFilter;
	trigger?: CaseTrigger;
	outcome?: CaseOutcome;
	classification?: Classification;
	zoneId?: string;
}

/** One page of the case list, newest first. */
export interface CaseListPage {
	cases: CaseSummary[];
	/** Cases matching the filters, counted up to `TOTAL_CAP`; `totalCapped` says the count stopped there. */
	total: number;
	totalCapped: boolean;
	/** Cursor for the next (older) page, or null on the last page. */
	older: string | null;
	/** Cursor for the previous (newer) page, or null on the first page. */
	newer: string | null;
}

/** Where the case list stops counting matches, so a count never scans an unbounded table. */
export const CASE_LIST_TOTAL_CAP = 10_000;

/**
 * What the Workflow will run for this case: its collectors (each with the evidence IDs it
 * writes; a collector that writes numbered items, like intel, lists its ID prefix) and its
 * specialists, in order. Display only: the gateway shows progress against it.
 */
export interface CasePlan {
	collectors: Array<{ name: string; evidenceIds: string[] }>;
	specialists: string[];
}

export interface ApprovalRecord {
	id: string;
	proposalId: string;
	stage: Stage;
	approver: string;
	decision: "approve" | "reject";
	requestSha256: string;
	expiresAt: string;
	note: string | null;
	decidedAt: string;
}

export interface AuditEvent {
	id: string;
	caseId: string | null;
	actor: string;
	action: string;
	detail: Record<string, unknown> | null;
	at: string;
}

export interface CaseView extends CaseSummary {
	window: CaseWindow;
	zeroWire: ZeroWireInput | null;
	/** The alert that opened the case, as delivered; null for other triggers. */
	alert: AlertInput | null;
	/** The SecOpsCase Workflow instance running this case; null if it never started. */
	workflowInstanceId: string | null;
	/** Collectors and specialists this case runs, for progress. Absent from older orchestrators. */
	plan?: CasePlan;
	finding: Finding | null;
	evidence: Array<Omit<EvidenceItem, "caseId">>;
	analyses: ValidatedAnalysis[];
	proposals: Proposal[];
	approvals: ApprovalRecord[];
	audit: AuditEvent[];
	/** Proposals currently waiting for a decision: the Log proposal, or the Block and Rollback options. */
	pending: Array<{ proposalId: string; stage: Stage }>;
}

export interface EvidenceView {
	item: Omit<EvidenceItem, "caseId">;
	/** The stored (redacted) raw response, truncated for display. */
	raw: string;
	truncated: boolean;
}
