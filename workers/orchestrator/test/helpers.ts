// Test helpers: the fake broker's controls, case inputs, model outputs and signed
// approvals. Each test uses its own zone ID, so the fake broker's state never leaks.
import { env, exports } from "cloudflare:workers";
import { vi, expect } from "vitest";
import {
	APPROVAL_TTL_MS,
	signApproval,
	type Approval,
	type CaseStatus,
	type CaseView,
	type CasesRpc,
	type ManagedRuleInfo,
	type OpenCaseInput,
	type RulesetPhase,
	type SpecialistOutput,
	type Stage,
} from "@secops/shared";
import type { GroupRow } from "../src/collect/common.ts";
import { readCaseSettings, type CaseSettings } from "../src/settings.ts";
import { rpc } from "./rpc.ts";

export const JA4 = "t13d1516h2_8daaf6152771_e5627efa2ab1";
export const PATH = "/api/login";
export const HOST = "shop.example.com";
export const CLOUDFLARE_MANAGED_RULESET = "efb7b8c949ac4650a09736fc376e9aee";
export const MANAGED_RULE = "5de7edfa648c4d6891dc3e7f84534ffa";
export const MANAGED_EXECUTE_RULE = "4".repeat(32);
export const RULESET_RL = "1".repeat(32);
export const RULESET_CUSTOM = "2".repeat(32);
export const RULESET_MANAGED = "3".repeat(32);
/** Test-only signing key; the orchestrator never verifies it, the fake broker never sees it. */
export const TEST_APPROVAL_KEY = "test-approval-key-0123456789abcdef0123456789";

export interface BrokerCall {
	method: string;
	stage?: Stage;
	proposalId?: string;
	ruleId?: string | null;
	body?: string;
	phase?: RulesetPhase;
	rulesetId?: string;
	window?: { start: string; end: string };
}

export interface Scenario {
	events?: GroupRow[];
	/** Every (path, status) row of the baseline; the fake returns the top 100 as groups. */
	baseline?: GroupRow[];
	/** Overrides the baseline's ungrouped total. null: the aggregate is missing. Default: the sum of every row. */
	baselineTotal?: number | null;
	/** The case window's own HTTP traffic, (path, status) rows. Default: none. */
	windowTraffic?: GroupRow[];
	/** What ruleMatches returns, for any rule ID. Default: the rule's own rows of `events`. */
	matches?: GroupRow[];
	rulesets?: Partial<Record<RulesetPhase, unknown>>;
	/** managedRules by ruleset ID, or "unavailable". Default: one generic rule in the Cloudflare Managed Ruleset. */
	managedRules?: Record<string, ManagedRuleInfo[] | "unavailable">;
	fail?: Partial<Record<"events" | "baseline" | "windowTraffic" | "bots" | "waf_attack" | "rules" | "matches" | "managedRules", string | { times: number; message: string }>>;
	dryRunErrors?: Partial<Record<Stage, string>>;
	applyErrors?: Partial<Record<Stage, string>>;
	/** A Zero Wire briefing as the Radar API returns it (radarBriefing). */
	briefing?: Record<string, unknown>;
	/** A CVE record as the Radar API returns it (radarCve). Default: unavailable. */
	cve?: Record<string, unknown>;
	/** The radarBriefings body, or "unavailable". Default: no briefings. */
	briefings?: { briefings: unknown[]; totalCount: number } | "unavailable";
	/** What managedZones returns. Default: none. */
	managedZones?: Array<{ id: string; name: string | null }>;
	/** The zone's plan (default "enterprise"), or "unavailable". */
	plan?: string;
	/** apply() answers as the broker does in dry_run mode: checked, not written. */
	rehearse?: boolean;
}

interface FakeBroker {
	__configure(zoneId: string, scenario: Scenario): Promise<void>;
	__calls(zoneId: string): Promise<BrokerCall[]>;
	__ruleset(zoneId: string, phase: RulesetPhase): Promise<{ id: string; version: string; rules: Array<Record<string, unknown>> } | null>;
	__bumpVersion(zoneId: string, phase: RulesetPhase): Promise<void>;
	__failIntel(ip: string, message: string): Promise<void>;
}

export const fakeBroker = () => env.CF_API as unknown as FakeBroker;
export const cases = () => rpc<CasesRpc>(exports.default);

export const newZone = () => crypto.randomUUID().replaceAll("-", "");

export async function writes(zoneId: string): Promise<BrokerCall[]> {
	return (await fakeBroker().__calls(zoneId)).filter((c) => c.method === "dryRun" || c.method === "apply");
}

/** A complete window that ended an hour ago. */
export function pastWindow(hours = 2) {
	const end = Date.now() - 60 * 60 * 1000;
	return { start: new Date(end - hours * 60 * 60 * 1000).toISOString(), end: new Date(end).toISOString() };
}

export function openInput(zoneId: string, overrides: Partial<OpenCaseInput> = {}): OpenCaseInput {
	return {
		zoneId,
		trigger: "alert",
		ref: `alert-${crypto.randomUUID()}`,
		openedBy: "alice@example.com",
		window: pastWindow(),
		alert: { name: "Security Events Alert" },
		...overrides,
	};
}

/** Security events dominated by one JA4 fingerprint on one path, like a credential-stuffing run. */
export function attackEvents(): GroupRow[] {
	const row = (count: number, dims: Record<string, string | number>): GroupRow => ({
		count,
		dimensions: {
			action: "log",
			clientRequestPath: PATH,
			ja4: JA4,
			clientIP: "203.0.113.7",
			clientAsn: 64496,
			clientCountryName: "US",
			clientRequestHTTPHost: HOST,
			ruleId: "a".repeat(32),
			source: "firewallCustom",
			...dims,
		},
	});
	return [row(900, {}), row(250, { clientIP: "203.0.113.8" }), row(40, { clientRequestPath: "/", ja4: "t13d1517h2_8daaf6152771_b0da82dd1658" })];
}

export function output(o: Partial<SpecialistOutput> = {}): string {
	return JSON.stringify({ claims: [], classification: "insufficient_evidence", recommended_template: null, parameters: {}, ...o } satisfies SpecialistOutput);
}

/** What a traffic specialist returns for attackEvents(): T1 with values copied from the evidence. */
export function t1Output(): string {
	return output({
		claims: [
			{
				text: "1,150 of 1,190 events on /api/login come from one JA4 fingerprint.",
				assertion: "present",
				evidence_ids: ["ev-security-events", "ev-security-events-joint"],
				confidence: "high",
			},
		],
		classification: "credential_attack",
		recommended_template: "T1_ratelimit_fingerprint_path",
		parameters: { host: HOST, path: PATH, fingerprint: JA4 },
	});
}

export const modelResult = (raw: string | null) => ({ raw, failure: raw === null ? "model call failed: test" : null });

export function settingsWith(overrides: Partial<CaseSettings>): CaseSettings {
	return { ...readCaseSettings(env), ...overrides };
}

export const PROPOSALS_ON = (templates: CaseSettings["allowedTemplates"] = ["T1_ratelimit_fingerprint_path"]) =>
	settingsWith({ proposalsEnabled: true, allowedTemplates: templates });

export async function sign(view: CaseView, stage: Stage, overrides: Partial<Omit<Approval, "sig">> = {}): Promise<Approval> {
	const proposal = view.proposals.find((p) => p.stage === stage && view.pending.some((q) => q.proposalId === p.id));
	if (!proposal) throw new Error(`no pending ${stage} proposal in case ${view.id}`);
	return signApproval(TEST_APPROVAL_KEY, {
		caseId: view.id,
		proposalId: proposal.id,
		stage,
		decision: "approve",
		requestSha256: proposal.requestSha256,
		approver: "bob@example.com",
		expiresAt: new Date(Date.now() + APPROVAL_TTL_MS).toISOString(),
		...overrides,
	});
}

export async function waitForStatus(caseId: string, status: CaseStatus): Promise<CaseView> {
	return vi.waitFor(
		async () => {
			const view = await cases().getCase(caseId);
			expect(view?.status, `case ${caseId} (outcome ${view?.outcome}: ${view?.outcomeReason})`).toBe(status);
			return view!;
		},
		{ timeout: 15_000, interval: 50 },
	);
}
