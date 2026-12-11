// Test helpers: requests as an Access user, the fake orchestrator's controls, and a
// complete case view waiting for a Log approval.
import { env, exports } from "cloudflare:workers";
import { requestDigest, type Approval, type CaseListQuery, type CaseView, type ManagedZone, type OpenCaseInput, type Proposal, type RadarBriefingsBody, type RadarBriefingsQuery, type ReadResult } from "@secops/shared";
import { accessToken } from "./access-keys.ts";

export const ORIGIN = "https://secops.example.com";
export const JA4 = "t13d1516h2_8daaf6152771_e5627efa2ab1";

export type FakeCall =
	| { method: "openCase"; input: OpenCaseInput }
	| { method: "getCase"; caseId: string }
	| { method: "listCases"; options: CaseListQuery }
	| { method: "getEvidence"; caseId: string; packageVersion: number; evidenceId: string }
	| { method: "decide"; caseId: string; approval: Approval; note?: string }
	| { method: "openExpiryCases" }
	| { method: "reconcileOpenCases" }
	| { method: "previewDeletion"; caseId: string }
	| { method: "deleteCase"; caseId: string; actor: string }
	| { method: "purgeOldCases" }
	| { method: "listZeroWireBriefings"; query: RadarBriefingsQuery }
	| { method: "managedZones" };

interface FakeOrchestrator {
	__seed(view: CaseView, raws?: Record<string, string>): Promise<void>;
	__calls(): Promise<FakeCall[]>;
	__fail(key: string, message: string): Promise<void>;
	__decideResult(caseId: string, result: { accepted: boolean; reason?: string }): Promise<void>;
	__deleteResult(caseId: string, result: { deleted: boolean; reason?: string }): Promise<void>;
	/** What listZeroWireBriefings and managedZones return; null restores the defaults. */
	__zeroWire(config: { briefings?: ReadResult<RadarBriefingsBody>; zones?: ManagedZone[] } | null): Promise<void>;
}

export const fake = () => env.CASES as unknown as FakeOrchestrator;

export async function decideCalls(caseId: string) {
	return (await fake().__calls()).filter((c): c is Extract<FakeCall, { method: "decide" }> => c.method === "decide" && c.caseId === caseId);
}

export async function deleteCalls(caseId: string) {
	return (await fake().__calls()).filter((c): c is Extract<FakeCall, { method: "deleteCase" }> => c.method === "deleteCase" && c.caseId === caseId);
}

export async function openCalls(zoneId: string) {
	return (await fake().__calls()).filter((c): c is Extract<FakeCall, { method: "openCase" }> => c.method === "openCase" && c.input.zoneId === zoneId);
}

export const newZone = () => crypto.randomUUID().replaceAll("-", "");

/** A request through the real fetch handler, as `email` signed in through Access (null: no token). */
export async function request(path: string, init: RequestInit & { as?: string | null } = {}): Promise<Response> {
	const { as = "bob@example.com", ...rest } = init;
	const headers = new Headers(rest.headers);
	if (as) headers.set("Cf-Access-Jwt-Assertion", await accessToken(as));
	return exports.default.fetch(new Request(`${ORIGIN}${path}`, { ...rest, headers, redirect: "manual" }));
}

/** A same-origin form post, as a browser on the gateway's own page sends it. A list sends one field per value. */
export function form(fields: Record<string, string | string[]>, headers: Record<string, string> = {}): RequestInit {
	const body = new URLSearchParams();
	for (const [name, value] of Object.entries(fields)) for (const v of Array.isArray(value) ? value : [value]) body.append(name, v);
	return {
		method: "POST",
		body: body.toString(),
		headers: { "Content-Type": "application/x-www-form-urlencoded", Origin: ORIGIN, "Sec-Fetch-Site": "same-origin", ...headers },
	};
}

/** A case whose Log proposal passed its dry run and waits for a decision. */
export async function caseView(overrides: Partial<CaseView> = {}, proposalOverrides: Partial<Proposal> = {}): Promise<CaseView> {
	const id = crypto.randomUUID();
	const zoneId = overrides.zoneId ?? newZone();
	const proposalId = crypto.randomUUID();
	const now = new Date().toISOString();
	const body = JSON.stringify({
		description: `[secops-harness] case ${id} – rate limit one fingerprint on /api/login`,
		ref: `secops-${proposalId}`,
		expression: `(http.request.uri.path eq "/api/login" and cf.bot_management.ja4 eq "${JA4}")`,
		action: "log",
		ratelimit: { characteristics: ["cf.colo.id", "cf.bot_management.ja4"], period: 60, requests_per_period: 30, mitigation_timeout: 600 },
	});
	const rulesetId = "1".repeat(32);
	const proposal: Proposal = {
		id: proposalId,
		caseId: id,
		zoneId,
		phase: "http_ratelimit",
		rulesetId,
		ruleId: null,
		stage: "log",
		operation: "create_rule",
		template: "T1_ratelimit_fingerprint_path",
		parameters: { path: "/api/login", fingerprint: JA4 },
		body,
		requestSha256: await requestDigest({ zoneId, rulesetId, baseVersion: "7", body }),
		previousJson: null,
		rationale: "1,150 of 1,190 events on /api/login come from one JA4 fingerprint.",
		evidenceIds: ["ev-security-events"],
		expectedImpact: "Logs requests from one fingerprint above 30 per minute on /api/login.",
		baselineVersion: "7",
		dryRunOk: true,
		dryRunError: null,
		expiresAt: new Date(Date.now() + 14 * 86_400_000).toISOString(),
		createdAt: now,
		appliedVersion: null,
		appliedRuleId: null,
		...proposalOverrides,
	};
	return {
		id,
		zoneId,
		trigger: "alert",
		ref: `alert:${id}`,
		openedBy: "system",
		status: "awaiting_approval",
		outcome: null,
		outcomeReason: null,
		classification: "credential_attack",
		createdAt: now,
		closedAt: null,
		workflowInstanceId: id,
		window: { start: new Date(Date.now() - 7_200_000).toISOString(), end: new Date(Date.now() - 3_600_000).toISOString() },
		zeroWire: null,
		alert: {
			name: "Advanced Security Events Alert",
			text: "A spike in security events has been detected for example.com for service firewallManaged.",
			type: "clickhouse_alert_fw_ent_anomaly",
			policyName: "SecOps · Advanced Security Events",
			firedAt: new Date(Date.now() - 3_600_000).toISOString(),
			data: JSON.stringify({ zone_tag: zoneId, service: "firewallManaged" }, null, 2),
		},
		finding: {
			classification: "credential_attack",
			claims: [
				{ text: proposal.rationale, assertion: "present", evidence_ids: ["ev-security-events"], confidence: "high", specialist: "traffic" },
			],
			evidenceIds: ["ev-security-events"],
			template: "T1_ratelimit_fingerprint_path",
			parameters: { path: "/api/login", fingerprint: JA4 },
			recommendedBy: "traffic",
			candidates: [],
		},
		evidence: [
			{
				id: "ev-security-events",
				packageVersion: 1,
				source: "security_analytics",
				request: "graphql:firewallEventsAdaptiveGroups",
				sourceVersion: null,
				collectedAt: now,
				status: "match",
				summary: { totalEvents: 1190, topJa4: [{ value: JA4, count: 1150 }] },
				r2Key: `cases/${id}/v1/items/ev-security-events.json`,
				sha256: "c".repeat(64),
			},
			{
				id: "ev-intel",
				packageVersion: 1,
				source: "intel",
				request: "intel",
				sourceVersion: null,
				collectedAt: now,
				status: "not_checked",
				reason: "collector failed: [E_POLICY] Intel is not available for this account",
				summary: {},
				r2Key: `cases/${id}/v1/items/ev-intel.json`,
				sha256: "d".repeat(64),
			},
		],
		analyses: [
			{
				specialist: "traffic",
				promptVersion: "traffic-v1",
				model: "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
				packageVersion: 1,
				claims: [{ text: proposal.rationale, assertion: "present", evidence_ids: ["ev-security-events"], confidence: "high" }],
				dropped: [{ claim: { text: "no other attack" }, reason: "an absence claim may cite only absence_supported evidence" }],
				classification: "credential_attack",
				recommendedTemplate: "T1_ratelimit_fingerprint_path",
				parameters: { path: "/api/login", fingerprint: JA4 },
			},
		],
		proposals: [proposal],
		approvals: [],
		audit: [{ id: crypto.randomUUID(), caseId: id, actor: "harness", action: "dry run passed", detail: { proposalId }, at: now }],
		pending: [{ proposalId, stage: "log" }],
		...overrides,
	};
}

export async function seeded(overrides: Partial<CaseView> = {}, proposalOverrides: Partial<Proposal> = {}, raws?: Record<string, string>) {
	const view = await caseView(overrides, proposalOverrides);
	await fake().__seed(view, raws);
	return { view, proposal: view.proposals[0]! };
}
