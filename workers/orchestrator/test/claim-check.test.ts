// The claim check: what it sends to the second model, how it reads the answer, and that it
// only ever marks claims. It is off by default and never changes a case.
import { introspectWorkflow } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { describe, expect, it, vi } from "vitest";
import type { CaseParams, Claim, EvidenceFact, Finding, ValidatedAnalysis } from "@secops/shared";
import evaluation from "../eval/claims.json";
import { claimCheckKey, checkClaims } from "../src/analyze/index.ts";
import { buildClaimCheck, MAX_CHECK_BYTES, readClaimCheck, type ClaimCheckRequest } from "../src/analyze/claim-check.ts";
import { callClaimCheck } from "../src/analyze/model.ts";
import { synthesize } from "../src/analyze/synthesis.ts";
import { insertCase, saveAnalysis } from "../src/cases.ts";
import { storeItem } from "../src/evidence-store.ts";
import { evidencePrefix } from "../src/retention.ts";
import { attackEvents, cases, fakeBroker, modelResult, newZone, openInput, output, PROPOSALS_ON, settingsWith, t1Output, waitForStatus, writes } from "./helpers.ts";

const MODEL = "@cf/cloudflare/clef-2";
const claim = (text: string, evidence_ids: string[]): Claim => ({ text, assertion: "present", evidence_ids, confidence: "high" });
const fact = (id: string, summary: Record<string, unknown> = { n: 1 }): EvidenceFact => ({ id, source: "security_analytics", status: "match", summary });
const answer = (...supported: number[]) => ({ model: "clef-2", answers: Object.fromEntries(supported.map((noul, i) => [`claim_${i}`, { type: "noul", noul }])), usage: { input_tokens: 10, output_tokens: 0 } });
const WINDOW = { start: "2026-12-19T08:00:00.000Z", end: "2026-12-20T08:00:00.000Z" };
const deps = () => ({ db: env.DB, bucket: env.EVIDENCE });

const analysis = (claims: Claim[], overrides: Partial<ValidatedAnalysis> = {}): ValidatedAnalysis => ({
	specialist: "traffic",
	promptVersion: "traffic-v5",
	model: "@cf/test",
	packageVersion: 1,
	claims,
	dropped: [],
	classification: "credential_attack",
	recommendedTemplate: null,
	parameters: {},
	...overrides,
});

describe("the request", () => {
	it("asks one yes/no question per claim, over only the items the claims cite, and only their facts", () => {
		const stored = { ...fact("ev-a"), r2Key: "cases/x", sha256: "s", request: "POST /graphql", collectedAt: "" };
		const request = buildClaimCheck([claim("One.", ["ev-a"]), claim("Two.", ["ev-a", "ev-b"])], [stored, fact("ev-b"), fact("ev-uncited")], WINDOW) as ClaimCheckRequest;
		expect(request.state.evidence).toEqual([fact("ev-a"), fact("ev-b")]);
		// "Inside the case window" cannot be judged without it. Nothing else of the case is sent.
		expect(request.state.case_window).toEqual(WINDOW);
		expect(Object.keys(request.state).sort()).toEqual(["case_window", "definitions", "evidence"]);
		expect(Object.keys(request.questions)).toEqual(["claim_0", "claim_1"]);
		expect(request.questions.claim_1).toMatchObject({ type: "noul", instructions: { claim: "Two.", cited_evidence_ids: ["ev-a", "ev-b"] } });
	});

	it("goes through AI Gateway with the model, the state and the questions, and no tools", async () => {
		const run = vi.fn().mockResolvedValue(answer(0.9));
		const request = buildClaimCheck([claim("One.", ["ev-a"])], [fact("ev-a")], WINDOW) as ClaimCheckRequest;
		expect(JSON.parse(await callClaimCheck({ run }, "secops", MODEL, { caseId: "c1", specialist: "traffic" }, request))).toEqual(answer(0.9));
		const [model, inputs, options] = run.mock.calls[0]!;
		expect(model).toBe(MODEL);
		expect(Object.keys(inputs).sort()).toEqual(["model", "questions", "state"]);
		expect(inputs.model).toBe("clef-2");
		expect(options).toEqual({ gateway: { id: "secops", metadata: { caseId: "c1", specialist: "traffic", call: "claim-check" } } });
	});

	it("is not sent when the models would silently cut the evidence", () => {
		const large = fact("ev-a", { text: "x".repeat(MAX_CHECK_BYTES) });
		expect(buildClaimCheck([claim("One.", ["ev-a"])], [large], WINDOW)).toEqual({ reason: expect.stringMatching(/too large to compare in one request/) });
		// Only cited items count.
		expect(buildClaimCheck([claim("One.", ["ev-b"])], [large, fact("ev-b")], WINDOW)).toHaveProperty("questions");
	});

	it("fits the evaluation sets, whose claims cite evidence that exists", () => {
		expect(evaluation.sets.map((s) => s.name)).toEqual(["login", "cms"]);
		for (const set of evaluation.sets) {
			const ids = set.evidence.map((e) => e.id);
			for (const c of set.claims) for (const id of c.evidence_ids) expect(ids, c.text).toContain(id);
			expect(buildClaimCheck(set.claims as unknown as Claim[], set.evidence as unknown as EvidenceFact[], set.window)).toHaveProperty("questions");
		}
	});
});

describe("the answer", () => {
	it("reads a probability per claim, and treats anything else as not reviewed", () => {
		expect(readClaimCheck(JSON.stringify(answer(0.9, 0.02)), 2)).toEqual([0.9, 0.02]);
		const odd = { answers: { claim_0: { noul: 1.2 }, claim_1: { noul: "0.4" }, claim_2: null, claim_4: { noul: 0 } } };
		expect(readClaimCheck(JSON.stringify(odd), 5)).toEqual([null, null, null, null, 0]);
		for (const raw of ["", "null", "[]", "{}", '{"answers":null}', "not json"]) expect(readClaimCheck(raw, 1), raw).toEqual([null]);
	});

	it("marks claims and changes nothing else in the finding", () => {
		const analyses = [
			analysis([claim("One.", ["ev-a"]), claim("Two.", ["ev-b"])], { recommendedTemplate: "T1_ratelimit_fingerprint_path", parameters: { path: "/x" } }),
			analysis([claim("Three.", ["ev-c"])], { specialist: "configuration", classification: "automated_scanning" }),
		];
		const check = (supported: number) => ({ model: MODEL, supported });
		const plain = synthesize(analyses);
		const checked = synthesize(analyses, { traffic: [check(0), check(0.01)], configuration: [check(0)] });
		expect(checked.claims.map((c) => c.check?.supported)).toEqual([0, 0.01, 0]);
		const without: Finding = { ...checked, claims: checked.claims.map(({ check: _check, ...c }) => c) };
		expect(without).toEqual(plain);
		expect(plain.claims.every((c) => !("check" in c))).toBe(true);
	});
});

describe("checkClaims", () => {
	async function stored(claims: Claim[]): Promise<CaseParams> {
		const params: CaseParams = { ...openInput(newZone()), caseId: crypto.randomUUID() };
		await insertCase(env.DB, params, Date.now());
		await storeItem(deps(), params.caseId, 1, { id: "ev-a", source: "security_analytics", request: "q", sourceVersion: null, collectedAt: "", status: "match", summary: { n: 1 }, raw: { secretRaw: true } });
		await saveAnalysis(env.DB, params.caseId, analysis(claims), null, Date.now());
		return params;
	}
	const check = (run: () => Promise<unknown>, caseId: string, current = 1) => checkClaims({ run }, deps(), { gatewayId: "g", model: MODEL }, { caseId, window: WINDOW }, 1, "traffic", { current, max: 2 });

	it("returns a result per claim and keeps the raw answer under the case, so deleting the case removes it", async () => {
		const { caseId, openedBy } = await stored([claim("One.", ["ev-a"]), claim("Two.", ["ev-a"])]);
		const run = vi.fn().mockResolvedValue(answer(0.97, 0.03));
		expect(await check(run, caseId)).toEqual([{ model: MODEL, supported: 0.97 }, { model: MODEL, supported: 0.03 }]);
		const key = claimCheckKey(caseId, 1, "traffic");
		expect(key.startsWith(evidencePrefix(caseId))).toBe(true);
		expect(await (await env.EVIDENCE.get(key))!.json()).toEqual(answer(0.97, 0.03));
		expect(JSON.stringify(run.mock.calls)).not.toMatch(new RegExp(`${openedBy}|secretRaw|r2Key|sha256`));
	});

	it("does not call the model when the specialist has no claims", async () => {
		const { caseId } = await stored([]);
		const run = vi.fn();
		expect(await check(run, caseId)).toEqual([]);
		expect(run).not.toHaveBeenCalled();
	});

	it("retries a failed call once, then says the claims were not reviewed", async () => {
		const { caseId } = await stored([claim("One.", ["ev-a"])]);
		const run = vi.fn().mockRejectedValue(new Error("3040: capacity"));
		await expect(check(run, caseId, 1)).rejects.toThrow("capacity");
		expect(await check(run, caseId, 2)).toEqual([{ model: MODEL, supported: null, reason: "the claim check failed: 3040: capacity" }]);
	});

	it("says so when the model leaves a claim out", async () => {
		const { caseId } = await stored([claim("One.", ["ev-a"]), claim("Two.", ["ev-a"])]);
		expect(await check(async () => answer(0.8), caseId)).toEqual([{ model: MODEL, supported: 0.8 }, { model: MODEL, supported: null, reason: "the model gave no usable answer for this claim" }]);
	});
});

describe("in the Workflow", () => {
	type Modifier = Parameters<Parameters<Awaited<ReturnType<typeof introspectWorkflow>>["modifyAll"]>[0]>[0];
	const CHECK = { name: "check claims traffic" };

	/** Runs a case to its Log proposal, where a person decides. */
	async function toApproval(settings: ReturnType<typeof settingsWith>, setup: (m: Modifier) => Promise<void> = async () => {}) {
		const zoneId = newZone();
		await fakeBroker().__configure(zoneId, { events: attackEvents() });
		await using wf = await introspectWorkflow(env.SECOPS_CASE);
		await wf.modifyAll(async (m) => {
			await m.disableSleeps();
			await m.disableRetryDelays();
			await m.mockStepResult({ name: "settings" }, settings);
			await m.mockStepResult({ name: "model traffic" }, modelResult(t1Output()));
			await m.mockStepResult({ name: "model configuration" }, modelResult(output()));
			await m.mockStepResult({ name: "model intelligence" }, modelResult(output()));
			await setup(m);
		});
		const { caseId } = await cases().openCase(openInput(zoneId));
		const view = await waitForStatus(caseId, "awaiting_approval");
		return { view, calls: await writes(zoneId) };
	}
	const on = () => ({ ...PROPOSALS_ON(), aiClaimCheckModel: MODEL });

	it("is off by default: no claim is checked and no second model is called", async () => {
		expect(PROPOSALS_ON().aiClaimCheckModel).toBe("");
		// The step would fail the test's expectations if it ran: its result would be on the claim.
		const { view } = await toApproval(PROPOSALS_ON(), async (m) => m.mockStepResult(CHECK, [{ model: MODEL, supported: 0 }]));
		expect(view.finding!.claims[0]).not.toHaveProperty("check");
		expect(view.plan?.specialists).toEqual(["traffic", "configuration", "intelligence"]);
	});

	it("never stops a proposal: a claim it doubts completely still reaches the approver, marked", async () => {
		const plain = await toApproval(PROPOSALS_ON());
		const doubted = await toApproval(on(), async (m) => m.mockStepResult(CHECK, [{ model: MODEL, supported: 0 }]));
		expect(doubted.view.finding!.claims[0]!.check).toEqual({ model: MODEL, supported: 0 });
		expect(doubted.view.finding).toMatchObject({ classification: plain.view.finding!.classification, template: plain.view.finding!.template, parameters: plain.view.finding!.parameters });
		expect(doubted.calls.map((c) => c.method)).toEqual(plain.calls.map((c) => c.method));
		expect(doubted.view.pending).toHaveLength(1);
	});

	it("never fails a case: the case goes on when the step errors or times out", async () => {
		for (const setup of [(m: Modifier) => m.mockStepError(CHECK, new Error("boom")), (m: Modifier) => m.forceStepTimeout(CHECK)]) {
			const { view } = await toApproval(on(), setup);
			expect(view.finding!.claims[0]).not.toHaveProperty("check");
			expect(view.pending).toHaveLength(1);
		}
	});
});
