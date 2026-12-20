#!/usr/bin/env node
// Measures the claim check (SECOPS_AI_CLAIM_CHECK_MODEL) on labeled examples, with the
// request the orchestrator really sends (analyze/claim-check.ts).
//
//   npm run eval:claims                           every model the claim check accepts
//   npm run eval:claims -- @cf/cloudflare/clef-2  one model
//
// Run it by hand before you turn the claim check on or change its model or questions, and
// compare the misses. It calls Workers AI with your `cf` login (about 10,000 input
// tokens per model) and sends only the invented data in workers/orchestrator/eval/claims.json.
// CI never runs it: it needs an account, and model answers are not a pass or a fail.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { CLAIM_DOUBT_BELOW } from "../packages/shared/src/types.ts";
import { buildClaimCheck, CLAIM_CHECK_MODELS, readClaimCheck } from "../workers/orchestrator/src/analyze/claim-check.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const { sets } = JSON.parse(readFileSync(join(root, "workers/orchestrator/eval/claims.json"), "utf8"));
const models = process.argv.slice(2).length > 0 ? process.argv.slice(2) : [...CLAIM_CHECK_MODELS];
const unknown = models.filter((m) => !CLAIM_CHECK_MODELS.includes(m));
if (unknown.length > 0) {
	console.error(`Not a claim check model: ${unknown.join(", ")} (known: ${CLAIM_CHECK_MODELS.join(", ")})`);
	process.exit(1);
}

/** Asks one model about one set, in one request, and prints every miss with its probability. */
function evaluate(model, { name, window, evidence, claims }) {
	const request = buildClaimCheck(claims, evidence, window);
	if ("reason" in request) throw new Error(request.reason);
	const body = JSON.stringify({ model: model.split("/").at(-1), ...request });
	const output = execFileSync("npx", ["cf", "ai", "run", model, "-q", "--body", body], { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] });
	const answer = JSON.parse(output.slice(output.indexOf("{")));
	const scores = readClaimCheck(JSON.stringify(answer.result ?? answer), claims.length);

	const doubted = scores.map((p) => p !== null && p < CLAIM_DOUBT_BELOW);
	const count = (supported) => claims.filter((c, i) => c.supported === supported && doubted[i]).length;
	const supported = claims.filter((c) => c.supported).length;
	const missing = scores.filter((p) => p === null).length;
	console.log(`\n${model}, set ${name}: false claims doubted ${count(false)} of ${claims.length - supported}, true claims doubted ${count(true)} of ${supported}${missing > 0 ? `, no answer ${missing}` : ""}`);
	for (const [i, claim] of claims.entries()) {
		if (scores[i] !== null && doubted[i] !== claim.supported) continue;
		console.log(`  ${claim.supported ? "true, but doubted" : "false, but missed"}  ${scores[i]?.toFixed(2) ?? "none"}  [${claim.tests}] ${claim.text}`);
	}
}

for (const model of models) for (const set of sets) evaluate(model, set);
