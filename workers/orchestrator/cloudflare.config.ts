// secops-orchestrator: runs each case as a SecOpsCase Workflow. Private (no routes, no
// workers.dev, no Preview URLs) and holds no secrets: it reaches the Cloudflare API only
// through the broker's service binding, and models only through AI Gateway.
//
// Safe defaults: proposals off (report only), no templates allowed. Turn them on with
// build-time variables once reports match what your team would have concluded.
import { bindings, defineConfig, exports } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

const buildEnv = (globalThis as { process?: { env: Record<string, string | undefined> } }).process?.env ?? {};
/** A build-time variable; unset and empty both mean "use the default" (CI passes unset variables as ""). */
const setting = (name: string, fallback: string): string => buildEnv[name]?.trim() || fallback;

export default defineConfig({
	worker: {
		name: "secops-orchestrator",
		compatibilityDate: "2026-12-07",
		compatibilityFlags: ["nodejs_compat"],
		entrypoint,
		workersDev: false,
		previewUrls: false,
		observability: {
			enabled: true,
			logs: { enabled: true, invocationLogs: true },
			traces: { enabled: true },
		},
		exports: {
			SecOpsCase: exports.workflow({
				name: "secops-case",
				defaultRetention: { successRetention: "30 days", errorRetention: "30 days" },
			}),
		},
		env: {
			SECOPS_CASE: bindings.workflow({ name: "secops-case", worker: "secops-orchestrator", exportName: "SecOpsCase" }),
			CF_API: bindings.worker({ worker: "secops-cf-api" }),
			// Workers AI has no local simulation. Without dev.remote, every local model call fails
			// with "Binding AI needs to be run remotely". It changes nothing in production.
			AI: bindings.ai({ dev: { remote: true } }),
			DB: bindings.d1({ name: "secops" }),
			EVIDENCE: bindings.r2({ name: "secops-evidence" }),
			// Producer only: "a decision is needed" and "a case failed" go to the gateway,
			// which holds the webhook secret and posts them. The orchestrator stays secret-free.
			// Same name as NOTIFY_QUEUE in @secops/shared (checked by test/architecture).
			NOTIFY: bindings.queue({ name: "secops-notifications" }),
			AI_GATEWAY_ID: bindings.text(setting("SECOPS_AI_GATEWAY_ID", "secops")),
			// Must support JSON Mode: https://developers.cloudflare.com/workers-ai/features/json-mode/
			AI_MODEL: bindings.text(setting("SECOPS_AI_MODEL", "@cf/meta/llama-3.3-70b-instruct-fp8-fast")),
			// reasoning_effort for reasoning models (DeepSeek V4.1, GLM 5.3), for example "low". Empty: the model's default.
			AI_REASONING_EFFORT: bindings.text(setting("SECOPS_AI_REASONING_EFFORT", "")),
			// A decision model that compares each validated claim with the evidence it cites, for example
			// "@cf/cloudflare/clef-2". Advice for the reader only. Empty: off, and no second model sees anything.
			AI_CLAIM_CHECK_MODEL: bindings.text(setting("SECOPS_AI_CLAIM_CHECK_MODEL", "")),
			PROPOSALS_ENABLED: bindings.text(setting("SECOPS_PROPOSALS_ENABLED", "false")),
			// Comma-separated template IDs, for example "T1_ratelimit_fingerprint_path". Empty: none.
			ALLOWED_TEMPLATES: bindings.text(setting("SECOPS_ALLOWED_TEMPLATES", "")),
			OBSERVATION_WINDOW: bindings.text(setting("SECOPS_OBSERVATION_WINDOW", "1 hour")),
			APPROVAL_TIMEOUT: bindings.text(setting("SECOPS_APPROVAL_TIMEOUT", "24 hours")),
			PROMOTION_TIMEOUT: bindings.text(setting("SECOPS_PROMOTION_TIMEOUT", "72 hours")),
			RULE_TTL_DAYS: bindings.text(setting("SECOPS_RULE_TTL_DAYS", "14")),
			// T1's rate limit: requests per period, the period and the mitigation timeout (seconds).
			T1_REQUESTS: bindings.text(setting("SECOPS_T1_REQUESTS", "30")),
			T1_PERIOD: bindings.text(setting("SECOPS_T1_PERIOD", "60")),
			T1_TIMEOUT: bindings.text(setting("SECOPS_T1_TIMEOUT", "600")),
			// Closed cases older than this many days are deleted, with their evidence, by the daily upkeep. 0: never.
			RETENTION_DAYS: bindings.text(setting("SECOPS_RETENTION_DAYS", "180")),
			// Reject approvals by the person who opened the case.
			FOUR_EYES: bindings.text(setting("SECOPS_FOUR_EYES", "true")),
		},
	},
});
