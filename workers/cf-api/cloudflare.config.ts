// secops-cf-api: the broker. Private (no routes, no workers.dev, no Preview URLs) and
// the only Worker that holds Cloudflare API tokens. Other Workers reach it only through
// service bindings.
//
// Account-specific values come from build-time environment variables, so nothing about
// your account is committed. Every default fails closed: no managed zones, read_only mode.
import { bindings, defineConfig, exports } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

const buildEnv = (globalThis as { process?: { env: Record<string, string | undefined> } }).process?.env ?? {};
/** A build-time variable; unset and empty both mean "use the default" (CI passes unset variables as ""). */
const setting = (name: string, fallback: string): string => buildEnv[name]?.trim() || fallback;

export default defineConfig({
	worker: {
		name: "secops-cf-api",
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
			ZoneChangeLock: exports.durableObject({ storage: "sqlite" }),
		},
		env: {
			ZONE_LOCK: bindings.durableObject({ worker: "secops-cf-api", exportName: "ZoneChangeLock" }),
			// Comma-separated zone IDs the harness may read and change.
			MANAGED_ZONES: bindings.text(setting("SECOPS_MANAGED_ZONES", "")),
			// Needed for Intel and Threat Events reads.
			ACCOUNT_ID: bindings.text(setting("SECOPS_ACCOUNT_ID", "")),
			// Must match HARNESS_PREFIX in @secops/shared (checked by test/architecture).
			HARNESS_PREFIX: bindings.text("[secops-harness]"),
			MAX_CHANGES_PER_ZONE_PER_HOUR: bindings.text(setting("SECOPS_MAX_CHANGES_PER_ZONE_PER_HOUR", "3")),
			// Enabled harness rules allowed at once per phase and zone (at most 50); a new rule beyond it is refused.
			MAX_ACTIVE_RULES_PER_PHASE: bindings.text(setting("SECOPS_MAX_ACTIVE_RULES_PER_PHASE", "10")),
			// read_only → dry_run → apply. Anything else is treated as read_only.
			BROKER_MODE: bindings.text(setting("SECOPS_BROKER_MODE", "read_only")),
			CF_READ_TOKEN: bindings.secret(),
			CF_WRITE_TOKEN: bindings.secret(),
			APPROVAL_KEY: bindings.secret(),
		},
	},
});
