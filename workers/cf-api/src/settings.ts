// Broker settings, parsed once per call from variables. Every invalid or missing value
// fails closed: no zones, read_only mode, no change budget.
import { HEX32, parseZoneList } from "@secops/shared";

export const BROKER_MODES = ["read_only", "dry_run", "apply"] as const;
export type BrokerMode = (typeof BROKER_MODES)[number];

export interface BrokerSettings {
	managedZones: ReadonlySet<string>;
	accountId: string | null;
	prefix: string;
	maxChangesPerHour: number;
	/** Enabled harness rules allowed at once in one phase of one zone; a new rule beyond it is refused. */
	maxActiveRulesPerPhase: number;
	mode: BrokerMode;
}

export interface BrokerEnvVars {
	MANAGED_ZONES?: string;
	ACCOUNT_ID?: string;
	HARNESS_PREFIX?: string;
	MAX_CHANGES_PER_ZONE_PER_HOUR?: string;
	MAX_ACTIVE_RULES_PER_PHASE?: string;
	BROKER_MODE?: string;
}

/** Hard ceiling, whatever the variable says. */
export const MAX_CHANGES_CEILING = 20;
/**
 * Hard ceiling on enabled harness rules per phase. Plans cap rules per phase (rate limiting:
 * 5 on Business, about 100 on Enterprise), and the harness must leave room for the team's own.
 */
export const MAX_ACTIVE_RULES_CEILING = 50;

export function readSettings(env: BrokerEnvVars): BrokerSettings {
	const mode = (BROKER_MODES as readonly string[]).includes(env.BROKER_MODE ?? "")
		? (env.BROKER_MODE as BrokerMode)
		: "read_only";
	const max = Number.parseInt(env.MAX_CHANGES_PER_ZONE_PER_HOUR ?? "", 10);
	const active = Number.parseInt(env.MAX_ACTIVE_RULES_PER_PHASE ?? "", 10);
	const accountId = (env.ACCOUNT_ID ?? "").trim().toLowerCase();
	return {
		managedZones: new Set(parseZoneList(env.MANAGED_ZONES)),
		accountId: HEX32.test(accountId) ? accountId : null,
		prefix: env.HARNESS_PREFIX?.trim() || "[secops-harness]",
		maxChangesPerHour: Number.isFinite(max) && max >= 0 ? Math.min(max, MAX_CHANGES_CEILING) : 0,
		maxActiveRulesPerPhase: Number.isFinite(active) && active >= 0 ? Math.min(active, MAX_ACTIVE_RULES_CEILING) : 0,
		mode,
	};
}
