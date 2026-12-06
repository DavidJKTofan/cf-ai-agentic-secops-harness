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
	mode: BrokerMode;
}

export interface BrokerEnvVars {
	MANAGED_ZONES?: string;
	ACCOUNT_ID?: string;
	HARNESS_PREFIX?: string;
	MAX_CHANGES_PER_ZONE_PER_HOUR?: string;
	BROKER_MODE?: string;
}

/** Hard ceiling, whatever the variable says. */
export const MAX_CHANGES_CEILING = 20;

export function readSettings(env: BrokerEnvVars): BrokerSettings {
	const mode = (BROKER_MODES as readonly string[]).includes(env.BROKER_MODE ?? "")
		? (env.BROKER_MODE as BrokerMode)
		: "read_only";
	const max = Number.parseInt(env.MAX_CHANGES_PER_ZONE_PER_HOUR ?? "", 10);
	const accountId = (env.ACCOUNT_ID ?? "").trim().toLowerCase();
	return {
		managedZones: new Set(parseZoneList(env.MANAGED_ZONES)),
		accountId: HEX32.test(accountId) ? accountId : null,
		prefix: env.HARNESS_PREFIX?.trim() || "[secops-harness]",
		maxChangesPerHour: Number.isFinite(max) && max >= 0 ? Math.min(max, MAX_CHANGES_CEILING) : 0,
		mode,
	};
}
