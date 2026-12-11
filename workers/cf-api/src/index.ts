// secops-cf-api: RPC entrypoint for the broker. The orchestrator calls these methods over
// its CF_API service binding. There is no HTTP API: fetch() answers 404.
import { WorkerEntrypoint } from "cloudflare:workers";
import {
	brokerErrorCode,
	errorMessage,
	log,
	type Approval,
	type BrokerRpc,
	type ManagedRulesBody,
	type ManagedZone,
	type RadarBriefing,
	type RadarBriefingsBody,
	type RadarBriefingsQuery,
	type RadarCve,
	type ReadResult,
	type ZeroWireFeedItem,
	type RuleChange,
	type RuleMatchesQuery,
	type RulesetPhase,
	type SecurityEventsBody,
	type SecurityEventsQuery,
	type ThreatEventsBody,
	type ThreatEventsQuery,
	type TrafficBaselineBody,
	type TrafficBaselineQuery,
	type WriteResult,
	type ZonePlanBody,
} from "@secops/shared";
import { applyChange, dryRunChange, zoneLock, type ChangeDeps } from "./changes.ts";
import * as read from "./read.ts";
import { readSettings } from "./settings.ts";
import type { ZoneChangeLock } from "./zone-lock.ts";

export { ZoneChangeLock } from "./zone-lock.ts";

const WORKER = "secops-cf-api";

export default class CfApi extends WorkerEntrypoint<Env> implements BrokerRpc {
	override fetch(): Response {
		return new Response("Not found", { status: 404 });
	}

	private readContext(): read.ReadContext {
		return { token: this.env.CF_READ_TOKEN, settings: readSettings(this.env), now: Date.now };
	}

	private changeDeps(): ChangeDeps {
		const namespace = this.env.ZONE_LOCK as DurableObjectNamespace<ZoneChangeLock>;
		return {
			settings: readSettings(this.env),
			readToken: this.env.CF_READ_TOKEN,
			writeToken: this.env.CF_WRITE_TOKEN,
			approvalKey: this.env.APPROVAL_KEY,
			lock: (zoneId) => zoneLock(namespace, zoneId),
			now: Date.now,
		};
	}

	/** Logs every call with its outcome. Errors keep their code prefix across RPC. */
	private async audited<T>(method: string, context: Record<string, unknown>, fn: () => Promise<T>): Promise<T> {
		try {
			const result = await fn();
			log.info(`${method} ok`, { worker: WORKER, method, ...context });
			return result;
		} catch (err) {
			log.warn(`${method} refused`, { worker: WORKER, method, code: brokerErrorCode(err), error: errorMessage(err), ...context });
			throw err;
		}
	}

	zonePlan(zoneId: string): Promise<ReadResult<ZonePlanBody>> {
		return this.audited("zonePlan", { zoneId }, () => read.zonePlan(this.readContext(), zoneId));
	}

	getPhaseEntrypoint(zoneId: string, phase: RulesetPhase): Promise<ReadResult> {
		return this.audited("getPhaseEntrypoint", { zoneId, phase }, () => read.getPhaseEntrypoint(this.readContext(), zoneId, phase));
	}

	managedRules(zoneId: string, rulesetId: string): Promise<ReadResult<ManagedRulesBody>> {
		return this.audited("managedRules", { zoneId, rulesetId }, () => read.managedRules(this.readContext(), zoneId, rulesetId));
	}

	securityEvents(query: SecurityEventsQuery): Promise<ReadResult<SecurityEventsBody>> {
		return this.audited("securityEvents", { zoneId: query?.zoneId }, () => read.securityEvents(this.readContext(), query));
	}

	trafficBaseline(query: TrafficBaselineQuery): Promise<ReadResult<TrafficBaselineBody>> {
		return this.audited("trafficBaseline", { zoneId: query?.zoneId }, () => read.trafficBaseline(this.readContext(), query));
	}

	ruleMatches(query: RuleMatchesQuery): Promise<ReadResult> {
		return this.audited("ruleMatches", { zoneId: query?.zoneId, ruleId: query?.ruleId }, () =>
			read.ruleMatches(this.readContext(), query),
		);
	}

	ipIntel(ip: string): Promise<ReadResult> {
		return this.audited("ipIntel", {}, () => read.ipIntel(this.readContext(), ip));
	}

	asnIntel(asn: number): Promise<ReadResult> {
		return this.audited("asnIntel", { asn }, () => read.asnIntel(this.readContext(), asn));
	}

	threatEvents(query: ThreatEventsQuery): Promise<ReadResult<ThreatEventsBody>> {
		return this.audited("threatEvents", {}, () => read.threatEvents(this.readContext(), query));
	}

	/** @deprecated Kept for one deploy, for the previous orchestrator; see BrokerRpc. */
	zeroWireBriefing(url: string): Promise<ReadResult<ZeroWireFeedItem>> {
		return this.audited("zeroWireBriefing", {}, () => read.zeroWireBriefing(url, Date.now));
	}

	radarBriefings(query: RadarBriefingsQuery): Promise<ReadResult<RadarBriefingsBody>> {
		return this.audited("radarBriefings", { cve: typeof query?.cve === "string" ? query.cve.slice(0, 30) : null }, () => read.radarBriefings(this.readContext(), query));
	}

	radarBriefing(slug: string): Promise<ReadResult<RadarBriefing>> {
		return this.audited("radarBriefing", { slug: typeof slug === "string" ? slug.slice(0, 200) : null }, () => read.radarBriefing(this.readContext(), slug));
	}

	radarCve(cveId: string): Promise<ReadResult<RadarCve>> {
		return this.audited("radarCve", { cveId: typeof cveId === "string" ? cveId.slice(0, 30) : null }, () => read.radarCve(this.readContext(), cveId));
	}

	managedZones(): Promise<ManagedZone[]> {
		return this.audited("managedZones", {}, () => read.managedZones(this.readContext()));
	}

	dryRun(change: RuleChange): Promise<WriteResult> {
		return this.audited("dryRun", changeContext(change), () => dryRunChange(this.changeDeps(), change));
	}

	apply(change: RuleChange, approval: Approval): Promise<WriteResult> {
		return this.audited("apply", { ...changeContext(change), approver: approval?.approver }, () =>
			applyChange(this.changeDeps(), change, approval),
		);
	}
}

function changeContext(change: RuleChange): Record<string, unknown> {
	return {
		caseId: change?.caseId,
		proposalId: change?.proposalId,
		zoneId: change?.zoneId,
		phase: change?.phase,
		stage: change?.stage,
		ruleId: change?.ruleId ?? null,
	};
}
