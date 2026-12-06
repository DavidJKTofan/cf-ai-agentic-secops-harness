// dryRun() and apply(): the write path, in the order of the build spec (section 7.2).
// Dependencies are passed in, so tests can drive every branch.
import {
	BROKER_ERROR_CODES,
	BrokerError,
	requestDigest,
	type Approval,
	type RuleChange,
	type WriteResult,
} from "@secops/shared";
import {
	assertAllowed,
	assertApprovalBinding,
	assertMode,
	assertNoDrift,
	assertNotExpired,
	assertOwnership,
	findRule,
	type RuleBody,
} from "./policy.ts";
import { getPhaseEntrypoint, type LiveRule, type LiveRuleset } from "./read.ts";
import type { BrokerSettings } from "./settings.ts";
import { rulesetsRequest } from "./write.ts";
import type { ZoneChangeLock } from "./zone-lock.ts";

/** How long a case may hold a zone's lock before another case can take it over. */
export const LOCK_TTL_MS = 5 * 60_000;

export interface ChangeDeps {
	settings: BrokerSettings;
	readToken: string | undefined;
	writeToken: string | undefined;
	approvalKey: string | undefined;
	lock(zoneId: string): DurableObjectStub<ZoneChangeLock>;
	now(): number;
}

export function zoneLock(namespace: DurableObjectNamespace<ZoneChangeLock>, zoneId: string): DurableObjectStub<ZoneChangeLock> {
	return namespace.getByName(`zone:${zoneId}`);
}

/** True when every value the request sets is already set the same way on the live rule. */
function covers(requested: unknown, live: unknown): boolean {
	if (Array.isArray(requested)) return Array.isArray(live) && requested.length === live.length && requested.every((v, i) => covers(v, live[i]));
	if (typeof requested === "object" && requested !== null) {
		if (typeof live !== "object" || live === null || Array.isArray(live)) return false;
		return Object.entries(requested).every(([key, value]) => covers(value, (live as Record<string, unknown>)[key]));
	}
	return requested === live;
}

/** The live rule already matches the PATCH body. `position` places a rule; it is not one of its fields. */
export function alreadyApplied(body: RuleBody, rule: LiveRule): boolean {
	const { position: _position, ...fields } = body;
	return covers(fields, rule);
}

async function liveRuleset(deps: ChangeDeps, change: RuleChange): Promise<LiveRuleset> {
	const read = await getPhaseEntrypoint(
		{ token: deps.readToken, settings: deps.settings, now: deps.now },
		change.zoneId,
		change.phase,
	);
	if (!read.available || !read.body) {
		throw new BrokerError(BROKER_ERROR_CODES.upstream, `cannot read the live ruleset: ${read.reason ?? "unavailable"}`);
	}
	return read.body;
}

/**
 * Sends the exact request with ?dry_run=true. On success, the zone's Durable Object
 * remembers the request hash: apply() refuses any request that has not passed a dry run.
 */
export async function dryRunChange(deps: ChangeDeps, change: RuleChange): Promise<WriteResult> {
	assertMode(deps.settings.mode, "dry_run");
	const body = assertAllowed(change, deps.settings);
	const live = await liveRuleset(deps, change);
	assertOwnership(change, body, live, deps.settings);
	if (change.ruleId === undefined && findRule(live, (r) => r.ref === body.ref)) {
		throw new BrokerError(BROKER_ERROR_CODES.policy, `a rule with ref ${body.ref} already exists`);
	}
	assertNoDrift(change, live);
	await rulesetsRequest(deps.writeToken, change, { dryRun: true });
	await deps.lock(change.zoneId).recordDryRun(await requestDigest(change));
	return { dryRun: true };
}

/**
 * Applies an approved change:
 * policy → mode → approval binding → retry check → expiry → dry-run record →
 * lock → budget → drift → write → record → release.
 */
export async function applyChange(deps: ChangeDeps, change: RuleChange, approval: Approval): Promise<WriteResult> {
	assertMode(deps.settings.mode, "apply");
	const body = assertAllowed(change, deps.settings);
	await assertApprovalBinding(deps.approvalKey, change, approval);

	const lock = deps.lock(change.zoneId);
	// A retried Workflow step with the same approval gets the recorded result, never a second write.
	const previous = await lock.applied(approval.sig);
	if (previous) return previous;

	assertNotExpired(approval, deps.now());
	if (!(await lock.hasDryRun(approval.requestSha256))) {
		throw new BrokerError(BROKER_ERROR_CODES.policy, "this exact request has not passed a dry run");
	}
	if (!(await lock.acquire(change.caseId, LOCK_TTL_MS))) {
		throw new BrokerError(BROKER_ERROR_CODES.busy, `zone ${change.zoneId} is busy with another case`);
	}
	try {
		if (change.stage !== "rollback" && (await lock.changesInLastHour()) >= deps.settings.maxChangesPerHour) {
			throw new BrokerError(BROKER_ERROR_CODES.policy, "change budget for this zone is exhausted for the hour");
		}
		const live = await liveRuleset(deps, change);
		assertOwnership(change, body, live, deps.settings);

		const record = async (result: WriteResult) => {
			await lock.record({ sig: approval.sig, caseId: change.caseId, proposalId: change.proposalId, stage: change.stage, result });
			return result;
		};
		// An earlier attempt wrote but failed before recording. Do not write twice, and do not
		// fail on drift: that attempt's own write is what moved the ruleset version.
		if (change.ruleId === undefined) {
			const existing = findRule(live, (r) => r.ref === body.ref);
			if (existing) return await record({ dryRun: false, version: String(live.version), ruleId: existing.id });
		} else {
			const current = findRule(live, (r) => r.id === change.ruleId);
			if (current && alreadyApplied(body, current)) return await record({ dryRun: false, version: String(live.version), ruleId: current.id });
		}
		assertNoDrift(change, live);
		const written = await rulesetsRequest(deps.writeToken, change, { dryRun: false });
		return await record({ dryRun: false, ...written });
	} finally {
		await lock.release(change.caseId);
	}
}
