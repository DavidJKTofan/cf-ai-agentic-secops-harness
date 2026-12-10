// dryRun() and apply(): the write path, in the order of the build spec (section 7.2).
// Dependencies are passed in, so tests can drive every branch.
import {
	BROKER_ERROR_CODES,
	BrokerError,
	errorMessage,
	log,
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
	assertRuleCap,
	covers,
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
	assertRuleCap(change, live, deps.settings);
	assertNoDrift(change, live);
	await rulesetsRequest(deps.writeToken, change, { dryRun: true });
	await deps.lock(change.zoneId).recordDryRun(await requestDigest(change));
	return { dryRun: true };
}

/**
 * Applies an approved change:
 * mode → policy → approval binding → retry check → expiry → dry-run record →
 * (dry_run mode: rehearse, stop) → lock → retry check again → budget → ownership →
 * rule cap → drift → write → record → release.
 *
 * In dry_run mode it stops before the lock and returns `rehearsal: true`: the signed
 * approval, its binding to this exact request, its expiry, the dry-run record and the
 * live ruleset checks all passed, and nothing was written. That proves the gateway and
 * the broker share APPROVAL_KEY before the first real write.
 */
export async function applyChange(deps: ChangeDeps, change: RuleChange, approval: Approval): Promise<WriteResult> {
	assertMode(deps.settings.mode, "apply");
	const body = assertAllowed(change, deps.settings);
	await assertApprovalBinding(deps.approvalKey, change, approval);

	const lock = deps.lock(change.zoneId);
	// A retried Workflow step with the same approval gets the recorded result, never a second
	// write. Checked before the mode, so lowering BROKER_MODE cannot orphan a recorded write.
	const previous = await lock.applied(approval.sig);
	if (previous) return previous;

	assertNotExpired(approval, deps.now());
	if (!(await lock.hasDryRun(approval.requestSha256))) {
		throw new BrokerError(BROKER_ERROR_CODES.policy, "this exact request has not passed a dry run");
	}
	if (deps.settings.mode === "dry_run") {
		const live = await liveRuleset(deps, change);
		assertOwnership(change, body, live, deps.settings);
		assertRuleCap(change, live, deps.settings);
		assertNoDrift(change, live);
		return { dryRun: true, rehearsal: true };
	}

	// One token per call: a timed-out attempt and its retry never hold the lock together,
	// and one call's release never frees the lock under another.
	const token = `${change.caseId}:${crypto.randomUUID()}`;
	if (!(await lock.acquire(token, LOCK_TTL_MS))) {
		throw new BrokerError(BROKER_ERROR_CODES.busy, `zone ${change.zoneId} is busy with another change`);
	}
	let outcome: WriteResult;
	try {
		const recorded = await lock.applied(approval.sig);
		if (recorded) return recorded;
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
		assertRuleCap(change, live, deps.settings);
		assertNoDrift(change, live);
		const written = await rulesetsRequest(deps.writeToken, change, { dryRun: false });
		outcome = await record({ dryRun: false, ...written });
	} finally {
		// A failed release must not hide the result: the lock expires on its own.
		await lock.release(token).catch((err: unknown) => {
			log.warn("zone lock not released; it expires on its own", { worker: "cf-api", zoneId: change.zoneId, error: errorMessage(err) });
		});
	}
	return outcome;
}
