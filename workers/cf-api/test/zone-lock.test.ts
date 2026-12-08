// ZoneChangeLock in isolation: lock semantics, single-use approvals, the change log
// and its schema migration.
import { runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { describe, expect, it } from "vite-plus/test";
import type { ZoneChangeLock } from "../src/zone-lock.ts";

const ns = env.ZONE_LOCK as DurableObjectNamespace<ZoneChangeLock>;
const stub = (name: string) => ns.getByName(name);
const result = { dryRun: false, version: "9", ruleId: "a".repeat(32) };

describe("lock", () => {
	it("is exclusive, re-entrant for the holder, and released only by the holder", async () => {
		const lock = stub("zone:lock-1");
		expect(await lock.acquire("case-a", 60_000)).toBe(true);
		expect(await lock.acquire("case-a", 60_000)).toBe(true);
		expect(await lock.acquire("case-b", 60_000)).toBe(false);
		expect(await lock.release("case-b")).toBe(false);
		expect(await lock.holder()).toBe("case-a");
		expect(await lock.release("case-a")).toBe(true);
		expect(await lock.acquire("case-b", 60_000)).toBe(true);
	});

	it("can be taken over once it expires, so a crashed case cannot block a zone forever", async () => {
		const lock = stub("zone:lock-2");
		expect(await lock.acquire("case-a", 1)).toBe(true);
		await new Promise((r) => setTimeout(r, 10));
		expect(await lock.holder()).toBeNull();
		expect(await lock.acquire("case-b", 60_000)).toBe(true);
	});
});

describe("applied approvals and the change log", () => {
	it("records an approval once and returns the stored result", async () => {
		const lock = stub("zone:log-1");
		expect(await lock.applied("sig-1")).toBeNull();
		await lock.record({ sig: "sig-1", caseId: "c", proposalId: "p", stage: "log", result });
		await lock.record({ sig: "sig-1", caseId: "c", proposalId: "p", stage: "log", result: { ...result, version: "10" } });
		expect(await lock.applied("sig-1")).toEqual(result);
	});

	it("counts a repeated record of the same approval once toward the budget", async () => {
		const lock = stub("zone:log-4");
		await lock.record({ sig: "r1", caseId: "c", proposalId: "p", stage: "log", result });
		await lock.record({ sig: "r1", caseId: "c", proposalId: "p", stage: "log", result });
		expect(await lock.changesInLastHour()).toBe(1);
	});

	it("counts changes in the last hour, but not rollbacks", async () => {
		const lock = stub("zone:log-2");
		await lock.record({ sig: "s1", caseId: "c", proposalId: "p1", stage: "log", result });
		await lock.record({ sig: "s2", caseId: "c", proposalId: "p2", stage: "block", result });
		await lock.record({ sig: "s3", caseId: "c", proposalId: "p3", stage: "rollback", result });
		expect(await lock.changesInLastHour()).toBe(2);
	});

	it("prunes change-log rows older than the retention period", async () => {
		const lock = stub("zone:log-3");
		await runInDurableObject(lock, (_instance, state) => {
			state.storage.sql.exec(
				`INSERT INTO change_log (case_id, proposal_id, stage, at) VALUES ('old', 'p', 'log', ?)`,
				Date.now() - 8 * 86_400_000,
			);
		});
		await lock.record({ sig: "s4", caseId: "c", proposalId: "p", stage: "log", result });
		const rows = await runInDurableObject(lock, (_instance, state) =>
			state.storage.sql.exec<{ case_id: string }>(`SELECT case_id FROM change_log`).toArray(),
		);
		expect(rows.map((r) => r.case_id)).toEqual(["c"]);
	});

	it("remembers which exact requests passed a dry run", async () => {
		const lock = stub("zone:dry-1");
		expect(await lock.hasDryRun("f".repeat(64))).toBe(false);
		await lock.recordDryRun("f".repeat(64));
		expect(await lock.hasDryRun("f".repeat(64))).toBe(true);
		expect(await lock.hasDryRun("e".repeat(64))).toBe(false);
	});
});

describe("schema", () => {
	it("applies migration 1 exactly once, tracked in _schema_migrations", async () => {
		const lock = stub("zone:schema-1");
		await lock.holder();
		const versions = await runInDurableObject(lock, (_instance, state) =>
			state.storage.sql.exec<{ version: number }>(`SELECT version FROM _schema_migrations`).toArray(),
		);
		expect(versions).toEqual([{ version: 1 }]);
	});
});
