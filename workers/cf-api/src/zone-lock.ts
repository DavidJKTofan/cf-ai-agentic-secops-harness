// ZoneChangeLock: one Durable Object per zone (addressed as "zone:<zoneId>"). It
// serializes writes to a zone, remembers which approvals were already used, counts
// changes for the hourly budget, and records which exact requests passed a dry run.
//
// Storage is SQLite. The schema is migrated in the constructor inside
// blockConcurrencyWhile, tracked in a _schema_migrations table. All methods are
// synchronous over ctx.storage.sql, so each call is one atomic turn of the object.
import { DurableObject } from "cloudflare:workers";
import type { Stage, WriteResult } from "@secops/shared";

const MIGRATIONS: ReadonlyArray<{ version: number; statements: readonly string[] }> = [
	{
		version: 1,
		statements: [
			`CREATE TABLE lock (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				case_id TEXT NOT NULL,
				expires_at INTEGER NOT NULL
			)`,
			`CREATE TABLE applied (
				sig TEXT PRIMARY KEY,
				case_id TEXT NOT NULL,
				proposal_id TEXT NOT NULL,
				stage TEXT NOT NULL,
				result_json TEXT NOT NULL,
				at INTEGER NOT NULL
			)`,
			`CREATE TABLE change_log (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				case_id TEXT NOT NULL,
				proposal_id TEXT NOT NULL,
				stage TEXT NOT NULL,
				at INTEGER NOT NULL
			)`,
			`CREATE INDEX change_log_at ON change_log (at)`,
			`CREATE TABLE dry_runs (
				request_sha256 TEXT PRIMARY KEY,
				at INTEGER NOT NULL
			)`,
		],
	},
];

const HOUR_MS = 3_600_000;
/** Change log and dry-run records older than this are pruned. */
const RETENTION_MS = 7 * 24 * HOUR_MS;

export interface RecordInput {
	sig: string;
	caseId: string;
	proposalId: string;
	stage: Stage;
	result: WriteResult;
}

export class ZoneChangeLock extends DurableObject<Env> {
	constructor(ctx: DurableObjectState, env: Env) {
		super(ctx, env);
		void ctx.blockConcurrencyWhile(async () => this.migrate());
	}

	private migrate(): void {
		const sql = this.ctx.storage.sql;
		sql.exec(`CREATE TABLE IF NOT EXISTS _schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`);
		const current = sql.exec<{ v: number }>(`SELECT COALESCE(MAX(version), 0) AS v FROM _schema_migrations`).one().v;
		for (const migration of MIGRATIONS) {
			if (migration.version <= current) continue;
			this.ctx.storage.transactionSync(() => {
				for (const statement of migration.statements) sql.exec(statement);
				sql.exec(`INSERT INTO _schema_migrations (version, applied_at) VALUES (?, ?)`, migration.version, Date.now());
			});
		}
	}

	/**
	 * Takes the zone's lock for a holder token (one per apply call, see applyChange).
	 * Re-entrant for the same token; an expired lock can be taken over.
	 */
	acquire(holderToken: string, ttlMs: number): boolean {
		const caseId = holderToken;
		const now = Date.now();
		const sql = this.ctx.storage.sql;
		const holder = sql.exec<{ case_id: string; expires_at: number }>(`SELECT case_id, expires_at FROM lock WHERE id = 1`).toArray()[0];
		if (holder && holder.case_id !== caseId && holder.expires_at > now) return false;
		sql.exec(
			`INSERT INTO lock (id, case_id, expires_at) VALUES (1, ?, ?)
			 ON CONFLICT (id) DO UPDATE SET case_id = excluded.case_id, expires_at = excluded.expires_at`,
			caseId,
			now + ttlMs,
		);
		return true;
	}

	/** Releases the lock, but only for the token that holds it. */
	release(holderToken: string): boolean {
		return this.ctx.storage.sql.exec(`DELETE FROM lock WHERE id = 1 AND case_id = ?`, holderToken).rowsWritten > 0;
	}

	holder(): string | null {
		const row = this.ctx.storage.sql
			.exec<{ case_id: string; expires_at: number }>(`SELECT case_id, expires_at FROM lock WHERE id = 1`)
			.toArray()[0];
		return row && row.expires_at > Date.now() ? row.case_id : null;
	}

	/** The recorded result if this approval was already used for a successful write. */
	applied(sig: string): WriteResult | null {
		const row = this.ctx.storage.sql.exec<{ result_json: string }>(`SELECT result_json FROM applied WHERE sig = ?`, sig).toArray()[0];
		return row ? (JSON.parse(row.result_json) as WriteResult) : null;
	}

	/** Records a successful write and its approval in one transaction. A repeat counts once toward the budget. */
	record(input: RecordInput): void {
		const now = Date.now();
		const sql = this.ctx.storage.sql;
		this.ctx.storage.transactionSync(() => {
			const inserted = sql.exec(
				`INSERT INTO applied (sig, case_id, proposal_id, stage, result_json, at) VALUES (?, ?, ?, ?, ?, ?)
				 ON CONFLICT (sig) DO NOTHING`,
				input.sig,
				input.caseId,
				input.proposalId,
				input.stage,
				JSON.stringify(input.result),
				now,
			).rowsWritten;
			if (inserted === 0) return;
			sql.exec(
				`INSERT INTO change_log (case_id, proposal_id, stage, at) VALUES (?, ?, ?, ?)`,
				input.caseId,
				input.proposalId,
				input.stage,
				now,
			);
			sql.exec(`DELETE FROM change_log WHERE at < ?`, now - RETENTION_MS);
		});
	}

	/** Writes to this zone in the last hour, for the change budget. Rollbacks are not counted. */
	changesInLastHour(): number {
		return this.ctx.storage.sql
			.exec<{ n: number }>(`SELECT COUNT(*) AS n FROM change_log WHERE at >= ? AND stage != 'rollback'`, Date.now() - HOUR_MS)
			.one().n;
	}

	/** Remembers that this exact request passed a dry run. */
	recordDryRun(requestSha256: string): void {
		const now = Date.now();
		const sql = this.ctx.storage.sql;
		sql.exec(
			`INSERT INTO dry_runs (request_sha256, at) VALUES (?, ?)
			 ON CONFLICT (request_sha256) DO UPDATE SET at = excluded.at`,
			requestSha256,
			now,
		);
		sql.exec(`DELETE FROM dry_runs WHERE at < ?`, now - RETENTION_MS);
	}

	/** Whether this exact request passed a dry run within the retention period. */
	hasDryRun(requestSha256: string): boolean {
		return (
			this.ctx.storage.sql
				.exec(`SELECT 1 FROM dry_runs WHERE request_sha256 = ? AND at >= ?`, requestSha256, Date.now() - RETENTION_MS)
				.toArray().length > 0
		);
	}
}
