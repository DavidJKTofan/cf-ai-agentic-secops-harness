// Evidence packages: raw response → redaction → R2 (never overwritten) → SHA-256 →
// D1 index row. The manifest is written last, when a package is sealed. New data goes
// into a new package version; a sealed package is never modified.
import {
	sha256Hex,
	utf8Length,
	type EvidenceFact,
	type EvidenceItem,
	type EvidenceManifest,
	type EvidenceSource,
	type EvidenceStatus,
} from "@secops/shared";
import { redact } from "./redact.ts";

export interface EvidenceDraft {
	id: string;
	source: EvidenceSource;
	request: string;
	sourceVersion: string | null;
	collectedAt: string;
	status: EvidenceStatus;
	reason?: string;
	/** Compact facts for the model. Redacted again before storing. */
	summary: Record<string, unknown>;
	/** The raw response. Stored redacted in R2; never sent to a model. */
	raw: unknown;
}

export interface EvidenceRef {
	id: string;
	status: EvidenceStatus;
}

export interface StoreDeps {
	db: D1Database;
	bucket: R2Bucket;
}

const ID = /^ev-[a-z0-9-]{1,48}$/;
const MAX_SUMMARY_BYTES = 16 * 1024;

export const itemKey = (caseId: string, version: number, id: string) => `cases/${caseId}/v${version}/items/${id}.json`;
export const manifestKey = (caseId: string, version: number) => `cases/${caseId}/v${version}/manifest.json`;

/**
 * Writes an object once. `If-None-Match: *` makes the write commit only if the key is
 * absent, atomically, so two runs of a retried step cannot both write; `sha256` makes R2
 * check the bytes it stored. If the object already exists, the stored copy and its hash win.
 */
export async function putOnce(bucket: R2Bucket, key: string, text: string): Promise<string> {
	const sha256 = await sha256Hex(text);
	const created = await bucket.put(key, text, {
		onlyIf: new Headers({ "If-None-Match": "*" }),
		sha256,
		httpMetadata: { contentType: "application/json" },
		customMetadata: { sha256 },
	});
	if (created) return sha256;
	const existing = await bucket.head(key);
	const stored = existing?.customMetadata?.sha256;
	if (stored) return stored;
	const body = await bucket.get(key);
	return sha256Hex((await body?.text()) ?? "");
}

function compactSummary(summary: Record<string, unknown>): Record<string, unknown> {
	const redacted = redact(summary);
	if (utf8Length(JSON.stringify(redacted)) <= MAX_SUMMARY_BYTES) return redacted;
	return { truncated: true, note: "summary exceeded 16 KiB and was dropped; see the raw item" };
}

export async function storeItem(deps: StoreDeps, caseId: string, version: number, draft: EvidenceDraft): Promise<EvidenceRef> {
	if (!ID.test(draft.id)) throw new Error(`invalid evidence ID ${draft.id}`);
	const key = itemKey(caseId, version, draft.id);
	const stored = JSON.stringify(
		redact({
			id: draft.id,
			source: draft.source,
			request: draft.request,
			sourceVersion: draft.sourceVersion,
			collectedAt: draft.collectedAt,
			status: draft.status,
			reason: draft.reason ?? null,
			body: draft.raw ?? null,
		}),
	);
	const sha256 = await putOnce(deps.bucket, key, stored);
	await deps.db
		.prepare(
			`INSERT INTO evidence_items (case_id, package_version, id, source, request, source_version, collected_at, status, reason, summary_json, r2_key, sha256)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT (case_id, package_version, id) DO NOTHING`,
		)
		.bind(
			caseId,
			version,
			draft.id,
			draft.source,
			draft.request,
			draft.sourceVersion,
			draft.collectedAt,
			draft.status,
			draft.reason ?? null,
			JSON.stringify(compactSummary(draft.summary)),
			key,
			sha256,
		)
		.run();
	return { id: draft.id, status: draft.status };
}

interface ItemRow {
	id: string;
	package_version: number;
	source: EvidenceSource;
	request: string;
	source_version: string | null;
	collected_at: string;
	status: EvidenceStatus;
	reason: string | null;
	summary_json: string;
	r2_key: string;
	sha256: string;
}

function toItem(caseId: string, row: ItemRow): EvidenceItem {
	return {
		id: row.id,
		caseId,
		packageVersion: row.package_version,
		source: row.source,
		request: row.request,
		sourceVersion: row.source_version,
		collectedAt: row.collected_at,
		status: row.status,
		...(row.reason ? { reason: row.reason } : {}),
		summary: JSON.parse(row.summary_json) as Record<string, unknown>,
		r2Key: row.r2_key,
		sha256: row.sha256,
	};
}

export async function listItems(db: D1Database, caseId: string, version?: number): Promise<EvidenceItem[]> {
	const stmt =
		version === undefined
			? db.prepare(`SELECT * FROM evidence_items WHERE case_id = ? ORDER BY package_version, id`).bind(caseId)
			: db.prepare(`SELECT * FROM evidence_items WHERE case_id = ? AND package_version = ? ORDER BY id`).bind(caseId, version);
	const { results } = await stmt.all<ItemRow>();
	return results.map((r) => toItem(caseId, r));
}

export async function getItem(db: D1Database, caseId: string, version: number, id: string): Promise<EvidenceItem | null> {
	const row = await db
		.prepare(`SELECT * FROM evidence_items WHERE case_id = ? AND package_version = ? AND id = ?`)
		.bind(caseId, version, id)
		.first<ItemRow>();
	return row ? toItem(caseId, row) : null;
}

/** What a model may see: ID, source, status and the redacted summary. Nothing else. */
export function toFacts(items: EvidenceItem[]): EvidenceFact[] {
	return items.map(({ id, source, status, summary }) => ({ id, source, status, summary }));
}

/** Writes the manifest last, after every item of the package is stored. */
export async function sealPackage(deps: StoreDeps, caseId: string, version: number, now: string): Promise<EvidenceManifest> {
	const items = await listItems(deps.db, caseId, version);
	const manifest: EvidenceManifest = {
		caseId,
		packageVersion: version,
		createdAt: now,
		items: items.map(({ id, source, status, sha256, collectedAt, r2Key }) => ({ id, source, status, sha256, collectedAt, r2Key })),
	};
	const key = manifestKey(caseId, version);
	const sha256 = await putOnce(deps.bucket, key, JSON.stringify(manifest));
	await deps.db
		.prepare(
			`INSERT INTO evidence_packages (case_id, package_version, manifest_key, manifest_sha256, item_count, sealed_at)
			 VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (case_id, package_version) DO NOTHING`,
		)
		.bind(caseId, version, key, sha256, items.length, now)
		.run();
	return manifest;
}

/**
 * Reads the stored (redacted) raw item for display: only the first `maxBytes` bytes are
 * fetched from R2, so a large item is never read whole.
 */
export async function readRaw(bucket: R2Bucket, key: string, maxBytes: number): Promise<{ raw: string; truncated: boolean }> {
	const object = await bucket.get(key, { range: { offset: 0, length: maxBytes } });
	if (!object) return { raw: "", truncated: false };
	// A cut inside a multibyte character decodes to U+FFFD; drop it.
	const raw = new TextDecoder().decode(await object.arrayBuffer()).replace(/\uFFFD$/, "");
	return { raw, truncated: object.size > maxBytes };
}
