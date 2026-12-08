// The signed approval format. The gateway signs, the broker verifies.
// The orchestrator only passes approvals along and never holds the key.
import type { RuleChange, Stage } from "./types.ts";

export type Decision = "approve" | "reject";

export interface Approval {
	caseId: string;
	proposalId: string;
	stage: Stage;
	decision: Decision;
	/** SHA-256 of the exact API request the approver saw. */
	requestSha256: string;
	/** From the Access identity, never from a form field. */
	approver: string;
	/** ISO 8601. */
	expiresAt: string;
	/** HMAC-SHA256 over every field above, hex. */
	sig: string;
}

export type UnsignedApproval = Omit<Approval, "sig">;

/** Default lifetime of a signed decision. */
export const APPROVAL_TTL_MS = 60 * 60 * 1000;

const enc = new TextEncoder();
const HEX64 = /^[0-9a-f]{64}$/;

export const toHex = (buf: ArrayBuffer): string =>
	[...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

// Copying into a fresh Uint8Array gives an ArrayBuffer-backed view, which Web Crypto
// accepts under both the DOM and the Workers type definitions.
const utf8 = (text: string) => new Uint8Array(enc.encode(text));

const fromHex = (hex: string) => new Uint8Array((hex.match(/../g) ?? []).map((h) => Number.parseInt(h, 16)));

// A JSON array in a fixed order: unambiguous, so no field can smuggle a separator.
const signedBytes = (a: UnsignedApproval) =>
	utf8(JSON.stringify([a.caseId, a.proposalId, a.stage, a.decision, a.requestSha256, a.approver, a.expiresAt]));

async function hmacKey(secret: string, use: "sign" | "verify"): Promise<CryptoKey> {
	if (secret.length < 32) throw new Error("approval key must be at least 32 characters");
	return crypto.subtle.importKey("raw", utf8(secret), { name: "HMAC", hash: "SHA-256" }, false, [use]);
}

export async function sha256Hex(data: string | ArrayBuffer): Promise<string> {
	const bytes = typeof data === "string" ? utf8(data) : data;
	return toHex(await crypto.subtle.digest("SHA-256", bytes));
}

/**
 * What the approver's signature covers: zone, ruleset, rule (or "new"), the ruleset
 * version the request was built on, and the exact body. The orchestrator stores it with
 * the proposal, the gateway signs it, and the broker recomputes it from the request it is
 * about to send. The version is covered so a request cannot be re-pointed at a newer
 * ruleset state, which would skip the broker's drift check.
 */
export function requestDigest(c: Pick<RuleChange, "zoneId" | "rulesetId" | "ruleId" | "baseVersion" | "body">): Promise<string> {
	return sha256Hex(JSON.stringify([c.zoneId, c.rulesetId, c.ruleId ?? "new", c.baseVersion, c.body]));
}

export async function signApproval(secret: string, a: UnsignedApproval): Promise<Approval> {
	const sig = await crypto.subtle.sign("HMAC", await hmacKey(secret, "sign"), signedBytes(a));
	return { ...a, sig: toHex(sig) };
}

/** Constant-time HMAC verification via Web Crypto. Malformed input is simply invalid. */
export async function verifyApproval(secret: string, a: Approval): Promise<boolean> {
	if (typeof a?.sig !== "string" || !HEX64.test(a.sig)) return false;
	return crypto.subtle.verify("HMAC", await hmacKey(secret, "verify"), fromHex(a.sig), signedBytes(a));
}

/** Workflow event types; only letters, digits, `-` and `_` are allowed. */
export const APPROVAL_EVENTS = {
	log: "approve_log",
	next: "next_stage",
	rollback: "approve_rollback",
} as const;
export type ApprovalEventType = (typeof APPROVAL_EVENTS)[keyof typeof APPROVAL_EVENTS];

/**
 * Which Workflow event a decision answers. The first decision on a case is `log`;
 * Block or roll back after observation is `next_stage`; an expiry case only rolls back.
 */
export function approvalEventType(stage: Stage, opts: { expiryCase?: boolean } = {}): ApprovalEventType {
	if (stage === "log") return APPROVAL_EVENTS.log;
	if (stage === "rollback" && opts.expiryCase) return APPROVAL_EVENTS.rollback;
	return APPROVAL_EVENTS.next;
}
