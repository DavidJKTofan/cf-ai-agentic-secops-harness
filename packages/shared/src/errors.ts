// Errors that cross the RPC boundary keep only their message, so the broker puts a
// stable code at the front. The orchestrator uses it to decide whether a Workflow
// step should retry (busy, rate limited, upstream 5xx) or stop for good.

export const BROKER_ERROR_CODES = {
	/** Policy refused the change: zone, phase, ownership, prefix, budget, mode. */
	policy: "E_POLICY",
	/** The approval is missing, forged, expired or for another request. */
	approval: "E_APPROVAL",
	/** The ruleset changed since the proposal. Needs a fresh proposal. */
	drift: "E_DRIFT",
	/** Another case holds the zone's lock. Retry later. */
	busy: "E_BUSY",
	/** HTTP 429 or 5xx from the Cloudflare API. Retry with backoff. */
	retryable: "E_RETRYABLE",
	/** Bad parameters for a read method. */
	invalid: "E_INVALID",
	/** The API rejected the request (4xx other than 429). */
	upstream: "E_UPSTREAM",
} as const;

export type BrokerErrorCode = (typeof BROKER_ERROR_CODES)[keyof typeof BROKER_ERROR_CODES];

// Across a service binding, workerd delivers a thrown BrokerError as a plain Error whose
// message starts with the class name ("BrokerError: [E_POLICY] ..."), so allow that prefix.
const CODE_RE = /^(?:[A-Za-z]*Error: )?\[(E_[A-Z_]+)\]\s?/;

export class BrokerError extends Error {
	constructor(
		readonly code: BrokerErrorCode,
		message: string,
	) {
		super(`[${code}] ${message}`);
		this.name = "BrokerError";
	}
}

export function brokerErrorCode(err: unknown): BrokerErrorCode | null {
	const message = err instanceof Error ? err.message : typeof err === "string" ? err : "";
	const code = CODE_RE.exec(message)?.[1];
	return (Object.values(BROKER_ERROR_CODES) as string[]).includes(code ?? "") ? (code as BrokerErrorCode) : null;
}

/** Busy, rate-limited and unknown failures retry; policy and approval failures never do. */
export function isRetryableBrokerError(err: unknown): boolean {
	const code = brokerErrorCode(err);
	return code === null || code === BROKER_ERROR_CODES.busy || code === BROKER_ERROR_CODES.retryable;
}
