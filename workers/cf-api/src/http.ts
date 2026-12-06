// The broker's single HTTP helper for api.cloudflare.com. It classifies failures so the
// orchestrator's Workflow steps know whether to retry: 429 and 5xx retry with backoff,
// other 4xx stop. Error messages never contain the token.
import { BROKER_ERROR_CODES, BrokerError } from "@secops/shared";

export const API_BASE = "https://api.cloudflare.com/client/v4";
const TIMEOUT_MS = 20_000;
/** API responses larger than this are refused, so one call cannot exhaust memory. */
const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;

export interface ApiError {
	code?: number;
	message?: string;
}

export interface ApiEnvelope<T = unknown> {
	success?: boolean;
	errors?: ApiError[];
	messages?: unknown[];
	result?: T | null;
	result_info?: unknown;
	// GraphQL responses
	data?: T | null;
}

export interface ApiResponse<T = unknown> {
	status: number;
	envelope: ApiEnvelope<T> | null;
}

export type Method = "GET" | "POST" | "PATCH";

/** Formats Cloudflare API errors for logs and evidence. */
export function describeErrors(envelope: ApiEnvelope | null, status: number): string {
	const errors = (envelope?.errors ?? [])
		.map((e) => (e.code ? `${e.code}: ${e.message ?? ""}` : (e.message ?? "")))
		.filter(Boolean)
		.join("; ");
	return (errors || `HTTP ${status}`).slice(0, 500);
}

async function readCapped(response: Response): Promise<string> {
	const declared = Number(response.headers.get("content-length") ?? "0");
	if (declared > MAX_RESPONSE_BYTES) throw new BrokerError(BROKER_ERROR_CODES.upstream, "response too large");
	const text = await response.text();
	if (text.length > MAX_RESPONSE_BYTES) throw new BrokerError(BROKER_ERROR_CODES.upstream, "response too large");
	return text;
}

/**
 * Sends one request to the Cloudflare API. Returns 2xx and non-retryable 4xx responses
 * to the caller, which decides what they mean. Throws a retryable error for 429, 5xx,
 * timeouts and network failures.
 */
export async function cfApi<T = unknown>(
	token: string,
	method: Method,
	path: string,
	body?: string,
): Promise<ApiResponse<T>> {
	if (!path.startsWith("/")) throw new BrokerError(BROKER_ERROR_CODES.invalid, "path must be absolute");
	let response: Response;
	try {
		response = await fetch(`${API_BASE}${path}`, {
			method,
			headers: {
				Authorization: `Bearer ${token}`,
				Accept: "application/json",
				...(body === undefined ? {} : { "Content-Type": "application/json" }),
			},
			body,
			// The API never redirects; a redirect is treated as an error instead of being followed.
			redirect: "manual",
			signal: AbortSignal.timeout(TIMEOUT_MS),
		});
	} catch (err) {
		const reason = err instanceof Error ? `${err.name}: ${err.message}` : "network error";
		throw new BrokerError(BROKER_ERROR_CODES.retryable, `${method} ${path}: ${reason.slice(0, 200)}`);
	}
	if (response.status >= 300 && response.status < 400) {
		throw new BrokerError(BROKER_ERROR_CODES.upstream, `${method} ${path}: unexpected redirect (HTTP ${response.status})`);
	}

	const text = await readCapped(response);
	let envelope: ApiEnvelope<T> | null = null;
	try {
		envelope = text ? (JSON.parse(text) as ApiEnvelope<T>) : null;
	} catch {
		envelope = null;
	}

	if (response.status === 429 || response.status >= 500) {
		throw new BrokerError(
			BROKER_ERROR_CODES.retryable,
			`${method} ${path}: ${describeErrors(envelope, response.status)}`,
		);
	}
	return { status: response.status, envelope };
}
