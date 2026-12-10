// Who is making this request. The approver's identity comes from Cloudflare Access only:
// the runtime's ctx.access when Access fronts this Worker, otherwise the signed
// Cf-Access-Jwt-Assertion header, verified here against the team's public keys.
// Never from a form field, a query parameter or any other header.
// https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/

import { errorMessage, log, readTextCapped } from "@secops/shared";

export interface Identity {
	/** Lower-cased email from Access. */
	email: string;
	via: "ctx.access" | "jwt";
}

export type IdentityResult = { ok: true; identity: Identity } | { ok: false; reason: string };

export interface AccessEnv {
	TEAM_DOMAIN: string;
	ACCESS_AUD: string;
}

const TEAM_HOST = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.cloudflareaccess\.com$/;
const EMAIL = /^[^\s@<>"'`]{1,64}@[^\s@<>"'`]{1,190}$/;
const B64URL = /^[A-Za-z0-9_-]+$/;
const MAX_TOKEN_LENGTH = 8192;
/** Clock skew tolerated on exp and nbf. */
const LEEWAY_MS = 60_000;
const KEYS_TTL_MS = 5 * 60_000;
/** An unknown key ID refreshes the keys at most this often, so random kids cannot force a fetch per request. */
const REFRESH_MIN_MS = 30_000;
/** How long past KEYS_TTL_MS the cached keys stay usable while the certs endpoint fails. */
const STALE_MS = 60 * 60_000;
/**
 * Every request in the isolate waits on the one refresh, so a certs endpoint that hangs must
 * fail fast instead of stalling the UI. The response is a handful of keys: a few KiB.
 */
const KEYS_FETCH_TIMEOUT_MS = 5_000;
const MAX_KEYS_BYTES = 64 * 1024;

/** Accepts "team.cloudflareaccess.com" or "https://team.cloudflareaccess.com". */
export function teamHost(value: string | undefined): string | null {
	const host = (value ?? "")
		.trim()
		.toLowerCase()
		.replace(/^https:\/\//, "")
		.replace(/\/+$/, "");
	return TEAM_HOST.test(host) ? host : null;
}

export function normalizeEmail(value: unknown): string | null {
	if (typeof value !== "string") return null;
	const email = value.trim().toLowerCase();
	return EMAIL.test(email) ? email : null;
}

export async function identify(request: Request, env: AccessEnv, ctx: { access?: ExecutionContext["access"] }, now = Date.now()): Promise<IdentityResult> {
	const aud = env.ACCESS_AUD.trim();
	if (!aud) return { ok: false, reason: "ACCESS_AUD is not configured" };

	// Access in front of this Worker for this application: the runtime already verified the user.
	if (ctx.access && ctx.access.aud === aud) {
		const email = normalizeEmail((await ctx.access.getIdentity())?.email);
		return email ? { ok: true, identity: { email, via: "ctx.access" } } : { ok: false, reason: "the Access identity has no email" };
	}

	const host = teamHost(env.TEAM_DOMAIN);
	if (!host) return { ok: false, reason: "TEAM_DOMAIN is not configured" };
	const token = request.headers.get("Cf-Access-Jwt-Assertion");
	if (!token) return { ok: false, reason: "no Access token" };
	const verified = await verifyAccessJwt(token, { host, aud, now });
	if (!verified.ok) return verified;
	const email = normalizeEmail(verified.claims.email);
	// Service tokens carry no email; they may not decide anything.
	return email ? { ok: true, identity: { email, via: "jwt" } } : { ok: false, reason: "the Access token has no email" };
}

export interface AccessClaims {
	iss?: unknown;
	aud?: unknown;
	exp?: unknown;
	nbf?: unknown;
	email?: unknown;
	[claim: string]: unknown;
}

type Verified = { ok: true; claims: AccessClaims } | { ok: false; reason: string };

export async function verifyAccessJwt(token: string, opts: { host: string; aud: string; now: number }): Promise<Verified> {
	const fail = (reason: string): Verified => ({ ok: false, reason });
	if (token.length > MAX_TOKEN_LENGTH) return fail("token too long");
	const parts = token.split(".");
	if (parts.length !== 3 || !parts.every((p) => B64URL.test(p))) return fail("malformed token");
	const [encodedHeader, encodedPayload, encodedSignature] = parts as [string, string, string];

	let header: { alg?: unknown; kid?: unknown } | null;
	let claims: AccessClaims | null;
	let signature: Uint8Array<ArrayBuffer>;
	try {
		header = JSON.parse(new TextDecoder().decode(fromBase64Url(encodedHeader)));
		claims = JSON.parse(new TextDecoder().decode(fromBase64Url(encodedPayload)));
		signature = fromBase64Url(encodedSignature);
	} catch {
		return fail("malformed token");
	}
	// JSON.parse accepts "null", numbers and arrays too; only objects are a header or claims.
	if (!isObject(header) || !isObject(claims)) return fail("malformed token");
	if (header.alg !== "RS256") return fail("unexpected algorithm");
	if (typeof header.kid !== "string" || header.kid.length === 0 || header.kid.length > 200) return fail("no key ID");

	let key: CryptoKey | null;
	try {
		key = await signingKey(opts.host, header.kid, opts.now);
	} catch (err) {
		return fail(`could not load Access keys: ${err instanceof Error ? err.message : String(err)}`);
	}
	if (!key) return fail("unknown signing key");
	const signed = new TextEncoder().encode(`${encodedHeader}.${encodedPayload}`);
	const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, signature, signed);
	if (!valid) return fail("bad signature");

	if (claims.iss !== `https://${opts.host}`) return fail("wrong issuer");
	const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
	if (!audiences.includes(opts.aud)) return fail("wrong audience");
	if (typeof claims.exp !== "number" || claims.exp * 1000 <= opts.now - LEEWAY_MS) return fail("expired");
	if (typeof claims.nbf === "number" && claims.nbf * 1000 > opts.now + LEEWAY_MS) return fail("not yet valid");
	return { ok: true, claims };
}

// ── Access signing keys ────────────────────────────────────────────────────
// Cached per isolate. A CryptoKey is plain data, so sharing it across requests is safe.

interface KeySet {
	host: string;
	keys: Map<string, CryptoKey>;
	fetchedAt: number;
}

let cached: KeySet | null = null;
let inflight: { host: string; promise: Promise<KeySet> } | null = null;
let lastFailure = 0;

/** One fetch at a time per isolate: concurrent requests wait for the same one. */
function refresh(host: string, now: number): Promise<KeySet> {
	if (inflight?.host === host) return inflight.promise;
	const promise = fetchKeys(host, now)
		.then((keys) => (cached = keys))
		.catch((err: unknown) => {
			lastFailure = now;
			throw err;
		})
		.finally(() => {
			if (inflight?.promise === promise) inflight = null;
		});
	inflight = { host, promise };
	return promise;
}

async function signingKey(host: string, kid: string, now: number): Promise<CryptoKey | null> {
	const known = cached?.host === host ? cached : null;
	let keys = known;
	if (!keys || now - keys.fetchedAt > KEYS_TTL_MS) {
		// While the certs endpoint is down, keep using the keys already verified for up to
		// STALE_MS, retrying at most every REFRESH_MIN_MS: a blip must not lock everyone out.
		const stale = known && now - known.fetchedAt <= KEYS_TTL_MS + STALE_MS ? known : null;
		if (stale && now - lastFailure < REFRESH_MIN_MS) keys = stale;
		else {
			try {
				keys = await refresh(host, now);
			} catch (err) {
				if (!stale) throw err;
				log.warn("Access keys could not be refreshed; using the cached keys", { worker: "gateway", error: errorMessage(err).slice(0, 200) });
				keys = stale;
			}
		}
	}
	const key = keys.keys.get(kid);
	if (key) return key;
	// Access rotates keys; an unknown kid may be a new key.
	if (now - keys.fetchedAt < REFRESH_MIN_MS || now - lastFailure < REFRESH_MIN_MS) return null;
	return (await refresh(host, now)).keys.get(kid) ?? null;
}

interface Jwk {
	kid?: unknown;
	kty?: unknown;
	alg?: unknown;
	n?: unknown;
	e?: unknown;
}

async function fetchKeys(host: string, now: number): Promise<KeySet> {
	// A redirect is not followed: it is not a 2xx, so it fails like any other error.
	// The timeout covers the response body too: aborting errors a body still being read.
	const response = await fetch(`https://${host}/cdn-cgi/access/certs`, { redirect: "manual", signal: AbortSignal.timeout(KEYS_FETCH_TIMEOUT_MS) });
	if (!response.ok) {
		await response.body?.cancel().catch(() => {});
		throw new Error(`certs endpoint returned ${response.status}`);
	}
	const text = await readTextCapped(response, MAX_KEYS_BYTES);
	if (!text.ok) throw new Error(`certs endpoint response is over ${MAX_KEYS_BYTES} bytes`);
	let body: { keys?: Jwk[] };
	try {
		body = JSON.parse(text.text) as { keys?: Jwk[] };
	} catch {
		throw new Error("certs endpoint did not return JSON");
	}
	if (!isObject(body) || !Array.isArray(body.keys)) throw new Error("certs endpoint did not return a keys array");
	const keys = new Map<string, CryptoKey>();
	for (const jwk of body.keys.slice(0, 10)) {
		if (typeof jwk.kid !== "string" || jwk.kty !== "RSA" || typeof jwk.n !== "string" || typeof jwk.e !== "string") continue;
		if (jwk.alg !== undefined && jwk.alg !== "RS256") continue;
		const key = await crypto.subtle.importKey(
			"jwk",
			{ kty: "RSA", n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
			{ name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
			false,
			["verify"],
		);
		keys.set(jwk.kid, key);
	}
	if (keys.size === 0) throw new Error("certs endpoint returned no RSA keys");
	return { host, keys, fetchedAt: now };
}

function isObject(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Throws on input that is not valid base64url (for example a length of 1 mod 4). */
function fromBase64Url(value: string): Uint8Array<ArrayBuffer> {
	const base64 = value.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - (value.length % 4)) % 4);
	const binary = atob(base64);
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
	return bytes;
}
