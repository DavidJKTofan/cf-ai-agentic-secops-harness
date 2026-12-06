// A Cloudflare Access stand-in: an RSA key pair generated in the test, its public key
// served at the team's certs endpoint through MSW, and tokens signed the way Access
// signs them (RS256, iss = team domain, aud = application tag).
//
// The key pair is kept on globalThis so every test file in an isolate signs with the same
// key the gateway may already have cached.
import { http, HttpResponse } from "msw";
import { AUD, TEAM } from "./bindings.ts";

interface TestKeys {
	kid: string;
	signing: CryptoKeyPair;
	/** A second key pair: same kid, different key. */
	rogue: CryptoKeyPair;
	publicJwk: JsonWebKey;
}

const RSA = { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" };

async function generate(): Promise<TestKeys> {
	const signing = (await crypto.subtle.generateKey(RSA, true, ["sign", "verify"])) as CryptoKeyPair;
	const rogue = (await crypto.subtle.generateKey(RSA, true, ["sign", "verify"])) as CryptoKeyPair;
	const publicJwk = (await crypto.subtle.exportKey("jwk", signing.publicKey)) as JsonWebKey;
	return { kid: `test-${crypto.randomUUID()}`, signing, rogue, publicJwk };
}

const holder = globalThis as { __secopsAccessKeys?: Promise<TestKeys> };
const keys = () => (holder.__secopsAccessKeys ??= generate());

export const CERTS_URL = `https://${TEAM}/cdn-cgi/access/certs`;

export const certsHandler = http.get(CERTS_URL, async () => {
	const k = await keys();
	return HttpResponse.json({ keys: [{ kid: k.kid, kty: "RSA", alg: "RS256", use: "sig", e: k.publicJwk.e, n: k.publicJwk.n }], public_certs: [] });
});

const b64url = (bytes: ArrayBuffer | Uint8Array) =>
	btoa(String.fromCharCode(...new Uint8Array(bytes)))
		.replaceAll("+", "-")
		.replaceAll("/", "_")
		.replace(/=+$/, "");
const encode = (value: unknown) => b64url(new TextEncoder().encode(JSON.stringify(value)));

export interface TokenOptions {
	/** Extra or overriding claims (iss, aud, exp, nbf …). */
	claims?: Record<string, unknown>;
	kid?: string;
	alg?: string;
	/** Sign with the rogue key (same kid). */
	rogue?: boolean;
}

/** An Access application token for `email` (null: a service token, which has no email). */
export async function accessToken(email: string | null, opts: TokenOptions = {}): Promise<string> {
	const k = await keys();
	const now = Math.floor(Date.now() / 1000);
	const header = { alg: opts.alg ?? "RS256", kid: opts.kid ?? k.kid, typ: "JWT" };
	const claims = {
		iss: `https://${TEAM}`,
		aud: [AUD],
		sub: email ? crypto.randomUUID() : "",
		iat: now,
		nbf: now,
		exp: now + 3600,
		type: "app",
		...(email ? { email } : { common_name: "service-token.access" }),
		...opts.claims,
	};
	const input = `${encode(header)}.${encode(claims)}`;
	const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", (opts.rogue ? k.rogue : k.signing).privateKey, new TextEncoder().encode(input));
	return `${input}.${b64url(signature)}`;
}
