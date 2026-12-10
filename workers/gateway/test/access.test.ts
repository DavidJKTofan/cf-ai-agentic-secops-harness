// Identity comes from Cloudflare Access only. Tokens are signed with a key generated in
// the test and verified against the certs endpoint (served by MSW), as in production.
import { createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { describe, expect, it, vi } from "vitest";
import { identify, teamHost } from "../src/access.ts";
import worker from "../src/index.ts";
import { http, HttpResponse } from "msw";
import { accessToken, CERTS_URL, certsHandler } from "./access-keys.ts";
import { network } from "./network.ts";
import { AUD, TEAM } from "./bindings.ts";
import { ORIGIN, request } from "./helpers.ts";

const withToken = (token: string) => new Request("https://secops.example.com/cases", { headers: { "Cf-Access-Jwt-Assertion": token } });
const noCtx = {};
const now = () => Math.floor(Date.now() / 1000);

describe("Access token verification", () => {
	it("accepts a valid token and takes the email from it, lower-cased", async () => {
		const result = await identify(withToken(await accessToken("Bob@Example.com")), env, noCtx);
		expect(result).toEqual({ ok: true, identity: { email: "bob@example.com", via: "jwt" } });
	});

	it.each([
		["a wrong audience", { claims: { aud: ["another-application"] } }, "wrong audience"],
		["a wrong issuer", { claims: { iss: "https://evil.cloudflareaccess.com" } }, "wrong issuer"],
		["an expired token", { claims: { exp: now() - 120 } }, "expired"],
		["a token not yet valid", { claims: { nbf: now() + 600 } }, "not yet valid"],
		["a signature by another key", { rogue: true }, "bad signature"],
		["an unknown key ID", { kid: "not-a-key" }, "unknown signing key"],
		["the none algorithm", { alg: "none" }, "unexpected algorithm"],
		["HS256", { alg: "HS256" }, "unexpected algorithm"],
	])("rejects %s", async (_name, opts, reason) => {
		expect(await identify(withToken(await accessToken("bob@example.com", opts)), env, noCtx)).toEqual({ ok: false, reason });
	});

	it("rejects malformed tokens and service tokens, which carry no email", async () => {
		expect(await identify(withToken("not.a.jwt!"), env, noCtx)).toEqual({ ok: false, reason: "malformed token" });
		expect(await identify(withToken("a.b"), env, noCtx)).toEqual({ ok: false, reason: "malformed token" });
		expect(await identify(withToken(await accessToken(null)), env, noCtx)).toEqual({ ok: false, reason: "the Access token has no email" });
		expect(await identify(new Request("https://secops.example.com/cases"), env, noCtx)).toEqual({ ok: false, reason: "no Access token" });
	});

	it("refuses tokens that decode to something other than JSON objects, without throwing", async () => {
		const valid = await accessToken("bob@example.com");
		const [header, payload, signature] = valid.split(".") as [string, string, string];
		const b64url = (text: string) => btoa(text).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
		for (const json of ["null", "42", "[]", '"RS256"']) {
			expect(await identify(withToken(`${b64url(json)}.${payload}.${signature}`), env, noCtx), `header ${json}`).toEqual({ ok: false, reason: "malformed token" });
			expect(await identify(withToken(`${header}.${b64url(json)}.${signature}`), env, noCtx), `claims ${json}`).toEqual({ ok: false, reason: "malformed token" });
		}
		// A signature whose length is 1 mod 4 is not valid base64url, after a header with a known key ID.
		expect(await identify(withToken(`${header}.${payload}.A`), env, noCtx)).toEqual({ ok: false, reason: "malformed token" });
		expect(await identify(withToken(`${header}.${payload}.AAAAA`), env, noCtx)).toEqual({ ok: false, reason: "malformed token" });
	});

	it("answers a malformed token with 403, not 500", async () => {
		const valid = await accessToken("bob@example.com");
		const [header, payload] = valid.split(".") as [string, string];
		// "bnVsbA" is base64url for "null".
		for (const token of [`bnVsbA.${payload}.AAAA`, `${header}.${payload}.AAAAA`]) {
			expect((await request("/cases", { as: null, headers: { "Cf-Access-Jwt-Assertion": token } })).status, token.slice(0, 12)).toBe(403);
		}
	});

	it("keeps using the cached keys for up to an hour while the certs endpoint fails, fetching once at a time", async () => {
		const DAY = 86_400_000;
		const base = Date.now() + 10 * DAY; // past any keys earlier tests cached
		const token = await accessToken("bob@example.com", { claims: { exp: Math.floor((base + DAY) / 1000) } });
		let fetches = 0;
		network.use(
			http.get(CERTS_URL, async (info) => {
				fetches++;
				return certsHandler.run({ request: info.request, requestId: crypto.randomUUID() }).then((r) => r!.response!);
			}),
		);
		const ok = { ok: true, identity: { email: "bob@example.com", via: "jwt" } };
		// Concurrent requests with expired keys share one fetch.
		const results = await Promise.all(Array.from({ length: 5 }, () => identify(withToken(token), env, noCtx, base)));
		expect(results).toEqual(Array(5).fill(ok));
		expect(fetches).toBe(1);

		network.use(http.get(CERTS_URL, () => new HttpResponse(null, { status: 503 })));
		try {
			expect(await identify(withToken(token), env, noCtx, base + 10 * 60_000)).toEqual(ok);
			expect(await identify(withToken(token), env, noCtx, base + 2 * 60 * 60_000)).toEqual({ ok: false, reason: "could not load Access keys: certs endpoint returned 503" });
		} finally {
			network.use(certsHandler);
		}
	});

	it("fails closed on a certs response that is too large, not JSON or has no keys array", async () => {
		const DAY = 86_400_000;
		const base = Date.now() + 20 * DAY; // past any keys earlier tests cached, stale ones included
		const token = await accessToken("bob@example.com", { claims: { exp: Math.floor((base + 3 * DAY) / 1000) } });
		try {
			network.use(http.get(CERTS_URL, () => HttpResponse.text("x".repeat(65 * 1024))));
			expect(await identify(withToken(token), env, noCtx, base)).toEqual({ ok: false, reason: "could not load Access keys: certs endpoint response is over 65536 bytes" });
			network.use(http.get(CERTS_URL, () => HttpResponse.text("<html>sign in</html>")));
			expect(await identify(withToken(token), env, noCtx, base + DAY)).toEqual({ ok: false, reason: "could not load Access keys: certs endpoint did not return JSON" });
			network.use(http.get(CERTS_URL, () => HttpResponse.json({ keys: {} })));
			expect(await identify(withToken(token), env, noCtx, base + 2 * DAY)).toEqual({ ok: false, reason: "could not load Access keys: certs endpoint did not return a keys array" });
		} finally {
			network.use(certsHandler);
		}
	});

	it("fails closed when Access is not configured", async () => {
		const token = await accessToken("bob@example.com");
		expect(await identify(withToken(token), { ...env, ACCESS_AUD: "" }, noCtx)).toEqual({ ok: false, reason: "ACCESS_AUD is not configured" });
		expect(await identify(withToken(token), { ...env, TEAM_DOMAIN: "https://evil.example" }, noCtx)).toEqual({ ok: false, reason: "TEAM_DOMAIN is not configured" });
	});

	it("only accepts a team domain on cloudflareaccess.com", () => {
		expect(teamHost(`https://${TEAM}/`)).toBe(TEAM);
		expect(teamHost(TEAM.toUpperCase())).toBe(TEAM);
		expect(teamHost("team.cloudflareaccess.com.evil.example")).toBeNull();
		expect(teamHost("https://evil.example/team.cloudflareaccess.com")).toBeNull();
		expect(teamHost("")).toBeNull();
	});
});

describe("ctx.access", () => {
	const ctx = (aud: string, email?: string) => ({
		access: { aud, getIdentity: async () => (email ? ({ email } as CloudflareAccessIdentity) : undefined) },
	});

	it("uses the runtime's Access identity when it is for this application", async () => {
		const result = await identify(new Request("https://secops.example.com/cases"), env, ctx(AUD, "Carol@Example.com"));
		expect(result).toEqual({ ok: true, identity: { email: "carol@example.com", via: "ctx.access" } });
		expect(await identify(new Request("https://secops.example.com/cases"), env, ctx(AUD))).toEqual({ ok: false, reason: "the Access identity has no email" });
	});

	it("ignores ctx.access for another application and falls back to the token", async () => {
		const result = await identify(new Request("https://secops.example.com/cases"), env, ctx("another-application", "carol@example.com"));
		expect(result).toEqual({ ok: false, reason: "no Access token" });
	});
});

describe("the UI requires Access", () => {
	it("refuses every UI path without a valid token, before calling the orchestrator", async () => {
		// A CASES binding that records any use, so the check does not depend on the shared fake.
		const touched: string[] = [];
		const CASES = new Proxy({} as Fetcher, {
			get(_target, property) {
				touched.push(String(property));
				return () => Promise.reject(new Error("the orchestrator was reached"));
			},
		});
		const caseId = crypto.randomUUID();
		const expired = await accessToken("bob@example.com", { claims: { exp: now() - 3600 } });
		const attempts: [string, Record<string, string>][] = [
			...["/", "/cases", "/cases/new", `/cases/${caseId}`, `/cases/${caseId}/evidence/1/ev-intel`, "/style.css"].map((p): [string, Record<string, string>] => [p, {}]),
			[`/cases/${caseId}`, { "Cf-Access-Jwt-Assertion": expired }],
		];
		for (const [path, headers] of attempts) {
			const ctx = createExecutionContext();
			const req = new Request(`${ORIGIN}${path}`, { headers }) as Request<unknown, IncomingRequestCfProperties>;
			const response = await worker.fetch(req, { ...env, CASES }, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status, path).toBe(403);
			expect(await response.text()).toContain("Access required");
		}
		expect(touched).toEqual([]);
	});

	it("never writes the Access token to the logs, accepted or refused", async () => {
		const lines: string[] = [];
		const capture = (...args: unknown[]) => void lines.push(args.map(String).join(" "));
		const spies = (["log", "info", "warn", "error"] as const).map((level) => vi.spyOn(console, level).mockImplementation(capture));
		try {
			const good = await accessToken("bob@example.com");
			const bad = await accessToken("bob@example.com", { claims: { aud: ["another-application"] } });
			await request("/cases", { as: null, headers: { "Cf-Access-Jwt-Assertion": good } });
			await request("/cases", { as: null, headers: { "Cf-Access-Jwt-Assertion": bad } });
			expect(lines.some((l) => l.includes("access denied"))).toBe(true);
			for (const token of [good, bad]) {
				for (const part of token.split(".")) expect(lines.join("\n")).not.toContain(part);
			}
		} finally {
			for (const spy of spies) spy.mockRestore();
		}
	});

	it("ignores identity claimed in headers other than the Access token", async () => {
		const response = await request("/cases", { as: null, headers: { "Cf-Access-Authenticated-User-Email": "bob@example.com", "X-Forwarded-User": "bob" } });
		expect(response.status).toBe(403);
	});
});
