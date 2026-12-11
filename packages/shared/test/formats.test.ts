import { describe, expect, it } from "vite-plus/test";
import { assertMaxDuration, parseDuration } from "../src/duration.ts";
import { BROKER_ERROR_CODES, BrokerError, brokerErrorCode, isRetryableBrokerError } from "../src/errors.ts";
import { isIp, isZeroWireBriefingSlug, isZeroWireUrl, JA4, parseZoneList, radarCveUrl, SAFE_PATH, zeroWireBriefingUrl, zeroWireSlug } from "../src/formats.ts";

describe("isZeroWireUrl", () => {
	it.each([
		"https://radar.cloudflare.com/zero-wire",
		"https://radar.cloudflare.com/zero-wire/cve-2026-12345",
		"https://radar.cloudflare.com/security/zero-wire/linux-ipv4-tcp-use-after-free",
		"https://radar.cloudflare.com/zero-wire/feed?format=json",
	])("accepts %s", (url) => expect(isZeroWireUrl(url)).toBe(true));

	it.each([
		"http://radar.cloudflare.com/zero-wire/x",
		"https://radar.cloudflare.com.evil.example/zero-wire/x",
		"https://evil.example/https://radar.cloudflare.com/zero-wire",
		"https://user@radar.cloudflare.com/zero-wire/x",
		"https://radar.cloudflare.com:8443/zero-wire/x",
		"https://radar.cloudflare.com/zero-wirex",
		"https://radar.cloudflare.com/security/zero-wirex/x",
		"https://radar.cloudflare.com/security/traffic",
		"https://radar.cloudflare.com/traffic",
		"javascript:alert(1)",
		42,
	])("rejects %s", (url) => expect(isZeroWireUrl(url)).toBe(false));
});

describe("zeroWireSlug", () => {
	it.each([
		["https://radar.cloudflare.com/zero-wire/nginx2root", "nginx2root"],
		["https://radar.cloudflare.com/zero-wire/nginx2root/", "nginx2root"],
		["https://radar.cloudflare.com/security/zero-wire/linux-ipv4-tcp-use-after-free", "linux-ipv4-tcp-use-after-free"],
		["https://radar.cloudflare.com/zero-wire/CVE-2026-0001", "cve-2026-0001"],
	])("reads the slug of %s", (url, slug) => expect(zeroWireSlug(url)).toBe(slug));

	it.each([
		"https://radar.cloudflare.com/zero-wire",
		"https://radar.cloudflare.com/zero-wire/",
		"https://radar.cloudflare.com/zero-wire/rss",
		"https://radar.cloudflare.com/zero-wire/feed?format=json",
		"https://radar.cloudflare.com/zero-wire/a/b",
		"https://radar.cloudflare.com/zero-wire/x?y=1",
		"https://radar.cloudflare.com/zero-wire/x#top",
		"https://radar.cloudflare.com.evil.example/zero-wire/x",
		`https://radar.cloudflare.com/zero-wire/${"a".repeat(201)}`,
	])("finds no briefing in %s", (url) => expect(zeroWireSlug(url)).toBeNull());

	it("reads slugs up to the 200 characters the Radar API allows", () => {
		const slug = `a${"-b".repeat(99)}c`;
		expect(slug.length).toBe(200);
		expect(zeroWireSlug(zeroWireBriefingUrl(slug))).toBe(slug);
	});
});

describe("Zero Wire briefing slugs and Radar links", () => {
	it.each(["nginx2root", "citrix-netscaler-adc-gateway-memory-flaws", "a", "x".repeat(200)])("accepts the slug %s", (slug) => {
		expect(isZeroWireBriefingSlug(slug)).toBe(true);
		expect(zeroWireBriefingUrl(slug)).toBe(`https://radar.cloudflare.com/zero-wire/${slug}`);
	});

	it.each(["", "Nginx2root", "a--b", "-a", "a-", "a/b", "../zones", "a b", "feed", "rss", "x".repeat(201), 7])("rejects the slug %s", (slug) => {
		expect(isZeroWireBriefingSlug(slug)).toBe(false);
		expect(() => zeroWireBriefingUrl(slug as string)).toThrow();
	});

	it("links a CVE ID to its Radar page, and nothing else", () => {
		expect(radarCveUrl("CVE-2021-44228")).toBe("https://radar.cloudflare.com/zero-wire/cves/CVE-2021-44228");
		expect(radarCveUrl("cve-2021-44228")).toBeNull();
		expect(radarCveUrl("CVE-2021-44228/../x")).toBeNull();
	});
});

describe("parseZoneList", () => {
	it("keeps only well-formed zone IDs", () => {
		expect(parseZoneList(" 0123456789ABCDEF0123456789abcdef, nope ,, ")).toEqual(["0123456789abcdef0123456789abcdef"]);
		expect(parseZoneList(undefined)).toEqual([]);
	});
});

describe("expression-safe formats", () => {
	it("accepts real JA4 fingerprints and rejects anything else", () => {
		expect(JA4.test("t13d1516h2_8daaf6152771_e5627efa2ab1")).toBe(true);
		expect(JA4.test('t13d1516h2_8daaf6152771_e5627efa2ab1" or true')).toBe(false);
	});

	it.each(["/api/", "/wp-login.php", "/v1/users/me"])("accepts the path %s", (p) => expect(SAFE_PATH.test(p)).toBe(true));
	it.each(['/x" or true or "', "/a b", "/a?b=c", "api", "/x\\y"])("rejects the path %j", (p) =>
		expect(SAFE_PATH.test(p)).toBe(false),
	);

	it("recognizes IPv4 and IPv6 addresses", () => {
		expect(isIp("203.0.113.7")).toBe(true);
		expect(isIp("2001:db8::1")).toBe(true);
		expect(isIp("256.1.1.1")).toBe(false);
		expect(isIp("1::2::3")).toBe(false);
		expect(isIp("example.com")).toBe(false);
	});
});

describe("parseDuration", () => {
	it("normalizes durations", () => {
		expect(parseDuration("1 hour")).toEqual({ text: "1 hour", ms: 3_600_000 });
		expect(parseDuration("24 hours").ms).toBe(86_400_000);
		expect(parseDuration("2 day").text).toBe("2 days");
	});

	it.each(["1h", "0 hours", "an hour", "-1 hour"])("rejects %j", (v) => expect(() => parseDuration(v)).toThrow());

	it("enforces maximums", () => {
		expect(() => assertMaxDuration("2 hours", 30 * 60_000)).toThrow(/exceeds/);
	});
});

describe("broker error codes", () => {
	it("survives the RPC boundary, where the class name is prepended to the message", () => {
		// What the orchestrator receives when the broker throws a BrokerError over a service binding.
		const overRpc = new Error(`BrokerError: ${new BrokerError(BROKER_ERROR_CODES.policy, "zone is not in MANAGED_ZONES").message}`);
		expect(brokerErrorCode(overRpc)).toBe("E_POLICY");
		expect(isRetryableBrokerError(overRpc)).toBe(false);
		// And when the message arrives unchanged.
		const plain = new Error(new BrokerError(BROKER_ERROR_CODES.approval, "invalid signature").message);
		expect(brokerErrorCode(plain)).toBe("E_APPROVAL");
		expect(isRetryableBrokerError(plain)).toBe(false);
	});

	it("only reads a code at the start of the message", () => {
		expect(brokerErrorCode(new Error("upstream said [E_POLICY] somewhere"))).toBeNull();
		expect(brokerErrorCode(new Error("BrokerError: [E_UNKNOWN] x"))).toBeNull();
	});

	it("retries busy, rate-limited and unknown errors", () => {
		expect(isRetryableBrokerError(new BrokerError(BROKER_ERROR_CODES.busy, "zone busy"))).toBe(true);
		expect(isRetryableBrokerError(new BrokerError(BROKER_ERROR_CODES.retryable, "429"))).toBe(true);
		expect(isRetryableBrokerError(new Error("network reset"))).toBe(true);
		expect(isRetryableBrokerError(new BrokerError(BROKER_ERROR_CODES.drift, "changed"))).toBe(false);
	});
});
