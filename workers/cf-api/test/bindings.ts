// Test-only configuration for the broker. Not secrets: these values exist only in tests.
export const ZONES = Array.from({ length: 12 }, (_, i) => `${String(i + 1).padStart(2, "0")}${"a".repeat(30)}`);
export const UNMANAGED_ZONE = "f".repeat(32);
export const ACCOUNT_ID = "b".repeat(32);

export const TEST_BINDINGS = {
	MANAGED_ZONES: ZONES.join(","),
	ACCOUNT_ID,
	BROKER_MODE: "apply",
	MAX_CHANGES_PER_ZONE_PER_HOUR: "3",
	MAX_ACTIVE_RULES_PER_PHASE: "10",
	CF_READ_TOKEN: "test-read-token",
	CF_WRITE_TOKEN: "test-write-token",
	APPROVAL_KEY: "test-approval-key-0123456789abcdef0123456789",
};
