// Test-only configuration for the gateway. Not secrets: these values exist only in tests.
export const TEAM = "secops-test.cloudflareaccess.com";
/** Access audience tags are 64 hex characters. */
export const AUD = "ab".repeat(32);
export const TEST_APPROVAL_KEY = "test-approval-key-0123456789abcdef0123456789";
export const TEST_WEBHOOK_SECRET = "test-webhook-secret-0123456789";
/** The one admin allowed to delete cases in tests. */
export const ADMIN = "admin@example.com";
export const SCHEDULED = ["5c".repeat(16), "5d".repeat(16)];

export const TEST_BINDINGS = {
	TEAM_DOMAIN: TEAM,
	ACCESS_AUD: AUD,
	WEBHOOK_SECRET: TEST_WEBHOOK_SECRET,
	APPROVAL_KEY: TEST_APPROVAL_KEY,
	SCHEDULED_ZONES: SCHEDULED.join(","),
	APPROVERS: "",
	ADMINS: ADMIN,
	NOTIFY_WEBHOOK_URL: "",
};
