import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite-plus";

// Resolved from this file, so the suite also runs from the repository root.
const MIGRATIONS = fileURLToPath(new URL("./migrations", import.meta.url));

// Runs the tests inside workerd with the real cloudflare.config.ts: the real Workflow,
// D1 (with the real migrations), R2 and service binding. The broker is replaced by a
// fake auxiliary Worker with the same name, so CF_API reaches it over RPC. Model calls
// are replaced per test (Workflow step mocks, or a fake AI runner in unit tests).
export default defineConfig({
	plugins: [
		cloudflareTest(async () => ({
			config: true,
			remoteBindings: false,
			miniflare: {
				bindings: { TEST_MIGRATIONS: await readD1Migrations(MIGRATIONS) },
				workers: [
					{
						name: "secops-cf-api",
						modules: true,
						scriptPath: "./test/fake-broker.js",
						compatibilityDate: "2026-11-27",
						compatibilityFlags: ["nodejs_compat"],
					},
				],
			},
		})),
	],
	test: {
		name: "orchestrator",
		include: ["test/**/*.test.ts"],
		setupFiles: ["./test/apply-migrations.ts"],
	},
});
