import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vite-plus";
import { TEST_BINDINGS } from "./test/bindings.ts";

// Runs the tests inside workerd with the real cloudflare.config.ts. The orchestrator is
// replaced by a fake auxiliary Worker with the same name, so the real CASES service
// binding reaches it over RPC. Access's public keys are served by MSW from a key pair
// generated in the test, so tokens are signed and verified for real.
export default defineConfig({
	plugins: [
		cloudflareTest({
			config: true,
			remoteBindings: false,
			miniflare: {
				bindings: TEST_BINDINGS,
				workers: [
					{
						name: "secops-orchestrator",
						modules: true,
						scriptPath: "./test/fake-orchestrator.js",
						compatibilityDate: "2026-11-27",
						compatibilityFlags: ["nodejs_compat"],
					},
				],
			},
		}),
	],
	test: {
		name: "gateway",
		include: ["test/**/*.test.ts"],
		setupFiles: ["./test/setup.ts"],
	},
});
