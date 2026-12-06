import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vite-plus";
import { TEST_BINDINGS } from "./test/bindings.ts";

// Runs the tests inside workerd with the real cloudflare.config.ts. Test-only values
// replace the build-time variables and secrets; api.cloudflare.com is mocked with MSW.
export default defineConfig({
	plugins: [
		cloudflareTest({
			config: true,
			remoteBindings: false,
			miniflare: { bindings: TEST_BINDINGS },
		}),
	],
	test: {
		name: "cf-api",
		include: ["test/**/*.test.ts"],
	},
});
