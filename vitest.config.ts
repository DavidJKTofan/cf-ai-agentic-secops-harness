import { defineConfig } from "vite-plus";

// One Vitest project per package. Each Worker project runs inside the Workers
// runtime with its own cloudflare.config.ts, so every Worker is tested on its own.
export default defineConfig({
	test: {
		projects: [
			"packages/shared",
			"workers/cf-api",
			"workers/orchestrator",
			"workers/gateway",
			"test/architecture",
		],
	},
});
