import { defineConfig } from "vite-plus";

// Guardrails on the shape of the system, checked in plain Node: the resolved build
// configuration of each Worker and rules about where code may live.
export default defineConfig({
	test: {
		name: "architecture",
		environment: "node",
		include: ["**/*.test.ts"],
		// The first test builds all three Workers.
		hookTimeout: 180_000,
	},
});
