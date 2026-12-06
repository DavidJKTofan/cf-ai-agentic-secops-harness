import { defineConfig } from "vite-plus";

// Pure TypeScript with Web Crypto: plain Node is enough here.
export default defineConfig({
	test: {
		name: "shared",
		environment: "node",
		include: ["test/**/*.test.ts"],
	},
});
