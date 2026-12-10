import { cloudflare } from "@cloudflare/vite-plugin";
import { defineConfig } from "vite-plus";

export default defineConfig({
	// Own inspector port, so all three Workers can run under npm run dev at once.
	plugins: [cloudflare({ inspectorPort: 9229 })],
	fmt: { useTabs: true },
	lint: {
		options: { typeAware: true, typeCheck: true },
		// A promise nobody awaits can be cut off when the request ends, losing a write or a log.
		rules: { "typescript/no-floating-promises": "error" },
	},
});
