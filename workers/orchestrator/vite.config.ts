import { cloudflare } from "@cloudflare/vite-plugin";
import { defineConfig } from "vite-plus";

export default defineConfig({
	// Own inspector port, so all three Workers can run under npm run dev at once.
	plugins: [cloudflare({ inspectorPort: 9231 })],
	fmt: { useTabs: true },
	lint: {
		options: { typeAware: true, typeCheck: true },
	},
});
