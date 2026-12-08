// The MSW network every gateway test file uses; tests may add handlers for one case.
import { setupNetwork } from "@msw/cloudflare";

export const network = setupNetwork();
