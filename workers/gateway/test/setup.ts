// Every test file: serve the test Access keys through MSW. Nothing else may reach the network.
import { setupNetwork } from "@msw/cloudflare";
import { afterAll, beforeAll } from "vitest";
import { certsHandler } from "./access-keys.ts";

const network = setupNetwork();

beforeAll(() => {
	network.enable();
	network.use(certsHandler);
});

afterAll(() => network.disable());
