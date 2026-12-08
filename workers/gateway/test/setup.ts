// Every test file: serve the test Access keys through MSW. Nothing else may reach the network.
import { afterAll, beforeAll } from "vitest";
import { certsHandler } from "./access-keys.ts";
import { network } from "./network.ts";

beforeAll(() => {
	network.enable();
	network.use(certsHandler);
});

afterAll(() => network.disable());
