// Applies the real D1 migrations before each test file. Storage is isolated per test
// file, and applyD1Migrations skips migrations that were already applied.
import { applyD1Migrations } from "cloudflare:test";
import { env } from "cloudflare:workers";

await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
