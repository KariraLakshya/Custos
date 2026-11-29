import { createVitestConfig } from "@custos/vitest-config";
import { hermeticDatabaseSetup } from "@custos/vitest-config/hermetic-db";

export default createVitestConfig({
  // sign-in.integration.test.ts runs the real services against Postgres.
  test: { globalSetup: [hermeticDatabaseSetup] },
});
