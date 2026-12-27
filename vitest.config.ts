import { defineConfig } from "vitest/config";

export default defineConfig({
  test: { globalSetup: "./scripts/test-temp.ts", setupFiles: "./scripts/test-each.ts" },
});
