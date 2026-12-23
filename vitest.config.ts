import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    globals: true,
    coverage: {
      provider: "v8",
      include: ["src/**/*.ts"],
      exclude: ["src/**/*.d.ts"],
      reporter: ["text", "html", "json-summary"],
      reportsDirectory: "coverage",
    },
    pool: "threads",
    hookTimeout: 60000,
    testTimeout: 60000,
    server: {
      deps: {
        // This tells Vitest to fix the missing extensions for this specific library on the fly
        inline: [
          /@majikah\/majik-key/,
          /@majikah\/majik-contact/,
          /@majikah\/majik-signature/,
        ],
      },
    },
  },
});
