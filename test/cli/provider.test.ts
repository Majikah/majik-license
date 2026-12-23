import { afterEach, describe, expect, it } from "vitest";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadCliHandlers } from "../../src/cli.js";

describe("CLI provider module loading", () => {
  afterEach(() => {
    delete process.env.MJKLIC_CLI_PROVIDER_MODULE;
  });

  it("loads a host module that creates the full CLI handler set", async () => {
    const directory = await mkdtemp(join(tmpdir(), "majik-license-cli-provider-"));
    try {
      const providerPath = join(directory, "provider.mjs");
      await writeFile(providerPath, `
export function createMajikLicenseCliHandlers() {
  const ok = async (command) => ({ ok: true, command, data: {} });
  return {
    validateDraft: () => ok("draft validate"),
    issue: () => ok("issue"),
    accept: () => ok("accept"),
    collect: () => ok("collect"),
    finalize: () => ok("finalize"),
    inspect: () => ok("inspect"),
    verify: () => ok("verify"),
    entitlements: () => ok("entitlements"),
  };
}
`, "utf8");

      const handlers = await loadCliHandlers(providerPath);
      await expect(handlers.issue({
        draftPath: "draft.json",
        issuerKeyPath: "issuer-key",
        outputPath: "pending.mjklic",
      })).resolves.toMatchObject({ ok: true, command: "issue" });
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it("rejects a provider module that omits required command handlers", async () => {
    const directory = await mkdtemp(join(tmpdir(), "majik-license-cli-provider-invalid-"));
    try {
      const providerPath = join(directory, "provider.mjs");
      await writeFile(providerPath, `
export const handlers = {
  issue: async () => ({ ok: true, command: "issue", data: {} })
};
`, "utf8");

      await expect(loadCliHandlers(providerPath))
        .rejects.toThrow(/did not return all required command handlers/i);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it("rejects provider exports whose command properties are not functions", async () => {
    const directory = await mkdtemp(join(tmpdir(), "majik-license-cli-provider-shape-"));
    try {
      const providerPath = join(directory, "provider.mjs");
      await writeFile(providerPath, `
export const handlers = {
  validateDraft: () => ({}),
  issue: {},
  accept: () => ({}),
  collect: () => ({}),
  finalize: () => ({}),
  inspect: () => ({}),
  verify: () => ({}),
  entitlements: () => ({})
};
`, "utf8");

      await expect(loadCliHandlers(providerPath))
        .rejects.toThrow(/did not return all required command handlers/i);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it("uses safe defaults when no provider module is configured", async () => {
    const handlers = await loadCliHandlers("");
    await expect(handlers.accept({
      pendingPath: "pending.mjklic",
      subjectId: "subject-001",
      audience: "com.publisher.desktop",
      keyPath: "recipient-key",
      trustStorePath: "trust.json",
      outputPath: "accepted.mjklic",
    })).resolves.toMatchObject({
      ok: false,
      code: "CLI_PROVIDER_NOT_CONFIGURED",
    });
  });
});
