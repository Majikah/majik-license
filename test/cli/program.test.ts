import { afterEach, describe, expect, it, vi } from "vitest";
import { createProgram, runProgram } from "../../src/cli-core/program.js";
import type { MajikLicenseCliHandlers } from "../../src/cli-core/types.js";

describe("MajikLicense Commander program", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    process.exitCode = 0;
  });

  it("dispatches draft validation through an injectable operation", async () => {
    const validateDraft = vi.fn(async () => ({
      ok: true as const,
      command: "draft validate",
      data: { licenseId: "license-001" },
    }));
    const handlers: MajikLicenseCliHandlers = {
      validateDraft,
      inspect: vi.fn(),
      verify: vi.fn(),
    };
    const program = createProgram({ version: "test", handlers });
    await runProgram(program, ["node", "mjklic", "draft", "validate", "./draft.json", "--json"]);
    expect(validateDraft).toHaveBeenCalledWith({ inputPath: "./draft.json" });
    expect(process.exitCode).toBe(0);
  });

  it("dispatches inspect and verify commands through their respective handlers", async () => {
    const inspect = vi.fn(async () => ({ ok: true as const, command: "inspect", data: {} }));
    const verify = vi.fn(async () => ({ ok: true as const, command: "verify", data: {} }));
    const handlers: MajikLicenseCliHandlers = {
      validateDraft: vi.fn(),
      inspect,
      verify,
    };
    await runProgram(createProgram({ handlers }), ["node", "mjklic", "inspect", "license.mjklic"]);
    await runProgram(createProgram({ handlers }), ["node", "mjklic", "verify", "license.mjklic"]);
    expect(inspect).toHaveBeenCalledWith({ inputPath: "license.mjklic", json: false });
    expect(verify).toHaveBeenCalledWith({ inputPath: "license.mjklic", json: false });
  });

  it("exposes help and version without executing a license operation", async () => {
    const validateDraft = vi.fn();
    const handlers = { validateDraft, inspect: vi.fn(), verify: vi.fn() } as unknown as MajikLicenseCliHandlers;
    const program = createProgram({ version: "1.0.0", handlers });
    await runProgram(program, ["node", "mjklic", "--version"]);
    expect(process.exitCode).toBe(0);
    expect(validateDraft).not.toHaveBeenCalled();
  });
});
