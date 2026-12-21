import { afterEach, describe, expect, it, vi } from "vitest";
import { createProgram, runProgram } from "../../src/cli-core/program.js";
import { createDefaultCliHandlers } from "../../src/cli-core/operations.js";
import type { MajikLicenseCliHandlers } from "../../src/cli-core/types.js";

const createHandlers = () => ({
  validateDraft: vi.fn(async () => ({ ok: true as const, command: "draft validate", data: {} })),
  issue: vi.fn(async () => ({ ok: true as const, command: "issue", data: {} })),
  accept: vi.fn(async () => ({ ok: true as const, command: "accept", data: {} })),
  collect: vi.fn(async () => ({ ok: true as const, command: "collect", data: {} })),
  finalize: vi.fn(async () => ({ ok: true as const, command: "finalize", data: {} })),
  inspect: vi.fn(async () => ({ ok: true as const, command: "inspect", data: {} })),
  verify: vi.fn(async () => ({ ok: true as const, command: "verify", data: {} })),
  entitlements: vi.fn(async () => ({ ok: true as const, command: "entitlements", data: {} })),
});

describe("MajikLicense Commander program", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    process.exitCode = 0;
  });

  it("dispatches draft validation through an injectable operation", async () => {
    const handlers = createHandlers();
    const program = createProgram({ version: "test", handlers });
    await runProgram(program, ["node", "mjklic", "draft", "validate", "./draft.json", "--json"]);
    expect(handlers.validateDraft).toHaveBeenCalledWith({ inputPath: "./draft.json" });
    expect(process.exitCode).toBe(0);
  });

  it("exposes the full issuer/recipient lifecycle command surface", async () => {
    const handlers = createHandlers();
    const program = createProgram({ handlers });
    await runProgram(program, ["node", "mjklic", "issue", "./draft.json", "--issuer-key", "./issuer.mjkkey", "--output", "./pending.mjklic"]);
    await runProgram(program, ["node", "mjklic", "accept", "./pending.mjklic", "--subject", "subject-1", "--key", "./recipient.mjkkey", "--output", "./accepted.mjklic"]);
    await runProgram(program, ["node", "mjklic", "collect", "./pending.mjklic", "./accepted.mjklic", "--output", "./collected.mjklic"]);
    await runProgram(program, ["node", "mjklic", "finalize", "./collected.mjklic", "--issuer-key", "./issuer.mjkkey", "--output", "./final.mjklic"]);

    expect(handlers.issue).toHaveBeenCalledWith({ draftPath: "./draft.json", issuerKeyPath: "./issuer.mjkkey", outputPath: "./pending.mjklic" });
    expect(handlers.accept).toHaveBeenCalledWith({ pendingPath: "./pending.mjklic", subjectId: "subject-1", keyPath: "./recipient.mjkkey", outputPath: "./accepted.mjklic" });
    expect(handlers.collect).toHaveBeenCalledWith({ currentPendingPath: "./pending.mjklic", recipientResponsePath: "./accepted.mjklic", outputPath: "./collected.mjklic" });
    expect(handlers.finalize).toHaveBeenCalledWith({ pendingPath: "./collected.mjklic", issuerKeyPath: "./issuer.mjkkey", outputPath: "./final.mjklic" });
  });

  it("dispatches inspect, verify and entitlement commands", async () => {
    const handlers = createHandlers();
    const program = createProgram({ handlers });
    await runProgram(program, ["node", "mjklic", "inspect", "license.mjklic"]);
    await runProgram(program, ["node", "mjklic", "verify", "license.mjklic", "--trust-store", "./trusted-issuers.json", "--audience", "com.publisher.desktop"]);
    await runProgram(program, ["node", "mjklic", "entitlements", "license.mjklic", "--trust-store", "./trusted-issuers.json", "--subject", "subject-1"]);

    expect(handlers.inspect).toHaveBeenCalledWith({ inputPath: "license.mjklic" });
    expect(handlers.verify).toHaveBeenCalledWith({
      inputPath: "license.mjklic", trustStorePath: "./trusted-issuers.json", audience: "com.publisher.desktop", subjectId: undefined,
    });
    expect(handlers.entitlements).toHaveBeenCalledWith({ inputPath: "license.mjklic", trustStorePath: "./trusted-issuers.json", audience: undefined, subjectId: "subject-1" });
  });

  it("returns promised PHASE_NOT_IMPLEMENTED failures from every future-phase default handler", async () => {
    const handlers = createDefaultCliHandlers();
    const results = await Promise.all([
      handlers.issue({
        draftPath: "draft.json",
        issuerKeyPath: "issuer-key-ref",
        outputPath: "pending.mjklic",
      }),
      handlers.accept({
        pendingPath: "pending.mjklic",
        subjectId: "subject-1",
        keyPath: "recipient-key-ref",
        outputPath: "accepted.mjklic",
      }),
      handlers.collect({
        currentPendingPath: "pending.mjklic",
        recipientResponsePath: "accepted.mjklic",
        outputPath: "collected.mjklic",
      }),
      handlers.finalize({
        pendingPath: "collected.mjklic",
        issuerKeyPath: "issuer-key-ref",
        outputPath: "final.mjklic",
      }),
      handlers.inspect({ inputPath: "final.mjklic" }),
      handlers.verify({
        inputPath: "final.mjklic",
        trustStorePath: "trusted-issuers.json",
      }),
      handlers.entitlements({
        inputPath: "final.mjklic",
        trustStorePath: "trusted-issuers.json",
      }),
    ]);

    expect(results).toHaveLength(7);
    for (const result of results) {
      expect(result).toMatchObject({
        ok: false,
        code: "PHASE_NOT_IMPLEMENTED",
      });
    }
  });

  it("exposes help and version without executing a license operation", async () => {
    const handlers = createHandlers();
    const program = createProgram({ version: "1.0.0", handlers });
    await runProgram(program, ["node", "mjklic", "--version"]);
    expect(process.exitCode).toBe(0);
    expect(handlers.validateDraft).not.toHaveBeenCalled();
  });
});
