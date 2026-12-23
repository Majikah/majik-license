import { afterEach, describe, expect, it, vi } from "vitest";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createProgram, runProgram } from "../../src/cli-core/program.js";
import { createDefaultCliHandlers } from "../../src/cli-core/operations.js";
import { CborXDeterministicCodec } from "../../src/core/cbor/cbor-x-codec.js";
import { StrictJsonCodecV1 } from "../../src/serialization/json/strict-json-codec.js";
import { MajikLicenseFactory } from "../../src/factory/majik-license-factory.js";
import { createPendingDocument } from "../fixtures/license.js";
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
    await runProgram(program, ["node", "mjklic", "accept", "./pending.mjklic", "--subject", "subject-1", "--audience", "com.publisher.desktop", "--key", "./recipient.mjkkey", "--trust-store", "./publisher-trust.json", "--output", "./accepted.mjklic"]);
    await runProgram(program, ["node", "mjklic", "collect", "./pending.mjklic", "./accepted.mjklic", "--issuer-key", "./issuer.mjkkey", "--output", "./collected.mjklic"]);
    await runProgram(program, ["node", "mjklic", "finalize", "./collected.mjklic", "--issuer-key", "./issuer.mjkkey", "--output", "./final.mjklic"]);

    expect(handlers.issue).toHaveBeenCalledWith({ draftPath: "./draft.json", issuerKeyPath: "./issuer.mjkkey", outputPath: "./pending.mjklic" });
    expect(handlers.accept).toHaveBeenCalledWith({
      pendingPath: "./pending.mjklic",
      subjectId: "subject-1",
      audience: "com.publisher.desktop",
      keyPath: "./recipient.mjkkey",
      trustStorePath: "./publisher-trust.json",
      outputPath: "./accepted.mjklic",
    });
    expect(handlers.collect).toHaveBeenCalledWith({
      currentPendingPath: "./pending.mjklic",
      recipientResponsePath: "./accepted.mjklic",
      issuerKeyPath: "./issuer.mjkkey",
      outputPath: "./collected.mjklic",
    });
    expect(handlers.finalize).toHaveBeenCalledWith({ pendingPath: "./collected.mjklic", issuerKeyPath: "./issuer.mjkkey", outputPath: "./final.mjklic" });
  });


  it("requires audience and independent trust for acceptance, and issuer context for collection", async () => {
    const handlers = createHandlers();
    const acceptProgram = createProgram({ handlers });
    await runProgram(acceptProgram, [
      "node", "mjklic", "accept", "pending.mjklic",
      "--subject", "subject-1",
      "--key", "recipient.mjkkey",
      "--trust-store", "publishers.json",
      "--output", "accepted.mjklic",
    ]);
    expect(process.exitCode).toBe(2);
    expect(handlers.accept).not.toHaveBeenCalled();

    process.exitCode = 0;
    const collectProgram = createProgram({ handlers });
    await runProgram(collectProgram, [
      "node", "mjklic", "collect", "pending.mjklic", "accepted.mjklic",
      "--output", "collected.mjklic",
    ]);
    expect(process.exitCode).toBe(2);
    expect(handlers.collect).not.toHaveBeenCalled();
  });

  it("dispatches inspect, verify and entitlement commands", async () => {
    const handlers = createHandlers();
    const program = createProgram({ handlers });
    await runProgram(program, ["node", "mjklic", "inspect", "license.mjklic"]);
    await runProgram(program, ["node", "mjklic", "verify", "license.mjklic", "--trust-store", "./trusted-issuers.json", "--audience", "com.publisher.desktop", "--activation-receipt", "./receipt.json"]);
    await runProgram(program, ["node", "mjklic", "entitlements", "license.mjklic", "--trust-store", "./trusted-issuers.json", "--subject", "subject-1", "--activation-receipt", "./receipt.json"]);

    expect(handlers.inspect).toHaveBeenCalledWith({ inputPath: "license.mjklic" });
    expect(handlers.verify).toHaveBeenCalledWith({
      inputPath: "license.mjklic", trustStorePath: "./trusted-issuers.json", audience: "com.publisher.desktop", subjectId: undefined, activationReceiptPath: "./receipt.json",
    });
    expect(handlers.entitlements).toHaveBeenCalledWith({ inputPath: "license.mjklic", trustStorePath: "./trusted-issuers.json", audience: undefined, subjectId: "subject-1", activationReceiptPath: "./receipt.json" });
  });

  it("inspects a real .mjklic file without implying cryptographic verification", async () => {
    const directory = await mkdtemp(join(tmpdir(), "majik-license-inspect-"));
    try {
      const factory = new MajikLicenseFactory({
        cbor: new CborXDeterministicCodec(),
        json: new StrictJsonCodecV1(),
      });
      const license = factory.fromJSON(createPendingDocument());
      const inputPath = join(directory, "pending.mjklic");
      await writeFile(inputPath, license.toBytes());

      const result = await createDefaultCliHandlers().inspect({ inputPath });
      expect(result).toMatchObject({
        ok: true,
        command: "inspect",
        message: expect.stringContaining("have not been verified"),
        data: {
          format: "MJKLIC",
          licenseId: "license-001",
          issuerId: "publisher.example",
          subjectCount: 1,
          lifecycleState: "pending",
          verificationStatus: "unverified",
        },
      });
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it("rejects missing input files and malformed license containers", async () => {
    const directory = await mkdtemp(join(tmpdir(), "majik-license-cli-invalid-files-"));
    try {
      const missingPath = join(directory, "missing.mjklic");
      const malformedPath = join(directory, "malformed.mjklic");
      await writeFile(malformedPath, new Uint8Array([0xff]));

      const handlers = createDefaultCliHandlers();
      await expect(handlers.inspect({ inputPath: missingPath }))
        .rejects.toMatchObject({ code: "ENOENT" });
      await expect(handlers.inspect({ inputPath: malformedPath }))
        .rejects.toThrow();
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it("distinguishes unconfigured lifecycle providers from unconfigured verifier providers", async () => {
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
        audience: "com.publisher.desktop",
        keyPath: "recipient-key-ref",
        trustStorePath: "trusted-issuers.json",
        outputPath: "accepted.mjklic",
      }),
      handlers.collect({
        currentPendingPath: "pending.mjklic",
        recipientResponsePath: "accepted.mjklic",
        issuerKeyPath: "issuer-key-ref",
        outputPath: "collected.mjklic",
      }),
      handlers.finalize({
        pendingPath: "collected.mjklic",
        issuerKeyPath: "issuer-key-ref",
        outputPath: "final.mjklic",
      }),
      handlers.verify({
        inputPath: "final.mjklic",
        trustStorePath: "trusted-issuers.json",
      }),
      handlers.entitlements({
        inputPath: "final.mjklic",
        trustStorePath: "trusted-issuers.json",
      }),
    ]);

    expect(results).toHaveLength(6);
    for (const result of results.slice(0, 4)) {
      expect(result).toMatchObject({
        ok: false,
        code: "CLI_PROVIDER_NOT_CONFIGURED",
      });
    }
    for (const result of results.slice(4)) {
      expect(result).toMatchObject({
        ok: false,
        code: "CLI_VERIFIER_NOT_CONFIGURED",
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
