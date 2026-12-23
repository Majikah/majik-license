import { afterEach, describe, expect, it, vi } from "vitest";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CborXDeterministicCodec } from "../../src/core/cbor/cbor-x-codec.js";
import { MajikLicenseFactory } from "../../src/factory/majik-license-factory.js";
import { StrictJsonCodecV1 } from "../../src/serialization/json/strict-json-codec.js";
import { MajikLicenseVerifier } from "../../src/verifier/majik-license-verifier.js";
import { createLifecycleCliHandlers } from "../../src/cli-core/lifecycle.js";
import { createFinalizedDocument, validVerificationResult } from "../fixtures/license.js";

describe("Phase 4 verification CLI handlers", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  async function createHarness(
    verifyDetailed = vi.fn(async () => validVerificationResult()),
  ) {
    const directory = await mkdtemp(join(tmpdir(), "majik-license-cli-verify-"));
    const factory = new MajikLicenseFactory({
      cbor: new CborXDeterministicCodec(),
      json: new StrictJsonCodecV1(),
    });
    const license = factory.fromJSON(createFinalizedDocument());
    const inputPath = join(directory, "license.mjklic");
    await writeFile(inputPath, license.toBytes());
    const verifier = new MajikLicenseVerifier({ verifyDetailed });
    const resolveVerifier = vi.fn(async () => verifier);
    const handlers = createLifecycleCliHandlers({
      factory,
      resolveIssuer: vi.fn(async () => {
        throw new Error("Issuer resolver is not used by verification commands");
      }),
      resolveRecipient: vi.fn(async () => {
        throw new Error("Recipient resolver is not used by verification commands");
      }),
      resolveVerifier,
    });
    return { directory, inputPath, license, verifier, resolveVerifier, verifyDetailed, handlers };
  }

  it("verifies a parsed license with an independently resolved verifier", async () => {
    const harness = await createHarness();
    try {
      const result = await harness.handlers.verify({
        inputPath: harness.inputPath,
        trustStorePath: "./trust/publishers.json",
        audience: "com.publisher.desktop",
        subjectId: "subject-001",
      });
      expect(result).toMatchObject({
        ok: true,
        command: "verify",
        data: {
          licenseId: "license-001",
          valid: true,
          finalized: true,
          usable: true,
        },
      });
      expect(harness.resolveVerifier).toHaveBeenCalledWith({
        trustStorePath: "./trust/publishers.json",
      });
      expect(harness.verifyDetailed).toHaveBeenCalledWith(
        expect.any(Object),
        {
          audience: "com.publisher.desktop",
          subjectId: "subject-001",
        },
      );
    } finally {
      await rm(harness.directory, { recursive: true, force: true });
    }
  });

  it("lists entitlements only after the runtime reports a usable verified license", async () => {
    const harness = await createHarness();
    try {
      const result = await harness.handlers.entitlements({
        inputPath: harness.inputPath,
        trustStorePath: "./trust/publishers.json",
        audience: "com.publisher.desktop",
        subjectId: "subject-001",
      });
      expect(result).toMatchObject({
        ok: true,
        command: "entitlements",
        data: {
          licenseId: "license-001",
          subjectId: "subject-001",
          entitlements: [{ name: "feature.premium", quantity: 5 }],
        },
      });
    } finally {
      await rm(harness.directory, { recursive: true, force: true });
    }
  });

  it("does not expose entitlements while activation is required", async () => {
    const harness = await createHarness(vi.fn(async () => validVerificationResult(true, "required")));
    try {
      const result = await harness.handlers.entitlements({
        inputPath: harness.inputPath,
        trustStorePath: "./trust/publishers.json",
        audience: "com.publisher.desktop",
        subjectId: "subject-001",
      });
      expect(result).toMatchObject({
        ok: false,
        command: "entitlements",
        code: "ACTIVATION_REQUIRED",
      });
    } finally {
      await rm(harness.directory, { recursive: true, force: true });
    }
  });

  it("rejects malformed detached activation receipt JSON before verification", async () => {
    const harness = await createHarness();
    try {
      const receiptPath = join(harness.directory, "activation-receipt.json");
      await writeFile(receiptPath, JSON.stringify({
        format: "MJKLIC-ACTIVATION-RECEIPT",
        version: 1,
        statement: {},
        authoritySignature: {},
      }), "utf8");

      await expect(harness.handlers.verify({
        inputPath: harness.inputPath,
        trustStorePath: "./trust/publishers.json",
        activationReceiptPath: receiptPath,
      })).rejects.toThrow();
      expect(harness.verifyDetailed).not.toHaveBeenCalled();
    } finally {
      await rm(harness.directory, { recursive: true, force: true });
    }
  });

  it("fails closed when the host has not configured a verifier resolver", async () => {
    const directory = await mkdtemp(join(tmpdir(), "majik-license-cli-no-verifier-"));
    try {
      const factory = new MajikLicenseFactory({
        cbor: new CborXDeterministicCodec(),
        json: new StrictJsonCodecV1(),
      });
      const handlers = createLifecycleCliHandlers({
        factory,
        resolveIssuer: vi.fn(async () => {
          throw new Error("unused");
        }),
        resolveRecipient: vi.fn(async () => {
          throw new Error("unused");
        }),
      });
      const result = await handlers.verify({
        inputPath: join(directory, "unused.mjklic"),
        trustStorePath: "./trust.json",
      });
      expect(result).toMatchObject({
        ok: false,
        command: "verify",
        code: "CLI_VERIFIER_NOT_CONFIGURED",
      });
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
});
