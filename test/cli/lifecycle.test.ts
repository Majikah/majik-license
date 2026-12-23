import { afterEach, describe, expect, it, vi } from "vitest";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { MajikLicenseFactory } from "../../src/factory/majik-license-factory.js";
import { CborXDeterministicCodec } from "../../src/core/cbor/cbor-x-codec.js";
import { StrictJsonCodecV1 } from "../../src/serialization/json/strict-json-codec.js";
import { createLifecycleCliHandlers } from "../../src/cli-core/lifecycle.js";
import { createPendingDocument, createFinalizedDocument } from "../fixtures/license.js";
import type { MajikLicense } from "../../src/core/model/majik-license.js";
import type { MajikLicenseIssuer } from "../../src/issuer/majik-license-issuer.js";
import type { MajikLicenseRecipient } from "../../src/recipient/majik-license-recipient.js";
import type { MajikKeyProvider } from "../../src/adapters/majik-key/types.js";
import type { CliRecipientContext } from "../../src/cli-core/lifecycle.js";

describe("Phase 3 lifecycle CLI handlers", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("delegates issue, accept, collect, and finalize to the SDK facades and persists CBOR output", async () => {
    const directory = await mkdtemp(join(tmpdir(), "majik-license-cli-lifecycle-"));
    try {
      const factory = new MajikLicenseFactory({
        cbor: new CborXDeterministicCodec(),
        json: new StrictJsonCodecV1(),
      });
      const pending = factory.fromJSON(createPendingDocument("all"));
      const finalized = factory.fromJSON(createFinalizedDocument());

      const issuer = {
        issue: vi.fn(async () => pending),
        issueWithGeneratedRecipientKey: vi.fn(async () => {
          throw new Error("Generated-key issuance is not exercised by this test");
        }),
        collectAcceptance: vi.fn(async () => pending),
        finalize: vi.fn(async () => finalized),
      } as unknown as MajikLicenseIssuer;
      const keyProvider = {
        getSubjectKeyBindings: vi.fn(async () => []),
        sign: vi.fn(async () => []),
      } as unknown as MajikKeyProvider;
      const recipient = {
        accept: vi.fn(async (license: MajikLicense) => license),
      } as unknown as MajikLicenseRecipient;

      const resolveIssuer = vi.fn(async () => issuer);
      const resolveRecipient = vi.fn(async () => ({ recipient, keyProvider }));
      const handlers = createLifecycleCliHandlers({
        factory,
        resolveIssuer,
        resolveRecipient,
      });

      const draftPath = join(directory, "draft.json");
      const pendingPath = join(directory, "pending.mjklic");
      const acceptedPath = join(directory, "accepted.mjklic");
      const collectedPath = join(directory, "collected.mjklic");
      const finalizedPath = join(directory, "final.mjklic");

      await writeFile(draftPath, JSON.stringify(createPendingDocument("all").payload), "utf8");

      const issued = await handlers.issue({
        draftPath,
        issuerKeyPath: "./keys/issuer-reference",
        outputPath: pendingPath,
      });
      expect(issued).toMatchObject({
        ok: true,
        command: "issue",
        data: {
          format: "MJKLIC",
          licenseId: "license-001",
          lifecycleState: "pending",
          outputPath: pendingPath,
        },
      });
      expect(resolveIssuer).toHaveBeenCalledWith({
        issuerKeyPath: "./keys/issuer-reference",
        issuer: pending.payload.issuer,
      });
      expect(issuer.issue).toHaveBeenCalledOnce();
      expect(Array.from(await readFile(pendingPath))).toEqual(Array.from(pending.toBytes()));

      // The resolver receives independent trust-store and application context.
      await writeFile(pendingPath, pending.toBytes(), { flag: "w" });
      const accepted = await handlers.accept({
        pendingPath,
        subjectId: "subject-001",
        audience: "com.publisher.desktop",
        keyPath: "./keys/recipient-reference",
        trustStorePath: "./trust/publishers.json",
        outputPath: acceptedPath,
      });
      expect(accepted).toMatchObject({ ok: true, command: "accept" });
      expect(resolveRecipient).toHaveBeenCalledWith({
        keyPath: "./keys/recipient-reference",
        trustStorePath: "./trust/publishers.json",
        issuer: pending.payload.issuer,
        subjectId: "subject-001",
        audience: "com.publisher.desktop",
      });
      expect(recipient.accept).toHaveBeenCalledWith(pending, {
        subjectId: "subject-001",
        audience: "com.publisher.desktop",
        keyProvider,
      });
      expect(Array.from(await readFile(acceptedPath))).toEqual(Array.from(pending.toBytes()));

      const collected = await handlers.collect({
        currentPendingPath: pendingPath,
        recipientResponsePath: acceptedPath,
        issuerKeyPath: "./keys/issuer-reference",
        outputPath: collectedPath,
      });
      expect(collected).toMatchObject({ ok: true, command: "collect" });
      expect(issuer.collectAcceptance).toHaveBeenCalledOnce();
      expect(Array.from(await readFile(collectedPath))).toEqual(Array.from(pending.toBytes()));

      const result = await handlers.finalize({
        pendingPath: collectedPath,
        issuerKeyPath: "./keys/issuer-reference",
        outputPath: finalizedPath,
      });
      expect(result).toMatchObject({
        ok: true,
        command: "finalize",
        data: {
          licenseId: "license-001",
          lifecycleState: "finalized",
          outputPath: finalizedPath,
        },
      });
      expect(issuer.finalize).toHaveBeenCalledOnce();
      expect(Array.from(await readFile(finalizedPath))).toEqual(Array.from(finalized.toBytes()));
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it("rejects incomplete issuer and recipient resolver facades", async () => {
    const directory = await mkdtemp(join(tmpdir(), "majik-license-cli-invalid-provider-"));
    try {
      const factory = new MajikLicenseFactory({
        cbor: new CborXDeterministicCodec(),
        json: new StrictJsonCodecV1(),
      });
      const pending = factory.fromJSON(createPendingDocument("all"));
      const draftPath = join(directory, "draft.json");
      const pendingPath = join(directory, "pending.mjklic");
      await writeFile(draftPath, JSON.stringify(createPendingDocument("all").payload), "utf8");
      await writeFile(pendingPath, pending.toBytes());

      const incompleteIssuer = {
        issue: vi.fn(async () => pending),
      } as unknown as MajikLicenseIssuer;
      const issuerHandlers = createLifecycleCliHandlers({
        factory,
        resolveIssuer: vi.fn(async () => incompleteIssuer),
        resolveRecipient: vi.fn(async () => {
          throw new Error("Recipient resolver should not be used");
        }),
      });
      await expect(issuerHandlers.issue({
        draftPath,
        issuerKeyPath: "./issuer-key",
        outputPath: join(directory, "issued.mjklic"),
      })).rejects.toThrow(/configured MajikLicenseIssuer facade/i);

      const incompleteRecipient = {
        recipient: {},
        keyProvider: {},
      } as unknown as CliRecipientContext;
      const recipientHandlers = createLifecycleCliHandlers({
        factory,
        resolveIssuer: vi.fn(async () => {
          throw new Error("Issuer resolver should not be used");
        }),
        resolveRecipient: vi.fn(async () => incompleteRecipient),
      });
      await expect(recipientHandlers.accept({
        pendingPath,
        subjectId: "subject-001",
        audience: "com.publisher.desktop",
        keyPath: "./recipient-key",
        trustStorePath: "./trust.json",
        outputPath: join(directory, "accepted.mjklic"),
      })).rejects.toThrow(/recipient facade and local key provider/i);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it("does not overwrite an existing license output", async () => {
    const directory = await mkdtemp(join(tmpdir(), "majik-license-cli-output-"));
    try {
      const factory = new MajikLicenseFactory({
        cbor: new CborXDeterministicCodec(),
        json: new StrictJsonCodecV1(),
      });
      const pending = factory.fromJSON(createPendingDocument("all"));
      const recipient = {
        accept: vi.fn(async (license: MajikLicense) => license),
      } as unknown as MajikLicenseRecipient;
      const keyProvider = {
        getSubjectKeyBindings: vi.fn(async () => []),
        sign: vi.fn(async () => []),
      } as unknown as MajikKeyProvider;
      const handlers = createLifecycleCliHandlers({
        factory,
        resolveIssuer: vi.fn(async () => {
          throw new Error("Issuer resolver should not be used for acceptance");
        }),
        resolveRecipient: vi.fn(async () => ({ recipient, keyProvider })),
      });

      const pendingPath = join(directory, "pending.mjklic");
      const outputPath = join(directory, "accepted.mjklic");
      await writeFile(pendingPath, pending.toBytes());
      await writeFile(outputPath, new Uint8Array([0x00]));

      await expect(handlers.accept({
        pendingPath,
        subjectId: "subject-001",
        audience: "com.publisher.desktop",
        keyPath: "./recipient-key",
        trustStorePath: "./trust.json",
        outputPath,
      })).rejects.toMatchObject({ code: "EEXIST" });
      expect(Array.from(await readFile(outputPath))).toEqual([0x00]);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
});
