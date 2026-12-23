import { describe, expect, it } from "vitest";
import { CborXDeterministicCodec } from "../../src/core/cbor/cbor-x-codec.js";
import { MajikLicenseDraft } from "../../src/core/model/majik-license-draft.js";
import { MajikLicenseFactory } from "../../src/factory/majik-license-factory.js";
import { validateLicenseMetadata } from "../../src/core/validation/license-metadata-validator.js";
import { DeterministicCborV1PayloadCanonicalizer } from "../../src/protocol/v1/canonical.js";
import { StrictJsonCodecV1 } from "../../src/serialization/json/strict-json-codec.js";
import type { LicenseMetadata } from "../../src/core/types/license-metadata.js";
import { createPendingDocument } from "../fixtures/license.js";

type AppMetadata = LicenseMetadata<
  { "com.example.licenseTier": string },
  { "com.example.releaseLabel": string }
>;

const missingRequiredCustomField = {
  software: { name: "Software" },
  issuer: { name: "Publisher" },
  application: { name: "Application" },
  "com.example.releaseLabel": "stable",
};
// @ts-expect-error AppMetadata requires com.example.licenseTier.
const invalidAppMetadata: AppMetadata = missingRequiredCustomField;
void invalidAppMetadata;

const optionalCustomFieldMetadata: AppMetadata = {
  ...({
    software: { name: "Software" },
    issuer: { name: "Publisher" },
    application: { name: "Application" },
    "com.example.licenseTier": "professional",
  } satisfies LicenseMetadata<{ "com.example.licenseTier": string }, { "com.example.releaseLabel": string }>),
  "com.example.releaseLabel": "stable",
};
void optionalCustomFieldMetadata;

function makeMetadata(): AppMetadata {
  return {
    software: {
      name: "Majik Suite",
      identifier: "com.example.majik-suite",
      version: "4.2.0",
      vendor: "Example Software",
      websiteUrl: "https://example.com/software",
      logoUrl: "https://cdn.example.com/software.svg",
    },
    issuer: {
      name: "Example Publisher",
      websiteUrl: "https://example.com",
      supportUrl: "https://example.com/support",
    },
    application: {
      name: "Majik Desktop",
      identifier: "com.example.majik-desktop",
      version: "4.2.0",
      build: "420",
      channel: "stable",
      iconUrl: "https://cdn.example.com/desktop.png",
    },
    platform: {
      name: "Windows",
      version: "11",
      architecture: "x64",
      runtime: "Node.js",
      runtimeVersion: "24",
    },
    description: "Display-only publisher information",
    "com.example.licenseTier": "professional",
  };
}

function createFactory(): MajikLicenseFactory {
  return new MajikLicenseFactory({
    cbor: new CborXDeterministicCodec(),
    json: new StrictJsonCodecV1(),
  });
}

describe("LicenseMetadata V1", () => {
  it("supports required and optional application-defined generic fields", () => {
    const metadata = makeMetadata();
    expect(metadata["com.example.licenseTier"]).toBe("professional");
    expect(metadata["com.example.releaseLabel"]).toBeUndefined();
    expect(validateLicenseMetadata(metadata)).toMatchObject({
      "com.example.licenseTier": "professional",
    });
  });

  it("requires core display objects and names while keeping platform optional", () => {
    const minimal = {
      software: { name: "Software" },
      issuer: { name: "Publisher" },
      application: { name: "Application" },
    };
    expect(validateLicenseMetadata(minimal)).toMatchObject(minimal);
    expect(() => validateLicenseMetadata({
      software: { name: "Software" },
      issuer: { name: "Publisher" },
    })).toThrow(/application is required/);
    expect(() => validateLicenseMetadata({
      software: { name: "Software" },
      issuer: { name: "Publisher" },
      application: { name: "Application" },
      platform: { version: "1" },
    })).toThrow(/platform\.name/);
  });

  it("validates bounded HTTP(S) URLs without allowing credentials or other schemes", () => {
    const metadata = makeMetadata();
    expect(() => validateLicenseMetadata({
      ...metadata,
      software: { ...metadata.software, websiteUrl: "javascript:alert(1)" },
    })).toThrow(/HTTP\(S\)/);
    expect(() => validateLicenseMetadata({
      ...metadata,
      issuer: { ...metadata.issuer, supportUrl: "https://user:password@example.com/help" },
    })).toThrow(/credentials/);
  });

  it("rejects unsafe JSON values, malformed Unicode, and secret-bearing custom keys", () => {
    const metadata = makeMetadata();
    expect(() => validateLicenseMetadata({
      ...metadata,
      "com.example.score": 1.5,
    })).toThrow(/safe integers/);
    expect(() => validateLicenseMetadata({
      ...metadata,
      privateKey: "never allowed",
    })).toThrow(/reserved or secret-bearing/);
    expect(() => validateLicenseMetadata({
      ...metadata,
      access_token: "never allowed",
    })).toThrow(/reserved or secret-bearing/);
    expect(() => validateLicenseMetadata({
      ...metadata,
      "com.example.refreshToken": "never allowed",
    })).toThrow(/reserved or secret-bearing/);
    expect(() => validateLicenseMetadata({
      ...metadata,
      api_secret: "never allowed",
    })).toThrow(/reserved or secret-bearing/);
    expect(() => validateLicenseMetadata({
      ...metadata,
      description: "\ud800",
    })).toThrow(/malformed Unicode/);
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    expect(() => validateLicenseMetadata({
      ...metadata,
      "com.example.custom": cyclic,
    })).toThrow(/circular/i);
  });

  it("rejects accessors, explicit undefined, and sparse custom arrays", () => {
    const metadata = makeMetadata();
    const getterMetadata = {
      software: Object.defineProperty({ ...metadata.software }, "name", {
        enumerable: true,
        get: () => "Accessor",
      }),
      issuer: metadata.issuer,
      application: metadata.application,
      "com.example.licenseTier": "professional",
    };
    expect(() => validateLicenseMetadata(getterMetadata)).toThrow(/data properties|accessors/i);

    expect(() => validateLicenseMetadata({
      ...metadata,
      software: { ...metadata.software, identifier: undefined },
    })).toThrow(/undefined|non-JSON/i);

    const sparse = new Array(2);
    expect(() => validateLicenseMetadata({
      ...metadata,
      "com.example.values": sparse,
    })).toThrow(/dense array/i);
  });

  it("enforces aggregate metadata depth, node, extension, and byte limits", () => {
    const metadata = {
      software: { name: "Software" },
      issuer: { name: "Publisher" },
      application: { name: "Application" },
      "com.example.first": "one",
      "com.example.second": "two",
    };
    expect(() => validateLicenseMetadata(metadata, { maxExtensions: 1 }))
      .toThrow(/too many custom fields/);
    expect(() => validateLicenseMetadata(metadata, { maxNodes: 4 }))
      .toThrow(/node limit/);
    expect(() => validateLicenseMetadata(metadata, { maxNestingDepth: 1 }))
      .toThrow(/nesting depth/);
    expect(() => validateLicenseMetadata(metadata, { maxMetadataStringBytes: 8 }))
      .toThrow(/string exceeds/);
    expect(() => validateLicenseMetadata(metadata, { maxDocumentBytes: 10 }))
      .toThrow(/document byte limit/);
  });

  it("deeply clones and freezes caller-owned metadata", () => {
    const source = {
      software: { name: "Software" },
      issuer: { name: "Publisher" },
      application: { name: "Application" },
      "com.example.custom": { labels: ["one", "two"] },
    };
    const validated = validateLicenseMetadata(source);

    source.software.name = "Changed";
    source["com.example.custom"].labels[0] = "changed";

    expect(validated.software.name).toBe("Software");
    expect(validated).toMatchObject({
      "com.example.custom": { labels: ["one", "two"] },
    });
    expect(Object.isFrozen(validated)).toBe(true);
    expect(Object.isFrozen(validated.software)).toBe(true);
    expect(Object.isFrozen(Reflect.get(validated, "com.example.custom"))).toBe(true);
  });

  it("keeps draft metadata outside the payload and supports immutable replacement/removal", () => {
    const payload = createPendingDocument().payload;
    const metadata = makeMetadata();
    const draft = MajikLicenseDraft.create(payload).withMetadata(metadata);

    expect(draft.metadata).toEqual(metadata);
    expect(draft.payload).toEqual(payload);
    expect(draft.toJSON()).toEqual(payload);
    expect(draft.payload).not.toHaveProperty("metadata");

    const replacedDraft = draft.withMetadata({
      ...metadata,
      description: "Replaced display text",
    });
    expect(replacedDraft).not.toBe(draft);
    expect(replacedDraft.payload).toEqual(draft.payload);
    expect(replacedDraft.metadata?.description).toBe("Replaced display text");
    const payloadReplacement = replacedDraft.withPayload({
      ...payload,
      licenseId: "license-002",
    });
    expect(payloadReplacement.payload.licenseId).toBe("license-002");
    expect(payloadReplacement.metadata).toEqual(replacedDraft.metadata);
    expect(payloadReplacement.withMetadata(undefined).metadata).toBeUndefined();
  });

  it("round-trips outer metadata through JSON and deterministic CBOR only", () => {
    const factory = createFactory();
    const input = createPendingDocument();
    const metadata = makeMetadata();
    const license = factory.fromJSON({ ...input, metadata });

    expect(license.metadata).toEqual(metadata);
    expect(license.document).toHaveProperty("metadata");
    expect(license.payload).not.toHaveProperty("metadata");

    const jsonRoundTrip = factory.parseJSON(license.stringifyJSON());
    const cborRoundTrip = factory.parseCBOR(license.toCBOR());
    expect(jsonRoundTrip.toJSON()).toEqual(license.toJSON());
    expect(cborRoundTrip.toJSON()).toEqual(license.toJSON());
  });

  it("replaces or removes document metadata without changing payload, proofs, or canonical payload bytes", () => {
    const factory = createFactory();
    const cbor = new CborXDeterministicCodec();
    const canonicalizer = new DeterministicCborV1PayloadCanonicalizer(cbor);
    const license = factory.fromJSON({
      ...createPendingDocument(),
      metadata: makeMetadata(),
    });
    const replacement = {
      ...makeMetadata(),
      description: "Updated display description",
    };
    const replaced = license.withMetadata(replacement);
    const removed = replaced.withMetadata(undefined);

    expect(replaced).not.toBe(license);
    expect(replaced.payload).toEqual(license.payload);
    expect(replaced.document.proofs).toEqual(license.document.proofs);
    expect(replaced.metadata?.description).toBe("Updated display description");
    expect(canonicalizer.encode(replaced.payload)).toEqual(canonicalizer.encode(license.payload));
    expect(removed.metadata).toBeUndefined();
    expect(removed.document).not.toHaveProperty("metadata");
    expect(removed.document.proofs).toEqual(license.document.proofs);
    expect(canonicalizer.encode(removed.payload)).toEqual(canonicalizer.encode(license.payload));
  });

  it("continues accepting legacy documents that omit metadata", () => {
    const license = createFactory().fromJSON(createPendingDocument());
    expect(license.metadata).toBeUndefined();
    expect(license.document).not.toHaveProperty("metadata");
  });
});
