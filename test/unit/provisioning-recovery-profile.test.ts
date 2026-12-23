import { describe, expect, it } from "vitest";
import {
  assertRecipientKeyRecoveryProfileDescriptor,
  assertRecipientKeyRecoveryProfileMatches,
  assertRecipientKeyRecoveryProfileRequest,
} from "../../src/provisioning/recovery-profile.js";

describe("recipient key recovery profile descriptors", () => {
  it("accepts matching 12-word and 24-word profile descriptors", () => {
    expect(() => assertRecipientKeyRecoveryProfileDescriptor({
      recoveryProfileId: "test-provider:recovery:v1",
      mnemonicLanguage: "en",
      entropyBits: 128,
      wordCount: 12,
    })).not.toThrow();

    expect(() => assertRecipientKeyRecoveryProfileDescriptor({
      recoveryProfileId: "test-provider:recovery:v1",
      mnemonicLanguage: "zh-cn",
      entropyBits: 256,
      wordCount: 24,
    })).not.toThrow();
  });

  it("rejects missing, non-canonical, or malformed descriptor metadata", () => {
    const valid = {
      recoveryProfileId: "test-provider:recovery:v1",
      mnemonicLanguage: "en",
      entropyBits: 128,
      wordCount: 12,
    };

    expect(() => assertRecipientKeyRecoveryProfileDescriptor({
      ...valid,
      recoveryProfileId: " ",
    })).toThrow(/valid recovery profile descriptor/i);
    expect(() => assertRecipientKeyRecoveryProfileDescriptor({
      ...valid,
      mnemonicLanguage: "",
    })).toThrow(/valid recovery profile descriptor/i);
    expect(() => assertRecipientKeyRecoveryProfileDescriptor({
      ...valid,
      entropyBits: 192,
    })).toThrow(/valid recovery profile descriptor/i);
    expect(() => assertRecipientKeyRecoveryProfileDescriptor({
      ...valid,
      wordCount: 24,
    })).toThrow(/wordCount must be 12/i);
  });

  it("validates optional caller profile requests", () => {
    expect(() => assertRecipientKeyRecoveryProfileRequest({
      recoveryProfileId: "test-provider:recovery:v1",
      mnemonicLanguage: "en",
      entropyBits: 128,
    })).not.toThrow();

    expect(() => assertRecipientKeyRecoveryProfileRequest({
      recoveryProfileId: "test-provider:recovery:v1",
      entropyBits: 256,
    })).not.toThrow();

    expect(() => assertRecipientKeyRecoveryProfileRequest({
      recoveryProfileId: "",
    })).toThrow(/canonical recoveryProfileId/i);
    expect(() => assertRecipientKeyRecoveryProfileRequest({
      recoveryProfileId: "test-provider:recovery:v1",
      entropyBits: 192,
    })).toThrow(/canonical recoveryProfileId/i);

    expect(() => assertRecipientKeyRecoveryProfileRequest({
      recoveryProfileId: "test-provider:recovery:v1",
      mnemonic: "must-not-be-forwarded",
    })).toThrow(/canonical recoveryProfileId/i);
  });

  it("rejects provider descriptors that differ from explicitly requested parameters", () => {
    const descriptor = {
      recoveryProfileId: "test-provider:recovery:v1",
      mnemonicLanguage: "en",
      entropyBits: 256 as const,
      wordCount: 24 as const,
    };

    expect(() => assertRecipientKeyRecoveryProfileMatches({
      recoveryProfileId: "test-provider:recovery:v1",
      mnemonicLanguage: "en",
      entropyBits: 128,
    }, descriptor)).toThrow(/does not match the requested profile/i);

    expect(() => assertRecipientKeyRecoveryProfileMatches({
      recoveryProfileId: "another-profile:v1",
    }, descriptor)).toThrow(/does not match the requested profile/i);
  });
});
