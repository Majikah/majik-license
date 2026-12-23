import { describe, expect, it } from "vitest";
import type { KeyId } from "@majikah/majik-key";
import { DEFAULT_SIGNATURE_ALGORITHMS } from "@majikah/majik-signature";
import { toMajikKeyIds } from "../../src/adapters/majik-signature/key-ids.js";

describe("lifecycle algorithm identifier narrowing", () => {
  it("maps the configured registry identifiers to Majik Key IDs without changing their order", () => {
    const keyIds: readonly KeyId[] = toMajikKeyIds(DEFAULT_SIGNATURE_ALGORITHMS);
    expect(keyIds).toEqual(DEFAULT_SIGNATURE_ALGORITHMS);
  });

  it("rejects empty, duplicate, and unregistered signature algorithm identifiers", () => {
    expect(() => toMajikKeyIds([])).toThrow(/non-empty/i);
    const firstAlgorithm = DEFAULT_SIGNATURE_ALGORITHMS[0];
    if (!firstAlgorithm) throw new Error("Expected at least one default signature algorithm");
    expect(() => toMajikKeyIds([firstAlgorithm, firstAlgorithm])).toThrow();
    expect(() => toMajikKeyIds(["not-a-registered-signature-algorithm"]))
      .toThrow(/unsupported signature algorithm/i);
  });
});
