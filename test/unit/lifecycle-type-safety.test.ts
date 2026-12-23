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
    expect(() => toMajikKeyIds([
      DEFAULT_SIGNATURE_ALGORITHMS[0]!,
      DEFAULT_SIGNATURE_ALGORITHMS[0]!,
    ])).toThrow();
    expect(() => toMajikKeyIds(["not-a-registered-signature-algorithm"]))
      .toThrow(/unsupported signature algorithm/i);
  });
});
