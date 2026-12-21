import { describe, expect, it } from "vitest";
import { HARD_LICENSE_LIMITS, resolveLicenseLimits } from "../../src/core/limits.js";
import { MajikLicenseInputError, MajikLicenseLimitError } from "../../src/core/errors/index.js";

describe("license input limits", () => {
  it("uses the protocol hard ceilings by default", () => {
    expect(resolveLicenseLimits()).toEqual(HARD_LICENSE_LIMITS);
  });

  it("allows applications to configure stricter values", () => {
    const limits = resolveLicenseLimits({ maxSubjects: 20, maxDocumentBytes: 1024 });
    expect(limits.maxSubjects).toBe(20);
    expect(limits.maxDocumentBytes).toBe(1024);
  });

  it("does not allow applications to raise a protocol hard ceiling", () => {
    expect(() => resolveLicenseLimits({ maxSubjects: HARD_LICENSE_LIMITS.maxSubjects + 1 }))
      .toThrow(MajikLicenseLimitError);
  });

  it("rejects zero, negative and non-integer limits", () => {
    expect(() => resolveLicenseLimits({ maxSubjects: 0 })).toThrow(MajikLicenseInputError);
    expect(() => resolveLicenseLimits({ maxSubjects: -1 })).toThrow(MajikLicenseInputError);
    expect(() => resolveLicenseLimits({ maxSubjects: 1.5 })).toThrow(MajikLicenseInputError);
  });

  it("rejects unknown limit names", () => {
    expect(() => resolveLicenseLimits({ maxUnknown: 1 } as never)).toThrow(MajikLicenseInputError);
  });

  it("returns an immutable resolved limit object", () => {
    expect(Object.isFrozen(resolveLicenseLimits({ maxSubjects: 2 }))).toBe(true);
  });
});
