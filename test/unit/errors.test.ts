import { describe, expect, it } from "vitest";
import {
  MajikLicenseError,
  MajikLicenseInputError,
  MajikLicenseVerificationError,
} from "../../src/core/errors/index.js";

describe("MajikLicense errors", () => {
  it("preserves stable code/category and subclass identity", () => {
    const error = new MajikLicenseInputError("Invalid subject");
    expect(error).toBeInstanceOf(MajikLicenseError);
    expect(error).toBeInstanceOf(MajikLicenseInputError);
    expect(error.code).toBe("INVALID_INPUT");
    expect(error.category).toBe("INPUT");
  });

  it("preserves causes without exposing them in public context", () => {
    const cause = new TypeError("inner");
    const error = new MajikLicenseInputError("Invalid input", { cause, context: { field: "subjects" } });
    expect(error.cause).toBe(cause);
    expect(error.context).toEqual({ field: "subjects" });
    expect(Object.isFrozen(error.context)).toBe(true);
  });

  it("verification errors retain the detailed verification result", () => {
    const result = {
      valid: false,
      finalized: false,
      checks: { structure: true, version: true, "issuer-trust": false } as never,
      issues: [],
    };
    const error = new MajikLicenseVerificationError(result);
    expect(error.result).toBe(result);
    expect(error.code).toBe("VERIFICATION_FAILED");
  });
});
