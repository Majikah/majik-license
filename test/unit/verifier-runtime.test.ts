import { describe, expect, it, vi } from "vitest";
import { MajikLicenseAuthorizationError, MajikLicenseInputError, MajikLicensePolicyError, MajikLicenseVerificationError } from "../../src/core/errors/index.js";
import { MajikLicenseRuntime } from "../../src/runtime/majik-license-runtime.js";
import { MajikLicenseVerifier } from "../../src/verifier/majik-license-verifier.js";
import { createFinalizedLicense, createPendingLicense, validVerificationResult } from "../fixtures/license.js";

describe("MajikLicenseVerifier facade", () => {
  it("exposes detailed, boolean, and throwing verification consistently", async () => {
    const result = validVerificationResult();
    const port = { verifyDetailed: vi.fn(async () => result) };
    const verifier = new MajikLicenseVerifier(port);
    const license = createFinalizedLicense();

    expect(await verifier.verifyDetailed(license)).toBe(result);
    expect(await verifier.verify(license)).toBe(true);
    await expect(verifier.verifyOrThrow(license)).resolves.toBeUndefined();
    expect(port.verifyDetailed).toHaveBeenCalledTimes(3);
  });

  it("rejects structurally pending licenses without delegating to a verifier port", async () => {
    const verifyDetailed = vi.fn(async () => validVerificationResult());
    const verifier = new MajikLicenseVerifier({ verifyDetailed });
    const pending = createPendingLicense();
    const result = await verifier.verifyDetailed(pending);
    expect(result.valid).toBe(false);
    expect(result.finalized).toBe(false);
    expect(result.issues[0]?.code).toBe("LICENSE_PENDING");
    expect(result.activationStatus).toBe("not-required");
    expect(result.usable).toBe(false);
    expect(await verifier.verify(pending)).toBe(false);
    expect(verifyDetailed).not.toHaveBeenCalled();
  });

  it("reports required activation separately for a pending license", async () => {
    const verifier = new MajikLicenseVerifier({
      verifyDetailed: vi.fn(async () => validVerificationResult()),
    });
    const pending = createPendingLicense("none", "required");
    const result = await verifier.verifyDetailed(pending);
    expect(result.valid).toBe(false);
    expect(result.finalized).toBe(false);
    expect(result.activationStatus).toBe("required");
    expect(result.usable).toBe(false);
  });

  it("throws a typed error only when the detailed result is invalid", async () => {
    const port = { verifyDetailed: vi.fn(async () => validVerificationResult(false)) };
    const verifier = new MajikLicenseVerifier(port);
    await expect(verifier.verify(createFinalizedLicense())).resolves.toBe(false);
    await expect(verifier.verifyOrThrow(createFinalizedLicense())).rejects.toBeInstanceOf(MajikLicenseVerificationError);
  });
});

describe("MajikLicenseRuntime", () => {
  it("verifies before reporting license or subject entitlements", async () => {
    const license = createFinalizedLicense();
    const port = { verifyDetailed: vi.fn(async () => validVerificationResult()) };
    const runtime = MajikLicenseRuntime.create({
      license,
      verifier: new MajikLicenseVerifier(port),
    });

    await expect(runtime.hasEntitlement({ name: "feature.premium" })).resolves.toBe(true);
    await expect(runtime.hasEntitlement({ name: "feature.premium", subjectId: "missing" })).resolves.toBe(false);
    await expect(runtime.hasEntitlement({ name: "feature.premium", minimumQuantity: 6 })).resolves.toBe(false);
    expect(port.verifyDetailed).toHaveBeenCalledTimes(3);
  });

  it("distinguishes verified-but-not-activated licenses and blocks entitlement use", async () => {
    const result = validVerificationResult(true, "required");
    expect(result.valid).toBe(true);
    expect(result.usable).toBe(false);

    const runtime = MajikLicenseRuntime.create({
      license: createFinalizedLicense("required"),
      verifier: new MajikLicenseVerifier({
        verifyDetailed: vi.fn(async () => result),
      }),
    });

    await expect(runtime.hasEntitlement({ name: "feature.premium" })).resolves.toBe(false);
    await expect(runtime.assertEntitlement({ name: "feature.premium" }))
      .rejects.toBeInstanceOf(MajikLicenseAuthorizationError);

    const callback = vi.fn(async () => "should-not-run");
    const protectedCallback = runtime.protect(callback, { name: "feature.premium" });
    await expect(protectedCallback()).rejects.toBeInstanceOf(MajikLicenseAuthorizationError);
    expect(callback).not.toHaveBeenCalled();
  });

  it("fails closed when license verification fails", async () => {
    const runtime = MajikLicenseRuntime.create({
      license: createFinalizedLicense(),
      verifier: new MajikLicenseVerifier({
        verifyDetailed: vi.fn(async () => validVerificationResult(false)),
      }),
    });
    await expect(runtime.hasEntitlement({ name: "feature.premium" })).resolves.toBe(false);
    await expect(runtime.assertEntitlement({ name: "feature.premium" })).rejects.toBeInstanceOf(MajikLicenseVerificationError);
  });

  it("rejects malformed entitlement quantities and missing runtime dependencies", async () => {
    const verifier = new MajikLicenseVerifier({ verifyDetailed: vi.fn(async () => validVerificationResult()) });
    expect(() => MajikLicenseRuntime.create({ license: null as never, verifier })).toThrow(MajikLicenseInputError);
    const runtime = MajikLicenseRuntime.create({ license: createPendingLicense(), verifier });
    await expect(runtime.hasEntitlement({ name: "feature.premium", minimumQuantity: 1.5 })).rejects.toBeInstanceOf(MajikLicenseInputError);
    await expect(runtime.assertEntitlement({ name: "feature.premium", minimumQuantity: -1 })).rejects.toBeInstanceOf(MajikLicenseInputError);
  });

  it("preserves callback arguments/results through the protect wrapper", async () => {
    const runtime = MajikLicenseRuntime.create({
      license: createFinalizedLicense(),
      verifier: new MajikLicenseVerifier({
        verifyDetailed: vi.fn(async () => validVerificationResult()),
      }),
    });
    const callback = vi.fn(async (name: string, count: number) => `${name}:${count}`);
    const protectedCallback = runtime.protect(callback, { name: "feature.premium" });
    await expect(protectedCallback("export", 3)).resolves.toBe("export:3");
    expect(callback).toHaveBeenCalledWith("export", 3);
  });

  it("throws policy error for missing entitlements", async () => {
    const runtime = MajikLicenseRuntime.create({
      license: createFinalizedLicense(),
      verifier: new MajikLicenseVerifier({ verifyDetailed: vi.fn(async () => validVerificationResult()) }),
    });
    await expect(runtime.assertEntitlement({ name: "feature.missing" })).rejects.toBeInstanceOf(MajikLicensePolicyError);
  });
});
