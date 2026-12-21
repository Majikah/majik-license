import { describe, expect, it, expectTypeOf } from "vitest";
import { MajikLicenseFactory } from "../src/factory/majik-license-factory.js";
import type { MajikLicenseDraft } from "../src/core/model/majik-license-draft.js";
import type { MajikLicense } from "../src/core/model/majik-license.js";
import type { MajikLicenseIssuer } from "../src/issuer/majik-license-issuer.js";
import type { MajikLicenseRecipient } from "../src/recipient/majik-license-recipient.js";
import type { MajikLicenseVerifier } from "../src/verifier/majik-license-verifier.js";
import type { RecipientAcceptancePolicy } from "../src/core/types/acceptance.js";
import type { ProtectedCallback } from "../src/runtime/types.js";

describe("public API type contracts", () => {
  it("keeps draft construction and issuer/recipient/verifier operations accurately typed", () => {
    expectTypeOf(MajikLicenseFactory.createDraft).returns.toEqualTypeOf<MajikLicenseDraft>();
    expectTypeOf<ReturnType<MajikLicenseIssuer["issue"]>>().toEqualTypeOf<Promise<MajikLicense>>();
    expectTypeOf<ReturnType<MajikLicenseRecipient["accept"]>>().toEqualTypeOf<Promise<MajikLicense>>();
    expectTypeOf<ReturnType<MajikLicenseVerifier["verifyDetailed"]>>().toEqualTypeOf<Promise<{
      valid: boolean;
      finalized: boolean;
      checks: Readonly<Record<"structure" | "version" | "issuer-trust" | "issuer-signature" | "algorithm-policy" | "recipient-acceptance" | "validity" | "audience" | "subject" | "constraints" | "seal" | "finalization-attestation" | "revocation" | "device", boolean | "not-applicable">>;
      issues: readonly { readonly code: string; readonly message: string; readonly check: "structure" | "version" | "issuer-trust" | "issuer-signature" | "algorithm-policy" | "recipient-acceptance" | "validity" | "audience" | "subject" | "constraints" | "seal" | "finalization-attestation" | "revocation" | "device"; readonly context?: Readonly<Record<string, string | number | boolean>> }[];
    }>>());
  });

  it("keeps callback wrappers asynchronous and type preserving", () => {
    expectTypeOf<ProtectedCallback<readonly [string, number], boolean>>()
      .toEqualTypeOf<(first: string, second: number) => Promise<boolean>>();
  });

  it("uses a discriminated acceptance policy union", () => {
    const policy: RecipientAcceptancePolicy = { mode: "threshold", threshold: 2 };
    expect(policy.mode).toBe("threshold");

    // @ts-expect-error threshold is required and only valid for the threshold variant.
    const invalid: RecipientAcceptancePolicy = { mode: "none", threshold: 2 };
    expect(invalid).toBeDefined();
  });
});
