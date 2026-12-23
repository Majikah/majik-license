import { describe, expect, it, expectTypeOf } from "vitest";
import { MajikLicenseFactory } from "../src/factory/majik-license-factory.js";
import {
  MajikLicense as MajikLicenseRoot,
  CborXDeterministicCodec,
  StrictJsonCodecV1,
  MajikLicenseV1CborWireCodec,
  MajikSignatureV2CborWireCodec,
  createSubjectEnrollmentProofV1,
} from "../src/index.js";
import type { MajikLicenseOptions } from "../src/index.js";
import type { MajikLicenseDocumentModel } from "../src/core/model/types.js";
import type { ProtocolVersionDescriptor } from "../src/protocol/protocol-handler.js";
import type { MajikLicenseDraft } from "../src/core/model/majik-license-draft.js";
import type { MajikLicense } from "../src/core/model/majik-license.js";
import type { MajikLicenseIssuer } from "../src/issuer/majik-license-issuer.js";
import type { MajikLicenseRecipient } from "../src/recipient/majik-license-recipient.js";
import type { MajikLicenseVerifier } from "../src/verifier/majik-license-verifier.js";
import type { RecipientAcceptancePolicy, SubjectProofPolicy } from "../src/core/types/acceptance.js";
import type { ActivationReceiptV1, ActivationStatus, LicenseActivationPolicyV1 } from "../src/core/types/activation.js";
import type { ActivationReceiptVerificationContext, ActivationReceiptVerifier, ActivationReceiptVerificationResult } from "../src/activation/types.js";
import { parseActivationReceiptV1 } from "../src/activation/activation-receipt-verifier-v1.js";
import type { GeneratedRecipientKeyIssueResult, RecipientKeyProvisioningProvider, RecipientKeyProvisioningOutput } from "../src/provisioning/types.js";
import type { SubjectKeyBinding } from "../src/core/types/key.js";
import type { IssueOptions } from "../src/core/types/options.js";
import type {
  SubjectEnrollmentChallengeV1,
  SubjectEnrollmentProofInputV1,
  SubjectEnrollmentStateProvider,
} from "../src/core/types/subject-enrollment.js";
import type { SubjectEnrollmentSigningProvider } from "../src/subject-enrollment/types.js";
import type { CreateSubjectEnrollmentChallengeOptions } from "../src/issuer/types.js";
import type { VerificationResult } from "../src/core/types/result.js";
import type { ProtectedCallback } from "../src/runtime/types.js";
import type { DraftValidationSummary } from "../src/cli-core/types.js";
import type {
  CliResult,
  MajikLicenseCliHandlers,
  MajikLicenseCliMainOptions,
  MajikLicenseCliProviderModule,
} from "../src/cli.js";

describe("public API type contracts", () => {
  it("exports the concrete Phase 2 codecs from the package root", () => {
    const cbor = new CborXDeterministicCodec();
    const json = new StrictJsonCodecV1();
    const signatureWire = new MajikSignatureV2CborWireCodec();
    const v1Wire = new MajikLicenseV1CborWireCodec(cbor);

    expect(cbor).toBeInstanceOf(CborXDeterministicCodec);
    expect(json).toBeInstanceOf(StrictJsonCodecV1);
    expect(signatureWire).toBeInstanceOf(MajikSignatureV2CborWireCodec);
    expect(v1Wire).toBeInstanceOf(MajikLicenseV1CborWireCodec);
  });

  it("exposes MajikLicense as the protocol-aware package root orchestrator", () => {
    expectTypeOf(MajikLicenseRoot.currentProtocolVersion).toEqualTypeOf<1>();
    expectTypeOf<InstanceType<typeof MajikLicenseRoot>["fromJSON"]>()
      .returns.toEqualTypeOf<MajikLicenseDocumentModel>();
    expectTypeOf<InstanceType<typeof MajikLicenseRoot>["deserialize"]>()
      .returns.toEqualTypeOf<MajikLicenseDocumentModel>();
    expectTypeOf<typeof MajikLicenseRoot.getProtocolDescriptor>()
      .returns.toEqualTypeOf<ProtocolVersionDescriptor>();
    expectTypeOf<MajikLicenseOptions["codecs"]>()
      .toEqualTypeOf<import("../src/factory/types.js").LicenseDocumentCodecs>();
  });
  it("keeps draft construction and issuer/recipient/verifier operations accurately typed", () => {
    expectTypeOf(MajikLicenseFactory.createDraft).returns.toEqualTypeOf<MajikLicenseDraft>();
    expectTypeOf<ReturnType<MajikLicenseIssuer["issue"]>>().toEqualTypeOf<Promise<MajikLicense>>();
    expectTypeOf<ReturnType<MajikLicenseRecipient["accept"]>>().toEqualTypeOf<Promise<MajikLicense>>();
    expectTypeOf<ReturnType<MajikLicenseVerifier["verifyDetailed"]>>().toEqualTypeOf<Promise<VerificationResult>>();
  });

  it("exposes activation as a separate required V1 policy", () => {
    const disabled: LicenseActivationPolicyV1 = { mode: "none" };
    const required: LicenseActivationPolicyV1 = { mode: "required" };
    const sessionProof: SubjectProofPolicy = { mode: "session", maxAgeSeconds: 300 };
    expect(disabled.mode).toBe("none");
    expect(required.mode).toBe("required");
    expect(sessionProof.mode).toBe("session");

    // @ts-expect-error Activation is not a subject proof mode.
    const conflated: SubjectProofPolicy = { mode: "activation" };
    expect(conflated).toBeDefined();
  });

  it("keeps generated-recipient-key provisioning separate from ordinary key providers", () => {
    expectTypeOf<MajikLicenseIssuer["issueWithGeneratedRecipientKey"]>()
      .returns.toEqualTypeOf<Promise<GeneratedRecipientKeyIssueResult>>();
    expectTypeOf<GeneratedRecipientKeyIssueResult["publicKeyBinding"]>()
      .toEqualTypeOf<SubjectKeyBinding>();
    expectTypeOf<ReturnType<RecipientKeyProvisioningProvider["generateRecipientKey"]>>()
      .toMatchTypeOf<Promise<unknown>>();
    expectTypeOf<Awaited<ReturnType<RecipientKeyProvisioningProvider["generateRecipientKey"]>>>()
      .toEqualTypeOf<RecipientKeyProvisioningOutput>();
  });

  it("includes the required activation choice in CLI draft validation summaries", () => {
    expectTypeOf<DraftValidationSummary["activationMode"]>()
      .toEqualTypeOf<"none" | "required">();
  });

  it("exposes detached activation receipt and lifecycle result contracts", () => {
    expectTypeOf<ActivationReceiptV1["statement"]["purpose"]>().toEqualTypeOf<"activate-license">();
    expectTypeOf<ActivationReceiptV1["statement"]["recipientKeyBinding"]>()
      .toEqualTypeOf<SubjectKeyBinding>();
    expectTypeOf<ActivationReceiptVerificationContext["expectedSubjectKeyBinding"]>()
      .toEqualTypeOf<SubjectKeyBinding | undefined>();
    expectTypeOf<ReturnType<ActivationReceiptVerifier["verify"]>>()
      .toMatchTypeOf<Promise<unknown>>();
    expectTypeOf<Awaited<ReturnType<ActivationReceiptVerifier["verify"]>>>()
      .toEqualTypeOf<ActivationReceiptVerificationResult>();
    expectTypeOf<VerificationResult["activationStatus"]>().toEqualTypeOf<ActivationStatus>();
    expectTypeOf<VerificationResult["usable"]>().toEqualTypeOf<boolean>();
  });

  it("exposes a parser that narrows untrusted activation receipt input", () => {
    expectTypeOf<typeof parseActivationReceiptV1>()
      .parameter(0).toEqualTypeOf<unknown>();
    expectTypeOf<ReturnType<typeof parseActivationReceiptV1>>()
      .toEqualTypeOf<ActivationReceiptV1>();
  });

  it("publishes deliberate CLI handler, provider-module, and result contracts", () => {
    expectTypeOf<MajikLicenseCliHandlers["validateDraft"]>()
      .parameter(0).toEqualTypeOf<{ readonly inputPath: string }>();
    expectTypeOf<ReturnType<MajikLicenseCliHandlers["issue"]>>()
      .toEqualTypeOf<Promise<CliResult>>();
    expectTypeOf<MajikLicenseCliProviderModule["handlers"]>()
      .toEqualTypeOf<MajikLicenseCliHandlers | undefined>();
    expectTypeOf<MajikLicenseCliMainOptions["providerModulePath"]>()
      .toEqualTypeOf<string | undefined>();

    const successful: CliResult<string> = {
      ok: true,
      command: "custom",
      data: "typed",
    };
    const failed: CliResult<string> = {
      ok: false,
      command: "custom",
      code: "CUSTOM_FAILURE",
      message: "The operation failed",
    };
    expect(successful.ok).toBe(true);
    expect(failed.ok).toBe(false);

    // @ts-expect-error Success data must retain its generic result type.
    const invalidSuccess: CliResult<string> = { ok: true, command: "custom", data: 42 };
    // @ts-expect-error Failure results do not carry success data.
    const invalidFailure: CliResult<string> = { ok: false, command: "custom", code: "X", data: "unexpected" };
    expect(invalidSuccess).toBeDefined();
    expect(invalidFailure).toBeDefined();
  });

  it("exposes the V1 subject-key enrollment API and provider contracts", () => {
    expect(typeof createSubjectEnrollmentProofV1).toBe("function");
    expectTypeOf<MajikLicenseIssuer["createSubjectEnrollmentChallenge"]>()
      .parameter(1).toEqualTypeOf<CreateSubjectEnrollmentChallengeOptions>();
    expectTypeOf<ReturnType<MajikLicenseIssuer["createSubjectEnrollmentChallenge"]>>()
      .toEqualTypeOf<Promise<SubjectEnrollmentChallengeV1>>();
    expectTypeOf<IssueOptions["subjectEnrollmentProofs"]>()
      .toEqualTypeOf<readonly SubjectEnrollmentProofInputV1[] | undefined>();
    expectTypeOf<Awaited<ReturnType<SubjectEnrollmentStateProvider["consumeChallenge"]>>>()
      .toEqualTypeOf<import("../src/core/types/subject-enrollment.js").SubjectEnrollmentChallengeConsumptionResult>();
    expectTypeOf<RecipientKeyProvisioningOutput["signingProvider"]>()
      .toEqualTypeOf<SubjectEnrollmentSigningProvider>();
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
