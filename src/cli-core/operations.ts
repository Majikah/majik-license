import { DEFAULT_LICENSE_LIMITS } from "../core/limits.js";
import { MajikLicenseFactory } from "../factory/majik-license-factory.js";
import { MajikLicenseError } from "../core/errors/index.js";
import { CborXDeterministicCodec } from "../core/cbor/cbor-x-codec.js";
import { StrictJsonCodecV1 } from "../serialization/json/strict-json-codec.js";
import { readBinaryFile, readUtf8File } from "./io.js";
import type {
  CliResult,
  DraftValidateCliOptions,
  InspectCliOptions,
  MajikLicenseCliHandlers,
  DraftValidationSummary,
} from "./types.js";

const strictJson = new StrictJsonCodecV1();

  /** Load and validate an unsigned JSON draft and return a bounded summary. */
export async function runDraftValidate(options: DraftValidateCliOptions): Promise<CliResult<DraftValidationSummary>> {
  const text = await readUtf8File(options.inputPath);
  const input = strictJson.decode(text, {
    limits: DEFAULT_LICENSE_LIMITS,
    rejectDuplicateObjectKeys: true,
    rejectPrototypeSensitiveKeys: true,
  });

  const draft = MajikLicenseFactory.createDraft(input);
  return {
    ok: true,
    command: "draft validate",
    message: "Draft claims passed Phase 1 validation. This does not issue or authorize a license.",
    data: {
      licenseId: draft.payload.licenseId,
      issuerId: draft.payload.issuer.issuerId,
      audienceCount: draft.payload.audience.length,
      subjectCount: draft.payload.subjects.length,
      acceptanceMode: draft.payload.acceptancePolicy.mode,
      activationMode: draft.payload.activationPolicy.mode,
    },
  };
}

  /** Parse a binary license structurally and explicitly report that it is unverified. */
export async function runInspect(options: InspectCliOptions): Promise<CliResult> {
  const bytes = await readBinaryFile(options.inputPath);
  const factory = new MajikLicenseFactory({
    cbor: new CborXDeterministicCodec(),
    json: strictJson,
  });
  const license = factory.parseCBOR(bytes);

  return {
    ok: true,
    command: "inspect",
    message: "Document parsed structurally. Signatures and issuer trust have not been verified.",
    data: {
      format: "MJKLIC",
      protocolDescriptor: license.protocolDescriptor,
      licenseId: license.payload.licenseId,
      issuerId: license.payload.issuer.issuerId,
      audience: license.payload.audience,
      subjectCount: license.payload.subjects.length,
      licenseEntitlementCount: license.payload.entitlements.length,
      lifecycleState: license.lifecycleState,
      verificationStatus: "unverified",
    },
  };
}

async function providerNotConfigured(command: string): Promise<CliResult> {
  return {
    ok: false,
    command,
    code: "CLI_PROVIDER_NOT_CONFIGURED",
    message: `${command} requires a trusted MajikLicense CLI provider module. Set MJKLIC_CLI_PROVIDER_MODULE to an ESM module that supplies local key and trust-provider integrations.`,
  };
}

async function verifierNotConfigured(command: string): Promise<CliResult> {
  return {
    ok: false,
    command,
    code: "CLI_VERIFIER_NOT_CONFIGURED",
    message: `${command} requires a host verifier configured with independent issuer trust and a Majik Signature V2 verification adapter.`,
  };
}

  /** Create default handlers for operations that do not require host key or trust integration. */
export function createDefaultCliHandlers(): MajikLicenseCliHandlers {
  return {
    validateDraft: runDraftValidate,
    issue: () => providerNotConfigured("issue"),
    accept: () => providerNotConfigured("accept"),
    collect: () => providerNotConfigured("collect"),
    finalize: () => providerNotConfigured("finalize"),
    inspect: runInspect,
    verify: () => verifierNotConfigured("verify"),
    entitlements: () => verifierNotConfigured("entitlements"),
  };
}

  /** Convert an SDK or unexpected failure into a stable CLI result without exposing secret context. */
export function normalizeCliError(error: unknown): CliResult {
  if (error instanceof MajikLicenseError) {
    return {
      ok: false,
      command: "operation",
      code: error.code,
      message: error.message,
    };
  }
  return {
    ok: false,
    command: "operation",
    code: "UNEXPECTED_ERROR",
    message: error instanceof Error ? error.message : "Unexpected operation error",
  };
}
