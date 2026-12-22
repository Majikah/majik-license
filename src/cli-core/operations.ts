import { MajikLicenseFactory } from "../factory/majik-license-factory.js";
import { MajikLicenseError } from "../core/errors/index.js";
import { CborXDeterministicCodec } from "../core/cbor/cbor-x-codec.js";
import { StrictJsonCodecV1 } from "../serialization/json/strict-json-codec.js";
import { readBinaryFile, readUtf8File } from "./io.js";
import type {
  AcceptCliOptions,
  CliResult,
  CollectCliOptions,
  DraftValidateCliOptions,
  EntitlementsCliOptions,
  FinalizeCliOptions,
  InspectCliOptions,
  IssueCliOptions,
  MajikLicenseCliHandlers,
  VerifyCliOptions,
  DraftValidationSummary,
} from "./types.js";

export async function runDraftValidate(options: DraftValidateCliOptions): Promise<CliResult<DraftValidationSummary>> {
  const text = await readUtf8File(options.inputPath);
  let input: unknown;
  try {
    input = JSON.parse(text) as unknown;
  } catch (error) {
    return {
      ok: false,
      command: "draft validate",
      code: "INVALID_JSON",
      message: error instanceof Error ? error.message : "Draft file is not valid JSON",
    };
  }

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

export async function runInspect(options: InspectCliOptions): Promise<CliResult> {
  const bytes = await readBinaryFile(options.inputPath);
  const factory = new MajikLicenseFactory({
    cbor: new CborXDeterministicCodec(),
    json: new StrictJsonCodecV1(),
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

async function notImplemented(command: string, inputPath: string): Promise<CliResult> {
  return {
    ok: false,
    command,
    code: "PHASE_NOT_IMPLEMENTED",
    message: `${command} is scaffolded; its document/cryptographic operation is implemented in a later roadmap phase (input: ${inputPath}).`,
  };
}

export function createDefaultCliHandlers(): MajikLicenseCliHandlers {
  return {
    validateDraft: runDraftValidate,
    issue: (options: IssueCliOptions) => notImplemented("issue", options.draftPath),
    accept: (options: AcceptCliOptions) => notImplemented("accept", options.pendingPath),
    collect: (options: CollectCliOptions) => notImplemented("collect", options.currentPendingPath),
    finalize: (options: FinalizeCliOptions) => notImplemented("finalize", options.pendingPath),
    inspect: runInspect,
    verify: (options: VerifyCliOptions) => notImplemented("verify", options.inputPath),
    entitlements: (options: EntitlementsCliOptions) => notImplemented("entitlements", options.inputPath),
  };
}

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
