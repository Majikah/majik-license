import { MajikLicenseFactory } from "../factory/majik-license-factory.js";
import { MajikLicenseError } from "../core/errors/index.js";
import { readUtf8File } from "./io.js";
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
    inspect: (options: InspectCliOptions) => notImplemented("inspect", options.inputPath),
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
