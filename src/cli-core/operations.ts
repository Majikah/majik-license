import { MajikLicenseFactory } from "../factory/majik-license-factory.js";
import { MajikLicenseError } from "../core/errors/index.js";
import { readUtf8File } from "./io.js";
import type { CliResult, DraftValidateCliOptions, DocumentCliOptions, MajikLicenseCliHandlers, DraftValidationSummary } from "./types.js";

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
    },
  };
}

async function phaseNotReady(command: string, options: DocumentCliOptions): Promise<CliResult> {
  return {
    ok: false,
    command,
    code: "PHASE_NOT_IMPLEMENTED",
    message: `${command} requires the CBOR document/verification implementation in a later phase (input: ${options.inputPath}).`,
  };
}

export function createDefaultCliHandlers(): MajikLicenseCliHandlers {
  return {
    validateDraft: runDraftValidate,
    inspect: (options) => phaseNotReady("inspect", options),
    verify: (options) => phaseNotReady("verify", options),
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
