import type { MajikLicenseDraft } from "../core/model/majik-license-draft.js";

export type CliResult<T = unknown> =
  | { readonly ok: true; readonly command: string; readonly data: T; readonly message?: string }
  | { readonly ok: false; readonly command: string; readonly code: string; readonly message: string };

export interface DraftValidateCliOptions {
  readonly inputPath: string;
}

export interface DocumentCliOptions {
  readonly inputPath: string;
  readonly json?: boolean;
}

export interface MajikLicenseCliHandlers {
  validateDraft(options: DraftValidateCliOptions): Promise<CliResult>;
  inspect(options: DocumentCliOptions): Promise<CliResult>;
  verify(options: DocumentCliOptions): Promise<CliResult>;
}

export interface CreateProgramOptions {
  readonly version?: string;
  readonly handlers?: MajikLicenseCliHandlers;
}

export interface DraftValidationSummary {
  readonly licenseId: string;
  readonly issuerId: string;
  readonly audienceCount: number;
  readonly subjectCount: number;
  readonly acceptanceMode: MajikLicenseDraft["payload"]["acceptancePolicy"]["mode"];
}
