import type { MajikLicenseDraft } from "../core/model/majik-license-draft.js";

export type CliResult<T = unknown> =
  | { readonly ok: true; readonly command: string; readonly data: T; readonly message?: string }
  | { readonly ok: false; readonly command: string; readonly code: string; readonly message: string };

export interface DraftValidateCliOptions {
  readonly inputPath: string;
}

export interface IssueCliOptions {
  readonly draftPath: string;
  readonly issuerKeyPath: string;
  readonly outputPath: string;
}

export interface AcceptCliOptions {
  readonly pendingPath: string;
  readonly subjectId: string;
  readonly keyPath: string;
  readonly trustStorePath: string;
  readonly audience: string;
  readonly outputPath: string;
}

export interface CollectCliOptions {
  readonly currentPendingPath: string;
  readonly recipientResponsePath: string;
  readonly issuerKeyPath: string;
  readonly outputPath: string;
}

export interface FinalizeCliOptions {
  readonly pendingPath: string;
  readonly issuerKeyPath: string;
  readonly outputPath: string;
}

export interface InspectCliOptions {
  readonly inputPath: string;
}

export interface VerifyCliOptions extends InspectCliOptions {
  readonly trustStorePath: string;
  readonly audience?: string;
  readonly subjectId?: string;
  readonly activationReceiptPath?: string;
}

export interface EntitlementsCliOptions extends VerifyCliOptions {}

export interface MajikLicenseCliHandlers {
  validateDraft(options: DraftValidateCliOptions): Promise<CliResult>;
  issue(options: IssueCliOptions): Promise<CliResult>;
  accept(options: AcceptCliOptions): Promise<CliResult>;
  collect(options: CollectCliOptions): Promise<CliResult>;
  finalize(options: FinalizeCliOptions): Promise<CliResult>;
  inspect(options: InspectCliOptions): Promise<CliResult>;
  verify(options: VerifyCliOptions): Promise<CliResult>;
  entitlements(options: EntitlementsCliOptions): Promise<CliResult>;
}

export interface CreateProgramOptions {
  readonly version?: string;
  readonly handlers?: MajikLicenseCliHandlers;
}

/** Options accepted by the exported production CLI main() entrypoint. */
export interface MajikLicenseCliMainOptions {
  /** Explicit handlers override provider-module loading and built-in defaults. */
  readonly handlers?: MajikLicenseCliHandlers;
  /** Trusted ESM module path; defaults to MJKLIC_CLI_PROVIDER_MODULE when omitted. */
  readonly providerModulePath?: string;
}

/** A provider module supplies host-owned local key and trust-store integrations. */
export interface MajikLicenseCliProviderModule {
  createMajikLicenseCliHandlers?: () =>
    | MajikLicenseCliHandlers
    | Promise<MajikLicenseCliHandlers>;
  handlers?: MajikLicenseCliHandlers;
}

export interface DraftValidationSummary {
  readonly licenseId: string;
  readonly issuerId: string;
  readonly audienceCount: number;
  readonly subjectCount: number;
  readonly acceptanceMode: MajikLicenseDraft["payload"]["acceptancePolicy"]["mode"];
  readonly activationMode: MajikLicenseDraft["payload"]["activationPolicy"]["mode"];
}
