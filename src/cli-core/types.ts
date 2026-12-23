import type { MajikLicenseDraft } from "../core/model/majik-license-draft.js";

  /** One structured command result, containing either successful data or a stable failure code and message. */
export type CliResult<T = unknown> =
  | { readonly ok: true; readonly command: string; readonly data: T; readonly message?: string }
  | { readonly ok: false; readonly command: string; readonly code: string; readonly message: string };

  /** Input file path used to validate an unsigned JSON license draft. */
export interface DraftValidateCliOptions {
  readonly inputPath: string;
}

  /** Draft, issuer-key reference, and output path used by the issue command. */
export interface IssueCliOptions {
  readonly draftPath: string;
  readonly issuerKeyPath: string;
  readonly outputPath: string;
}

  /** Pending document, authenticated subject/audience, local key reference, trust source, and response output path. */
export interface AcceptCliOptions {
  readonly pendingPath: string;
  readonly subjectId: string;
  readonly keyPath: string;
  readonly trustStorePath: string;
  readonly audience: string;
  readonly outputPath: string;
}

  /** Current pending document, recipient response, issuer key reference, and updated output path. */
export interface CollectCliOptions {
  readonly currentPendingPath: string;
  readonly recipientResponsePath: string;
  readonly issuerKeyPath: string;
  readonly outputPath: string;
}

  /** Pending document, issuer key reference, and finalized license output path. */
export interface FinalizeCliOptions {
  readonly pendingPath: string;
  readonly issuerKeyPath: string;
  readonly outputPath: string;
}

  /** Input path for a structural-only license inspection. */
export interface InspectCliOptions {
  readonly inputPath: string;
}

  /** Input path for a structural-only license inspection. */
export interface VerifyCliOptions extends InspectCliOptions {
  readonly trustStorePath: string;
  readonly audience?: string;
  readonly subjectId?: string;
  readonly activationReceiptPath?: string;
}

  /** Input file, independent trust source, and optional audience, subject, and activation receipt context. */
export interface EntitlementsCliOptions extends VerifyCliOptions {}

  /** Complete command handler set used by the Commander CLI; lifecycle handlers delegate to SDK services. */
export interface MajikLicenseCliHandlers {
  /** Input file path used to validate an unsigned JSON license draft. */
  validateDraft(options: DraftValidateCliOptions): Promise<CliResult>;
  /** Draft, issuer-key reference, and output path used by the issue command. */
  issue(options: IssueCliOptions): Promise<CliResult>;
  /** Pending document, authenticated subject/audience, local key reference, trust source, and response output path. */
  accept(options: AcceptCliOptions): Promise<CliResult>;
  /** Current pending document, recipient response, issuer key reference, and updated output path. */
  collect(options: CollectCliOptions): Promise<CliResult>;
  /** Pending document, issuer key reference, and finalized license output path. */
  finalize(options: FinalizeCliOptions): Promise<CliResult>;
  /** Input path for a structural-only license inspection. */
  inspect(options: InspectCliOptions): Promise<CliResult>;
  /** Input file, independent trust source, and optional audience, subject, and activation receipt context. */
  verify(options: VerifyCliOptions): Promise<CliResult>;
  /** Verification inputs used before the CLI displays effective license entitlements. */
  entitlements(options: EntitlementsCliOptions): Promise<CliResult>;
}

  /** Version and injectable handlers used when constructing the Commander program. */
export interface CreateProgramOptions {
  readonly version?: string;
  /** Complete command handler set used by the Commander CLI; lifecycle handlers delegate to SDK services. */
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
  /** Complete command handler set used by the Commander CLI; lifecycle handlers delegate to SDK services. */
  createMajikLicenseCliHandlers?: () =>
  /** Complete command handler set used by the Commander CLI; lifecycle handlers delegate to SDK services. */
    | MajikLicenseCliHandlers
  /** Complete command handler set used by the Commander CLI; lifecycle handlers delegate to SDK services. */
    | Promise<MajikLicenseCliHandlers>;
  /** Complete command handler set used by the Commander CLI; lifecycle handlers delegate to SDK services. */
  handlers?: MajikLicenseCliHandlers;
}

  /** Bounded summary of validated draft claims returned by the CLI. */
export interface DraftValidationSummary {
  readonly licenseId: string;
  readonly issuerId: string;
  readonly audienceCount: number;
  readonly subjectCount: number;
  readonly acceptanceMode: MajikLicenseDraft["payload"]["acceptancePolicy"]["mode"];
  readonly activationMode: MajikLicenseDraft["payload"]["activationPolicy"]["mode"];
}
