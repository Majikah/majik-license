import { MajikLicenseConfigurationError } from "../core/errors/index.js";
import { DEFAULT_LICENSE_LIMITS } from "../core/limits.js";
import type { IssuerDescriptor } from "../core/types/issuer.js";
import type { MajikKeyProvider } from "../adapters/majik-key/types.js";
import { MajikLicenseRuntime } from "../runtime/majik-license-runtime.js";
import type { MajikLicenseVerifier } from "../verifier/majik-license-verifier.js";
import type { VerificationOptions } from "../core/types/options.js";
import type { ActivationReceiptV1 } from "../core/types/activation.js";
import { MajikLicenseFactory } from "../factory/majik-license-factory.js";
import type { MajikLicense } from "../core/model/majik-license.js";
import type { MajikLicenseIssuer } from "../issuer/majik-license-issuer.js";
import type { MajikLicenseRecipient } from "../recipient/majik-license-recipient.js";
import { StrictJsonCodecV1 } from "../serialization/json/strict-json-codec.js";
import { parseActivationReceiptV1 } from "../activation/activation-receipt-verifier-v1.js";
import {
  readBinaryFile,
  readUtf8File,
  writeBinaryFileExclusive,
} from "./io.js";
import { createDefaultCliHandlers } from "./operations.js";
import type {
  AcceptCliOptions,
  CliResult,
  CollectCliOptions,
  FinalizeCliOptions,
  IssueCliOptions,
  VerifyCliOptions,
  EntitlementsCliOptions,
  MajikLicenseCliHandlers,
} from "./types.js";

  /** Issuer key reference and issuer identity from the draft that the host resolver must independently enforce. */
export interface CliIssuerResolverRequest {
  readonly issuerKeyPath: string;
  /** Identity claimed by the input draft/document; the resolved service must enforce it. */
  readonly issuer: IssuerDescriptor;
}

  /** Recipient key/trust references and requested subject/audience that the host must bind to an authenticated local identity. */
export interface CliRecipientResolverRequest {
  readonly keyPath: string;
  /** Independent trust-store location; never a key source from the license document. */
  readonly trustStorePath: string;
  readonly issuer: IssuerDescriptor;
  /** Caller-supplied subject claim; the host resolver must bind it to an authenticated local identity. */
  readonly subjectId: string;
  readonly audience: string;
}

  /** Recipient facade and local key provider returned by the host recipient resolver. */
export interface CliRecipientContext {
  readonly recipient: MajikLicenseRecipient;
  readonly keyProvider: MajikKeyProvider;
}

  /** Independent trust-store reference used to configure a verifier. */
export interface CliVerifierResolverRequest {
  /** Independent issuer trust-store location; never sourced from the license. */
  readonly trustStorePath: string;
}

/**
 * Host-owned key and trust integration for the provider-neutral CLI.
 *
 * Implementations should resolve encrypted/local Majik Key references without
 * accepting passphrases or private-key bytes on the command line. Recipient
 * resolution must construct its IssuerTrustProvider from trustStorePath, not
 * from public-key hints embedded in the license file.
 */
export interface LifecycleCliDependencies {
  readonly factory: MajikLicenseFactory;
  /** Issuer key reference and issuer identity from the draft that the host resolver must independently enforce. */
  readonly resolveIssuer: (request: CliIssuerResolverRequest) => Promise<MajikLicenseIssuer>;
  /** Recipient key/trust references and requested subject/audience that the host must bind to an authenticated local identity. */
  readonly resolveRecipient: (request: CliRecipientResolverRequest) => Promise<CliRecipientContext>;
  /** Optional until the host wires its independent issuer trust and signature verification providers. */
  readonly resolveVerifier?: (request: CliVerifierResolverRequest) => Promise<MajikLicenseVerifier>;
}

const strictJson = new StrictJsonCodecV1();
function readProperty(value: unknown, property: string): unknown {
  if (value === null || (typeof value !== "object" && typeof value !== "function")) {
    return undefined;
  }
  try {
    return Reflect.get(value, property);
  } catch {
    return undefined;
  }
}

function hasFunctionProperty(value: unknown, property: string): boolean {
  return typeof readProperty(value, property) === "function";
}


async function readDraft(path: string) {
  const text = await readUtf8File(path);
  const input = strictJson.decode(text, {
    limits: DEFAULT_LICENSE_LIMITS,
    rejectDuplicateObjectKeys: true,
    rejectPrototypeSensitiveKeys: true,
  });
  return MajikLicenseFactory.createDraft(input);
}

async function readLicense(factory: MajikLicenseFactory, path: string): Promise<MajikLicense> {
  return factory.parseCBOR(await readBinaryFile(path));
}


async function readActivationReceipt(path: string): Promise<ActivationReceiptV1> {
  const text = await readUtf8File(path);
  const input = strictJson.decode(text, {
    limits: DEFAULT_LICENSE_LIMITS,
    rejectDuplicateObjectKeys: true,
    rejectPrototypeSensitiveKeys: true,
  });
  return parseActivationReceiptV1(input);
}

function verificationOptions(
  options: VerifyCliOptions,
  activationReceipt?: ActivationReceiptV1,
): VerificationOptions {
  return {
    ...(options.audience !== undefined ? { audience: options.audience } : {}),
    ...(options.subjectId !== undefined ? { subjectId: options.subjectId } : {}),
    ...(activationReceipt !== undefined ? { activationReceipt } : {}),
  };
}

function verifierNotConfigured(command: string): CliResult {
  return {
    ok: false,
    command,
    code: "CLI_VERIFIER_NOT_CONFIGURED",
    message: `${command} requires a host verifier configured with an independent issuer trust store and Majik Signature V2 verification adapter.`,
  };
}

function assertVerifier(value: unknown): asserts value is MajikLicenseVerifier {
  if (
    !hasFunctionProperty(value, "verifyDetailed") ||
    !hasFunctionProperty(value, "verify") ||
    !hasFunctionProperty(value, "verifyOrThrow")
  ) {
    throw new MajikLicenseConfigurationError(
      "CLI verifier resolver must return a configured MajikLicenseVerifier facade",
    );
  }
}

async function resolveVerification(
  factory: MajikLicenseFactory,
  dependencies: LifecycleCliDependencies,
  options: VerifyCliOptions,
): Promise<{
  readonly license: MajikLicense;
  readonly verifier: MajikLicenseVerifier;
  readonly verification: VerificationOptions;
}> {
  if (!dependencies.resolveVerifier) {
    throw new MajikLicenseConfigurationError(
      "CLI verifier resolver is not configured",
    );
  }
  const license = await readLicense(factory, options.inputPath);
  const verifier = await dependencies.resolveVerifier({
    trustStorePath: options.trustStorePath,
  });
  assertVerifier(verifier);
  const activationReceipt = options.activationReceiptPath
    ? await readActivationReceipt(options.activationReceiptPath)
    : undefined;
  return {
    license,
    verifier,
    verification: verificationOptions(options, activationReceipt),
  };
}

async function verify(
  factory: MajikLicenseFactory,
  dependencies: LifecycleCliDependencies,
  options: VerifyCliOptions,
): Promise<CliResult> {
  if (!dependencies.resolveVerifier) return verifierNotConfigured("verify");
  const { license, verifier, verification } = await resolveVerification(factory, dependencies, options);
  const result = await verifier.verifyDetailed(license, verification);
  if (!result.valid) {
    const issue = result.issues.find((candidate) => candidate.check !== "activation");
    return {
      ok: false,
      command: "verify",
      code: issue?.code ?? "LICENSE_INVALID",
      message: issue?.message ?? "License verification failed.",
    };
  }
  return {
    ok: true,
    command: "verify",
    message: result.usable
      ? "License cryptography, trust, validity, and applicable runtime gates passed."
      : "License is cryptographically valid but is not currently usable; inspect activation and runtime checks.",
    data: {
      licenseId: license.payload.licenseId,
      issuerId: license.payload.issuer.issuerId,
      valid: result.valid,
      finalized: result.finalized,
      activationStatus: result.activationStatus,
      usable: result.usable,
      checks: result.checks,
      issues: result.issues,
    },
  };
}

async function entitlements(
  factory: MajikLicenseFactory,
  dependencies: LifecycleCliDependencies,
  options: EntitlementsCliOptions,
): Promise<CliResult> {
  if (!dependencies.resolveVerifier) return verifierNotConfigured("entitlements");
  const { license, verifier, verification } = await resolveVerification(factory, dependencies, options);
  const runtime = MajikLicenseRuntime.create({ license, verifier, verification });
  const result = await runtime.verifyDetailed();
  if (!result.valid || !result.finalized || !result.usable) {
    const activationIssue = result.issues.find((candidate) => candidate.check === "activation");
    const issue = result.issues.find((candidate) => candidate.check !== "activation");
    return {
      ok: false,
      command: "entitlements",
      code: result.activationStatus === "required"
        ? "ACTIVATION_REQUIRED"
        : result.activationStatus === "invalid"
          ? "ACTIVATION_INVALID"
          : issue?.code ?? "LICENSE_NOT_USABLE",
      message: activationIssue?.message ?? issue?.message ??
        "Entitlements are unavailable until every verification and runtime gate passes.",
    };
  }
  return {
    ok: true,
    command: "entitlements",
    message: "Effective entitlements are shown only after successful verification and all applicable runtime gates.",
    data: {
      licenseId: license.payload.licenseId,
      issuerId: license.payload.issuer.issuerId,
      subjectId: options.subjectId ?? null,
      entitlements: license.getEntitlements(options.subjectId),
    },
  };
}

function success(
  command: "issue" | "accept" | "collect" | "finalize",
  license: MajikLicense,
  outputPath: string,
): CliResult {
  return {
    ok: true,
    command,
    message: `${command} completed; the license document was written.`,
    data: {
      format: "MJKLIC",
      licenseId: license.payload.licenseId,
      lifecycleState: license.lifecycleState,
      outputPath,
    },
  };
}

async function writeLicense(
  command: "issue" | "accept" | "collect" | "finalize",
  license: MajikLicense,
  outputPath: string,
): Promise<CliResult> {
  await writeBinaryFileExclusive(outputPath, license.toBytes());
  return success(command, license, outputPath);
}

function assertIssuerContext(value: unknown): asserts value is MajikLicenseIssuer {
  if (
    !hasFunctionProperty(value, "issue") ||
    !hasFunctionProperty(value, "issueWithGeneratedRecipientKey") ||
    !hasFunctionProperty(value, "collectAcceptance") ||
    !hasFunctionProperty(value, "finalize")
  ) {
    throw new MajikLicenseConfigurationError(
      "CLI issuer resolver must return a configured MajikLicenseIssuer facade",
    );
  }
}

  /** Recipient facade and local key provider returned by the host recipient resolver. */
function assertRecipientContext(value: unknown): asserts value is CliRecipientContext {
  if (
    value === null ||
    typeof value !== "object" ||
    !hasFunctionProperty(readProperty(value, "recipient"), "accept") ||
    !hasFunctionProperty(readProperty(value, "keyProvider"), "getSubjectKeyBindings") ||
    !hasFunctionProperty(readProperty(value, "keyProvider"), "sign")
  ) {
    throw new MajikLicenseConfigurationError(
      "CLI recipient resolver must return a recipient facade and local key provider",
    );
  }
}

async function issue(
  dependencies: LifecycleCliDependencies,
  options: IssueCliOptions,
): Promise<CliResult> {
  const draft = await readDraft(options.draftPath);
  const issuer = await dependencies.resolveIssuer({
    issuerKeyPath: options.issuerKeyPath,
    issuer: draft.payload.issuer,
  });
  assertIssuerContext(issuer);
  const license = await issuer.issue(draft);
  return writeLicense("issue", license, options.outputPath);
}

async function accept(
  factory: MajikLicenseFactory,
  dependencies: LifecycleCliDependencies,
  options: AcceptCliOptions,
): Promise<CliResult> {
  const pending = await readLicense(factory, options.pendingPath);
  const context = await dependencies.resolveRecipient({
    keyPath: options.keyPath,
    trustStorePath: options.trustStorePath,
    issuer: pending.payload.issuer,
    subjectId: options.subjectId,
    audience: options.audience,
  });
  assertRecipientContext(context);
  const accepted = await context.recipient.accept(pending, {
    subjectId: options.subjectId,
    audience: options.audience,
    keyProvider: context.keyProvider,
  });
  return writeLicense("accept", accepted, options.outputPath);
}

async function collect(
  factory: MajikLicenseFactory,
  dependencies: LifecycleCliDependencies,
  options: CollectCliOptions,
): Promise<CliResult> {
  const currentPending = await readLicense(factory, options.currentPendingPath);
  const recipientResponse = await readLicense(factory, options.recipientResponsePath);
  const issuer = await dependencies.resolveIssuer({
    issuerKeyPath: options.issuerKeyPath,
    issuer: currentPending.payload.issuer,
  });
  assertIssuerContext(issuer);
  const collected = await issuer.collectAcceptance(currentPending, recipientResponse);
  return writeLicense("collect", collected, options.outputPath);
}

async function finalize(
  factory: MajikLicenseFactory,
  dependencies: LifecycleCliDependencies,
  options: FinalizeCliOptions,
): Promise<CliResult> {
  const pending = await readLicense(factory, options.pendingPath);
  const issuer = await dependencies.resolveIssuer({
    issuerKeyPath: options.issuerKeyPath,
    issuer: pending.payload.issuer,
  });
  assertIssuerContext(issuer);
  const finalized = await issuer.finalize(pending);
  return writeLicense("finalize", finalized, options.outputPath);
}

/**
 * Build operational Phase 3 lifecycle handlers around the existing SDK
 * facades. This function owns file parsing and persistence only; all policy,
 * cryptographic signing, trust checks, collection, and finalization are
 * delegated to MajikLicenseIssuer / MajikLicenseRecipient.
 */
export function createLifecycleCliHandlers(
  dependencies: LifecycleCliDependencies,
): MajikLicenseCliHandlers {
  if (!dependencies?.factory ||
      typeof dependencies.factory.parseCBOR !== "function" ||
      typeof dependencies.factory.fromJSON !== "function" ||
      typeof dependencies.resolveIssuer !== "function" ||
      typeof dependencies.resolveRecipient !== "function") {
    throw new MajikLicenseConfigurationError(
      "createLifecycleCliHandlers requires a factory and issuer/recipient resolvers",
    );
  }

  const defaults = createDefaultCliHandlers();
  return Object.freeze({
    ...defaults,
    issue: (options: IssueCliOptions) => issue(dependencies, options),
    accept: (options: AcceptCliOptions) => accept(dependencies.factory, dependencies, options),
    collect: (options: CollectCliOptions) => collect(dependencies.factory, dependencies, options),
    finalize: (options: FinalizeCliOptions) => finalize(dependencies.factory, dependencies, options),
    verify: (options: VerifyCliOptions) => verify(dependencies.factory, dependencies, options),
    entitlements: (options: EntitlementsCliOptions) => entitlements(dependencies.factory, dependencies, options),
  });
}
