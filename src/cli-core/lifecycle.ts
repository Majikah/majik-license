import { MajikLicenseConfigurationError } from "../core/errors/index.js";
import { DEFAULT_LICENSE_LIMITS } from "../core/limits.js";
import type { IssuerDescriptor } from "../core/types/issuer.js";
import type { MajikKeyProvider } from "../adapters/majik-key/types.js";
import { MajikLicenseFactory } from "../factory/majik-license-factory.js";
import type { MajikLicense } from "../core/model/majik-license.js";
import type { MajikLicenseIssuer } from "../issuer/majik-license-issuer.js";
import type { MajikLicenseRecipient } from "../recipient/majik-license-recipient.js";
import { StrictJsonCodecV1 } from "../serialization/json/strict-json-codec.js";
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
  MajikLicenseCliHandlers,
} from "./types.js";

export interface CliIssuerResolverRequest {
  readonly issuerKeyPath: string;
  /** Identity claimed by the input draft/document; the resolved service must enforce it. */
  readonly issuer: IssuerDescriptor;
}

export interface CliRecipientResolverRequest {
  readonly keyPath: string;
  /** Independent trust-store location; never a key source from the license document. */
  readonly trustStorePath: string;
  readonly issuer: IssuerDescriptor;
  /** Caller-supplied subject claim; the host resolver must bind it to an authenticated local identity. */
  readonly subjectId: string;
  readonly audience: string;
}

export interface CliRecipientContext {
  readonly recipient: MajikLicenseRecipient;
  readonly keyProvider: MajikKeyProvider;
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
  readonly resolveIssuer: (request: CliIssuerResolverRequest) => Promise<MajikLicenseIssuer>;
  readonly resolveRecipient: (request: CliRecipientResolverRequest) => Promise<CliRecipientContext>;
}

const strictJson = new StrictJsonCodecV1();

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
  if (!value || typeof value !== "object" ||
      typeof (value as MajikLicenseIssuer).issue !== "function" ||
      typeof (value as MajikLicenseIssuer).collectAcceptance !== "function" ||
      typeof (value as MajikLicenseIssuer).finalize !== "function") {
    throw new MajikLicenseConfigurationError(
      "CLI issuer resolver must return a configured MajikLicenseIssuer facade",
    );
  }
}

function assertRecipientContext(value: unknown): asserts value is CliRecipientContext {
  if (!value || typeof value !== "object") {
    throw new MajikLicenseConfigurationError(
      "CLI recipient resolver must return a recipient facade and local key provider",
    );
  }
  const context = value as Partial<CliRecipientContext>;
  if (!context.recipient || typeof context.recipient.accept !== "function" ||
      !context.keyProvider ||
      typeof context.keyProvider.getSubjectKeyBindings !== "function") {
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
  });
}
