#!/usr/bin/env node

import { realpathSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import { resolve } from "node:path";
import { MajikLicenseConfigurationError } from "./core/errors/index.js";
import { createProgram, runProgram } from "./cli-core/program.js";
import { createDefaultCliHandlers } from "./cli-core/operations.js";
import { getPackageVersion } from "./cli-core/io.js";
import { printCliFailure } from "./cli-core/output.js";
import type {
  MajikLicenseCliHandlers,
  MajikLicenseCliMainOptions,
} from "./cli-core/types.js";

export { createProgram, runProgram } from "./cli-core/program.js";
export { createLifecycleCliHandlers } from "./cli-core/lifecycle.js";
export type {
  CliIssuerResolverRequest,
  CliRecipientResolverRequest,
  CliRecipientContext,
  LifecycleCliDependencies,
  CliVerifierResolverRequest,
} from "./cli-core/lifecycle.js";
export type * from "./cli-core/types.js";

function isCliHandlers(value: unknown): value is MajikLicenseCliHandlers {
  if (!value || typeof value !== "object") return false;
  const handlers = value as Record<string, unknown>;
  return [
    "validateDraft",
    "issue",
    "accept",
    "collect",
    "finalize",
    "inspect",
    "verify",
    "entitlements",
  ].every((name) => typeof handlers[name] === "function");
}

/**
 * Load a trusted host provider module. The module owns Majik Key unlocking,
 * local key references, and independent issuer trust-store resolution.
 */
export async function loadCliHandlers(
  providerModulePath = process.env.MJKLIC_CLI_PROVIDER_MODULE,
): Promise<MajikLicenseCliHandlers> {
  if (!providerModulePath) return createDefaultCliHandlers();

  let loaded: unknown;
  try {
    const moduleUrl = pathToFileURL(resolve(providerModulePath)).href;
    loaded = await import(moduleUrl) as unknown;
  } catch (error) {
    throw new MajikLicenseConfigurationError(
      "Unable to load the configured MJKLIC CLI provider module",
      { cause: error },
    );
  }

  if (!loaded || typeof loaded !== "object") {
    throw new MajikLicenseConfigurationError(
      "MJKLIC CLI provider module must export createMajikLicenseCliHandlers() or handlers",
    );
  }

  const moduleRecord = loaded as Record<string, unknown>;
  const defaultExport = moduleRecord.default;
  const defaultRecord = defaultExport && typeof defaultExport === "object"
    ? defaultExport as Record<string, unknown>
    : undefined;
  const createHandlers = moduleRecord.createMajikLicenseCliHandlers ??
    defaultRecord?.createMajikLicenseCliHandlers;

  let handlers: unknown;
  if (typeof createHandlers === "function") {
    handlers = await (createHandlers as () => unknown | Promise<unknown>)();
  } else {
    handlers = moduleRecord.handlers ?? defaultRecord?.handlers ?? defaultExport;
  }

  if (!isCliHandlers(handlers)) {
    throw new MajikLicenseConfigurationError(
      "MJKLIC CLI provider module did not return all required command handlers",
    );
  }
  return handlers;
}

/** Production CLI entrypoint. Importing this file does not execute Commander. */
export async function main(
  argv: readonly string[] = process.argv,
  options: MajikLicenseCliMainOptions = {},
): Promise<void> {
  const version = await getPackageVersion();
  const handlers = options.handlers ?? await loadCliHandlers(options.providerModulePath);
  await runProgram(createProgram({ version, handlers }), argv);
}

function isDirectExecution(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return realpathSync(resolve(entry)) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isDirectExecution()) {
  main().catch((error: unknown) => {
    printCliFailure(error);
    process.exitCode = 2;
  });
}
