import { Command, CommanderError } from "commander";
import { printCliResult } from "./output.js";
import { createDefaultCliHandlers, normalizeCliError } from "./operations.js";
import type { CreateProgramOptions, MajikLicenseCliHandlers } from "./types.js";

async function execute(
  operation: () => Promise<Awaited<ReturnType<MajikLicenseCliHandlers["inspect"]>>>,
  json: boolean,
): Promise<void> {
  try {
    const result = await operation();
    printCliResult(result, json);
    process.exitCode = result.ok ? 0 : 1;
  } catch (error) {
    const result = normalizeCliError(error);
    printCliResult(result, json);
    process.exitCode = 1;
  }
}

/** Exported so Vitest can exercise Commander without spawning another process. */
export function createProgram(options: CreateProgramOptions = {}): Command {
  const handlers = options.handlers ?? createDefaultCliHandlers();
  const program = new Command();

  program
    .name("mjklic")
    .description("MajikLicense CLI — manage CBOR-based .mjklic software license documents.")
    .version(options.version ?? "0.0.0")
    .exitOverride()
    .showHelpAfterError()
    .showSuggestionAfterError()
    .addHelpText("after", `
Quick start:
  mjklic draft validate ./license-draft.json
  mjklic inspect ./license.mjklic
  mjklic verify ./license.mjklic --trust-store ./publisher-trust.json

Lifecycle commands:
  mjklic issue ./license-draft.json --issuer-key ./issuer.mjkkey --output ./pending.mjklic
  mjklic accept ./pending.mjklic --subject subject-123 --audience com.publisher.desktop --key ./recipient.mjkkey --trust-store ./publisher-trust.json --output ./accepted.mjklic
  mjklic collect ./pending.mjklic ./accepted.mjklic --issuer-key ./issuer.mjkkey --output ./collected.mjklic
  mjklic finalize ./collected.mjklic --issuer-key ./issuer.mjkkey --output ./final.mjklic

.mjklic files use deterministic CBOR. JSON is a draft/inspection representation,
not the normative binary license format. Phase 3 lifecycle handlers use the same SDK
issuer/recipient facades and require a configured provider module for local key and
trust-store resolution. Passphrases and secret key bytes are never CLI arguments.
`);

  const draft = program.command("draft").description("Work with unsigned license drafts.");
  draft
    .command("validate <input>")
    .description("Validate draft claims from a JSON input file without issuing a license.")
    .option("--json", "Print a machine-readable result.")
    .action(async (inputPath: string, commandOptions: { json?: boolean }) => {
      await execute(() => handlers.validateDraft({ inputPath }), Boolean(commandOptions.json));
    });

  program
    .command("issue <draft>")
    .description("Issue a pending license using the issuer's locally protected Majik Key.")
    .requiredOption("--issuer-key <path>", "Issuer Majik Key file or configured local key-provider reference.")
    .requiredOption("-o, --output <path>", "Output pending or immediately finalized .mjklic file.")
    .option("--json", "Print a machine-readable result.")
    .action(async (draftPath: string, commandOptions: { issuerKey: string; output: string; json?: boolean }) => {
      await execute(() => handlers.issue({
        draftPath, issuerKeyPath: commandOptions.issuerKey, outputPath: commandOptions.output,
      }), Boolean(commandOptions.json));
    });

  program
    .command("accept <pending>")
    .description("Accept a pending license locally using the designated subject key.")
    .requiredOption("--subject <id>", "Subject ID to authenticate through the host provider and match to the issuer-signed payload.")
    .requiredOption("--audience <id>", "Exact application audience required by the issuer-signed payload.")
    .requiredOption("--key <path>", "Recipient Majik Key file or configured local key-provider reference.")
    .requiredOption("--trust-store <path>", "Independent issuer trust-store reference; never sourced from the license.")
    .requiredOption("-o, --output <path>", "Output recipient acceptance response .mjklic file.")
    .option("--json", "Print a machine-readable result.")
    .action(async (pendingPath: string, commandOptions: { subject: string; audience: string; key: string; trustStore: string; output: string; json?: boolean }) => {
      await execute(() => handlers.accept({
        pendingPath,
        subjectId: commandOptions.subject,
        audience: commandOptions.audience,
        keyPath: commandOptions.key,
        trustStorePath: commandOptions.trustStore,
        outputPath: commandOptions.output,
      }), Boolean(commandOptions.json));
    });

  program
    .command("collect <current-pending> <recipient-response>")
    .description("Validate and merge one recipient response into the issuer's current pending document.")
    .requiredOption("--issuer-key <path>", "Issuer Majik Key file or configured local key-provider reference.")
    .requiredOption("-o, --output <path>", "Output updated pending .mjklic file.")
    .option("--json", "Print a machine-readable result.")
    .action(async (currentPendingPath: string, recipientResponsePath: string, commandOptions: { issuerKey: string; output: string; json?: boolean }) => {
      await execute(() => handlers.collect({
        currentPendingPath,
        recipientResponsePath,
        issuerKeyPath: commandOptions.issuerKey,
        outputPath: commandOptions.output,
      }), Boolean(commandOptions.json));
    });

  program
    .command("finalize <pending>")
    .description("Revalidate acceptance, seal the envelope, and create the issuer finalization attestation.")
    .requiredOption("--issuer-key <path>", "Issuer Majik Key file or configured local key-provider reference.")
    .requiredOption("-o, --output <path>", "Output final .mjklic file.")
    .option("--json", "Print a machine-readable result.")
    .action(async (pendingPath: string, commandOptions: { issuerKey: string; output: string; json?: boolean }) => {
      await execute(() => handlers.finalize({
        pendingPath, issuerKeyPath: commandOptions.issuerKey, outputPath: commandOptions.output,
      }), Boolean(commandOptions.json));
    });

  program
    .command("inspect <input>")
    .description("Inspect a CBOR-based .mjklic document without modifying it.")
    .option("--json", "Print a machine-readable result.")
    .action(async (inputPath: string, commandOptions: { json?: boolean }) => {
      await execute(() => handlers.inspect({ inputPath }), Boolean(commandOptions.json));
    });

  program
    .command("verify <input>")
    .description("Verify a finalized license against independently configured issuer trust.")
    .requiredOption("--trust-store <path>", "Trusted issuer public-key configuration; not sourced from the license.")
    .option("--audience <id>", "Expected application/product audience.")
    .option("--subject <id>", "Expected subject ID.")
    .option("--activation-receipt <path>", "Detached activation receipt JSON for activation-required licenses.")
    .option("--json", "Print a machine-readable result.")
    .action(async (inputPath: string, commandOptions: { trustStore: string; audience?: string; subject?: string; activationReceipt?: string; json?: boolean }) => {
      await execute(() => handlers.verify({
        inputPath,
        trustStorePath: commandOptions.trustStore,
        audience: commandOptions.audience,
        subjectId: commandOptions.subject,
        ...(commandOptions.activationReceipt !== undefined
          ? { activationReceiptPath: commandOptions.activationReceipt }
          : {}),
      }), Boolean(commandOptions.json));
    });

  program
    .command("entitlements <input>")
    .description("Show entitlements after successful verification against trusted issuer keys.")
    .requiredOption("--trust-store <path>", "Trusted issuer public-key configuration; not sourced from the license.")
    .option("--audience <id>", "Expected application/product audience.")
    .option("--subject <id>", "Subject whose effective entitlements should be listed.")
    .option("--activation-receipt <path>", "Detached activation receipt JSON for activation-required licenses.")
    .option("--json", "Print a machine-readable result.")
    .action(async (inputPath: string, commandOptions: { trustStore: string; audience?: string; subject?: string; activationReceipt?: string; json?: boolean }) => {
      await execute(() => handlers.entitlements({
        inputPath,
        trustStorePath: commandOptions.trustStore,
        audience: commandOptions.audience,
        subjectId: commandOptions.subject,
        ...(commandOptions.activationReceipt !== undefined
          ? { activationReceiptPath: commandOptions.activationReceipt }
          : {}),
      }), Boolean(commandOptions.json));
    });

  return program;
}

  /** Parse CLI arguments through Commander and normalize its exit behavior. */
export async function runProgram(program: Command, argv: readonly string[]): Promise<void> {
  try {
    await program.parseAsync([...argv]);
  } catch (error) {
    if (error instanceof CommanderError) {
      process.exitCode = error.exitCode === 0 ? 0 : 2;
      return;
    }
    throw error;
  }
}
