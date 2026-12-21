import { Command, CommanderError } from "commander";
import { printCliFailure, printCliResult } from "./output.js";
import { createDefaultCliHandlers, normalizeCliError } from "./operations.js";
import type { CreateProgramOptions, MajikLicenseCliHandlers } from "./types.js";

async function execute(
  operation: () => ReturnType<MajikLicenseCliHandlers["inspect"]>,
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
  mjklic verify ./license.mjklic --json

.mjklic files use deterministic CBOR. JSON is an input/inspection representation,
not the normative binary license format. Cryptographic issue/accept/finalize/verify
operations are added in their implementation phases.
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
    .command("inspect <input>")
    .description("Inspect a CBOR-based .mjklic document.")
    .option("--json", "Print a machine-readable result.")
    .action(async (inputPath: string, commandOptions: { json?: boolean }) => {
      await execute(() => handlers.inspect({ inputPath, json: Boolean(commandOptions.json) }), Boolean(commandOptions.json));
    });

  program
    .command("verify <input>")
    .description("Verify a finalized license against independently configured issuer trust.")
    .option("--json", "Print a machine-readable result.")
    .action(async (inputPath: string, commandOptions: { json?: boolean }) => {
      await execute(() => handlers.verify({ inputPath, json: Boolean(commandOptions.json) }), Boolean(commandOptions.json));
    });

  return program;
}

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
