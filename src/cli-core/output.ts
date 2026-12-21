import type { CliResult } from "./types.js";

export function printCliResult(result: CliResult, json = false): void {
  if (json) {
    console.log(JSON.stringify(result, null, 2));
    return;
  }
  if (result.ok) {
    console.log(result.message ?? `✓ ${result.command} completed`);
    console.log(JSON.stringify(result.data, null, 2));
  } else {
    console.error(`✘ ${result.message} [${result.code}]`);
  }
}

export function printCliFailure(error: unknown, json = false): void {
  const message = error instanceof Error ? error.message : "Unexpected CLI error";
  if (json) {
    console.error(JSON.stringify({ ok: false, code: "CLI_OPERATION_FAILED", message }));
  } else {
    console.error(`✘ ${message}`);
  }
}
