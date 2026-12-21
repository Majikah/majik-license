#!/usr/bin/env node

import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";
import { createProgram, runProgram } from "./cli-core/program.js";
import { getPackageVersion } from "./cli-core/io.js";
import { printCliFailure } from "./cli-core/output.js";

export { createProgram, runProgram } from "./cli-core/program.js";

/** Production CLI entrypoint. Importing this file does not execute Commander. */
export async function main(argv: readonly string[] = process.argv): Promise<void> {
  const version = await getPackageVersion();
  await runProgram(createProgram({ version }), argv);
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
