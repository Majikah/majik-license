import { spawnSync } from "node:child_process";

const npm = process.platform === "win32" ? "npm.cmd" : "npm";
const steps = [
  ["TypeScript source typecheck", ["run", "typecheck"]],
  ["TypeScript test typecheck", ["run", "typecheck:test"]],
  ["Complete Vitest regression suite", ["test"]],
  ["Dedicated seeded parser mutation suite", ["run", "test:fuzz"]],
  ["V8 coverage report", ["run", "test:coverage"]],
  ["Full dependency audit", ["audit", "--audit-level=high"]],
  ["Production dependency audit", ["audit", "--omit=dev", "--audit-level=high"]],
  ["Production TypeScript build", ["run", "build"]],
  ["Packed package dry run", ["pack", "--dry-run"]],
  ["Packed package install/import/CLI smoke test", ["run", "package:smoke"]],
];

for (const [label, args] of steps) {
  process.stdout.write(`\n=== ${label} ===\n`);
  const result = spawnSync(npm, args, {
    stdio: "inherit",
    shell: process.platform === "win32",
  });
  if (result.error) {
    process.stderr.write(`${label} could not start: ${result.error.message}\n`);
    process.exit(1);
  }
  if (result.status !== 0) {
    process.stderr.write(`${label} failed with exit code ${result.status ?? "unknown"}\n`);
    process.exit(result.status ?? 1);
  }
}

process.stdout.write("\nRelease validation commands completed successfully. Review the coverage report and record the exact commit/output in RELEASE_READINESS.md before publishing.\n");
