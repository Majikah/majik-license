import { mkdtemp, mkdir, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const projectRoot = resolve(fileURLToPath(new URL("..", import.meta.url)));
const npm = process.platform === "win32" ? "npm.cmd" : "npm";

function run(command, args, cwd) {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(command, args, {
      cwd,
      stdio: "inherit",
      shell: process.platform === "win32",
    });
    child.once("error", rejectPromise);
    child.once("exit", (code) => {
      if (code === 0) resolvePromise();
      else rejectPromise(new Error(`${command} ${args.join(" ")} exited with ${code}`));
    });
  });
}

const temporaryRoot = await mkdtemp(join(tmpdir(), "majik-license-package-smoke-"));
const packDirectory = join(temporaryRoot, "pack");
await mkdir(packDirectory, { recursive: true });

try {
  await run(npm, ["pack", "--pack-destination", packDirectory], projectRoot);
  const tarballs = (await readdir(packDirectory)).filter((name) => name.endsWith(".tgz"));
  if (tarballs.length !== 1) {
    throw new Error(`Expected exactly one npm tarball, found ${tarballs.length}`);
  }

  const consumerRoot = join(temporaryRoot, "consumer");
  await mkdir(consumerRoot, { recursive: true });
  await writeFile(
    join(consumerRoot, "package.json"),
    JSON.stringify({ private: true, type: "module" }, null, 2) + "\n",
    "utf8",
  );
  const tarballPath = join(packDirectory, tarballs[0]);
  await run(npm, ["install", "--no-audit", "--no-fund", tarballPath], consumerRoot);

  const importScript = `
    const entryPoints = [
      "@majikah/majik-license",
      "@majikah/majik-license/cli",
      "@majikah/majik-license/protocol",
      "@majikah/majik-license/protocol/v1",
      "@majikah/majik-license/utils",
      "@majikah/majik-license/cbor",
    ];
    for (const entryPoint of entryPoints) {
      await import(entryPoint);
      process.stdout.write("Imported " + entryPoint + "\\n");
    }
  `;
  await run(process.execPath, ["--input-type=module", "-e", importScript], consumerRoot);

  const executableSuffix = process.platform === "win32" ? ".cmd" : "";
  const binaryDirectory = join(consumerRoot, "node_modules", ".bin");
  await run(join(binaryDirectory, `mjklic${executableSuffix}`), ["--help"], consumerRoot);
  await run(join(binaryDirectory, `majik-license${executableSuffix}`), ["--help"], consumerRoot);
  process.stdout.write("\nPacked package install, exports, and CLI smoke tests passed.\n");
} finally {
  await rm(temporaryRoot, { recursive: true, force: true });
}
