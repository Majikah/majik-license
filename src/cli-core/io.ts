import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

export async function readUtf8File(path: string): Promise<string> {
  return readFile(path, "utf8");
}

export async function readBinaryFile(path: string): Promise<Uint8Array> {
  return readFile(path);
}

export async function getPackageVersion(): Promise<string> {
  try {
    // dist/cli-core/io.js is two levels below the package root.
    const packagePath = new URL("../../package.json", import.meta.url);
    const text = await readFile(fileURLToPath(packagePath), "utf8");
    const manifest: unknown = JSON.parse(text);
    if (manifest && typeof manifest === "object" &&
        "version" in manifest && typeof manifest.version === "string") {
      return manifest.version;
    }
  } catch {
    // A source checkout or bundled CLI may not have package.json next to dist.
  }
  return "0.0.0-unknown";
}
