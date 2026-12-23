import { open, readFile, unlink } from "node:fs/promises";
import { fileURLToPath } from "node:url";

  /** Read a UTF-8 text file for draft or receipt input. */
export async function readUtf8File(path: string): Promise<string> {
  return readFile(path, "utf8");
}

  /** Read a binary license document from disk. */
export async function readBinaryFile(path: string): Promise<Uint8Array> {
  return readFile(path);
}

/**
 * Create a new private-permission output file without replacing an existing
 * license. A partial file is removed if the write or fsync fails.
 */
export async function writeBinaryFileExclusive(path: string, bytes: Uint8Array): Promise<void> {
  if (typeof path !== "string" || path.length === 0) {
    throw new TypeError("Output path must be a non-empty string");
  }
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0) {
    throw new TypeError("Binary output must be a non-empty Uint8Array");
  }

  const handle = await open(path, "wx", 0o600);
  let complete = false;
  try {
    await handle.writeFile(bytes);
    await handle.sync();
    complete = true;
  } finally {
    await handle.close();
    if (!complete) {
      await unlink(path).catch(() => undefined);
    }
  }
}

  /** Read the installed package version for CLI help output. */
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
