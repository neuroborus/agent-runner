import { lstat, realpath } from "node:fs/promises";
import { win32 } from "node:path";

import { resolveWindowsDirectory } from "./process-facts/index.js";
import { runQueryHostScript } from "./query-host-script.js";
import {
  STOCK_DLL_NAME,
  STOCK_DLL_NAMES,
  STOCK_GIT_BIN,
} from "./query-stock-directory.js";
import { workspaceInspection } from "./workspace-inspection.js";

const IMAGE_LIMIT = 128 * 1024 * 1024;
const MAX_IMAGES = 32;

function invalidImage() {
  return new Error("The Windows query image or its imports cannot be bound.");
}

// The stock x64 payloads have PE32+ import tables. Resolve relative virtual
// addresses through the on-disk sections, never by loading the image.
function imports(bytes) {
  function check(condition) {
    if (!condition) throw invalidImage();
  }
  const u16 = (offset) => bytes.readUInt16LE(offset);
  const u32 = (offset) => bytes.readUInt32LE(offset);
  check(u16(0) === 0x5a4d);
  const pe = u32(60);
  check(u32(pe) === 0x4550 && u16(pe + 4) === 0x8664);
  const sections = u16(pe + 6);
  const size = u16(pe + 20);
  const header = pe + 24;
  check(sections > 0 && sections <= 96 && size >= 112 && u16(header) === 0x20b);
  const table = header + size;
  check(table + sections * 40 <= bytes.length);
  const directoryCount = u32(header + 108);
  check(112 + directoryCount * 8 <= size);
  const ranges = Array.from({ length: sections }, (_, index) => {
    const start = table + index * 40;
    const rva = u32(start + 12);
    const length = u32(start + 16);
    const offset = u32(start + 20);
    check(offset + length <= bytes.length);
    return { rva, length, offset };
  });

  function section(rva, length) {
    const matches = ranges.filter(
      (range) => rva >= range.rva && rva + length <= range.rva + range.length,
    );
    check(matches.length === 1);
    const range = matches[0];
    return {
      start: range.offset + rva - range.rva,
      end: range.offset + range.length,
    };
  }

  const names = new Set();
  for (const [index, width, nameOffset] of [
    [1, 20, 12],
    [13, 32, 4],
  ]) {
    if (directoryCount <= index) continue;
    const descriptor = header + 112 + index * 8;
    const rva = u32(descriptor);
    const length = u32(descriptor + 4);
    if (rva === 0 && length === 0) continue;
    check(rva !== 0 && length >= width);
    const { start } = section(rva, length);
    let terminated = false;
    for (
      let offset = start;
      offset + width <= start + Math.min(length, 256 * width);
      offset += width
    ) {
      const row = bytes.subarray(offset, offset + width);
      if (row.every((value) => value === 0)) {
        terminated = true;
        break;
      }
      if (index === 13) check(u32(offset) === 1); // delay imports use RVAs
      const name = section(u32(offset + nameOffset), 1);
      const end = bytes.indexOf(0, name.start);
      check(end > name.start && end < name.end && end - name.start <= 128);
      const value = bytes.toString("latin1", name.start, end).toLowerCase();
      check(/^[a-z0-9][a-z0-9_.-]*\.dll$/u.test(value));
      names.add(value);
    }
    check(terminated);
  }
  return names;
}

// Bind the machine installation independently of the caller's gitBinary,
// environment, current directory, and per-user registry. The operator
// verifies this installation on the native acceptance host.
const BIND_STOCK_GIT = String.raw`
$ErrorActionPreference = 'Stop'
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { exit 2 }
$machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
try {
  $key = $machine.OpenSubKey('SOFTWARE\GitForWindows', $false)
  if ($null -eq $key) { exit 2 }
  try {
    $root = $key.GetValue('InstallPath', $null, 'DoNotExpandEnvironmentNames')
    if ($root -isnot [string] -or $root.Length -eq 0) { exit 2 }
    [Console]::Write([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($root)))
  } finally { $key.Dispose() }
} finally { $machine.Dispose() }
`;

async function stockGitPath(binary, excluded) {
  // Reject an explicit live-tree path even before reading the machine binding.
  if (binary !== "git") {
    if (!/^[a-z]:[\\/]/iu.test(binary)) throw invalidImage();
    if (
      excluded.some(({ path }) =>
        workspaceInspection.paths.withinIgnoringCase(
          path,
          win32.normalize(binary),
        ),
      )
    )
      throw new Error(
        "Windows Git image source overlaps live repository paths.",
      );
  }
  const encoded = await runQueryHostScript(BIND_STOCK_GIT);
  const bytes = Buffer.from(encoded, "base64");
  if (bytes.length % 2 !== 0 || bytes.toString("base64") !== encoded)
    throw invalidImage();
  const configured = bytes.toString("utf16le");
  if (!/^[a-z]:[\\/]/iu.test(configured)) throw invalidImage();
  const root = await realpath(configured);
  if (win32.normalize(configured).toUpperCase() !== root.toUpperCase())
    throw invalidImage();
  const native = win32.join(root, STOCK_GIT_BIN, "git.exe");
  const redirector = win32.join(root, "cmd", "git.exe");
  if (
    binary !== "git" &&
    ![native, redirector].some(
      (image) => image.toUpperCase() === win32.normalize(binary).toUpperCase(),
    )
  )
    throw new Error(
      "Windows Git image source does not match the machine installation.",
    );
  const path = await realpath(native);
  if (path.toUpperCase() !== native.toUpperCase()) throw invalidImage();
  return path;
}

async function isSystemImport(system32, name) {
  if (/^(?:api|ext)-ms-win-/u.test(name)) return true;
  const path = win32.join(system32, name);
  try {
    return (
      (await realpath(path)).toUpperCase() === path.toUpperCase() &&
      (await lstat(path)).isFile()
    );
  } catch (cause) {
    if (cause?.code !== "ENOENT") throw cause;
    return false;
  }
}

export async function collectQueryImages(
  binary,
  { excluded, openOutside, probe, signal, openFixtureSource },
) {
  const windowsDirectory = resolveWindowsDirectory();
  const system32 = win32.join(windowsDirectory, "System32");
  const source = probe
    ? await realpath(process.execPath)
    : await stockGitPath(binary, excluded);
  const sourceDirectory = win32.dirname(source);
  const directory = await openOutside(sourceDirectory);
  if (!probe) await directory.proveProtectedImageSource();
  const prefix = probe ? "distribution" : `distribution/${STOCK_GIT_BIN}`;
  const images = new Map();
  let remainingBytes = IMAGE_LIMIT;

  async function collect(name) {
    if (images.size >= MAX_IMAGES) throw invalidImage();
    const file = await directory.openFile(name);
    if (!probe) await file.proveProtectedImageSource();
    // Stock Git images can have installation hard links. The held canonical
    // source still verifies its count, identity and bytes.
    const sourceRead = await file.read({
      maxBytes: remainingBytes,
      links: probe ? "single" : "any",
    });
    if (sourceRead.stats.nlink === 0n) throw invalidImage();
    let { bytes } = sourceRead;
    const manifestName = name.toLowerCase();
    if (openFixtureSource !== undefined && manifestName === STOCK_DLL_NAME) {
      // The focused fixture adds an exact disposable stand-in to this same
      // source sweep. Keep the protected installation bound independently.
      const copy = await openFixtureSource();
      const observed = await copy.read({
        maxBytes: bytes.length,
        links: "any",
      });
      if (!observed.bytes.equals(bytes) || observed.stats.nlink !== 1n)
        throw invalidImage();
      bytes = observed.bytes;
    }
    remainingBytes -= bytes.length;
    images.set(manifestName, {
      path: `${prefix}/${name}`,
      bytes,
      kind: "image",
      ...(!probe &&
        STOCK_DLL_NAMES.includes(manifestName) && {
          stockName: manifestName,
        }),
    });
    for (const dependency of imports(bytes)) {
      signal?.throwIfAborted();
      if (
        images.has(dependency) ||
        (await isSystemImport(system32, dependency))
      )
        continue;
      const { entry } = await directory.queryRoutingName(dependency);
      if (entry?.kind !== "file" || entry.name.toLowerCase() !== dependency)
        throw invalidImage();
      await collect(entry.name);
    }
  }

  const basename = win32.basename(source);
  await collect(basename);
  return {
    sourceDirectory,
    ...(probe ? {} : { stockDirectoryAnchor: directory }),
    system32,
    windowsDirectory,
    images: [...images.values()],
    executable: `${prefix}/${basename}`,
  };
}
