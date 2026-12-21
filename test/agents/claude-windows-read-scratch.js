import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { realpath } from "node:fs/promises";
import { win32 } from "node:path";
import { promisify } from "node:util";

import { openWindowsStateFilesystem } from "../../src/platform/windows/filesystem.js";
import { READ_CHUNK } from "../../src/platform/windows/filesystem-host.js";
import {
  BOOTSTRAP_SCRIPT,
  kernel32Prelude,
  resolveWindowsPowerShell,
} from "../../src/platform/windows/process-facts/powershell.js";
import { workspaceInspection } from "../../src/platform/index.js";
import {
  NativeWitnessError,
  observeWitness,
  witness,
} from "./claude-native-fixture.js";
import {
  SCENARIO,
  isDrivePath,
  windowsSystemEnvironment,
} from "./claude-windows-read-fixture.js";

const execute = promisify(execFile);
const MAX_PATH = 260;

const SCRATCH_POLICY = String.raw`
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { exit 21 }
$ErrorActionPreference = 'Stop'
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$principal = [Security.Principal.SecurityIdentifier]
$inherit = [Security.AccessControl.InheritanceFlags]'ObjectInherit, ContainerInherit'
function Attributes($path) {
  try { [IO.File]::GetAttributes($path) }
  catch {
    $cause = $_.Exception.GetBaseException()
    if ($cause -isnot [IO.FileNotFoundException] -and
        $cause -isnot [IO.DirectoryNotFoundException]) { throw }
  }
}
function Directory($path) {
  for ($current = [IO.DirectoryInfo]::new($path); $null -ne $current; $current = $current.Parent) {
    $attributes = Attributes $current.FullName
    if ($null -eq $attributes -or !($attributes -band [IO.FileAttributes]::Directory) -or
        ($attributes -band [IO.FileAttributes]::ReparsePoint)) { exit 21 }
  }
}
function Check-Acl($path, $protected) {
  Directory $path
  $acl = [IO.Directory]::GetAccessControl($path)
  $rules = @($acl.GetAccessRules($true, $true, $principal))
  if (!$acl.AreAccessRulesCanonical -or ($protected -and !$acl.AreAccessRulesProtected) -or
      $acl.GetOwner($principal) -ne $sid -or $rules.Count -ne 1 -or
      $rules[0].IdentityReference -ne $sid -or ($protected -and $rules[0].IsInherited) -or
      $rules[0].AccessControlType -ne 'Allow' -or
      $rules[0].FileSystemRights -ne 'FullControl' -or
      $rules[0].InheritanceFlags -ne $inherit -or
      $rules[0].PropagationFlags -ne 'None') { exit 21 }
}
$parent = $env:FIXTURE_PARENT
$root = $env:FIXTURE_ROOT
$drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($parent))
if ($drive.DriveType -ne 'Fixed' -or $drive.DriveFormat -cne 'NTFS') { exit 21 }
Check-Acl $parent $true
if ($env:FIXTURE_OPERATION -eq 'parent') { exit 0 }
Check-Acl $root $true
foreach ($child in ($env:FIXTURE_CHILDREN -split '\|')) {
  if ($child) { Check-Acl ([IO.Path]::Combine($root, $child)) $false }
}
if ($env:FIXTURE_OPERATION -ne 'startup') { exit 0 }
try {
  for ($cwd = [IO.DirectoryInfo]::new([IO.Path]::Combine($root, 'native'));
       $null -ne $cwd; $cwd = $cwd.Parent) {
    Directory $cwd.FullName
    $control = [IO.Path]::Combine($cwd.FullName, '.claude')
    if ($null -ne (Attributes $control)) {
      Directory $control
      foreach ($name in @('settings.json', 'settings.local.json')) {
        if ($null -ne (Attributes ([IO.Path]::Combine($control, $name)))) { exit 22 }
      }
    }
    if ($null -ne (Attributes ([IO.Path]::Combine($cwd.FullName, '.mcp.json')))) { exit 22 }
  }
} catch { exit 23 }
try {
  $programFiles = [Environment]::GetFolderPath('ProgramFiles', 'DoNotVerify')
  if (!$programFiles) { exit 25 }
  Directory $programFiles
  $managed = [IO.Path]::Combine($programFiles, 'ClaudeCode')
  if ($null -ne (Attributes $managed)) {
    Directory $managed
    foreach ($name in @('managed-settings.json', 'managed-settings.d', 'managed-mcp.json')) {
      if ($null -ne (Attributes ([IO.Path]::Combine($managed, $name)))) { exit 24 }
    }
  }
  foreach ($hive in @([Microsoft.Win32.Registry]::LocalMachine, [Microsoft.Win32.Registry]::CurrentUser)) {
    $key = $hive.OpenSubKey('SOFTWARE\Policies\ClaudeCode')
    if ($null -ne $key) {
      try { if ($key.GetValueNames() -icontains 'Settings') { exit 24 } }
      finally { $key.Dispose() }
    }
  }
} catch { exit 25 }
`;

// Keep every directory held against replacement during traversal and apply
// deletion to the opened objects. A failed inventory performs no deletion.
const REMOVE_SCRATCH = String.raw`
param($reader, $writer, $encoding, $state)
$Marshal = [Runtime.InteropServices.Marshal]
${kernel32Prelude({
  CreateFileW: ["H", "H", "D", "D", "H", "D", "D", "H"],
  GetFinalPathNameByHandleW: ["D", "H", "H", "D", "D"],
  GetFileInformationByHandleEx: ["B", "H", "D", "H", "D"],
  SetFileInformationByHandle: ["B", "H", "D", "H", "D"],
  CloseHandle: ["B", "H"],
})}
$zero = [IntPtr]::Zero
$invalid = [IntPtr](-1)
$buffer = $zero
$page = $zero
$pageSize = 65536
$recordSize = 88 # FILE_ID_EXTD_DIR_INFO.FileName offset
$blankPage = [byte[]]::new($pageSize)
$invalidNameChars = [IO.Path]::GetInvalidFileNameChars()
$expected = ConvertFrom-Json $env:FIXTURE_BINDINGS
$cachePrefix = $env:FIXTURE_CACHE_DIRECTORY + '\'
$seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$handles = [Collections.Generic.List[IntPtr]]::new()
$directories = [Collections.Generic.Queue[object]]::new()
function Read-FileId($address, [int]$offset) {
  '{0:x16}{1:x16}' -f $Marshal::ReadInt64($address, $offset + 8), $Marshal::ReadInt64($address, $offset)
}
function Collect([string]$path, $parentVolume, $entryId, [bool]$entryIsDirectory) {
  if ($handles.Count -ge 4096) { throw 'Scratch inventory limit.' }
  $literal = '\\?\' + $path
  if ($literal.Length -ge 32767) { throw 'Scratch path limit.' }
  $name = $Marshal::StringToHGlobalUni($literal)
  try {
    # DELETE, FILE_READ_ATTRIBUTES and FILE_LIST_DIRECTORY, share read only.
    # OPEN_EXISTING, BACKUP_SEMANTICS and OPEN_REPARSE_POINT.
    $handle = (Invoke-Native CreateFileW $name 0x10081 1 $zero 3 0x02200000 $zero)[0]
  } finally { $Marshal::FreeHGlobal($name) }
  if ($handle -eq $invalid) { throw 'Scratch entry unavailable.' }
  $handles.Add($handle)
  $length = (Invoke-Native GetFinalPathNameByHandleW $handle $buffer 32768 0)[0]
  if ($length -eq 0 -or $length -ge 32768 -or
      -not [string]::Equals($Marshal::PtrToStringUni($buffer, $length), $literal,
        [StringComparison]::OrdinalIgnoreCase)) { throw 'Scratch path changed.' }
  if ((Invoke-Native GetFileInformationByHandleEx $handle 0 $buffer 40)[0] -eq 0) {
    throw 'Scratch attributes unavailable.'
  }
  $attributes = $Marshal::ReadInt32($buffer, 32)
  $created = $Marshal::ReadInt64($buffer, 0)
  if (($attributes -band 0x400) -ne 0) { throw 'Scratch reparse point.' }
  $isDirectory = ($attributes -band 0x10) -ne 0
  if ((Invoke-Native GetFileInformationByHandleEx $handle 18 $buffer 24)[0] -eq 0) {
    throw 'Scratch identity unavailable.'
  }
  $volume = $Marshal::ReadInt64($buffer, 0)
  $fileId = Read-FileId $buffer 8
  if ($null -ne $entryId -and ($volume -ne $parentVolume -or
      $fileId -cne $entryId -or $isDirectory -ne $entryIsDirectory)) {
    throw 'Scratch entry changed during enumeration.'
  }
  $binding = $expected.PSObject.Properties[$path]
  if ($null -ne $binding) {
    $identity = '{0:x16}:{1}:{2}' -f $volume, $fileId, $created
    if (!$isDirectory -or $identity -cne $binding.Value) { throw 'Scratch identity changed.' }
    $null = $seen.Add($binding.Name)
  }
  if ($isDirectory) {
    $directories.Enqueue(@{ path = $path; handle = $handle; volume = $volume })
  }
}
function Collect-Children($directory) {
  $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
  $class = 20 # FileIdExtdDirectoryRestartInfo
  # Each successful page consumes new names, bounded by the handle cap and dot entries.
  while ($true) {
    # This API does not return a byte count. Clear old records before each page.
    $Marshal::Copy($blankPage, 0, $page, $pageSize)
    $call = Invoke-Native GetFileInformationByHandleEx $directory.handle $class $page $pageSize
    if ($call[0] -eq 0) {
      if ($call[1] -eq 18) { return } # ERROR_NO_MORE_FILES
      throw 'Scratch directory listing refused.'
    }
    $class = 19 # FileIdExtdDirectoryInfo
    $offset = 0
    do {
      $length = $Marshal::ReadInt32($page, $offset + 60)
      $next = $Marshal::ReadInt32($page, $offset)
      if ($length -lt 2 -or $length -gt 510 -or $length % 2 -ne 0 -or
          $offset + $recordSize + $length -gt $pageSize -or
          ($next -ne 0 -and ($next -lt $recordSize + $length -or $next % 8 -ne 0 -or
            $next -gt $pageSize - $offset - $recordSize))) {
        throw 'Scratch directory record is malformed.'
      }
      $name = $Marshal::PtrToStringUni([IntPtr]::Add($page, $offset + $recordSize), $length / 2)
      if (!$names.Add($name)) { throw 'Scratch directory name was duplicated.' }
      if ($name -cne '.' -and $name -cne '..') {
        if ($name.IndexOfAny($invalidNameChars) -ge 0 -or $name.EndsWith('.') -or $name.EndsWith(' ')) {
          throw 'Scratch directory name is invalid.'
        }
        $attributes = $Marshal::ReadInt32($page, $offset + 56)
        if (($attributes -band 0x400) -ne 0) { throw 'Scratch reparse point.' }
        $fileId = Read-FileId $page ($offset + 72)
        Collect ($directory.path + '\' + $name) $directory.volume $fileId (($attributes -band 0x10) -ne 0)
      }
      $offset += $next
    } while ($next -ne 0)
  }
}
try {
  $buffer = $Marshal::AllocHGlobal(65536)
  $page = $Marshal::AllocHGlobal($pageSize)
  Collect $env:FIXTURE_ROOT $null $null $true
  $longestCacheDirectory = 0
  while ($directories.Count -gt 0) {
    $directory = $directories.Dequeue()
    Collect-Children $directory
    if ($directory.path.StartsWith($cachePrefix, [StringComparison]::OrdinalIgnoreCase)) {
      $longestCacheDirectory = [Math]::Max($longestCacheDirectory, $directory.path.Length)
    }
  }
  if ($seen.Count -ne @($expected.PSObject.Properties).Count) { throw 'Scratch binding missing.' }
  if ($longestCacheDirectory -le ${MAX_PATH}) { throw 'Long Claude cache directory was not listed.' }
  # Every child was opened after its parent. Reverse order retires leaves first.
  for ($i = $handles.Count - 1; $i -ge 0; $i--) {
    $Marshal::WriteByte($buffer, 1)
    if ((Invoke-Native SetFileInformationByHandle $handles[$i] 4 $buffer 1)[0] -eq 0) {
      throw 'Scratch deletion refused.'
    }
    $closed = (Invoke-Native CloseHandle $handles[$i])[0]
    if ($closed -eq 0) { throw 'Scratch close refused.' }
    $handles[$i] = $zero
  }
  $writer.WriteLine($longestCacheDirectory)
  $writer.Flush()
  $state.code = 0
} finally {
  foreach ($handle in $handles) { if ($handle -ne $zero) { Close-Native $handle } }
  if ($page -ne $zero) { $Marshal::FreeHGlobal($page) }
  if ($buffer -ne $zero) { $Marshal::FreeHGlobal($buffer) }
}
`;

async function removeScratch(binding, originals, cacheDirectory) {
  return observeWitness(SCENARIO, "scratch-cleanup-unverified", async () => {
    const { parent, root, systemRoot } = binding;
    const session = await workspaceInspection.openSession();
    try {
      const anchor = await session.openDirectory(parent);
      if (nativeIdentity(await anchor.stat()) !== originals.get(parent))
        throw new Error();
      const host = resolveWindowsPowerShell();
      if (win32.relative(systemRoot, host.env.SystemRoot) !== "")
        throw new Error();
      const operation = execute(
        host.path,
        [
          "-NoProfile",
          "-NonInteractive",
          "-EncodedCommand",
          Buffer.from(BOOTSTRAP_SCRIPT, "utf16le").toString("base64"),
        ],
        {
          cwd: win32.join(systemRoot, "System32"),
          env: {
            ...host.env,
            FIXTURE_ROOT: root,
            FIXTURE_CACHE_DIRECTORY: cacheDirectory,
            FIXTURE_BINDINGS: JSON.stringify(
              Object.fromEntries(
                [...originals].filter(([path]) => path !== parent),
              ),
            ),
          },
          windowsHide: true,
          timeout: 15_000,
          maxBuffer: 64 * 1024,
        },
      );
      operation.child.stdin.on("error", () => {});
      operation.child.stdin.end(
        Buffer.from(REMOVE_SCRATCH).toString("base64") + "\n",
      );
      const { stdout } = await operation;
      await session.verify();
      if ((await anchor.metadata(win32.basename(root))) !== null)
        throw new Error();
      const length = Number(stdout.trim());
      if (!Number.isInteger(length) || length <= MAX_PATH || length >= 32767)
        throw new Error();
      return length;
    } finally {
      await session.close();
    }
  });
}

function nativeIdentity(stat) {
  return [
    stat.dev.toString(16).padStart(16, "0"),
    stat.ino.toString(16).padStart(32, "0"),
    stat.birthtimeNs / 100n + 116444736000000000n,
  ].join(":");
}

async function checkPolicy(
  { parent, root, systemRoot },
  operation,
  children = [],
) {
  try {
    const host = resolveWindowsPowerShell();
    if (win32.relative(systemRoot, host.env.SystemRoot) !== "")
      throw new Error();
    await execute(
      host.path,
      [
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        Buffer.from(SCRATCH_POLICY, "utf16le").toString("base64"),
      ],
      {
        cwd: win32.join(systemRoot, "System32"),
        env: {
          ...windowsSystemEnvironment(systemRoot),
          FIXTURE_PARENT: parent,
          FIXTURE_ROOT: root,
          FIXTURE_OPERATION: operation,
          FIXTURE_CHILDREN: children.join("|"),
        },
        windowsHide: true,
        timeout: 15_000,
        maxBuffer: 64 * 1024,
      },
    );
  } catch (error) {
    const reason = {
      22: "project-policy-present",
      23: "project-policy-unverifiable",
      24: "managed-policy-present",
      25: "managed-policy-unverifiable",
    }[error.code];
    throw new NativeWitnessError(
      SCENARIO,
      reason ?? "private-scratch-unverifiable",
    );
  }
}

async function assertIdentity(anchor, expected) {
  witness(
    SCENARIO,
    "private-scratch-unverifiable",
    nativeIdentity(await anchor.stat()) === expected,
  );
}

async function writeDiagnostic(directory, name, content) {
  const bytes = Buffer.from(content);
  const file = await directory.openState(name, "file", {
    access: "write",
    create: true,
  });
  try {
    for (let offset = 0; offset < bytes.length; offset += READ_CHUNK) {
      await file.stateWrite(
        offset,
        bytes.subarray(offset, offset + READ_CHUNK),
      );
    }
    await file.stateSync();
  } finally {
    await file.close();
  }
}

export function scratchSourceSession({ root, sourceIdentity }) {
  // Workspace uses the same session for its confined read. The original source
  // is already held in that session when Workspace resolves the request path.
  return async (...options) => {
    const session = await workspaceInspection.openSession(...options);
    try {
      const anchor = await session.openDirectory(win32.join(root, "source"));
      await assertIdentity(anchor, sourceIdentity);
      return session;
    } catch (error) {
      await session.close();
      throw error;
    }
  };
}

async function openBoundParent(session, path, identity) {
  const parent = await session.openDirectory(path);
  witness(
    SCENARIO,
    "private-scratch-unverifiable",
    nativeIdentity(session.openedStats(parent)) === identity,
  );
  return parent;
}

async function withBoundDiagnostics(binding, publish) {
  const { root, parentIdentity, rootIdentity, diagnosticsIdentity } = binding;
  const session = await openWindowsStateFilesystem();
  try {
    const parent = await openBoundParent(
      session,
      win32.dirname(root),
      parentIdentity,
    );
    const allocation = await parent.openState(
      win32.basename(root),
      "directory",
      { root: true },
    );
    await assertIdentity(allocation, rootIdentity);
    const diagnostics = await allocation.openState("diagnostics", "directory");
    await assertIdentity(diagnostics, diagnosticsIdentity);
    return await publish({
      writeDiagnostic: (name, content) =>
        writeDiagnostic(diagnostics, name, content),
    });
  } finally {
    await session.close();
  }
}

export function writeHostDiagnostic(binding, content) {
  return withBoundDiagnostics(binding, (writer) =>
    writer.writeDiagnostic("read-host.private.json", content),
  );
}

// Cleanup can remove any part of the original tree. Allocate independently
// under the same verified private parent, using the captures still in memory.
async function retainFailureDiagnostics(binding, parentIdentity, publish) {
  const session = await openWindowsStateFilesystem();
  try {
    const parent = await openBoundParent(
      session,
      binding.parent,
      parentIdentity,
    );
    await checkPolicy(binding, "parent");
    const name = `claude-read-diagnostics-${randomUUID()}`;
    const directory = await parent.openState(name, "directory", {
      root: true,
      create: true,
    });
    await directory.verifyState();
    await publish(
      {
        writeDiagnostic: (file, content) =>
          writeDiagnostic(directory, file, content),
      },
      true,
    );
    return win32.join(binding.parent, name);
  } finally {
    // Publication has its own held write and flush proof. A close refusal
    // leaves that evidence in place and the caller already has a primary failure.
    await session.close().catch(() => {});
  }
}

export async function preparePrivateScratch({ parent, checkout, systemRoot }) {
  const canonicalParent = await observeWitness(
    SCENARIO,
    "private-scratch-unverifiable",
    () => realpath(parent),
  );
  const relative = win32.relative(checkout, canonicalParent);
  witness(
    SCENARIO,
    "private-scratch-unverifiable",
    isDrivePath(parent) &&
      win32.relative(parent, canonicalParent) === "" &&
      (win32.isAbsolute(relative) ||
        relative === ".." ||
        relative.startsWith("..\\")),
  );

  const root = win32.join(parent, `claude-read-${randomUUID()}`);
  const binding = { parent, root, systemRoot };
  const names = {
    cwd: "native",
    home: "home",
    config: "config",
    temp: "temp",
    appdata: "appdata",
    localAppdata: "local-appdata",
    source: "source",
    diagnostics: "diagnostics",
  };
  const children = Object.values(names);
  const paths = Object.fromEntries(
    Object.entries(names).map(([key, name]) => [key, win32.join(root, name)]),
  );
  const originals = new Map();
  return observeWitness(SCENARIO, "private-scratch-unverifiable", async () => {
    const session = await openWindowsStateFilesystem();
    try {
      const parentAnchor = await session.openDirectory(parent);
      originals.set(parent, nativeIdentity(session.openedStats(parentAnchor)));
      await checkPolicy(binding, "parent");
      const allocation = await parentAnchor.openState(
        win32.basename(root),
        "directory",
        {
          root: true,
          create: true,
        },
      );
      originals.set(root, nativeIdentity(await allocation.stat()));
      await allocation.verifyState();
      const anchors = new Map();
      for (const [key, name] of Object.entries(names)) {
        const child = await allocation.openState(name, "directory", {
          create: true,
        });
        anchors.set(key, child);
        originals.set(paths[key], nativeIdentity(await child.stat()));
      }

      async function verify(startup = false) {
        await checkPolicy(binding, startup ? "startup" : "verify", children);
        await observeWitness(
          SCENARIO,
          "private-scratch-unverifiable",
          async () => {
            await allocation.verifyState();
            for (const anchor of anchors.values()) await anchor.verifyState();
          },
        );
      }
      await verify();

      const custody = new AbortController();
      void session.retired.then(() => {
        custody.abort(
          new NativeWitnessError(SCENARIO, "private-scratch-unverifiable"),
        );
      });
      const hostBinding = Object.freeze({
        root,
        parentIdentity: originals.get(parent),
        rootIdentity: originals.get(root),
        sourceIdentity: originals.get(paths.source),
        diagnosticsIdentity: originals.get(paths.diagnostics),
      });
      const diagnostics = anchors.get("diagnostics");
      const writer = {
        writeDiagnostic: (name, content) =>
          writeDiagnostic(diagnostics, name, content),
      };
      let closing = false;
      function close() {
        closing = true;
        return session.close();
      }
      return Object.freeze({
        root,
        ...paths,
        ...writer,
        signal: custody.signal,
        verify,
        async withFailureDiagnostics(publish) {
          if (!closing && !custody.signal.aborted) {
            try {
              await diagnostics.verifyState();
              await publish(writer, false);
              return paths.diagnostics;
            } catch {
              // Preserve any files already written and use the fresh allocation
              // for a complete copy.
            }
          }
          return retainFailureDiagnostics(
            binding,
            hostBinding.parentIdentity,
            publish,
          );
        },
        close,
        async remove() {
          await verify();
          await close();
          // The pinned Windows image creates this cache under LOCALAPPDATA.
          const cacheDirectory = win32.join(
            paths.localAppdata,
            "claude-cli-nodejs",
            "Cache",
          );
          return removeScratch(binding, originals, cacheDirectory);
        },
        hostBinding,
      });
    } catch (error) {
      await session.close();
      throw error;
    }
  });
}
