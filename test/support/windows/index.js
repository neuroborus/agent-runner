import assert from "node:assert/strict";
import { spawn as spawnChild } from "node:child_process";
import { win32 } from "node:path";

import {
  BOOTSTRAP_SCRIPT,
  nativePrelude,
  resolveWindowsPowerShell,
} from "../../../src/platform/windows/process-facts/index.js";

export async function within(promise, milliseconds, message) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(message)), milliseconds);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

export function observeNativeHost(child) {
  let finished = false;
  const closed = new Promise((resolve) => {
    child.once("close", (code) => {
      finished = true;
      resolve(code);
    });
  });
  // Keep the close listener in place even when spawn itself fails.
  child.on("error", () => {});
  return {
    child,
    closed,
    async ensureClosed() {
      if (finished) return;
      if (child.exitCode === null && child.signalCode === null) {
        try {
          child.kill();
        } catch {}
      }
      try {
        await within(
          closed,
          5_000,
          `Native host retirement was not verified (PID ${child.pid ?? "unknown"}).`,
        );
      } catch (error) {
        // Release the test's references so an unverified child cannot keep
        // the suite alive. The timeout remains a retirement failure.
        child.stdin?.destroy();
        child.stdout?.destroy();
        child.unref();
        throw Object.assign(error, {
          closeDiagnostic: "Native fixture host retirement was not verified.",
        });
      }
    },
  };
}

// Set only the fixture file's alternate name. Enable SeRestorePrivilege only
// in this disposable process, using the account's existing privilege.
const DOS_NAME_FIXTURE_SCRIPT = String.raw`
param($Reader, $Writer, $Encoding, $State)
Set-StrictMode -Version 2.0
$Marshal = [Runtime.InteropServices.Marshal]
$zero = [IntPtr]::Zero
${nativePrelude({
  kernel32: {
    CreateFileW: ["H", "H", "D", "D", "H", "D", "D", "H"],
    CloseHandle: ["B", "H"],
    SetFileShortNameW: ["B", "H", "H"],
    GetShortPathNameW: ["D", "H", "H", "D"],
  },
  ntdll: {
    RtlAdjustPrivilege: ["D", "D", "U", "U", "H"],
  },
})}

$file = $Marshal::StringToHGlobalUni($Reader.ReadLine())
$shortName = $Reader.ReadLine()
$short = $zero
$buffer = $zero
try {
  $short = $Marshal::StringToHGlobalUni($shortName)
  $capacity = 32768
  $buffer = $Marshal::AllocHGlobal($capacity * 2)
  # SE_RESTORE_PRIVILEGE (18), enabled on the fixture process token.
  $call = Invoke-Native RtlAdjustPrivilege 18 1 0 $buffer
  if ($call[0] -ne 0) { $State.code = 3; return }
  # DELETE | FILE_WRITE_ATTRIBUTES, exclusive, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS.
  $call = Invoke-Native CreateFileW $file 0x10080 0 $zero 3 0x02000000 $zero
  $handle = $call[0]
  if ($handle -eq [IntPtr](-1)) { $State.code = 4; return }
  try {
    $call = Invoke-Native SetFileShortNameW $handle $short
    if ($call[0] -eq 0) { $State.code = 5; return }
  } finally { Close-Native $handle }
  $call = Invoke-Native GetShortPathNameW $file $buffer $capacity
  $length = $call[0]
  if ($length -eq 0 -or $length -ge $capacity -or
    -not [string]::Equals([IO.Path]::GetFileName($Marshal::PtrToStringUni($buffer, [int]$length)),
      $shortName, [StringComparison]::Ordinal)) { $State.code = 6; return }
  $State.code = 0
} finally {
  $Marshal::FreeHGlobal($buffer)
  $Marshal::FreeHGlobal($short)
  $Marshal::FreeHGlobal($file)
}
`;

export async function runFixtureScript(
  observe,
  source,
  input = "",
  timeout = 10_000,
) {
  const host = resolveWindowsPowerShell();
  const { child, closed, ensureClosed } = observe(
    spawnChild(
      host.path,
      [
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        Buffer.from(BOOTSTRAP_SCRIPT, "utf16le").toString("base64"),
      ],
      {
        env: host.env,
        shell: false,
        stdio: ["pipe", "ignore", "ignore"],
        windowsHide: true,
      },
    ),
  );
  child.stdin.on("error", () => {});
  const script = Buffer.from(source, "utf8").toString("base64");
  try {
    child.stdin.end(`${script}\n${input}`);
    return await within(
      closed,
      timeout,
      "Filesystem fixture script did not retire.",
    );
  } finally {
    await ensureClosed();
  }
}

export async function assignDosName(observe, file, shortName) {
  assert.equal(
    await runFixtureScript(
      observe,
      DOS_NAME_FIXTURE_SCRIPT,
      `${win32.toNamespacedPath(file)}\n${shortName}\n`,
    ),
    0,
    "DOS-name fixture setup failed (3: privilege, 4: open, 5: assign, 6: verify).",
  );
}

// Apply FILE_CS_FLAG_CASE_SENSITIVE_DIR to an empty fixture directory and
// require a readback from FileCaseSensitiveInfo (class 23).
const CASE_SENSITIVE_FIXTURE_SCRIPT = String.raw`
param($Reader, $Writer, $Encoding, $State)
Set-StrictMode -Version 2.0
$Marshal = [Runtime.InteropServices.Marshal]
$zero = [IntPtr]::Zero
${nativePrelude({
  kernel32: {
    CreateFileW: ["H", "H", "D", "D", "H", "D", "D", "H"],
    CloseHandle: ["B", "H"],
    SetFileInformationByHandle: ["B", "H", "D", "H", "D"],
    GetFileInformationByHandleEx: ["B", "H", "D", "H", "D"],
  },
})}

$directory = $Marshal::StringToHGlobalUni($Reader.ReadLine())
$buffer = $Marshal::AllocHGlobal(4)
try {
  # FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES, share all, OPEN_EXISTING, BACKUP_SEMANTICS.
  $call = Invoke-Native CreateFileW $directory 0x180 7 $zero 3 0x02000000 $zero
  $handle = $call[0]
  if ($handle -eq [IntPtr](-1)) { $State.code = 3; return }
  try {
    $Marshal::WriteInt32($buffer, 1)
    $call = Invoke-Native SetFileInformationByHandle $handle 23 $buffer 4
    if ($call[0] -eq 0) { $State.code = 4; return }
    $Marshal::WriteInt32($buffer, 0)
    $call = Invoke-Native GetFileInformationByHandleEx $handle 23 $buffer 4
    if ($call[0] -eq 0 -or $Marshal::ReadInt32($buffer) -ne 1) {
      $State.code = 5; return
    }
    $State.code = 0
  } finally { Close-Native $handle }
} finally {
  $Marshal::FreeHGlobal($buffer)
  $Marshal::FreeHGlobal($directory)
}
`;

export async function enableCaseSensitivity(observe, directory) {
  assert.equal(
    await runFixtureScript(
      observe,
      CASE_SENSITIVE_FIXTURE_SCRIPT,
      `${win32.toNamespacedPath(directory)}\n`,
    ),
    0,
    "Case-sensitive fixture setup failed (3: open, 4: set, 5: verify).",
  );
}

// Test-owned files only. The DACL gives the restricted package group
// read-data on a child without granting it access on the parent.
export async function grantRestrictedPackageRead(path) {
  const script = String.raw`
param($Reader, $Writer, $Encoding, $State)
$leaf = $Reader.ReadLine()
$acl = [IO.File]::GetAccessControl($leaf)
$restricted = [Security.Principal.SecurityIdentifier]::new('S-1-15-2-2')
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($restricted, 'ReadData', 'Allow'))
[IO.File]::SetAccessControl($leaf, $acl)
$State.code = 0
`;
  assert.equal(
    await runFixtureScript(observeNativeHost, script, path + "\n"),
    0,
  );
}
