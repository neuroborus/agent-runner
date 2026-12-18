import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";

import {
  BOOTSTRAP_SCRIPT,
  nativePrelude,
  resolveWindowsPowerShell,
} from "../../../src/platform/windows/process-facts/index.js";
import { QUERY_DESKTOP_SCRIPT } from "../../../src/platform/windows/query-desktop.js";
import { QUERY_LIBRARIES } from "../../../src/platform/windows/query-policy.js";
import { observeNativeHost, within } from "./index.js";

const SCRIPT = String.raw`
param($Reader, $Writer, $Encoding, $State)
Set-StrictMode -Version 2.0
$Marshal = [Runtime.InteropServices.Marshal]
$Zero = [IntPtr]::Zero
${nativePrelude({
  user32: QUERY_LIBRARIES.user32,
  advapi32: {
    GetSecurityInfo: QUERY_LIBRARIES.advapi32.GetSecurityInfo,
    GetSecurityDescriptorLength:
      QUERY_LIBRARIES.advapi32.GetSecurityDescriptorLength,
  },
  kernel32: { LocalFree: ["H", "H"] },
})}

$Buffers = [Collections.Generic.List[IntPtr]]::new()
function New-Buffer([int]$Size) {
  $pointer = $Marshal::AllocHGlobal($Size)
  $Buffers.Add($pointer)
  $Marshal::Copy([byte[]]::new($Size), 0, $pointer, $Size)
  return $pointer
}

function Refuse-QueryNative($Stage, $Status) { throw 'Fixture security readback failed.' }
${QUERY_DESKTOP_SCRIPT}

$Policy = @{ station = $Zero; desktop = $Zero; stage = ''; status = 0 }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try { $account = $identity.User.Value } finally { $identity.Dispose() }
$stationSd = [Security.AccessControl.RawSecurityDescriptor]::new("O:$($account)D:P(A;;0x000f037f;;;$($account))S:(ML;;NW;;;LW)")
$desktopSd = [Security.AccessControl.RawSecurityDescriptor]::new("O:$($account)D:P(A;;0x000f01ff;;;$($account))S:(ML;;NW;;;LW)")
$desktopName = $Marshal::StringToHGlobalUni('OwnedFixture')
try {
  $prior = (Invoke-Native GetProcessWindowStation)[0]
  $Policy.station = (Invoke-Native CreateWindowStationW $Zero 1 0x000f037f (New-UserObjectSecurity $stationSd))[0]
  if ($prior -eq $Zero -or $Policy.station -eq $Zero -or
      (Invoke-Native SetProcessWindowStation $Policy.station)[0] -eq 0) { throw 'Fixture station unavailable.' }
  try {
    $Policy.desktop = (Invoke-Native CreateDesktopW $desktopName $Zero $Zero 0 0x000f01ff (New-UserObjectSecurity $desktopSd))[0]
  } finally {
    if ((Invoke-Native SetProcessWindowStation $prior)[0] -eq 0 -or
        (Invoke-Native GetProcessWindowStation)[0] -ne $prior) { throw 'Fixture association was not restored.' }
  }
  $name = Get-UserObjectName $Policy.station
  function Assert-Fixture {
    if ([string]::IsNullOrEmpty($name) -or $Policy.desktop -eq $Zero -or
        -not (Test-UserObject $Policy.station $name $stationSd $true) -or
        -not (Test-UserObject $Policy.desktop 'OwnedFixture' $desktopSd $false)) { throw 'Fixture changed.' }
  }
  Assert-Fixture
  $Writer.WriteLine('held')
  $Writer.Flush()
  if ($Reader.ReadLine() -cne 'verify') { throw 'Fixture verification interrupted.' }
  Assert-Fixture
  Close-QueryDesktop
  $State.code = 0
} finally {
  Close-QueryDesktop
  $Marshal::FreeHGlobal($desktopName)
  foreach ($pointer in $Buffers) { $Marshal::FreeHGlobal($pointer) }
}
`.trim();

export async function withHeldDerivedStation(run) {
  const host = resolveWindowsPowerShell();
  const { child, closed, ensureClosed } = observeNativeHost(
    spawn(
      host.path,
      [
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        Buffer.from(BOOTSTRAP_SCRIPT, "utf16le").toString("base64"),
      ],
      { env: host.env, stdio: ["pipe", "pipe", "ignore"], windowsHide: true },
    ),
  );
  child.stdin.on("error", () => {});
  const lines = createInterface({ input: child.stdout });
  try {
    const replies = lines[Symbol.asyncIterator]();
    child.stdin.write(Buffer.from(SCRIPT, "utf8").toString("base64") + "\n");
    const ready = await within(
      replies.next(),
      10_000,
      "Fixture station setup timed out.",
    );
    assert.equal(ready.value, "held");
    try {
      return await run();
    } finally {
      child.stdin.end("verify\n");
      assert.equal(
        await within(closed, 10_000, "Fixture station cleanup timed out."),
        0,
      );
    }
  } finally {
    lines.close();
    await ensureClosed();
  }
}
