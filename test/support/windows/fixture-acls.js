import { win32 } from "node:path";

import { nativePrelude } from "../../../src/platform/windows/process-facts/index.js";
import {
  PROJECTION_BINDING_SCRIPT,
  PROJECTION_SIGNATURES,
} from "../../../src/platform/windows/query-file-binding.js";
import { observeNativeHost, runFixtureScript } from "./index.js";

const FILETIME_EPOCH = 116_444_736_000_000_000n;

// Fixture only. Set a protected DACL on the same no-follow handle that
// proved the recorded volume, 128-bit file ID, kind and creation time.
const ACL_SCRIPT = String.raw`
param($Reader, $Writer, $Encoding, $State)
Set-StrictMode -Version 2.0
$Marshal = [Runtime.InteropServices.Marshal]
$zero = [IntPtr]::Zero
${nativePrelude({
  kernel32: {
    ...PROJECTION_SIGNATURES,
    CloseHandle: ["B", "H"],
    SetFileInformationByHandle: ["B", "H", "D", "H", "D"],
    LocalFree: ["H", "H"],
  },
  advapi32: {
    SetSecurityInfo: ["D", "H", "D", "D", "H", "H", "H", "H"],
    GetSecurityInfo: ["D", "H", "D", "D", "H", "H", "H", "H", "H"],
    GetSecurityDescriptorLength: ["D", "H"],
  },
})}
${PROJECTION_BINDING_SCRIPT}

function Set-FixtureAcl($Handle, [string]$Rights, [string]$Flags) {
  $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new(
    "D:P(A;$Flags;$Rights;;;$account)")
  $acl = $descriptor.DiscretionaryAcl
  $bytes = [byte[]]::new($acl.BinaryLength)
  $acl.GetBinaryForm($bytes, 0)
  $buffer = $Marshal::AllocHGlobal($bytes.Length)
  try {
    $Marshal::Copy($bytes, 0, $buffer, $bytes.Length)
    # SE_FILE_OBJECT, PROTECTED_DACL_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION.
    if ((Invoke-Native SetSecurityInfo $Handle 1 0x80000004L $zero $zero $buffer $zero)[0] -ne 0) {
      throw 'Fixture DACL update failed.'
    }
  } finally { $Marshal::FreeHGlobal($buffer) }
}

function Assert-PrivateDacl($Handle, [bool]$Directory) {
  $out = $Marshal::AllocHGlobal(8)
  $descriptor = $zero
  try {
    $Marshal::WriteIntPtr($out, $zero)
    $status = (Invoke-Native GetSecurityInfo $Handle 1 5 $zero $zero $zero $zero $out)[0]
    $descriptor = $Marshal::ReadIntPtr($out)
    if ($status -ne 0 -or $descriptor -eq $zero) { throw 'Fixture DACL read failed.' }
    $length = (Invoke-Native GetSecurityDescriptorLength $descriptor)[0]
    $bytes = [byte[]]::new($length)
    $Marshal::Copy($descriptor, $bytes, 0, $length)
    $actual = [Security.AccessControl.RawSecurityDescriptor]::new($bytes, 0)
    $inherit = if ($Directory) { 'OICI' } else { '' }
    $expected = [Security.AccessControl.RawSecurityDescriptor]::new(
      ('O:' + $account + "D:P(A;$inherit;FA;;;$account)"))
    $actualAcl = [byte[]]::new($actual.DiscretionaryAcl.BinaryLength)
    $expectedAcl = [byte[]]::new($expected.DiscretionaryAcl.BinaryLength)
    $actual.DiscretionaryAcl.GetBinaryForm($actualAcl, 0)
    $expected.DiscretionaryAcl.GetBinaryForm($expectedAcl, 0)
    if ($actual.Owner.Value -cne $account -or
        ($actual.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -eq 0 -or
        [Convert]::ToBase64String($actualAcl) -cne [Convert]::ToBase64String($expectedAcl)) {
      throw 'Fixture private DACL changed.'
    }
  } finally {
    if ($descriptor -ne $zero) { $null = Invoke-Native LocalFree $descriptor }
    $Marshal::FreeHGlobal($out)
  }
}

$inputRecord = ConvertFrom-Json -InputObject ($Reader.ReadLine())
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$basic = $Marshal::AllocHGlobal(40)
$id = $Marshal::AllocHGlobal(24)
$parents = [Collections.Generic.List[IntPtr]]::new()
try {
  $account = $identity.User.Value
  if ($inputRecord.mode -ceq 'restore-entry') {
    if ($inputRecord.parents.Count -eq 0) { throw 'Fixture restore has no parent bindings.' }
    foreach ($parent in $inputRecord.parents) {
      # FILE_LIST_DIRECTORY participates in sharing, so these handles deny DELETE.
      $handle = (Open-BoundProjectionEntry $parent 0x81)[0]
      if ($handle -eq $zero) { throw 'Fixture restore parent could not be held.' }
      $parents.Add($handle)
    }
  }
  foreach ($target in $inputRecord.targets) {
    if ($inputRecord.mode -ceq 'restore-entry') {
      # Hold the verified leaf against deletion as well. Restore only this entry.
      $handle = (Open-BoundProjectionEntry $target 0x60081)[0]
      if ($handle -eq $zero) { throw 'Fixture restore binding could not be opened.' }
      try { Set-FixtureAcl $handle 'FA' '' }
      finally {
        if ((Invoke-Native CloseHandle $handle)[0] -eq 0) { throw 'Fixture target retirement failed.' }
      }
      continue
    }
    $name = $Marshal::StringToHGlobalUni($target.path)
    try {
      # READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES, share all, OPEN_EXISTING,
      # FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT.
      $access = switch -CaseSensitive ($inputRecord.mode) {
        'private' { 0x20080 }
        'remove-alias' { 0x10080 }
        default { 0x60080 }
      }
      $handle = (Invoke-Native CreateFileW $name $access 7 $zero 3 0x02200000 $zero)[0]
      if ($handle -eq [IntPtr](-1)) { throw 'Fixture target open failed.' }
      try {
        if ((Invoke-Native GetFileInformationByHandleEx $handle 0 $basic 40)[0] -eq 0 -or
            (Invoke-Native GetFileInformationByHandleEx $handle 18 $id 24)[0] -eq 0) {
          throw 'Fixture target observation failed.'
        }
        $volume = $Marshal::ReadInt64($id, 0).ToString('x16')
        $fileId = $Marshal::ReadInt64($id, 16).ToString('x16') + $Marshal::ReadInt64($id, 8).ToString('x16')
        $flags = $Marshal::ReadInt32($basic, 32) -band 0x410
        if ($volume -cne $target.volume -or $fileId -cne $target.fileId -or
            $Marshal::ReadInt64($basic, 0).ToString() -cne $target.creationTime -or
            $flags -ne $(if ($target.directory) { 0x10 } else { 0 })) {
          throw 'Fixture target binding changed.'
        }
        switch -CaseSensitive ($inputRecord.mode) {
          'private' { Assert-PrivateDacl $handle $target.directory }
          'remove-alias' {
            # FileDispositionInfo, on the same no-follow DELETE handle.
            $Marshal::WriteInt32($basic, 1)
            if ((Invoke-Native SetFileInformationByHandle $handle 4 $basic 4)[0] -eq 0) {
              throw 'Fixture alias disposition failed.'
            }
          }
          'seal' { Set-FixtureAcl $handle '0x1200a9' '' }
          'restore' {
            # FileStandardInfo: refuse a new alias before changing a file DACL.
            if (-not $target.directory -and
                ((Invoke-Native GetFileInformationByHandleEx $handle 1 $basic 24)[0] -eq 0 -or
                $Marshal::ReadInt32($basic, 16) -ne 1)) {
              throw 'Fixture target has no single-link proof.'
            }
            $inherit = if ($target.directory) { 'OICI' } else { '' }
            Set-FixtureAcl $handle 'FA' $inherit
          }
          'drift' {
            Set-FixtureAcl $handle 'FA' ''
            Set-FixtureAcl $handle '0x1200a9' ''
          }
          default { throw 'Unknown fixture DACL operation.' }
        }
      } finally {
        if ((Invoke-Native CloseHandle $handle)[0] -eq 0) { throw 'Fixture target retirement failed.' }
      }
    } finally { $Marshal::FreeHGlobal($name) }
  }
  $State.code = 0
} finally {
  for ($i = $parents.Count - 1; $i -ge 0; $i--) { Close-Native $parents[$i] }
  $Marshal::FreeHGlobal($id)
  $Marshal::FreeHGlobal($basic)
  $identity.Dispose()
}
`;

export function fixtureTarget(session, anchor, stats) {
  const { dev, ino, birthtimeNs } = stats;
  return {
    path: win32.toNamespacedPath(session.anchorPath(anchor)),
    directory: stats.isDirectory(),
    volume: dev.toString(16).padStart(16, "0"),
    fileId: ino.toString(16).padStart(32, "0"),
    creationTime: String(birthtimeNs / 100n + FILETIME_EPOCH),
  };
}

export async function fixtureTreeTargets(
  session,
  payloads,
  name,
  access = "read",
) {
  const targets = [];
  async function collect(parent, name, kind) {
    const opened = await parent.openState(name, kind, { access });
    const anchor = opened.anchor ?? opened;
    try {
      const stat = access === "sealed" ? opened.stat : await anchor.stat();
      targets.push(fixtureTarget(session, anchor, stat));
      if (kind === "directory")
        for (const child of (await anchor.list()).entries)
          await collect(anchor, child.name, child.kind);
    } finally {
      await anchor.close();
    }
  }
  await collect(payloads, name, "directory");
  return targets;
}

export function runFixtureAclScript(mode, targets, timeout, parents) {
  return runFixtureScript(
    observeNativeHost,
    ACL_SCRIPT,
    JSON.stringify({ mode, targets, parents }) + "\n",
    timeout,
  );
}
