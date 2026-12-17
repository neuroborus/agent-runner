import { createJobHostScript } from "../../../src/platform/windows/job-host.js";
import { nativePrelude } from "../../../src/platform/windows/process-facts/index.js";

const LOCAL_FREE = ["H", "H"];
const profileEvidence = String.raw`
  # Read only. Inspect the per-user mapping and storage keys and both forms
  # of the package storage name. Other failures are never treated as absence.
  $local = [Environment]::GetFolderPath('LocalApplicationData')
  if ([string]::IsNullOrEmpty($local)) { throw 'Local application data unavailable.' }
  $packages = [IO.Path]::Combine($local, 'Packages')
  foreach ($leaf in @($request.name, $sid)) {
    try {
      $null = [IO.File]::GetAttributes([IO.Path]::Combine($packages, $leaf))
      return $false
    } catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] {}
  }
  $base = 'Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\'
  $locations = @(
    'Mappings\' + $sid
    'Storage\' + $sid
    'Storage\' + $request.name
  )
  foreach ($location in $locations) {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($base + $location, $false)
    if ($null -ne $key) { $key.Dispose(); return $false }
  }
  return $true
`;

export const PROFILE_SCRIPT = String.raw`
$ErrorActionPreference = 'Stop'
$Marshal = [Runtime.InteropServices.Marshal]
$request = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString(
  [Convert]::FromBase64String([Console]::ReadLine())))
function Test-ProfileAbsent($sid) {
  ${profileEvidence}
}
$sid = $request.sid
$errorCode = [uint32]0
if ($null -eq $sid) {
  ${nativePrelude({
    kernel32: { LocalFree: LOCAL_FREE, CloseHandle: ["B", "H"] },
    userenv: { DeriveAppContainerSidFromAppContainerName: ["D", "H", "H"] },
    advapi32: {
      ConvertSidToStringSidW: ["B", "H", "H"],
      FreeSid: ["H", "H"],
    },
  })}
  $name = $Marshal::StringToHGlobalUni($request.name)
  $buffer = $Marshal::AllocHGlobal(16)
  try {
    $call = Invoke-Native DeriveAppContainerSidFromAppContainerName $name $buffer
    $errorCode = $call[0]
    if ($errorCode -eq 0) {
      $pointer = $Marshal::ReadIntPtr($buffer)
      try {
        $call = Invoke-Native ConvertSidToStringSidW $pointer ([IntPtr]::Add($buffer, 8))
        if ($call[0] -eq 0) { throw 'SID could not be inspected.' }
        $text = $Marshal::ReadIntPtr($buffer, 8)
        try { $sid = $Marshal::PtrToStringUni($text) }
        finally { $null = Invoke-Native LocalFree $text }
      } finally { $null = Invoke-Native FreeSid $pointer }
    }
  } finally {
    $Marshal::FreeHGlobal($buffer)
    $Marshal::FreeHGlobal($name)
  }
}
$absent = $false
if ($errorCode -eq 0) { $absent = Test-ProfileAbsent $sid }
ConvertTo-Json -Compress -InputObject @{ sid = $sid; status = $errorCode; absent = $absent }
`;

const queryLibraries = {
  kernel32: { ReadFile: ["B", "H", "H", "D", "H", "H"] },
  kernelbase: { DeriveCapabilitySidsFromName: ["B", "H", "H", "H", "H", "H"] },
  advapi32: {
    AccessCheck: ["B", "H", "H", "D", "H", "H", "H", "H", "H"],
    DuplicateToken: ["B", "H", "D", "H"],
    EqualSid: ["B", "H", "H"],
    ImpersonateLoggedOnUser: ["B", "H"],
    SetThreadToken: ["B", "H", "H"],
  },
};

export function profilelessHost({ sid, decoy, isControl }) {
  // Package SID comes from the fixed derivation script. The decoy record is
  // data encoded separately from PowerShell syntax.
  const data = Buffer.from(JSON.stringify({ sid, decoy, isControl }), "utf8");
  const attributeStage = "profileless-attributes";
  const createStage = "profileless-create";
  return {
    setupStages: [attributeStage, createStage],
    script: createJobHostScript({
      queryLibraries,
      queryAttributeCount: isControl ? 1 : 2,
      queryAttributeStage: attributeStage,
      queryCreateStage: createStage,
      queryPolicy: String.raw`
$Profileless = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString(
  [Convert]::FromBase64String('${data.toString("base64")}')))
$Policy = @{ package = $Zero; capability = $Zero }

function Copy-Sid([string]$Text) {
  $identity = [Security.Principal.SecurityIdentifier]::new($Text)
  $bytes = [byte[]]::new($identity.BinaryLength)
  $identity.GetBinaryForm($bytes, 0)
  $pointer = New-Buffer $bytes.Length
  $Marshal::Copy($bytes, 0, $pointer, $bytes.Length)
  return $pointer
}

function Free-CapabilitySids($Sids, $Count) {
  if ($Sids -eq $Zero) { return }
  for ($i = 0; $i -lt $Count; $i++) {
    $null = Invoke-Native LocalFree ($Marshal::ReadIntPtr($Sids, 8 * $i))
  }
  $null = Invoke-Native LocalFree $Sids
}

function Add-QueryAttributes {
  $Policy.package = Copy-Sid $Profileless.sid
  $output = New-Buffer 32
  $name = $Marshal::StringToHGlobalUni('registryRead')
  try {
    $call = Invoke-Native DeriveCapabilitySidsFromName $name $output ([IntPtr]::Add($output, 8)) ([IntPtr]::Add($output, 16)) ([IntPtr]::Add($output, 24))
  } finally { $Marshal::FreeHGlobal($name) }
  if ($call[0] -eq 0) { return ,$call }
  $groups = $Marshal::ReadIntPtr($output)
  $capabilities = $Marshal::ReadIntPtr($output, 16)
  $count = Read-UInt32 $output 24
  try {
    if ($count -ne 1 -or $capabilities -eq $Zero) { return ,@(0, [uint32]13) }
    $binary = $Marshal::ReadIntPtr($capabilities)
    $capability = [Security.Principal.SecurityIdentifier]::new($binary)
    $Policy.capability = Copy-Sid $capability.Value
  } finally {
    Free-CapabilitySids $groups (Read-UInt32 $output 8)
    Free-CapabilitySids $capabilities $count
  }

  # SECURITY_CAPABILITIES references one x64 SID_AND_ATTRIBUTES with
  # SE_GROUP_ENABLED. These buffers outlive CreateProcessW.
  $entry = New-Buffer 16
  $Marshal::WriteIntPtr($entry, 0, $Policy.capability)
  $Marshal::WriteInt32($entry, 8, 4)
  $security = New-Buffer 24
  $Marshal::WriteIntPtr($security, 0, $Policy.package)
  $Marshal::WriteIntPtr($security, 8, $entry)
  $Marshal::WriteInt32($security, 16, 1)
  $call = Invoke-Native UpdateProcThreadAttribute $AttributeList 0 ([IntPtr]0x20009) $security ([IntPtr]24) $Zero $Zero
  if ($call[0] -eq 0) { return ,$call }
  if (-not $Profileless.isControl) {
    # PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY with OPT_OUT.
    $optOut = New-Buffer 4
    $Marshal::WriteInt32($optOut, 1)
    $call = Invoke-Native UpdateProcThreadAttribute $AttributeList 0 ([IntPtr]0x2000F) $optOut ([IntPtr]4) $Zero $Zero
    if ($call[0] -eq 0) { return ,$call }
  }
  return ,@(1, [uint32]0)
}

function Protect-QueryProjection {
  if ($Profileless.isControl) {
    # Use the same handle-bound ACL writer for the owned, single-link decoy.
    return (Protect-Projection @{ sid = 'S-1-15-2-1'; entries = @($Profileless.decoy) })
  }
  return (Protect-Projection @{ sid = $Profileless.sid; entries = $Restriction.entries })
}

function Start-QueryProcess($Strings) {
  return ,(Invoke-Native CreateProcessW $Strings[0] $Strings[1] $Zero $Zero $Inherit $flags $Strings[2] $Strings[3] $StartupBuffer $ProcessBuffer)
}

function Test-ReadGrant($Token, [string]$Sid) {
  # Match the access being measured, FILE_READ_DATA. The ordinary user
  # grant is identical in both DACLs. Only the package-side ACE changes.
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  try { $user = $identity.User.Value } finally { $identity.Dispose() }
  $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new(
    "O:SYG:SYD:P(A;;0x1;;;$user)(A;;0x1;;;$Sid)")
  $bytes = [byte[]]::new($descriptor.BinaryLength)
  $descriptor.GetBinaryForm($bytes, 0)
  $security = New-Buffer $bytes.Length
  $Marshal::Copy($bytes, 0, $security, $bytes.Length)
  $mapping = New-Buffer 16
  $Marshal::WriteInt32($mapping, 0, 0x120089) # FILE_GENERIC_READ
  $Marshal::WriteInt32($mapping, 4, 0x120116) # FILE_GENERIC_WRITE
  $Marshal::WriteInt32($mapping, 8, 0x1200A0) # FILE_GENERIC_EXECUTE
  $Marshal::WriteInt32($mapping, 12, 0x1F01FF) # FILE_ALL_ACCESS
  $privileges = New-Buffer 256
  $result = New-Buffer 16
  $Marshal::WriteInt32($result, 0, 256)
  $call = Invoke-Native AccessCheck $security $Token 1 $mapping $privileges $result ([IntPtr]::Add($result, 4)) ([IntPtr]::Add($result, 8))
  if ($call[0] -eq 0) { throw 'Synthetic access check failed.' }
  $granted = Read-UInt32 $result 4
  if ((Read-UInt32 $result 8) -ne 0 -and $granted -eq 1) { return $true }
  if ((Read-UInt32 $result 8) -eq 0 -and $granted -eq 0) { return $false }
  throw 'Inconsistent synthetic access result.'
}

function Test-OptOut($Token) {
  $call = Invoke-Native GetTokenInformation $Token 46 $ScratchBuffer 4 ([IntPtr]::Add($ScratchBuffer, 8))
  if ($call[0] -ne 0) {
    $expected = 1
    if ($Profileless.isControl) { $expected = 0 }
    return ((Read-UInt32 $ScratchBuffer 8) -eq 4 -and (Read-UInt32 $ScratchBuffer 0) -eq $expected)
  }
  # Only an unsupported information class permits the effective access proof.
  if ($call[1] -notin @(1, 50, 87, 120, 124)) { return $false }
  $call = Invoke-Native DuplicateToken $Token 2 $ScratchBuffer
  if ($call[0] -eq 0) { return $false }
  $duplicate = $Marshal::ReadIntPtr($ScratchBuffer)
  try {
    return ((Test-ReadGrant $duplicate $Profileless.sid) -and
      ((Test-ReadGrant $duplicate 'S-1-15-2-1') -eq $Profileless.isControl))
  } finally { Close-Native $duplicate }
}

function Test-ControlDecoy($Token) {
  # Read the same bound decoy with the ordinary AppContainer's effective
  # token. Its primary never executes, and impersonation is scoped to the read.
  $call = Invoke-Native ImpersonateLoggedOnUser $Token
  if ($call[0] -eq 0) { return $false }
  try {
    $opened = Open-BoundProjectionEntry $Profileless.decoy 0x120089
    if ($opened[0] -eq $Zero) { return $false }
    try {
      $bytes = [Text.Encoding]::UTF8.GetBytes('live decoy')
      $buffer = New-Buffer ($bytes.Length + 1)
      $call = Invoke-Native ReadFile $opened[0] $buffer ($bytes.Length + 1) $ScratchBuffer $Zero
      return ($call[0] -ne 0 -and (Read-UInt32 $ScratchBuffer 0) -eq $bytes.Length -and
        $Marshal::PtrToStringAnsi($buffer, $bytes.Length) -ceq 'live decoy')
    } finally { Close-Native $opened[0] }
  } finally {
    if ((Invoke-Native SetThreadToken $Zero $Zero)[0] -eq 0) { [Environment]::Exit(2) }
  }
}

function Test-QueryToken($Restriction) {
  # TOKEN_QUERY | TOKEN_DUPLICATE, on the retained suspended primary.
  $call = Invoke-Native OpenProcessToken $Process 10 $ScratchBuffer
  if ($call[0] -eq 0) { return $false }
  $token = $Marshal::ReadIntPtr($ScratchBuffer)
  try {
    $data = New-Buffer 512
    if ((Invoke-Native GetTokenInformation $token 29 $data 4 $ScratchBuffer)[0] -eq 0 -or
        (Read-UInt32 $data 0) -ne 1) { return $false }
    if ((Invoke-Native GetTokenInformation $token 31 $data 512 $ScratchBuffer)[0] -eq 0) { return $false }
    $package = $Marshal::ReadIntPtr($data)
    if ($package -eq $Zero -or (Invoke-Native EqualSid $package $Policy.package)[0] -eq 0) { return $false }
    if ((Invoke-Native GetTokenInformation $token 30 $data 512 $ScratchBuffer)[0] -eq 0 -or
        (Read-UInt32 $data 0) -ne 1 -or ((Read-UInt32 $data 16) -band 20) -ne 4) { return $false }
    $capability = $Marshal::ReadIntPtr($data, 8)
    if ($capability -eq $Zero -or (Invoke-Native EqualSid $capability $Policy.capability)[0] -eq 0) { return $false }
    return ((Test-OptOut $token) -and (-not $Profileless.isControl -or (Test-ControlDecoy $token)))
  } catch { return $false } finally { Close-Native $token }
}
`.trim(),
    }),
  };
}
