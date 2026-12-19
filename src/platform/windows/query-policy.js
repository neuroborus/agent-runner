import { NT_OPEN_FILE_SIGNATURE } from "./query-native-open.js";

export const QUERY_LIBRARIES = {
  kernel32: { ReadFile: ["B", "H", "H", "D", "H", "H"] },
  kernelbase: { DeriveCapabilitySidsFromName: ["B", "H", "H", "H", "H", "H"] },
  user32: {
    CreateWindowStationW: ["H", "H", "D", "D", "H"],
    GetProcessWindowStation: ["H"],
    SetProcessWindowStation: ["B", "H"],
    CreateDesktopW: ["H", "H", "H", "H", "D", "D", "H"],
    CloseDesktop: ["B", "H"],
    CloseWindowStation: ["B", "H"],
    GetUserObjectInformationW: ["B", "H", "D", "H", "D", "H"],
  },
  ntdll: {
    NtOpenFile: NT_OPEN_FILE_SIGNATURE,
    NtQueryKey: ["D", "H", "D", "H", "D", "H"],
    NtQueryObject: ["D", "H", "D", "H", "D", "H"],
  },
  advapi32: {
    RegCloseKey: ["D", "H"],
    RegOpenKeyExW: ["D", "H", "H", "D", "D", "H"],
    GetSecurityInfo: ["D", "H", "D", "D", "H", "H", "H", "H", "H"],
    GetSecurityDescriptorLength: ["D", "H"],
    AccessCheck: ["B", "H", "H", "D", "H", "H", "H", "H", "H"],
    DuplicateToken: ["B", "H", "D", "H"],
    EqualSid: ["B", "H", "H"],
    ImpersonateLoggedOnUser: ["B", "H"],
    SetThreadToken: ["B", "H", "H"],
  },
};

export const QUERY_POLICY = String.raw`
$Policy = @{
  package = $Zero; capability = $Zero; station = $Zero; desktop = $Zero
  stage = 'query-token'; status = [uint32]0; optOutProof = $null
  fileCloseUnproved = $false; fileCloseStatus = $null; stockDirectoryOutcome = $null
}

function Refuse-QueryNative([string]$Stage, [uint32]$Status) {
  $Policy.stage = $Stage
  $Policy.status = $Status
  return $false
}

function Restore-QueryThreadToken {
  $call = Invoke-Native SetThreadToken $Zero $Zero
  if ($call[0] -eq 0) {
    # While impersonation remains active the host cannot attest retirement.
    # Publish only the bounded status on the existing control handle.
    Send-Frame ([ordered]@{
      type = 'unsettled'; stage = 'query-revert-token'; reason = 'impersonation'
      resume = $S.resume; error = $call[1]
    })
    [Environment]::Exit(1)
  }
}

function Read-QueryToken($Token, [uint32]$Kind, $Data, [uint32]$Size) {
  $Policy.stage = 'query-token-' + $Kind
  $call = Invoke-Native GetTokenInformation $Token $Kind $Data $Size $ScratchBuffer
  if ($call[0] -eq 0) { return (Refuse-QueryNative $Policy.stage $call[1]) }
  return $true
}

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
  $Policy.package = Copy-Sid $Restriction.profile.sid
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
  if (-not $Restriction.control) {
    # PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY with OPT_OUT.
    $optOut = New-Buffer 4
    $Marshal::WriteInt32($optOut, 1)
    $call = Invoke-Native UpdateProcThreadAttribute $AttributeList 0 ([IntPtr]0x2000F) $optOut ([IntPtr]4) $Zero $Zero
    if ($call[0] -eq 0) { return ,$call }
  }
  return ,@(1, [uint32]0)
}

function Protect-QueryProjection {
  if ($Restriction.control) {
    # Use the same handle-bound ACL writer for the owned, single-link decoy.
    return (Protect-Projection @{ sid = 'S-1-15-2-1'; entries = @($Restriction.decoy) })
  }
  return (Protect-Projection @{ sid = $Restriction.profile.sid; entries = $Restriction.entries })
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
  if ($call[0] -eq 0) {
    $null = Refuse-QueryNative 'query-opt-out-access' $call[1]
    throw 'Synthetic access check failed.'
  }
  $granted = Read-UInt32 $result 4
  if ((Read-UInt32 $result 8) -ne 0 -and $granted -eq 1) { return $true }
  if ((Read-UInt32 $result 8) -eq 0 -and $granted -eq 0) { return $false }
  throw 'Inconsistent synthetic access result.'
}

function Test-OptOut($Token) {
  $Policy.stage = 'query-token-46'
  $call = Invoke-Native GetTokenInformation $Token 46 $ScratchBuffer 4 ([IntPtr]::Add($ScratchBuffer, 8))
  if ($call[0] -ne 0) {
    $expected = 1
    if ($Restriction.control) { $expected = 0 }
    if ((Read-UInt32 $ScratchBuffer 8) -ne 4 -or (Read-UInt32 $ScratchBuffer 0) -ne $expected) { return $false }
    $Policy.optOutProof = 'token-information'
    return $true
  }
  # Only an unsupported information class permits the effective access proof.
  if ($call[1] -notin @(1, 50, 87, 120, 124)) { return (Refuse-QueryNative 'query-token-46' $call[1]) }
  $call = Invoke-Native DuplicateToken $Token 2 $ScratchBuffer
  if ($call[0] -eq 0) { return (Refuse-QueryNative 'query-opt-out-token' $call[1]) }
  $duplicate = $Marshal::ReadIntPtr($ScratchBuffer)
  try {
    if (-not (Test-ReadGrant $duplicate $Restriction.profile.sid) -or
        (Test-ReadGrant $duplicate 'S-1-15-2-1') -ne $Restriction.control) { return $false }
    $Policy.optOutProof = 'synthetic-access'
    return $true
  } finally { Close-Native $duplicate }
}

function Test-ControlDecoy($Token) {
  # Read the same bound decoy with the ordinary AppContainer's effective
  # token. Its primary never executes, and impersonation is scoped to the read.
  $call = Invoke-Native ImpersonateLoggedOnUser $Token
  if ($call[0] -eq 0) { return (Refuse-QueryNative 'query-control-impersonate' $call[1]) }
  try {
    $opened = Open-BoundProjectionEntry $Restriction.decoy 0x120089
    if ($opened[0] -eq $Zero) { return (Refuse-QueryNative 'query-control-open' $opened[1]) }
    try {
      $bytes = [Convert]::FromBase64String($Restriction.decoy.bytes)
      if ($bytes.Length -lt 1 -or $bytes.Length -gt 256) { return $false }
      $buffer = New-Buffer ($bytes.Length + 1)
      $call = Invoke-Native ReadFile $opened[0] $buffer ($bytes.Length + 1) $ScratchBuffer $Zero
      if ($call[0] -eq 0) { return (Refuse-QueryNative 'query-control-read' $call[1]) }
      if ((Read-UInt32 $ScratchBuffer 0) -ne $bytes.Length) { return $false }
      $actual = [byte[]]::new($bytes.Length)
      $Marshal::Copy($buffer, $actual, 0, $actual.Length)
      return ([Convert]::ToBase64String($actual) -ceq $Restriction.decoy.bytes)
    } finally { Close-Native $opened[0] }
  } finally {
    Restore-QueryThreadToken
  }
}

function Test-QueryToken($Restriction) {
  # TOKEN_QUERY | TOKEN_DUPLICATE, on the retained suspended primary.
  $call = Invoke-Native OpenProcessToken $Process 10 $ScratchBuffer
  if ($call[0] -eq 0) { return (Refuse-QueryNative 'query-open-token' $call[1]) }
  $token = $Marshal::ReadIntPtr($ScratchBuffer)
  try {
    $data = New-Buffer 512
    if (-not (Read-QueryToken $token 1 $data 512)) { return $false }
    $user = [Security.Principal.SecurityIdentifier]::new($Marshal::ReadIntPtr($data))
    if ($user.Value -cne $Restriction.profile.account) { return $false }
    if (-not (Read-QueryToken $token 25 $data 512)) { return $false }
    $integrity = [Security.Principal.SecurityIdentifier]::new($Marshal::ReadIntPtr($data))
    if ($integrity.Value -cne 'S-1-16-4096') { return $false }
    if (-not (Read-QueryToken $token 29 $data 4) -or
        (Read-UInt32 $data 0) -ne 1) { return $false }
    if (-not (Read-QueryToken $token 31 $data 512)) { return $false }
    $package = $Marshal::ReadIntPtr($data)
    if ($package -eq $Zero -or (Invoke-Native EqualSid $package $Policy.package)[0] -eq 0) { return $false }
    if (-not (Read-QueryToken $token 30 $data 512) -or
        (Read-UInt32 $data 0) -ne 1 -or ((Read-UInt32 $data 16) -band 20) -ne 4) { return $false }
    $capability = $Marshal::ReadIntPtr($data, 8)
    if ($capability -eq $Zero -or (Invoke-Native EqualSid $capability $Policy.capability)[0] -eq 0) { return $false }
    if (-not (Test-OptOut $token)) { return $false }
    if ($Restriction.control) {
      $Policy.stage = 'query-control'
      return (Test-ControlDecoy $token)
    }
    $Policy.stage = 'query-storage'
    return (Test-QueryStorage $token)
  } catch { return $false } finally { Close-Native $token }
}
`.trim();
