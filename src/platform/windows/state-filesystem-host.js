import { PRIVATE_SECURITY_SCRIPT } from "./private-security.js";
import { STATE_FILE_CREATION_SCRIPT } from "./state-file-creation-host.js";
import { STATE_REPLACEMENT_SCRIPT } from "./state-replacement-host.js";
import {
  STATE_ENTRY_SEAL_SCRIPT,
  STATE_SEAL_SCRIPT,
} from "./state-seal-host.js";

// Chain identities per reply: each quoted identity is at most 72 bytes, so a
// full slice stays well inside the host frame limit.
export const STATE_CHAIN_SLICE = 2048;

export const STATE_OPERATIONS = String.raw`
Add-Operation 'state-parent' @('kind', 'parent', 'name', 'create')
Add-Operation 'state-root' @('kind', 'parent', 'name', 'create', 'access')
Add-Operation 'state-chain' @('anchor', 'start')
Add-Operation 'state-flush-parents' @('anchor')
Add-Operation 'state-open' @('kind', 'parent', 'name', 'create', 'access')
Add-Operation 'state-open' @('kind', 'parent', 'name', 'create', 'access', 'testFault')
Add-Operation 'state-open' @('kind', 'parent', 'name', 'create', 'access', 'writer')
Add-Operation 'state-seal' @('root', 'anchor', 'kind')
Add-Operation 'state-seal' @('root', 'anchor', 'kind', 'size', 'digest')
Add-Operation 'state-publish-payload' @('parent', 'root', 'name', 'destination', 'volume', 'fileId', 'creationTime')
Add-Operation 'state-reread' @('anchors')
Add-Operation 'state-reread-next' @('cursor')
Add-Operation 'state-check' @('anchor')
Add-Operation 'state-stat' @('anchor')
Add-Operation 'state-content' @('anchor', 'size', 'digest')
Add-Operation 'state-read' @('anchor', 'offset', 'count')
Add-Operation 'state-write' @('anchor', 'offset', 'length')
Add-Operation 'state-create-file' @('parent', 'name', 'length')
Add-Operation 'state-truncate' @('anchor', 'size')
Add-Operation 'state-flush-file' @('anchor')
Add-Operation 'state-flush' @('anchor')
Add-Operation 'state-flush-ancestry' @('anchor')
Add-Operation 'state-observe' @('parent', 'name')
Add-Operation 'state-observe-retired' @('anchor')
Add-Operation 'state-observe-read' @('anchor', 'offset', 'count')
Add-Operation 'state-observe-retired-read' @('anchor', 'offset', 'count')
Add-Operation 'state-rename' @('parent', 'name', 'destination', 'volume', 'fileId', 'creationTime', 'sourceSize', 'sourceDigest')
Add-Operation 'state-remove' @('parent', 'name', 'volume', 'fileId', 'creationTime')
Add-Operation 'state-remove' @('parent', 'name', 'volume', 'fileId', 'creationTime', 'expectedDigest')
Add-Operation 'state-remove' @('parent', 'name', 'volume', 'fileId', 'creationTime', 'expectedDigest', 'witnesses')
Add-Operation 'state-replace' @('parent', 'name', 'destination', 'volume', 'fileId', 'creationTime', 'sourceSize', 'sourceDigest')
Add-Operation 'state-replace' @('parent', 'name', 'destination', 'volume', 'fileId', 'creationTime', 'sourceSize', 'sourceDigest',
  'priorVolume', 'priorFileId', 'priorCreationTime')
Add-Operation 'state-replace' @('parent', 'name', 'destination', 'volume', 'fileId', 'creationTime', 'sourceSize', 'sourceDigest', 'witnesses')
Add-Operation 'state-replace' @('parent', 'name', 'destination', 'volume', 'fileId', 'creationTime', 'sourceSize', 'sourceDigest', 'witnesses',
  'priorVolume', 'priorFileId', 'priorCreationTime')
Add-Operation 'state-replace' @('parent', 'name', 'destination', 'volume', 'fileId', 'creationTime', 'sourceSize', 'sourceDigest',
  'priorVolume', 'priorFileId', 'priorCreationTime', 'expectedDigest')
Add-Operation 'state-replace' @('parent', 'name', 'destination', 'volume', 'fileId', 'creationTime', 'sourceSize', 'sourceDigest', 'witnesses',
  'priorVolume', 'priorFileId', 'priorCreationTime', 'expectedDigest', 'expectedSize')
`;

export const STATE_KERNEL32 = {
  CreateFileTransactedW: [
    "H",
    "H",
    "D",
    "D",
    "H",
    "D",
    "D",
    "H",
    "H",
    "H",
    "H",
  ],
  FlushFileBuffers: ["B", "H"],
  LocalFree: ["H", "H"],
  WriteFile: ["B", "H", "H", "D", "H", "H"],
};

export const STATE_KTMW32 = {
  CreateTransaction: ["H", "H", "H", "D", "D", "D", "D", "H"],
  CommitTransaction: ["B", "H"],
  RollbackTransaction: ["B", "H"],
};

export const STATE_ADVAPI32 = {
  GetSecurityInfo: ["D", "H", "D", "D", "H", "H", "H", "H", "H"],
  SetSecurityInfo: ["D", "H", "D", "D", "H", "H", "H", "H"],
  GetSecurityDescriptorLength: ["D", "H"],
  DuplicateToken: ["B", "H", "D", "H"],
  AccessCheck: ["B", "H", "H", "D", "H", "H", "H", "H", "H"],
};

export const STATE_NTDLL = {
  NtSetInformationFile: ["D", "H", "H", "H", "D", "D"],
  NtQueryInformationFile: ["D", "H", "H", "H", "D", "D"],
};

export const STATE_FILESYSTEM_SCRIPT = String.raw`
${PRIVATE_SECURITY_SCRIPT}

$StateSecurityNative = $Methods.GetSecurityInfo.DeclaringType
$TrustedAncestors = @('S-1-5-18', 'S-1-5-32-544',
  'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$StateRoot = @{ entry = $null }
# Scoped sealed-file byte rereads, separate from session-wide verification.
$SealedRereads = [Collections.Generic.Dictionary[long, object]]::new()
# FILE_GENERIC_READ | FILE_GENERIC_EXECUTE. For a directory the same bits
# grant list, traverse and read only.
$SealedAccess = 0x1200a9
# ACE policy constants, resolved once per host.
$AceAllowed = [Security.AccessControl.AceQualifier]::AccessAllowed
$AceDenied = [Security.AccessControl.AceQualifier]::AccessDenied
$AceInheritOnly = [int][Security.AccessControl.AceFlags]::InheritOnly
$DaclProtected = [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected
# One SHA-256 instance, created at the first sealed digest and disposed at
# host teardown. ComputeHash reinitializes it after every computation.
$StateDaclHash = @{ hash = $null }

function Test-StateAccess([IntPtr]$Descriptor, [IntPtr]$Token) {
  # Reserve the first two pointers for the caller's security query outputs.
  $buffer = [IntPtr]::Add($StateSecurityBuffer, 16)
  $duplicate = $Zero
  try {
    # SecurityImpersonation. AccessCheck requires an impersonation token.
    $Marshal::WriteIntPtr($buffer, $Zero)
    if ($StateSecurityNative::DuplicateToken($Token, [uint32]2, $buffer) -eq 0) { return $false }
    $duplicate = $Marshal::ReadIntPtr($buffer)
    $Marshal::WriteInt32($buffer, 0, 0x120089)
    $Marshal::WriteInt32($buffer, 4, 0x120116)
    $Marshal::WriteInt32($buffer, 8, 0x1200a0)
    $Marshal::WriteInt32($buffer, 12, 0x1f01ff)
    $Marshal::WriteInt32($buffer, 16, 96)
    $Marshal::WriteInt32($buffer, 20, 0)
    $Marshal::WriteInt32($buffer, 24, 0)
    $result = $StateSecurityNative::AccessCheck($Descriptor, $duplicate, [uint32]0x1f01ff, $buffer,
      [IntPtr]::Add($buffer, 32), [IntPtr]::Add($buffer, 16), [IntPtr]::Add($buffer, 20), [IntPtr]::Add($buffer, 24))
    return ($result -ne 0 -and $Marshal::ReadInt32($buffer, 24) -ne 0 -and
      $Marshal::ReadInt32($buffer, 20) -eq 0x1f01ff)
  } finally {
    if ($duplicate -ne $Zero) { $null = $Kernel32Native::CloseHandle($duplicate) }
  }
}

function Test-StateSecurity($Entry, [bool]$Private) {
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  $buffer = $StateSecurityBuffer
  $descriptor = $Zero
  try {
    $Marshal::WriteIntPtr($buffer, $Zero)
    # SE_FILE_OBJECT with OWNER, GROUP and DACL. AccessCheck requires both SIDs.
    $result = $StateSecurityNative::GetSecurityInfo($Entry.handle, [uint32]1, [uint32]7,
      $Zero, $Zero, $Zero, $Zero, $buffer)
    $descriptor = $Marshal::ReadIntPtr($buffer)
    if ($result -ne 0 -or $descriptor -eq $Zero) { return $false }
    $length = $StateSecurityNative::GetSecurityDescriptorLength($descriptor)
    if ($length -lt 20 -or $length -gt 65536) { return $false }
    $bytes = [byte[]]::new($length)
    $Marshal::Copy($descriptor, $bytes, 0, $length)
    $security = [Security.AccessControl.RawSecurityDescriptor]::new($bytes, 0)
    $account = $identity.User.Value
    if ($null -eq $security.Owner -or $null -eq $security.Group -or
        $null -eq $security.DiscretionaryAcl) { return $false }
    $owner = $security.Owner.Value
    if ($Private) {
      if ($account -cin $TrustedAncestors -or $owner -cne $account -or
          ($security.ControlFlags -band $DaclProtected) -eq 0) {
        return $false
      }
    } elseif ($owner -cne $account -and $owner -cnotin $TrustedAncestors) { return $false }

    foreach ($ace in $security.DiscretionaryAcl) {
      # Reject unsupported ACE forms before reading the qualifier.
      if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.IsCallback) { return $false }
      $qualifier = $ace.AceQualifier
      if ($qualifier -ne $AceAllowed -and $qualifier -ne $AceDenied) { return $false }
      $sid = $ace.SecurityIdentifier.Value
      if ($Private) {
        # The protected DACL is an account allowlist, including inherited
        # and inherit-only entries. Effective owner access is checked below.
        if ($sid -cne $account -or $qualifier -ne $AceAllowed -or $ace.IsInherited) { return $false }
      } elseif ($qualifier -eq $AceAllowed -and
          ([int]$ace.AceFlags -band $AceInheritOnly) -eq 0 -and
          ($ace.AccessMask -band 0x500d0150) -ne 0 -and
          $sid -cne $account -and $sid -cnotin $TrustedAncestors) {
        # Includes DELETE_CHILD, so a private leaf DACL alone is insufficient.
        return $false
      }
    }
    return (-not $Private -or (Test-StateAccess $descriptor $identity.Token))
  } finally {
    if ($descriptor -ne $Zero) { $null = $Kernel32Native::LocalFree($descriptor) }
    $identity.Dispose()
  }
}

# Return the fresh link count on a match, or null on binding drift. The
# three queries and signed-field checks retain the observation's failure order.
function Get-StateBindingLinks($Entry, [IntPtr]$Handle, [switch]$CheckPath, [switch]$CheckCreationTime) {
  $basic = $ObservationBuffer
  $standard = [IntPtr]::Add($basic, $Sizes.BasicInfo)
  $identity = [IntPtr]::Add($standard, $Sizes.StandardInfo)
  if ($FileInformationNative::GetFileInformationByHandleEx($Handle, 0, $basic, $Sizes.BasicInfo) -eq 0 -or
      $FileInformationNative::GetFileInformationByHandleEx($Handle, 1, $standard, $Sizes.StandardInfo) -eq 0 -or
      $FileInformationNative::GetFileInformationByHandleEx($Handle, 18, $identity, $Sizes.IdInfo) -eq 0) {
    throw 'File information is unavailable.'
  }
  $created = $Marshal::ReadInt64($basic, 0)
  if ($created -lt 0 -or $Marshal::ReadInt64($standard, 8) -lt 0 -or
      $Marshal::ReadInt64($basic, 16) -lt 0 -or $Marshal::ReadInt64($basic, 24) -lt 0) {
    throw 'Negative file information.'
  }
  $expected = $Entry.stateBinding
  if (($Marshal::ReadInt32($basic, 32) -band 0x400) -ne 0 -or
      $Marshal::ReadInt64($identity, 0) -ne $expected.volume -or
      $Marshal::ReadInt64($identity, 8) -ne $expected.fileIdLow -or
      $Marshal::ReadInt64($identity, 16) -ne $expected.fileIdHigh -or
      ($CheckPath -and -not (Test-FinalPath $Handle $Entry.path)) -or
      ($CheckCreationTime -and $created -ne $expected.creationTime)) { return $null }
  return [uint32]([long]$Marshal::ReadInt32($standard, 16) -band 0xFFFFFFFFL)
}

function Test-StateNameBinding($Entry) {
  $opened = Open-Native $Entry.parent $Entry.name $ProbeAccess $ShareAll $ProbeOptions
  if ($null -eq $opened.handle) { return $false }
  try { return ($null -ne (Get-StateBindingLinks $Entry $opened.handle)) }
  finally { $null = $Kernel32Native::CloseHandle($opened.handle) }
}

# Ask NTFS for the directory access actually needed by the owner. The
# DACL check alone does not enforce mandatory integrity or token restrictions.
function Test-StateDirectoryAccess($Entry) {
  # FILE_READ_CONTROL and SYNCHRONIZE with directory-specific access,
  # including adding files and subdirectories and deleting children.
  $opened = Open-Native $Entry '' 0x1201ff $ShareAll ($OpenOptions -bor 1)
  if ($null -eq $opened.handle) { return $false }
  try {
    return ($null -ne (Get-StateBindingLinks $Entry $opened.handle -CheckCreationTime))
  } finally { $null = $Kernel32Native::CloseHandle($opened.handle) }
}

function Test-NoDirectoryStreams([IntPtr]$Handle) {
  # FileStreamInformation. An NTFS directory with no named streams has no
  # unnamed data stream, so the returned byte count must be zero.
  $ioStatus = [IntPtr]::Add($StreamBuffer, $StreamBufferSize)
  $Marshal::WriteInt64($ioStatus, 8, 0)
  $status = [long]$FileOpenNative::NtQueryInformationFile($Handle, $ioStatus, $StreamBuffer, $StreamBufferSize, 22)
  $count = $Marshal::ReadInt64($ioStatus, 8)
  if ($status -in @(0, 0xC0000011L) -and $count -eq 0) { return $true }
  if ($status -ne 0 -or $count -lt 38 -or $count -gt $StreamBufferSize) { return $false }
  return ($Marshal::ReadInt32($StreamBuffer) -eq 0 -and $Marshal::ReadInt32($StreamBuffer, 4) -eq 14 -and
    (Test-Same ($Marshal::PtrToStringUni([IntPtr]::Add($StreamBuffer, 24), 7)) '::$DATA'))
}

function Test-StateEntry($Entry, [bool]$Private) {
  $links = Get-StateBindingLinks $Entry $Entry.handle -CheckPath -CheckCreationTime
  if ($null -eq $links -or -not (Test-StateNameBinding $Entry) -or -not (Test-StateSecurity $Entry $Private)) {
    return $false
  }
  if (-not $Private) { return $true }
  if (($Entry.stateBinding.kindBits -band 0x10) -ne 0) {
    return ((Test-NoDirectoryStreams $Entry.handle) -and (Test-StateDirectoryAccess $Entry))
  }
  return ($links -eq 1 -and (Test-DefaultStream $Entry.handle))
}

# The sealed policy: owned by the current account, a protected DACL and one
# non-inherited allow entry for that account with the sealed read access.
# The owner keeps its implicit WRITE_DAC. Returns the SHA-256 of the DACL
# bytes, or null.
function Get-StateSealedDigest($Entry) {
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  $buffer = $StateSecurityBuffer
  $descriptor = $Zero
  try {
    $Marshal::WriteIntPtr($buffer, $Zero)
    $daclPointer = [IntPtr]::Add($buffer, 8)
    $Marshal::WriteIntPtr($daclPointer, $Zero)
    # SE_FILE_OBJECT with OWNER and DACL.
    $result = $StateSecurityNative::GetSecurityInfo($Entry.handle, [uint32]1, [uint32]5,
      $Zero, $Zero, $daclPointer, $Zero, $buffer)
    $descriptor = $Marshal::ReadIntPtr($buffer)
    $dacl = $Marshal::ReadIntPtr($daclPointer)
    if ($result -ne 0 -or $descriptor -eq $Zero -or $dacl -eq $Zero) { return $null }
    $length = $StateSecurityNative::GetSecurityDescriptorLength($descriptor)
    if ($length -lt 20 -or $length -gt 65536) { return $null }
    $bytes = [byte[]]::new($length)
    $Marshal::Copy($descriptor, $bytes, 0, $length)
    $security = [Security.AccessControl.RawSecurityDescriptor]::new($bytes, 0)
    $account = $identity.User.Value
    $acl = $security.DiscretionaryAcl
    if ($account -cin $TrustedAncestors -or $null -eq $security.Owner -or
        $security.Owner.Value -cne $account -or $null -eq $acl -or $acl.Count -ne 1 -or
        ($security.ControlFlags -band $DaclProtected) -eq 0) {
      return $null
    }
    $ace = @($acl)[0]
    if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.IsCallback -or
        $ace.AceQualifier -ne $AceAllowed -or $ace.IsInherited -or
        ([int]$ace.AceFlags -band $AceInheritOnly) -ne 0 -or
        $ace.SecurityIdentifier.Value -cne $account -or $ace.AccessMask -ne $SealedAccess) {
      return $null
    }
    # Hash the native ACL bytes, including its header and any padding.
    $size = [int]$Marshal::ReadInt16($dacl, 2) -band 0xffff
    if ($size -lt $acl.BinaryLength -or $size -gt $length) { return $null }
    $bytes = [byte[]]::new($size)
    $Marshal::Copy($dacl, $bytes, 0, $size)
    if ($null -eq $StateDaclHash.hash) {
      $StateDaclHash.hash = [Security.Cryptography.SHA256CryptoServiceProvider]::new()
    }
    return [BitConverter]::ToString($StateDaclHash.hash.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
  } finally {
    if ($descriptor -ne $Zero) { $null = $Kernel32Native::LocalFree($descriptor) }
    $identity.Dispose()
  }
}

# A sealed entry keeps its binding, sealed policy and DACL digest from open.
# It runs no write-capable probe.
function Test-StateSealedEntry($Entry) {
  $links = Get-StateBindingLinks $Entry $Entry.handle -CheckPath -CheckCreationTime
  if ($null -eq $links -or -not (Test-StateNameBinding $Entry) -or
      -not (Test-Same (Get-StateSealedDigest $Entry) $Entry.daclDigest)) { return $false }
  if (($Entry.stateBinding.kindBits -band 0x10) -ne 0) { return (Test-NoDirectoryStreams $Entry.handle) }
  return ($links -eq 1 -and (Test-DefaultStream $Entry.handle))
}

# Above the root the ancestor rule applies. At and below it each entry is
# checked by its own policy.
# Parents excludes the anchor's own leaf.
function Test-StateChain($Anchor, [switch]$Parents) {
  $private = $false
  $count = $Anchor.chain.Count
  if ($Parents) { $count -= 1 }
  for ($index = 0; $index -lt $count; $index++) {
    $entry = $Anchor.chain[$index]
    if ([object]::ReferenceEquals($entry, $StateRoot.entry)) { $private = $true }
    if ($private -and (Test-Same $entry['statePolicy'] 'sealed')) {
      if (-not (Test-StateSealedEntry $entry)) { return $false }
    } elseif (-not (Test-StateEntry $entry $private)) { return $false }
  }
  return $true
}

# A prepared parent lies below the configured base and is opened, or created
# exclusively, before the root. It carries the ancestor policy. Creating a
# parent or the root flushes its held parent before the reply.
function Open-State($Request) {
  $parent = Get-Anchor $Request['parent'] 'directory'
  $base = Get-Leaf $parent
  $isRoot = Test-Same $Request['type'] 'state-root'
  $isParent = Test-Same $Request['type'] 'state-parent'
  $prepared = $isRoot -or $isParent
  if ($Request['create'] -cnotin @('yes', 'no') -or ($prepared -ne ($null -eq $StateRoot.entry)) -or
      (-not $prepared -and -not $parent.chain.Contains($StateRoot.entry))) { throw 'Invalid state open.' }
  if (-not (Test-StateChain $parent)) { Send-Refusal $Request['id'] 'changed'; return }
  $name = $Request['name']
  $directory = Test-Same $Request['kind'] 'directory'
  if ($isParent -and -not $directory) { throw 'Invalid state parent.' }
  $access = if ($isParent) { 'read' } else { $Request['access'] }
  $writeAccess = switch -CaseSensitive ($access) {
    'read' { 0 }
    'write' { 2 }
    'append' { 4 }
    'verify' { 2 }
    'pin' { 0 }
    'sealed' { 0 }
    default { throw 'Invalid state file access.' }
  }
  $protect = $access -cin @('pin', 'verify')
  # A sealed open only binds an existing entry below a state parent. Nothing
  # under a sealed directory opens with the private policy.
  $sealed = $access -ceq 'sealed'
  if (($directory -and $writeAccess -ne 0) -or ($protect -and $Request['create'] -ceq 'yes') -or
      ($sealed -and ($prepared -or $Request['create'] -ceq 'yes')) -or
      (-not $sealed -and (Test-Same $base['statePolicy'] 'sealed'))) {
    throw 'Invalid state open access.'
  }
  if ($Request.Contains('testFault') -and
      (-not $sealed -or $directory -or -not (Test-Same $Request['testFault'] 'verify-bytes'))) {
    throw 'Invalid state test fault.'
  }
  $continuitySource = $null
  if ($Request.Contains('writer')) {
    if ($prepared -or $directory -or $access -cne 'read' -or $Request['create'] -cne 'no') {
      throw 'Invalid state continuity open.'
    }
    $source = Get-Anchor $Request['writer'] 'file'
    $continuitySource = Get-Leaf $source
    if (-not $continuitySource.scratch -or $source.writeAccess -ne 2 -or $source.protectedState -or
        -not [object]::ReferenceEquals($base, $continuitySource.parent) -or $name -cne $continuitySource.name) {
      Send-Refusal $Request['id'] 'changed'; return
    }
  }
  $acquired = [Collections.Generic.List[object]]::new()
  $security = $Zero
  $held = $false
  try {
    if ($Request['create'] -ceq 'yes') { $security = New-PrivateSecurity $directory }
    # Sealed and protected entries share read only, so no writer can open them.
    $entry = Open-Entry $base $name (Join-Component $base.path $name) $directory $false $acquired ($Request['create'] -ceq 'yes') $security $false $writeAccess ($protect -or $sealed)
    if ($entry -is [string]) { Send-Refusal $Request['id'] $entry; return }
    if ($sealed) {
      $entry.statePolicy = 'sealed'
      $entry.daclDigest = Get-StateSealedDigest $entry
      $entry.fault = $Request['testFault']
      $accepted = $null -ne $entry.daclDigest -and (Test-StateSealedEntry $entry)
    } else {
      if (-not $isParent) { $entry.statePolicy = 'private' }
      $accepted = Test-StateEntry $entry (-not $isParent)
    }
    if (-not $accepted) { Send-Refusal $Request['id'] 'denied'; return }
    if ($null -ne $continuitySource) {
      if (-not (Test-Identity $continuitySource $entry) -or $entry.creationTime -cne $continuitySource.creationTime) {
        Send-Refusal $Request['id'] 'changed'; return
      }
      $entry.continuity = $true
    }
    if ($prepared -and $Request['create'] -ceq 'yes' -and -not (Sync-StateDirectory $base)) {
      Send-Refusal $Request['id'] 'flush'; return
    }
    if ($prepared) { $entry.prepared = $true }
    $id = Add-StateAnchor $parent.chain $entry $writeAccess $protect
    $held = $true
    if ($isRoot) { $StateRoot.entry = $entry }
    $digest = if ($sealed) { ',"daclDigest":"' + $entry.daclDigest + '"' } else { '' }
    Send-Line ('{"id":' + [string]$Request['id'] + ',"type":"anchor","anchor":' + [string]$id + ',"observation":' + $entry.observation + $digest + '}')
  } finally {
    if ($security -ne $Zero) { $Marshal::FreeHGlobal($security) }
    if (-not $held) { foreach ($item in $acquired) { Close-Native $item.handle } }
  }
}

# Register a held entry below the given chain and return its anchor id.
function Add-StateAnchor($Chain, $Entry, $WriteAccess, $Protect) {
  $members = [Collections.Generic.List[object]]::new()
  $members.AddRange($Chain)
  $members.Add($Entry)
  foreach ($member in $members) { $member.refs += 1 }
  $Entries.Add($Entry)
  $id = $Sequence.anchor
  $Sequence.anchor += 1
  $Anchors.Add($id, @{
    kind = $Entry.kind; chain = $members; writeAccess = $WriteAccess
    protectedState = $Protect; publicationObservation = $null
  })
  return $id
}

function Open-StateFile($Parent, [string]$Name, [uint32]$Access, [bool]$CheckContents) {
  $share = if ($CheckContents) { [uint32]1 } else { $ShareHeld }
  $opened = Open-Native $Parent $Name ($Access -bor 0x120081) $share ($OpenOptions -bor 0x40)
  if ($null -eq $opened.handle) { return (Get-OpenRefusal $opened.status) }
  return (Bind-StateFile $Parent $Name $opened.handle)
}

function Bind-StateFile($Parent, [string]$Name, [IntPtr]$Handle) {
  $accepted = $false
  try {
    $observed = Get-Observation $Handle -CaptureStateBinding
    $observed.handle = $Handle
    $observed.parent = $Parent
    $observed.name = $Name
    $observed.path = Join-Component $Parent.path $Name
    if ($observed.kind -cne 'file' -or $observed.volume -cne $Parent.volume -or
        -not (Test-StateEntry $observed $true)) { return 'denied' }
    $accepted = $true
    return $observed
  } finally {
    if (-not $accepted) { Close-Native $Handle }
  }
}

function Set-StateDisposition([IntPtr]$Handle) {
  $buffer = $Marshal::AllocHGlobal(24)
  try {
    $data = [IntPtr]::Add($buffer, 16)
    $Marshal::WriteByte($data, 1)
    return [long]$FileOpenNative::NtSetInformationFile($Handle, $buffer, $data, 1, 13)
  } finally { $Marshal::FreeHGlobal($buffer) }
}

# The mutation handle excludes other writers and deleters. Compare the
# certified bytes on that same handle before applying disposition. Compact
# records have a fixed bound. Publications supply the exact written size.
function Test-StateContents($Entry, [string]$ExpectedDigest, $ExpectedSize = $null) {
  if ($ExpectedDigest -cnotmatch '^[a-f0-9]{64}\z') { throw 'Invalid state content proof.' }
  $size = $Entry.size
  if ($null -eq $ExpectedSize) {
    if ($size -lt 0 -or $size -gt 8192) { return $false }
  } elseif ($ExpectedSize -isnot [long] -or $ExpectedSize -lt 0 -or $size -ne $ExpectedSize) {
    return $false
  }
  $bytes = [byte[]]::new($ReadChunk)
  $buffer = $Marshal::AllocHGlobal($Sizes.Overlapped + 4 + $ReadChunk)
  $hash = [Security.Cryptography.SHA256CryptoServiceProvider]::new()
  try {
    $count = [IntPtr]::Add($buffer, $Sizes.Overlapped)
    $data = [IntPtr]::Add($count, 4)
    for ($offset = [long]0; $offset -lt $size; $offset += $length) {
      $length = [int][Math]::Min([long]$ReadChunk, $size - $offset)
      if ((Read-At $Entry.handle $data $offset $length $buffer $count) -ne $length) { return $false }
      $Marshal::Copy($data, $bytes, 0, $length)
      $null = $hash.TransformBlock($bytes, 0, $length, $bytes, 0)
    }
    $digest = Complete-Digest $hash
    return ($digest -ceq $ExpectedDigest -and
      (Test-Same $Entry.json (Get-Observation $Entry.handle).json))
  } finally {
    $hash.Dispose()
    $Marshal::FreeHGlobal($buffer)
  }
}

# FILE_RENAME_INFORMATION with ReplaceIfExists false.
function Rename-StateFile([IntPtr]$Handle, $Parent, [string]$Destination) {
  $bytes = [Text.Encoding]::Unicode.GetBytes($Destination)
  $length = 24 + $bytes.Length
  $buffer = $Marshal::AllocHGlobal(16 + $length)
  try {
    $Marshal::Copy([byte[]]::new(16 + $length), 0, $buffer, 16 + $length)
    $info = [IntPtr]::Add($buffer, 16)
    $Marshal::WriteIntPtr($info, 8, $Parent.handle)
    $Marshal::WriteInt32($info, 16, $bytes.Length)
    $Marshal::Copy($bytes, 0, [IntPtr]::Add($info, 20), $bytes.Length)
    return [long]$FileOpenNative::NtSetInformationFile($Handle, $buffer, $info, $length, 10)
  } finally { $Marshal::FreeHGlobal($buffer) }
}

function Confirm-StateSuccessor($Source) {
  $observed = Get-Observation $Source.handle
  if (-not (Test-Identity $Source $observed) -or $observed.links -cne '1') { return $false }
  # NTFS name tunneling can adopt a recently removed name's creation time.
  # Preserve the prepared file's time on its own verified handle before acknowledging publication.
  if ($observed.creationTime -ceq $Source.creationTime) { return $true }
  $buffer = $Marshal::AllocHGlobal(16 + $Sizes.BasicInfo)
  try {
    $Marshal::Copy([byte[]]::new(16 + $Sizes.BasicInfo), 0, $buffer, 16 + $Sizes.BasicInfo)
    $info = [IntPtr]::Add($buffer, 16)
    $Marshal::WriteInt64($info, [long]$Source.creationTime)
    $status = $FileOpenNative::NtSetInformationFile($Source.handle, $buffer, $info, $Sizes.BasicInfo, 4)
    return ($status -eq 0 -and (Get-Observation $Source.handle).creationTime -ceq $Source.creationTime)
  } finally { $Marshal::FreeHGlobal($buffer) }
}

function Set-StateName($Request) {
  $anchor = Get-Anchor $Request['parent'] 'directory'
  $base = Get-Leaf $anchor
  $id = $Request['id']
  if (-not $anchor.chain.Contains($StateRoot.entry) -or -not (Test-StateChain $anchor)) {
    Send-Refusal $id 'changed'; return
  }
  $remove = Test-Same $Request['type'] 'state-remove'
  # DELETE to remove. A publishing handle also needs FILE_WRITE_ATTRIBUTES
  # for name tunneling and FILE_WRITE_DATA to flush its restored metadata.
  $access = if ($remove) { 0x10000 } else { 0x10102 }
  $checkContents = $Request.Contains('expectedDigest')
  $source = Open-StateFile $base $Request['name'] $access ($checkContents -or -not $remove)
  if ($source -is [string]) { Send-Refusal $id $source; return }
  try {
    if ($source.volume -cne $Request['volume'] -or $source.fileId -cne $Request['fileId'] -or
        $source.creationTime -cne $Request['creationTime']) { Send-Refusal $id 'changed'; return }
    if ($remove) {
      if ($checkContents -and -not (Test-StateContents $source $Request['expectedDigest'])) {
        Send-Refusal $id 'changed'; return
      }
      if (-not (Test-StateChain $anchor) -or -not (Test-StateEntry $source $true) -or
          -not (Test-StatePublicationWitnesses $Request $base)) {
        Send-Refusal $id 'changed'; return
      }
      $status = Set-StateDisposition $source.handle
    } else {
      Assert-Component $Request['destination']
      $destination = $Request['destination']
      if (-not (Test-StateContents $source $Request['sourceDigest'] $Request['sourceSize'])) {
        Send-Refusal $id 'changed'; return
      }
      $status = Rename-StateFile $source.handle $base $destination
      if ($status -eq 0) {
        $source.name = $destination
        $source.path = Join-Component $base.path $destination
        if (-not (Test-NameBinding $source $destination) -or
            -not (Confirm-StateSuccessor $source) -or
            -not (Test-StateEntry $source $true)) { Send-Refusal $id 'changed'; return }
        if ((Invoke-Native FlushFileBuffers $source.handle)[0] -eq 0) {
          Send-Refusal $id 'flush'; return
        }
      }
    }
    if ($status -ne 0) {
      $reason = switch ($status) {
        0xC0000035L { 'exists' }
        0xC0000043L { 'sharing' }
        default { 'denied' }
      }
      Send-Refusal $id $reason
      return
    }
  } finally { Close-Native $source.handle }
  if ($remove) {
    $remaining = Open-Native $base $Request['name'] $ProbeAccess $ShareAll $ProbeOptions
    if ($null -ne $remaining.handle) { Close-Native $remaining.handle }
    if ($MissingStatuses -notcontains $remaining.status) { Send-Refusal $id 'changed'; return }
  }
  Send-Line ('{"id":' + [string]$id + ',"type":"state-verified"}')
}

${STATE_REPLACEMENT_SCRIPT}
${STATE_SEAL_SCRIPT}

function Sync-StateDirectory($Entry) {
  # Include FILE_READ_ATTRIBUTES to verify the reopened directory before flushing.
  $opened = Open-Native $Entry '' 0x40100080 $ShareAll ($OpenOptions -bor 1)
  if ($null -eq $opened.handle) { return $false }
  try {
    return ((Test-Identity $Entry (Get-Observation $opened.handle)) -and
      (Invoke-Native FlushFileBuffers $opened.handle)[0] -ne 0)
  } finally { Close-Native $opened.handle }
}

# Report the held chain's native identities from the drive root in
# contiguous slices. Each slice except the last is full.
function Send-StateChain($Request) {
  $anchor = Get-Anchor $Request['anchor'] 'directory'
  $start = $Request['start']
  $total = $anchor.chain.Count
  if ($start -isnot [long] -or $start -lt 0 -or $start -ge $total) { throw 'Invalid state chain slice.' }
  $end = [Math]::Min([long]$total, $start + ${STATE_CHAIN_SLICE})
  $identities = [Collections.Generic.List[string]]::new()
  for ($index = $start; $index -lt $end; $index++) {
    $entry = $anchor.chain[[int]$index]
    $identities.Add('"' + $entry.volume + ':' + $entry.fileId + ':' + $entry.creationTime + '"')
  }
  Send-Line ('{"id":' + [string]$Request['id'] + ',"type":"state-chain","start":' + [string]$start +
    ',"total":' + [string]$total + ',"identities":[' + ($identities -join ',') + ']}')
}

# Flush the held parent of each prepared entry in the chain, from the base
# through the leaf's parent. Ancestors above the base are never flushed.
function Sync-StateParents($Request) {
  $anchor = Get-Anchor $Request['anchor'] 'directory'
  $id = $Request['id']
  if (-not (Test-StateChain $anchor)) { Send-Refusal $id 'changed'; return }
  for ($index = 0; $index -lt $anchor.chain.Count - 1; $index++) {
    if ($anchor.chain[$index + 1]['prepared'] -ne $true) { continue }
    if (-not (Sync-StateDirectory $anchor.chain[$index])) { Send-Refusal $id 'flush'; return }
  }
  if (-not (Test-StateChain $anchor)) { Send-Refusal $id 'changed'; return }
  Send-Line ('{"id":' + [string]$id + ',"type":"state-verified"}')
}

function Read-StateWriteBody($Request) {
  $length = $Request['length']
  if ($length -isnot [long] -or $length -lt 4 -or
      $length -gt 4 * [Math]::Ceiling($ReadChunk / 3) -or $length % 4 -ne 0) {
    throw 'Invalid state write length.'
  }
  $chars = [char[]]::new([int]$length)
  if ($Reader.ReadBlock($chars, 0, $chars.Length) -ne $chars.Length -or $Reader.Read() -ne 10) {
    throw 'Incomplete state write.'
  }
  $data = [string]::new($chars)
  $bytes = [Convert]::FromBase64String($data)
  if ($bytes.Length -eq 0 -or $bytes.Length -gt $ReadChunk -or
      [Convert]::ToBase64String($bytes) -cne $data) { throw 'Invalid state write data.' }
  $Request.Add('writeBytes', $bytes)
}

# Write all bytes at the offset, or append at -1. False unless the native
# write reports the full count.
function Write-StateBytes([IntPtr]$Handle, [long]$Offset, [byte[]]$Bytes) {
  $count = $Bytes.Length
  $buffer = $Marshal::AllocHGlobal([int]($Sizes.Overlapped + 4 + $count))
  try {
    $countOut = [IntPtr]::Add($buffer, $Sizes.Overlapped)
    $data = [IntPtr]::Add($countOut, 4)
    $Marshal::Copy($OverlappedZeros, 0, $buffer, $Sizes.Overlapped)
    $Marshal::WriteInt64($buffer, 16, $Offset)
    $Marshal::Copy($Bytes, 0, $data, $count)
    $result = Invoke-Native WriteFile $Handle $data $count $countOut $buffer
    return ($result[0] -ne 0 -and $Marshal::ReadInt32($countOut) -eq $count)
  } finally { $Marshal::FreeHGlobal($buffer) }
}

function Invoke-StateFile($Request) {
  $id = $Request['id']
  $anchor = Get-Anchor $Request['anchor'] 'file'
  if ($anchor.ContainsKey('opening')) { throw 'Observation cannot use state file operations.' }
  if (-not $anchor.chain.Contains($StateRoot.entry) -or -not (Test-StateChain $anchor)) {
    Send-Refusal $id 'changed'; return
  }
  $entry = Get-Leaf $anchor
  $operation = $Request['type']
  if ($anchor.protectedState -and $operation -cin @('state-write', 'state-truncate')) {
    throw 'Journal witness cannot modify content.'
  }
  if ($operation -ceq 'state-flush-file') {
    if ($anchor.writeAccess -eq 0) { throw 'Invalid flush access.' }
    if ((Invoke-Native FlushFileBuffers $entry.handle)[0] -eq 0) {
      Send-Refusal $id 'flush'; return
    }
  } elseif ($operation -ceq 'state-truncate') {
    if ($anchor.writeAccess -ne 2 -or $Request['size'] -isnot [long]) { throw 'Invalid truncate request.' }
    $buffer = $Marshal::AllocHGlobal(24)
    try {
      $data = [IntPtr]::Add($buffer, 16)
      $Marshal::WriteInt64($data, $Request['size'])
      if ($FileOpenNative::NtSetInformationFile($entry.handle, $buffer, $data, 8, 20) -ne 0) {
        Send-Refusal $id 'denied'; return
      }
    } finally { $Marshal::FreeHGlobal($buffer) }
  } else {
    $offset = $Request['offset']
    if ($offset -isnot [long]) { throw 'Invalid state file offset.' }
    if ($operation -ceq 'state-read') {
      $count = $Request['count']
      if ($count -isnot [long] -or $count -lt 1 -or $count -gt $ReadChunk) { throw 'Invalid state read length.' }
      $buffer = $Marshal::AllocHGlobal([int]($Sizes.Overlapped + 4 + $count))
      try {
        $countOut = [IntPtr]::Add($buffer, $Sizes.Overlapped)
        $data = [IntPtr]::Add($countOut, 4)
        $length = Read-At $entry.handle $data $offset $count $buffer $countOut
        $bytes = [byte[]]::new($length)
        $Marshal::Copy($data, $bytes, 0, $length)
      } finally { $Marshal::FreeHGlobal($buffer) }
      if (-not (Test-StateChain $anchor)) { Send-Refusal $id 'changed'; return }
      Send-Line ('{"id":' + [string]$id + ',"type":"state-data","data":"' + [Convert]::ToBase64String($bytes) + '"}')
      return
    }
    $bytes = $Request['writeBytes']
    if ($anchor.writeAccess -eq 0 -or $bytes -isnot [byte[]]) { throw 'Invalid state write.' }
    if ($anchor.writeAccess -eq 4) { $offset = -1 }
    if (-not (Write-StateBytes $entry.handle $offset $bytes)) { Send-Refusal $id 'denied'; return }
  }
  if (-not (Test-StateChain $anchor)) { Send-Refusal $id 'changed'; return }
  Send-Line ('{"id":' + [string]$id + ',"type":"state-verified"}')
}

# Compile the typed operation on first use and reuse it across requests.
$StateCreation = @{ operation = $null; seal = $null }
function New-StateTypedOperations {
  $source = @'
${STATE_FILE_CREATION_SCRIPT}
${STATE_ENTRY_SEAL_SCRIPT}
@{ operation = [StateFileCreation]::new(); seal = [StateEntrySeal]::new() }
'@
  $operations = & ([ScriptBlock]::Create($source))
  foreach ($operation in @($operations.operation, $operations.seal)) {
    $operation.KernelNative = $Kernel32Native
    $operation.NtNative = $FileOpenNative
    $operation.SecurityNative = $StateSecurityNative
    $operation.IoBuffer = $ReadBuffer
    $operation.Basic = $ObservationBuffer
    $operation.Standard = [IntPtr]::Add($ObservationBuffer, $Sizes.BasicInfo)
    $operation.IdentityBuffer = [IntPtr]::Add($operation.Standard, $Sizes.StandardInfo)
    $operation.FinalPath = $FinalPathBuffer
    $operation.PathCapacity = $FinalPathCapacity
    $operation.Streams = $StreamBuffer
    $operation.StreamCapacity = $StreamBufferSize
    $operation.SecurityBuffer = $StateSecurityBuffer
    $operation.OpenZeros = $OpenZeros
    $operation.OverlappedZeros = $OverlappedZeros
    $operation.StreamZeros = $StreamZeros
    $operation.TrustedAncestors = $TrustedAncestors
  }
  $seal = $operations.seal
  $seal.ReadChunk = $ReadChunk
  $seal.DaclHash = $StateDaclHash
  $seal.AceAllowed = $AceAllowed
  $seal.AceDenied = $AceDenied
  $seal.AceInheritOnly = $AceInheritOnly
  $seal.DaclProtected = $DaclProtected
  $seal.SealedAccess = $SealedAccess
  return $operations
}

function Initialize-StateTypedOperations {
  if ($null -eq $StateCreation.operation) {
    $operations = New-StateTypedOperations
    $StateCreation.seal = $operations.seal
    $StateCreation.operation = $operations.operation
  }
}

# The typed operation returns only after checked cleanup. Until registration,
# this wrapper owns the one successful continuity handle.
function New-StateFile($Request) {
  $id = $Request['id']
  $parent = Get-Anchor $Request['parent'] 'directory'
  $base = Get-Leaf $parent
  $bytes = $Request['writeBytes']
  if (-not $parent.chain.Contains($StateRoot.entry) -or (Test-Same $base['statePolicy'] 'sealed') -or
      $bytes -isnot [byte[]]) { throw 'Invalid state file creation.' }
  $name = $Request['name']
  $path = Join-Component $base.path $name
  Initialize-StateTypedOperations
  $creation = $StateCreation.operation
  $receipt = $creation.Create($parent.chain, $StateRoot.entry, $name, $path, $bytes,
    { New-PrivateSecurity $false })
  if ($receipt.ContainsKey('status')) { Send-Refusal $id (Get-OpenRefusal $receipt.status); return }
  if ($receipt.ContainsKey('refusal')) { Send-Refusal $id $receipt.refusal; return }

  $continuity = $receipt.entry
  $registered = $false
  try {
    $opening = Format-Observation $continuity.raw
    $written = Format-Observation $receipt.written
    $observed = Format-Observation $receipt.observed
    foreach ($field in @('kind', 'volume', 'fileId', 'creationTime', 'links')) {
      $continuity[$field] = $opening[$field]
    }
    $continuity.observation = $opening.json
    $continuity.refs = 0
    $continuity.scratch = $false
    $continuity.protectedImageSource = $false
    $continuity.package = $false
    $continuity.stockSeal = $false
    $continuity.fault = $null
    $continuity.readRecord = $null
    $continuity.continuity = $true
    $anchorId = Add-StateAnchor $parent.chain $continuity 0 $false
    $registered = $true
  } finally {
    if (-not $registered) {
      $handle = $continuity.handle
      $continuity.handle = $Zero
      $creation.Close($handle)
    }
  }
  Send-Line ('{"id":' + [string]$id + ',"type":"state-file","anchor":' + [string]$anchorId +
    ',"written":' + $written.json + ',"observation":' + $observed.json + '}')
}

function Confirm-State($Request) {
  $anchor = Get-Anchor $Request['anchor'] $null
  $id = $Request['id']
  if (-not $anchor.chain.Contains($StateRoot.entry) -or -not (Test-StateChain $anchor)) {
    Send-Refusal $id 'changed'; return
  }
  if ($Request['type'] -ceq 'state-check') {
    $entry = Get-Leaf $anchor
    if ((Test-Same $entry['statePolicy'] 'sealed') -and
        -not (Test-SameObservation (Read-RawObservation $entry.handle) $entry.raw)) {
      Send-Refusal $id 'changed'; return
    }
  }
  if ($Request['type'] -ceq 'state-stat') {
    $observed = Get-Observation (Get-Leaf $anchor).handle
    if ($anchor.ContainsKey('protectedState') -and $anchor.protectedState) {
      $anchor.publicationObservation = $observed.json
    }
    Send-Line ('{"id":' + [string]$id + ',"type":"stat","observation":' + $observed.json + '}')
    return
  }
  if ($Request['type'] -ceq 'state-content') {
    if ($anchor.kind -cne 'file' -or -not $anchor.protectedState) { throw 'Invalid content witness.' }
    $entry = Get-Leaf $anchor
    $observed = Get-Observation $entry.handle
    $observed.handle = $entry.handle
    if (-not (Test-StateContents $observed $Request['digest'] $Request['size'])) {
      Send-Refusal $id 'changed'; return
    }
  }
  if ($Request['type'] -cin @('state-flush', 'state-flush-ancestry')) {
    $entry = Get-Leaf $anchor
    if ($entry.kind -cne 'directory') { throw 'Invalid directory flush.' }
    $directories = if (Test-Same $Request['type'] 'state-flush-ancestry') {
      $first = $anchor.chain.IndexOf($StateRoot.entry) - 1
      for ($index = $first; $index -lt $anchor.chain.Count; $index++) {
        $anchor.chain[$index]
      }
    } else { $entry }
    foreach ($directory in $directories) {
      if (-not (Sync-StateDirectory $directory)) { Send-Refusal $id 'flush'; return }
    }
    if (-not (Test-StateChain $anchor)) { Send-Refusal $id 'changed'; return }
  }
  Send-Line ('{"id":' + [string]$id + ',"type":"state-verified"}')
}

# A held read-only observation of one private state file. Read, write and
# delete sharing never blocks a writer or a replacement of the name. The
# dedicated anchor keeps the raw opening observation and grants no effect.
function Open-StateObservation($Request) {
  $id = $Request['id']
  $parent = Get-Anchor $Request['parent'] 'directory'
  if (-not $parent.chain.Contains($StateRoot.entry)) { throw 'Invalid state observation.' }
  if (-not (Test-StateChain $parent)) { Send-Refusal $id 'changed'; return }
  $base = Get-Leaf $parent
  $name = $Request['name']
  $opened = Open-Native $base $name 0x120081 $ShareAll ($OpenOptions -bor 0x40)
  if ($null -eq $opened.handle) { Send-Refusal $id (Get-OpenRefusal $opened.status); return }
  $entry = Bind-StateFile $base $name $opened.handle
  if ($entry -is [string]) { Send-Refusal $id $entry; return }
  # The retained opening sample is the retired link ceiling, so it must
  # itself report the single link that policy accepted.
  if ($entry.raw[4] -ne 1) {
    Close-Native $entry.handle
    Send-Refusal $id 'denied'; return
  }
  $entry.refs = 0
  $entry.package = $false
  $entry.protectedImageSource = $false
  $entry.fault = $null
  $entry.readRecord = $null
  $Entries.Add($entry)
  $chain = [Collections.Generic.List[object]]::new()
  $chain.AddRange($parent.chain)
  $chain.Add($entry)
  foreach ($member in $chain) { $member.refs += 1 }
  $anchor = $Sequence.anchor
  $Sequence.anchor += 1
  $Anchors.Add($anchor, @{
    kind = 'file'; chain = $chain; writeAccess = 0; protectedState = $false
    publicationObservation = $null; opening = $entry.raw
  })
  Send-Line ('{"id":' + [string]$id + ',"type":"anchor","anchor":' + [string]$anchor + ',"observation":' + $entry.json + '}')
}

# Return the retired receipt of the held predecessor, or null on drift. Only
# the held handle and its directory chain take part, never the name.
function Get-StateRetirement($Anchor) {
  if (-not (Test-StateChain $Anchor -Parents)) { return $null }
  $entry = Get-Leaf $Anchor
  $raw = Read-RawObservation $entry.handle
  # FILE_STANDARD_INFO.DeletePending of the query just made.
  $pending = $Marshal::ReadByte($ObservationBuffer, $Sizes.BasicInfo + 20) -ne 0
  $opening = $Anchor.opening
  # Attributes, volume, file ID, size, creation and last-write time.
  foreach ($index in @(0, 1, 2, 3, 5, 6, 7)) {
    if ($raw[$index] -ne $opening[$index]) { return $null }
  }
  if ($raw[4] -gt $opening[4] -or -not (Test-StateSecurity $entry $true) -or
      -not (Test-DefaultStream $entry.handle -Refusable)) { return $null }
  $flag = if ($pending) { 'true' } else { 'false' }
  return ('"observation":' + (Format-Observation $raw).json + ',"deletePending":' + $flag)
}

# The ordinary check binds the name first, so a rebound name refuses before
# the path or policy of a retired predecessor is queried.
function Test-StateObserved($Anchor, [bool]$Retired) {
  if ($Retired) { return ($null -ne (Get-StateRetirement $Anchor)) }
  $entry = Get-Leaf $Anchor
  return ((Test-StateNameBinding $entry) -and
    (Test-SameObservation (Read-RawObservation $entry.handle) $Anchor.opening) -and
    (Test-StateChain $Anchor))
}

function Send-StateObservation($Request) {
  $id = $Request['id']
  $anchor = Get-Anchor $Request['anchor'] 'file'
  if (-not $anchor.ContainsKey('opening')) { throw 'State observation requires its anchor.' }
  $operation = $Request['type']
  if ($operation -ceq 'state-observe-retired') {
    $receipt = Get-StateRetirement $anchor
    if ($null -eq $receipt) { Send-Refusal $id 'changed'; return }
    Send-Line ('{"id":' + [string]$id + ',"type":"state-retired",' + $receipt + '}')
    return
  }
  $offset = $Request['offset']
  $count = $Request['count']
  if ($offset -isnot [long] -or $count -isnot [long] -or $count -lt 1 -or $count -gt $ReadChunk) {
    throw 'Invalid state observation read.'
  }
  $retired = $operation -ceq 'state-observe-retired-read'
  if (-not (Test-StateObserved $anchor $retired)) { Send-Refusal $id 'changed'; return }
  # The host read buffer, as in Send-Read. Bytes are copied out before the
  # closing check.
  $overlapped = [IntPtr]::Add($ReadBuffer, $ReadChunk)
  $length = Read-At (Get-Leaf $anchor).handle $ReadBuffer $offset ([int]$count) $overlapped ([IntPtr]::Add($overlapped, $Sizes.Overlapped))
  $bytes = [byte[]]::new($length)
  $Marshal::Copy($ReadBuffer, $bytes, 0, $length)
  if (-not (Test-StateObserved $anchor $retired)) { Send-Refusal $id 'changed'; return }
  Send-Line ('{"id":' + [string]$id + ',"type":"state-data","data":"' + [Convert]::ToBase64String($bytes) + '"}')
}

function Stop-SealedReread([long]$Cursor) {
  Reset-VerificationRead $SealedRereads[$Cursor]
  $null = $SealedRereads.Remove($Cursor)
}

# Validates the whole batch before acting: distinct live sealed file anchors
# with a read record, kept in request order.
function Start-SealedReread($Request) {
  $texts = $Request['anchors']
  if ($texts -isnot [string[]] -or $texts.Length -lt 1 -or $texts.Length -gt $RecheckBatch) { throw 'Invalid sealed reread.' }
  $ids = [Collections.Generic.List[long]]::new()
  foreach ($text in $texts) {
    if ($text -cnotmatch '^[1-9][0-9]{0,15}\z') { throw 'Invalid sealed reread.' }
    $anchorId = [long]::Parse($text, [Globalization.NumberStyles]::None, $Invariant)
    $entry = Get-Leaf (Get-Anchor $anchorId 'file')
    if ($ids.Contains($anchorId) -or -not (Test-Same $entry['statePolicy'] 'sealed') -or $null -eq $entry.readRecord) {
      throw 'Invalid sealed reread.'
    }
    $ids.Add($anchorId)
  }
  $id = $Request['id']
  $SealedRereads.Add($id, @{
    ids = $ids; index = 0; hash = $null; consumed = [long]0; probed = $false
  })
  Send-Line ('{"id":' + [string]$id + ',"type":"state-reread","cursor":' + [string]$id + '}')
}

# One unit: at most one chunk of the current file, its post-EOF probe on the
# last unit, or after the last file a final observation recheck of every
# requested anchor. A requested anchor that is no longer held refuses.
function Send-SealedReread($Request) {
  $id = $Request['id']
  $cursor = $Request['cursor']
  if ($cursor -isnot [long] -or -not $SealedRereads.ContainsKey($cursor)) { throw 'Unknown sealed reread cursor.' }
  $reread = $SealedRereads[$cursor]
  if ($reread.index -lt $reread.ids.Count) {
    $anchorId = $reread.ids[$reread.index]
    $valid = $Anchors.ContainsKey($anchorId)
    if ($valid) {
      $entry = Get-Leaf $Anchors[$anchorId]
      $valid = Test-VerificationContent $reread $entry $entry.readRecord
    }
    if (-not $valid) { Stop-SealedReread $cursor; Send-Refusal $id 'changed' $anchorId; return }
    if ($reread.consumed -eq $entry.readRecord.byteCount) {
      Reset-VerificationRead $reread
      $reread.index += 1
    }
    Send-Line ('{"id":' + [string]$id + ',"type":"state-reread","cursor":' + [string]$cursor + '}')
    return
  }
  foreach ($anchorId in $reread.ids) {
    $raw = $null
    if ($Anchors.ContainsKey($anchorId)) {
      $entry = Get-Leaf $Anchors[$anchorId]
      $raw = Get-RawHeldObservation $entry
    }
    if ($null -eq $raw -or -not (Test-SameObservation $raw $entry.readRecord.raw)) {
      Stop-SealedReread $cursor
      Send-Refusal $id 'changed' $anchorId
      return
    }
  }
  Stop-SealedReread $cursor
  Send-Line ('{"id":' + [string]$id + ',"type":"state-reread","cursor":null}')
}
`.trim();
