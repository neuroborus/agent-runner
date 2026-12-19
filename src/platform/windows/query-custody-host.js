import { nativePrelude } from "./process-facts/index.js";
import { QUERY_CUSTODY_JOURNAL_SCRIPT } from "./query-custody-journal.js";
import {
  QUERY_RECOVERY_NATIVE_SIGNATURES,
  QUERY_RECOVERY_SCRIPT,
} from "./query-custody-recovery-host.js";
import { PROJECTION_SIGNATURES } from "./query-file-binding.js";
import {
  QUERY_WITNESS_CUSTODY_SCRIPT,
  QUERY_WITNESS_CUSTODY_SIGNATURES,
} from "./query-package-fences.js";
import { APP_CONTAINER_KEY } from "./query-storage.js";

export const PROFILE_JOURNAL_WAIT_MS = 300_000;

export const QUERY_DUPLICATE_SIGNATURE = [
  "B",
  "H",
  "H",
  "H",
  "H",
  "D",
  "B",
  "D",
];

export const QUERY_DUPLICATE_SCRIPT = String.raw`
function Copy-QueryPackageHandle($Original, $Target, $Out) {
  # A non-inheritable FILE_READ_ATTRIBUTES handle to the original file
  # object. The new handle does not acquire DELETE.
  $call = Invoke-Native DuplicateHandle ([IntPtr](-1)) $Original $Target $Out 0x80 0 0
  if ($call[0] -eq 0) { Stop-NativeProfile 'profile-filesystem' $call[1] }
  $copy = $Marshal::ReadIntPtr($Out)
  if ($copy -eq $Zero) { throw 'Profile filesystem handle is unproved.' }
  return $copy.ToInt64().ToString()
}
`.trim();

export const QUERY_CUSTODY_HOST = String.raw`
param($Reader, $Writer, $Encoding, $State)
Set-StrictMode -Version 2.0
$Marshal = [Runtime.InteropServices.Marshal]
$Zero = [IntPtr]::Zero
${nativePrelude({
  kernel32: {
    ...PROJECTION_SIGNATURES,
    ...QUERY_RECOVERY_NATIVE_SIGNATURES,
    DuplicateHandle: QUERY_DUPLICATE_SIGNATURE,
    CloseHandle: ["B", "H"],
    SetFileInformationByHandle: ["B", "H", "D", "H", "D"],
    GetVolumeInformationByHandleW: [
      "B",
      "H",
      "H",
      "D",
      "H",
      "H",
      "H",
      "H",
      "D",
    ],
  },
  advapi32: {
    FreeSid: ["H", "H"],
    RegOpenKeyExW: ["D", "H", "H", "D", "D", "H"],
    RegQueryValueExW: ["D", "H", "H", "H", "H", "H", "H"],
  },
  ntdll: {
    ...QUERY_WITNESS_CUSTODY_SIGNATURES,
    NtQueryKey: ["D", "H", "D", "H", "D", "H"],
    NtDeleteKey: ["D", "H"],
  },
  ole32: { CoTaskMemFree: ["V", "H"] },
  userenv: {
    CreateAppContainerProfile: ["D", "H", "H", "H", "H", "D", "H"],
    DeriveAppContainerSidFromAppContainerName: ["D", "H", "H"],
    GetAppContainerFolderPath: ["D", "H", "H"],
  },
})}

function Send($Data) {
  $Writer.WriteLine((ConvertTo-Json -Compress -Depth 16 -InputObject $Data))
  $Writer.Flush()
}

function Same-Path($Left, $Right) {
  return [string]::Equals($Left, $Right, [StringComparison]::OrdinalIgnoreCase)
}

function Test-Within([string]$Parent, [string]$Child) {
  return ((Same-Path $Parent $Child) -or
    $Child.StartsWith($Parent.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase))
}

function Open-Path($Path, $Access, $Share, $Mode = 3, $Security = $Zero) {
  $text = $Marshal::StringToHGlobalUni('\\?\' + $Path)
  try {
    return ,(Invoke-Native CreateFileW $text $Access $Share $Security $Mode 0x02200000 $Zero)
  } finally { $Marshal::FreeHGlobal($text) }
}

function Get-Binding($Handle, $Path, [bool]$Directory, [bool]$ExactPath = $false) {
  $call = Invoke-Native GetFinalPathNameByHandleW $Handle $Buffer 32768 0
  $length = $call[0]
  if ($length -eq 0) { Stop-NativeProfile $Proof.stage $call[1] }
  if ($length -gt 32767) { throw 'Custody final path is too long.' }
  $actual = $Marshal::PtrToStringUni($Buffer, $length)
  $comparison = if ($ExactPath) { [StringComparison]::Ordinal } else { [StringComparison]::OrdinalIgnoreCase }
  if (-not [string]::Equals($actual, ('\\?\' + $Path), $comparison)) {
    throw 'Custody final path changed.'
  }
  $call = Invoke-Native GetVolumeInformationByHandleW $Handle $Zero 0 $Zero $Zero $Zero $Buffer 64
  if ($call[0] -eq 0) { Stop-NativeProfile $Proof.stage $call[1] }
  if ($Marshal::PtrToStringUni($Buffer) -cne 'NTFS') { throw 'Custody volume is not NTFS.' }
  $call = Invoke-Native GetFileInformationByHandleEx $Handle 18 $Buffer 24
  if ($call[0] -eq 0) { Stop-NativeProfile $Proof.stage $call[1] }
  $id = [byte[]]::new(16)
  $Marshal::Copy([IntPtr]::Add($Buffer, 8), $id, 0, 16)
  [Array]::Reverse($id)
  $volume = ([BitConverter]::ToUInt64([BitConverter]::GetBytes($Marshal::ReadInt64($Buffer)), 0)).ToString('x16')
  $call = Invoke-Native GetFileInformationByHandleEx $Handle 0 $Buffer 40
  if ($call[0] -eq 0) { Stop-NativeProfile $Proof.stage $call[1] }
  $attributes = $Marshal::ReadInt32($Buffer, 32)
  if (($attributes -band 0x400) -ne 0 -or ((($attributes -band 16) -ne 0) -ne $Directory)) {
    throw 'Custody type changed.'
  }
  $creation = $Marshal::ReadInt64($Buffer).ToString()
  $call = Invoke-Native GetFileInformationByHandleEx $Handle 1 $Buffer 24
  if ($call[0] -eq 0) { Stop-NativeProfile $Proof.stage $call[1] }
  $links = $Marshal::ReadInt32($Buffer, 16)
  if (-not $Directory -and $links -ne 1) { throw 'Custody file is shared.' }
  $kind = if ($Directory) { 'directory' } else { 'data' }
  return [ordered]@{
    path = $Path; kind = $kind; volume = $volume; fileId = [BitConverter]::ToString($id).Replace('-', '').ToLowerInvariant()
    creationTime = $creation; links = $links.ToString()
  }
}

function Hold-Ancestry([string]$Path) {
  if ($Path -cnotmatch '^[A-Za-z]:\\' -or
      -not (Same-Path $Path ([IO.Path]::GetFullPath($Path)))) { throw 'Custody path is not absolute and canonical.' }
  $root = [IO.Path]::GetPathRoot($Path)
  $prefix = $root
  foreach ($part in @('') + @($Path.Substring($root.Length).Split('\') | Where-Object { $_ -ne '' })) {
    if ($part -ne '') { $prefix = [IO.Path]::Combine($prefix, $part) }
    if ($Held.ContainsKey($prefix)) { continue }
    # FILE_LIST_DIRECTORY invokes share checks. Attribute-only handles
    # would permit rename despite omitting FILE_SHARE_DELETE.
    $call = Open-Path $prefix 0x81 3
    if ($call[0] -eq [IntPtr](-1)) { Stop-NativeProfile $Proof.stage $call[1] }
    $Held[$prefix] = $call[0]
    $null = Get-Binding $call[0] $prefix $true
  }
}

function Open-Journal($Path, $AdmissionRead, [bool]$Existing) {
  $security = [Security.AccessControl.FileSecurity]::new()
  $security.SetOwner($Account)
  $security.SetAccessRuleProtection($true, $false)
  $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($Account, 'FullControl', 'Allow'))
  $bytes = $security.GetSecurityDescriptorBinaryForm()
  $sd = $Marshal::AllocHGlobal($bytes.Length)
  $sa = $Marshal::AllocHGlobal(24)
  try {
    $Marshal::Copy($bytes, 0, $sd, $bytes.Length)
    $Marshal::WriteInt32($sa, 0, 24)
    $Marshal::WriteIntPtr($sa, 8, $sd)
    $Marshal::WriteInt32($sa, 16, 0)
    # Share nothing. A contender can wait for the real handle to close,
    # including after a crash. It never removes or replaces a lock file.
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    $created = $false
    do {
      if ($AdmissionRead.IsCompleted) {
        if ($null -eq $AdmissionRead.GetAwaiter().GetResult()) { return $null }
        throw 'Profile authorization arrived before admission.'
      }
      if ($Existing) {
        $call = Open-Path $Path 0xC0020000L 0
      } else {
        $call = Open-Path $Path 0xC0020000L 0 1 $sa
        if ($call[0] -ne [IntPtr](-1)) { $created = $true; break }
        if ($call[1] -in @(80, 183)) { $call = Open-Path $Path 0xC0020000L 0 }
      }
      if ($call[0] -ne [IntPtr](-1)) { break }
      if ($call[1] -ne 32 -or $deadline.ElapsedMilliseconds -ge ${PROFILE_JOURNAL_WAIT_MS}) {
        Stop-NativeProfile 'profile-journal' $call[1]
      }
      [Threading.Thread]::Sleep(50)
    } while ($true)
  } finally {
    $Marshal::FreeHGlobal($sa)
    $Marshal::FreeHGlobal($sd)
  }
  $handle = [Microsoft.Win32.SafeHandles.SafeFileHandle]::new($call[0], $true)
  try {
    $null = Get-Binding $call[0] $Path $false
    $stream = [IO.FileStream]::new($handle, 'ReadWrite')
    $actual = $stream.GetAccessControl()
    if (-not $actual.AreAccessRulesProtected -or $actual.GetOwner([Security.Principal.SecurityIdentifier]) -ne $Account -or
        $actual.GetSecurityDescriptorSddlForm('Access') -cne $security.GetSecurityDescriptorSddlForm('Access')) {
      throw 'Profile custody ACL changed.'
    }
    if ($created) {
      $stream.Write($Header, 0, $Header.Length)
      $stream.Flush($true)
    }
    return $stream
  } catch {
    $handle.Dispose()
    throw
  }
}

function Test-LaunchRetired($Evidence, $Primary, [bool]$Control) {
  if ($null -eq $Evidence) { return $false }
  if ($Evidence.PSObject.Properties.Name -ccontains 'noncreation') {
    return ($null -eq $Primary -and $Evidence.noncreation -is [bool] -and $Evidence.noncreation)
  }
  $members = @($Evidence.members)
  return ($Evidence.activeProcesses -eq 0 -and $Evidence.totalProcesses -eq 1 -and
    $members.Count -eq 1 -and $members[0].id -eq 0 -and $members[0].pid -gt 0 -and
    ($null -eq $Primary -or $members[0].pid -eq $Primary.pid) -and
    ($Evidence.resume -cin @('not-attempted', 'resumed', 'uncertain')) -and
    (-not $Control -or $Evidence.resume -ceq 'not-attempted'))
}

function Assert-LaunchRetired($Launch, $Receipt) {
  # With no created primary and no control authorization, the projection
  # session can remain unresolved without affecting profile retirement.
  $noncreation = ($null -eq $Launch.control -and $null -eq $Receipt.control -and
    $null -ne $Receipt.primary -and $Receipt.primary.PSObject.Properties.Name -ccontains 'noncreation')
  if ($Receipt.projectionSessionClosed -isnot [bool] -or
      (-not $Receipt.projectionSessionClosed -and -not $noncreation) -or
      -not (Test-LaunchRetired $Receipt.primary $Launch.primary $false) -or
      ($null -ne $Launch.control -and -not (Test-LaunchRetired $Receipt.control $null $true))) {
    throw 'Durable launch retirement evidence is incomplete.'
  }
  if ($null -ne $Launch.control) {
    $controlNoncreation = $Receipt.control.PSObject.Properties.Name -ccontains 'noncreation'
    if ($Receipt.primary.stationRetirement -cnotin @('not-transferred', 'recipient-exited') -or
        (-not $controlNoncreation -and ($Receipt.primary.stationRetirement -cne 'recipient-exited' -or
          $Receipt.control.stationRetirement -cne 'duplicate-closed'))) {
      throw 'Station transfer retirement evidence is incomplete.'
    }
  }
  return $noncreation
}

function Invoke-Profile($Operation, $Name) {
  if ($Name -cnotmatch '^runnerquery[0-9a-f]{32}\z') { throw 'Invalid profile name.' }
  $text = $Marshal::StringToHGlobalUni($Name)
  try {
    $Marshal::WriteIntPtr($Out, $Zero)
    if ($Operation -ceq 'register') {
      $call = Invoke-Native CreateAppContainerProfile $text $text $text $Zero 0 $Out
    } else {
      $call = Invoke-Native DeriveAppContainerSidFromAppContainerName $text $Out
    }
    $ptr = $Marshal::ReadIntPtr($Out)
    try {
      if ($call[0] -ne 0) { Stop-NativeProfile $Operation $call[0] }
      if ($ptr -eq $Zero) { throw 'Profile native operation returned no SID.' }
      return ([Security.Principal.SecurityIdentifier]::new($ptr)).Value
    } finally { if ($ptr -ne $Zero) { $null = Invoke-Native FreeSid $ptr } }
  } finally { $Marshal::FreeHGlobal($text) }
}

function Get-RegistryBinding($Key) {
  $handle = $Key.Handle.DangerousGetHandle()
  $call = Invoke-Native NtQueryKey $handle 3 $Buffer 4096 $Out
  if ($call[0] -ne 0) { Stop-NativeProfile $Proof.stage $call[0] }
  $size = $Marshal::ReadInt32($Buffer)
  if ($size -le 0 -or $size -gt 4092 -or $size % 2 -ne 0) { throw 'Invalid profile key name.' }
  $name = $Marshal::PtrToStringUni([IntPtr]::Add($Buffer, 4), $size / 2)
  return [ordered]@{ path = $name }
}

function Stop-NativeProfile($Stage, [uint32]$Status) {
  $Proof.stage = $Stage
  $Proof.status = $Status
  throw 'Profile native operation refused.'
}

function Open-ProfileKey($Path, [uint32]$Rights = 0x20019) {
  $name = $Marshal::StringToHGlobalUni($Path)
  $linkValue = $Marshal::StringToHGlobalUni('SymbolicLinkValue')
  try {
    # HKEY_CURRENT_USER, REG_OPTION_OPEN_LINK. Only exact missing statuses
    # prove absence. A link at an owned name is present and ambiguous.
    $call = Invoke-Native RegOpenKeyExW ([IntPtr](-2147483647)) $name 8 $Rights $Out
    if ($call[0] -in @(2, 3)) { return $null }
    if ($call[0] -ne 0) { Stop-NativeProfile $Proof.stage $call[0] }
    $handle = [Microsoft.Win32.SafeHandles.SafeRegistryHandle]::new($Marshal::ReadIntPtr($Out), $true)
    try {
      $Marshal::WriteInt32($Buffer, 4, 0)
      $call = Invoke-Native RegQueryValueExW ($handle.DangerousGetHandle()) $linkValue $Zero $Buffer $Zero ([IntPtr]::Add($Buffer, 4))
      if ($call[0] -eq 0 -and $Marshal::ReadInt32($Buffer) -eq 6) { throw 'Profile key is a registry link.' }
      if ($call[0] -notin @(0, 2)) { Stop-NativeProfile $Proof.stage $call[0] }
      return [Microsoft.Win32.RegistryKey]::FromHandle($handle)
    } catch { $handle.Dispose(); throw }
  } finally {
    $Marshal::FreeHGlobal($linkValue)
    $Marshal::FreeHGlobal($name)
  }
}

function Get-ProfileKeyEvidence($Key, $Kind) {
  $binding = Get-RegistryBinding $Key
  # Query the live key as well as its native name. A deleted key handle can
  # still have a name, which must not let a replacement satisfy custody.
  # KeyFullInformation includes the last-write FILETIME and child counts.
  $call = Invoke-Native NtQueryKey ($Key.Handle.DangerousGetHandle()) 2 $Buffer 4096 $Out
  if ($call[0] -ne 0) { Stop-NativeProfile $Proof.stage $call[0] }
  if ($Marshal::ReadInt32($Out) -lt 44) { throw 'Profile key information is incomplete.' }
  $binding['lastWrite'] = $Marshal::ReadInt64($Buffer).ToString()
  $binding['subkeys'] = $Marshal::ReadInt32($Buffer, 20)
  $binding['values'] = $Marshal::ReadInt32($Buffer, 32)
  if ($Kind -ceq 'mapping') {
    $binding['display'] = $Key.GetValue('DisplayName', $null, 'DoNotExpandEnvironmentNames')
    $binding['moniker'] = $Key.GetValue('Moniker', $null, 'DoNotExpandEnvironmentNames')
  }
  return $binding
}

function Set-RegistryProofStage($Kind) {
  $Proof.stage = if ($Kind -ceq 'mapping-children') { 'profile-mapping' } else { 'profile-' + $Kind }
}

${QUERY_WITNESS_CUSTODY_SCRIPT}

function Get-ProfileEvidence($Record, [bool]$Retain = $false, [switch]$FinalRegistrationRecheck) {
  $keys = [ordered]@{}
  $locations = [ordered]@{
    mapping = 'Mappings\' + $Record.sid
    'mapping-children' = 'Mappings\' + $Record.sid + '\Children'
    'registry-name' = 'Storage\' + $Record.name
    'registry-children' = 'Storage\' + $Record.name + '\Children'
    registry = 'Storage\' + $Record.sid
  }
  foreach ($kind in $locations.Keys) {
    Set-RegistryProofStage $kind
    $path = '${APP_CONTAINER_KEY}\' + $locations[$kind]
    # The measured registration does not create a SID-keyed storage leaf.
    # A key found there cannot become owned through observation.
    $retainKey = $Retain -and $kind -cne 'registry'
    $rights = if ($retainKey) { 0x30019 } else { 0x20019 }
    $key = Open-ProfileKey $path $rights
    if ($null -eq $key) { continue }
    try {
      $keys[$kind] = Get-ProfileKeyEvidence $key $kind
      if ($OwnedKeys.ContainsKey($kind)) {
        $retainedKeyEvidence = Get-ProfileKeyEvidence $OwnedKeys[$kind] $kind
        if ((ConvertTo-Json -Compress $retainedKeyEvidence) -cne
            (ConvertTo-Json -Compress $keys[$kind])) {
          throw 'Retained profile key changed.'
        }
      } elseif ($retainKey) {
        $OwnedKeys[$kind] = $key
        $key = $null
      }
    } finally { if ($null -ne $key) { $key.Dispose() } }
  }
  $Proof.stage = 'profile-package'
  $collectionReason = if ($FinalRegistrationRecheck) { 'final-folder-collection' } else { 'folder-collection' }
  $bindingReason = if ($FinalRegistrationRecheck) { 'final-folder-binding' } else { 'folder-binding' }
  $Proof.reason = $collectionReason
  $folders = [ordered]@{}
  foreach ($leaf in @($Record.name, $Record.sid)) {
    $path = [IO.Path]::Combine($Local, 'Packages', $leaf)
    $call = Open-Path $path 0x80 7
    if ($call[0] -eq [IntPtr](-1)) {
      if ($call[1] -notin @(2, 3)) { Stop-NativeProfile 'storage-open' $call[1] }
      continue
    }
    try {
      $Proof.reason = $bindingReason
      $folders[$leaf] = Get-Binding $call[0] $path $true
    } finally { Close-Native $call[0] }
    $Proof.reason = $collectionReason
  }
  $Proof.Remove('reason')
  try { Assert-QueryWitnessAbsent $Held[$Local] $Record.name }
  catch {
    # Explicit native refusals already carry the profile-witness stage and status.
    if ($Proof.stage -ceq 'profile-package') { $Proof.reason = 'witness-probe' }
    throw
  }
  return [ordered]@{ keys = $keys; folders = $folders }
}

function Test-Absent($Evidence) {
  return ($Evidence.keys.Count -eq 0 -and $Evidence.folders.Count -eq 0)
}

function Test-EmptyRegistryChild($Child, $ParentPath) {
  return ($null -ne $Child -and (Same-Path $Child.path ($ParentPath + '\Children')) -and
    $Child.subkeys -eq 0 -and $Child.values -eq 0)
}

function Assert-RegistryLayout($Record, $Keys) {
  $Proof.stage = 'profile-mapping'
  $mapping = $Keys['mapping']
  if ($null -eq $mapping -or $mapping.display -isnot [string] -or $mapping.moniker -isnot [string] -or
      $mapping.display -cne $Record.name -or $mapping.moniker -cne $Record.name -or
      $mapping.subkeys -ne 1 -or $mapping.values -ne 2) {
    throw 'Per-user profile mapping is unproved.'
  }
  $relative = '${APP_CONTAINER_KEY}'
  $root = '\REGISTRY\USER\' + $Account.Value
  $suffix = '\Mappings\' + $Record.sid
  $accountPaths = @(($root + '_Classes\' + $relative.Substring('Software\Classes\'.Length)),
    ($root + '\' + $relative))
  if (-not ($accountPaths | Where-Object { Same-Path $mapping.path ($_ + $suffix) })) {
    throw 'Profile registry mapping is outside the bound account.'
  }
  if (-not (Test-EmptyRegistryChild $Keys['mapping-children'] $mapping.path)) {
    throw 'Profile mapping Children key is unproved.'
  }
  $namePath = $mapping.path.Substring(0, $mapping.path.Length - $suffix.Length) + '\Storage\' + $Record.name
  $Proof.stage = 'profile-registry-name'
  if ($null -eq $Keys['registry-name'] -or -not (Same-Path $Keys['registry-name'].path $namePath) -or
      $Keys['registry-name'].subkeys -ne 1 -or $Keys['registry-name'].values -ne 0) {
    throw 'Profile name-keyed storage is unproved.'
  }
  $Proof.stage = 'profile-registry-children'
  if (-not (Test-EmptyRegistryChild $Keys['registry-children'] $namePath)) {
    throw 'Profile storage Children key is unproved.'
  }
  $Proof.stage = 'profile-registry'
  if ($Keys.Contains('registry')) { throw 'Profile SID-keyed storage has no creation proof.' }
}

function Assert-ProfileFolder($Sid, $Application) {
  $Proof.stage = 'profile-folder'
  $text = $Marshal::StringToHGlobalUni($Sid)
  try {
    $Marshal::WriteIntPtr($Out, $Zero)
    $call = Invoke-Native GetAppContainerFolderPath $text $Out
    if ($call[0] -ne 0) { Stop-NativeProfile 'profile-folder' $call[0] }
    $pointer = $Marshal::ReadIntPtr($Out)
    try {
      if ($pointer -eq $Zero) { throw 'Profile API returned no folder.' }
      $path = $Marshal::PtrToStringUni($pointer)
    } finally { $null = Invoke-Native CoTaskMemFree $pointer }
  } finally { $Marshal::FreeHGlobal($text) }
  if (-not (Same-Path $path $Application.path)) { throw 'Profile folder does not name the owned AC directory.' }

  # Resolve the returned spelling without following a reparse leaf. The
  # original AC handle still prevents deletion and must be shared for DELETE.
  $call = Open-Path $path 0x80 7
  if ($call[0] -eq [IntPtr](-1)) { Stop-NativeProfile $Proof.stage $call[1] }
  try {
    $bound = Get-Binding $call[0] $path $true
    if ($bound.volume -cne $Application.volume -or $bound.fileId -cne $Application.fileId) {
      throw 'Profile folder does not identify the owned AC directory.'
    }
  } finally { Close-Native $call[0] }
}

function Assert-ProfileEvidence($Record) {
  $storage = $Record.evidence.folders.($Record.name)
  $finalRegistrationRecheck = $Record.phase -ceq 'registering'
  $current = Get-ProfileEvidence $Record -FinalRegistrationRecheck:$finalRegistrationRecheck
  Assert-RegistryLayout $Record $current.keys
  foreach ($kind in $OwnedKeys.Keys) {
    Set-RegistryProofStage $kind
    if ((ConvertTo-Json -Compress $current.keys[$kind]) -cne
        (ConvertTo-Json -Compress $Record.evidence.keys.$kind)) { throw 'Profile registry evidence changed.' }
  }
  $Proof.stage = 'profile-package'
  if ($finalRegistrationRecheck) { $Proof.reason = 'final-root-binding' }
  $bound = Get-Binding $Owned.storage $storage.path $true
  if ($current.folders.Count -ne 1 -or
      (ConvertTo-Json -Compress $current.folders[$Record.name]) -cne (ConvertTo-Json -Compress $storage) -or
      (ConvertTo-Json -Compress $bound) -cne (ConvertTo-Json -Compress $storage)) {
    throw 'Profile package binding changed.'
  }
  $Proof.Remove('reason')
  $Proof.stage = 'profile-inventory'
  $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  Collect-StorageChildren $Owned.storage $storage.path $Children $seen $false
  if ($seen.Count -ne $Children.Count) { throw 'Profile storage registration inventory changed.' }
}

function Collect-StorageChildren($Parent, $Path, $Children, $Seen, [bool]$Initial, $RecoveryBindings = $null) {
  # FileIdExtdDirectoryInfo, queried on the held parent. Bind each child to
  # the file ID observed in that enumeration before keeping a delete handle.
  $page = $Marshal::AllocHGlobal(65536)
  try {
    $class = 20 # FileIdExtdDirectoryRestartInfo
    do {
      $call = Invoke-Native GetFileInformationByHandleEx $Parent $class $page 65536
      if ($call[0] -eq 0) {
        if ($call[1] -eq 18) { return } # ERROR_NO_MORE_FILES
        Stop-NativeProfile 'storage-list' $call[1]
      }
      $class = 19 # FileIdExtdDirectoryInfo
      $offset = 0
      do {
        if ($offset -gt 65448) { throw 'Profile storage inventory is malformed.' }
        $length = $Marshal::ReadInt32($page, $offset + 60)
        $next = $Marshal::ReadInt32($page, $offset)
        if ($length -lt 2 -or $length -gt 510 -or $length % 2 -ne 0 -or
            $offset + 88 + $length -gt 65536 -or
            ($next -ne 0 -and ($next -lt 88 + $length -or $next % 8 -ne 0))) {
          throw 'Profile storage inventory is malformed.'
        }
        $name = $Marshal::PtrToStringUni([IntPtr]::Add($page, $offset + 88), $length / 2)
        if ($name -cnotin @('.', '..')) {
          if ($Seen.Count -ge 256 -or $name -match '[\\/:]' -or $name.EndsWith('.') -or $name.EndsWith(' ')) {
            throw 'Profile storage inventory exceeded its safe bounds.'
          }
          $child = [IO.Path]::Combine($Path, $name)
          $attributes = $Marshal::ReadInt32($page, $offset + 56)
          $directory = ($attributes -band 16) -ne 0
          if ($Seen.Contains($child)) { throw 'Profile storage child name was duplicated.' }
          $Seen.Add($child)
          if ($Initial) {
            $expected = if ($null -ne $RecoveryBindings) { $RecoveryBindings[$child] }
            if (-not $directory -or
                ($null -eq $RecoveryBindings -and $child -cnotin $initialDirectories) -or
                ($null -ne $RecoveryBindings -and $null -eq $expected)) {
              throw 'Profile storage has an unexpected initial descendant.'
            }
            $call = Open-Path $child 0x10081 3
            if ($call[0] -eq [IntPtr](-1)) { Stop-NativeProfile 'storage-open' $call[1] }
            $Children.Add($child, @{ handle = $call[0]; binding = $null })
          } elseif (-not $Children.Contains($child)) {
            throw 'Profile storage contains an unowned descendant.'
          }
          $heldChild = $Children[$child]
          $bound = Get-Binding $heldChild.handle $child $directory ($null -ne $RecoveryBindings)
          $id = [byte[]]::new(16)
          $Marshal::Copy([IntPtr]::Add($page, $offset + 72), $id, 0, 16)
          [Array]::Reverse($id)
          if ($bound.fileId -cne [BitConverter]::ToString($id).Replace('-', '').ToLowerInvariant()) {
            throw 'Profile storage child changed during enumeration.'
          }
          if ($Initial) {
            if ($null -ne $RecoveryBindings) {
              if (-not (Same-RecoveryValue $bound $expected)) {
                throw 'Profile storage child lost its registration binding.'
              }
            } elseif ($bound.volume -cne $storage.volume -or [long]$bound.creationTime -lt $registrationStart -or
                [long]$bound.creationTime -gt $registrationEnd) {
              throw 'Profile storage child lacks registration provenance.'
            }
            $heldChild.binding = $bound
          }
          elseif ((ConvertTo-Json -Compress $bound) -cne (ConvertTo-Json -Compress $heldChild.binding)) {
            throw 'Profile storage child lost its registration binding.'
          }
          if ($directory) { Collect-StorageChildren $heldChild.handle $child $Children $Seen $Initial $RecoveryBindings }
        }
        $offset += $next
      } while ($next -ne 0)
    } while ($true)
  } finally { $Marshal::FreeHGlobal($page) }
}

function Set-StorageDisposition($Handle) {
  $Marshal::WriteByte($Buffer, 1)
  $call = Invoke-Native SetFileInformationByHandle $Handle 4 $Buffer 1
  if ($call[0] -eq 0) { Stop-NativeProfile 'storage-delete' $call[1] }
}

function Remove-HeldProfile($Record) {
  $storageDeletionOrder = @($Children.Values)
  try {
    # Delete the bound key objects and storage handles. None of the native
    # deletion calls reopen a profile, registry key or file by name.
    $Proof.stage = 'registry-delete'
    foreach ($kind in $KeyDeletionOrder) {
      $key = $OwnedKeys[$kind]
      $call = Invoke-Native NtDeleteKey ($key.Handle.DangerousGetHandle())
      if ($call[0] -ne 0) { Stop-NativeProfile 'registry-delete' $call[0] }
      $key.Dispose()
      $OwnedKeys.Remove($kind)
    }
    $Proof.stage = 'storage-delete'
    for ($i = $storageDeletionOrder.Count - 1; $i -ge 0; $i--) {
      Set-StorageDisposition $storageDeletionOrder[$i].handle
      $call = Invoke-Native CloseHandle $storageDeletionOrder[$i].handle
      $storageDeletionOrder[$i].handle = $Zero
      if ($call[0] -eq 0) { Stop-NativeProfile 'storage-close' $call[1] }
    }
    Set-StorageDisposition $Owned.storage
    $call = Invoke-Native CloseHandle $Owned.storage
    $Owned.storage = $Zero
    if ($call[0] -eq 0) { Stop-NativeProfile 'storage-close' $call[1] }
  } finally { Close-StorageChildren $Children }
  $remaining = Get-ProfileEvidence $Record
  $Proof.stage = 'profile-retirement'
  if (-not (Test-Absent $remaining)) { throw 'Profile retirement unverified.' }
}

${QUERY_CUSTODY_JOURNAL_SCRIPT}
${QUERY_RECOVERY_SCRIPT}
${QUERY_DUPLICATE_SCRIPT}

function Open-QueryFilesystemProcess($Generation) {
  $Proof.stage = 'profile-filesystem'
  Assert-QueryFilesystemGeneration $Generation
  # PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE.
  $call = Invoke-Native OpenProcess 0x101040 0 ([uint32]$Generation.pid)
  if ($call[0] -eq $Zero) { Stop-NativeProfile 'profile-filesystem' $call[1] }
  $target = $call[0]
  try {
    if ((Get-QueryProcessCreation $target) -cne $Generation.startTicks -or
        (Invoke-Native WaitForSingleObject $target 0)[0] -ne 258) {
      throw 'Profile filesystem process is unproved.'
    }
    return $target
  } catch {
    Close-Native $target
    throw
  }
}

$Buffer = $Marshal::AllocHGlobal(65536)
$Out = $Marshal::AllocHGlobal(8)
$Held = @{}
$Journal = $null
$Proof = @{ type = 'refused'; stage = 'profile-account' }
$canRetireUnlaunched = $false
$Owned = @{ storage = $Zero }
$OwnedKeys = @{}
$KeyDeletionOrder = @('registry-children', 'mapping-children', 'registry-name', 'mapping')
$Children = [Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)

function Close-StorageChildren($Custody) {
  foreach ($child in $Custody.Values) {
    if ($child.handle -ne $Zero) {
      Close-Native $child.handle
      $child.handle = $Zero
    }
  }
}
$Header = $Encoding.GetBytes('Agent Runner sealed query custody 1' + [char]10)
try {
  $request = ConvertFrom-Json ($Reader.ReadLine())
  $recovering = $request.PSObject.Properties.Name -ccontains 'recovery'
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  try { $Account = $identity.User } finally { $identity.Dispose() }
  $Local = [Environment]::GetFolderPath('LocalApplicationData')
  $Roaming = [Environment]::GetFolderPath('ApplicationData')
  $UserProfile = [Environment]::GetFolderPath('UserProfile')
  foreach ($path in @($Local, $Roaming, $UserProfile)) {
    Hold-Ancestry $path
    if (-not (Test-Within $UserProfile $path)) { throw 'Profile paths are not account-local.' }
  }
  $env:USERPROFILE = $UserProfile
  $env:APPDATA = $Roaming
  $env:LOCALAPPDATA = $Local
  $LocalBinding = Get-Binding $Held[$Local] $Local $true
  $packages = [IO.Path]::Combine($Local, 'Packages')
  Hold-Ancestry $packages
  $journalPath = [IO.Path]::Combine($Local, 'AgentRunner.SealedQuery.v1')
  $exclusions = @($request.excluded)
  if ($null -ne $request.taskPath) { $exclusions += $request.taskPath }
  foreach ($excluded in $exclusions) {
    Hold-Ancestry $excluded
    if ((Test-Within $excluded $journalPath) -or (Test-Within $excluded $packages) -or
        (Test-Within $packages $excluded)) { throw 'Profile custody overlaps a sealed-query input.' }
  }
  $bindings = @($request.excludedBindings)
  if ($null -ne $request.taskBinding) { $bindings += $request.taskBinding }
  foreach ($binding in $bindings) {
    if (-not $Held.ContainsKey($binding.path)) { throw 'Required exclusion is not held.' }
    $heldBinding = Get-Binding $Held[$binding.path] $binding.path $true
    if ($heldBinding.volume -cne $binding.volume -or $heldBinding.fileId -cne $binding.fileId -or
        $heldBinding.creationTime -cne $binding.creationTime -or $heldBinding.links -cne $binding.links) {
      throw 'Required exclusion identity changed.'
    }
  }
  $Proof.stage = 'profile-journal'
  # Observe parent EOF while waiting for the account's exclusive journal.
  # The same read supplies the first command once admission is published.
  $admissionRead = $Reader.ReadLineAsync()
  $Journal = Open-Journal $journalPath $admissionRead $recovering
  if ($null -eq $Journal) { $State.code = 0; return }
  if ($admissionRead.IsCompleted) {
    if ($null -eq $admissionRead.GetAwaiter().GetResult()) { $State.code = 0; return }
    throw 'Profile authorization arrived before admission.'
  }
  if ($recovering) {
    Invoke-ReleasedRecovery $request.recovery $admissionRead
    $State.code = 0
    return
  }
  $old = Read-Record
  if ($null -ne $old) {
    $Proof.stage = 'derive'
    if ($old.sid -cne (Invoke-Profile 'derive' $old.name)) { throw 'Profile SID binding changed.' }
    if ($old.phase -ceq 'registering') {
      if ($null -ne $old.launch -or $null -ne $old.evidence) { throw 'Invalid interrupted registration.' }
      $absent = Test-Absent (Get-ProfileEvidence $old)
      Send @{ type = 'registration-pending'; absent = $absent }
      if (-not $absent -or ($admissionRead.GetAwaiter().GetResult() -cne '{"type":"settle-registration"}') -or
          -not (Test-Absent (Get-ProfileEvidence $old))) { throw 'Interrupted registration retains possible owned resources.' }
      Clear-ProfileJournal
      $admissionRead = $Reader.ReadLineAsync()
    } elseif ($old.version -eq 2) {
      # Without continuous original custody only an existing deletion intent
      # can settle here, and only when every owned object is already absent.
      if ($old.phase -cne 'deleting') { throw 'Interrupted profile retains possible owned resources.' }
      Remove-Profile $old
    } else {
      if ($null -ne $old.launch -and $old.launch.PSObject.Properties.Name -ccontains 'retirement') {
        # The retirement proof was already recorded.
        $null = Assert-LaunchRetired $old.launch $old.launch.retirement
        $old.launch = $null
        Write-Record $old
      }
      if ($null -ne $old.launch -or $null -eq $old.evidence) { throw 'Interrupted launch remains unresolved.' }
      Remove-Profile $old
    }
  }

  $Proof.stage = 'profile-protocol'
  Send @{ type = 'locked' }
  $next = $admissionRead.GetAwaiter().GetResult()
  if ($null -eq $next) { $State.code = 0; return }
  if ($next -cne '{"type":"register"}') { throw 'Profile registration was not authorized.' }

  $Proof.stage = 'derive'
  $sid = Invoke-Profile 'derive' $request.name
  $record = [pscustomobject][ordered]@{
    version = 2; name = $request.name; sid = $sid; account = $Account.Value; local = $Local
    localBinding = $LocalBinding; priorAbsent = $true; phase = 'registering'; evidence = $null; launch = $null; filesystem = $null
  }
  $prior = Get-ProfileEvidence $record
  $Proof.stage = 'profile-prior-absence'
  if (-not (Test-Absent $prior)) { throw 'Profile already exists.' }
  Write-Record $record
  $Proof.stage = 'register'
  $registrationStart = [DateTime]::UtcNow.ToFileTimeUtc()
  if ((Invoke-Profile 'register' $record.name) -cne $sid) { throw 'Registered profile SID does not match.' }
  $registrationEnd = [DateTime]::UtcNow.ToFileTimeUtc()
  # Prior absence and the successful exact registration grant custody only
  # after the account paths, measured layout and retained objects agree.
  $record.evidence = Get-ProfileEvidence $record $true
  Assert-RegistryLayout $record $record.evidence.keys
  foreach ($kind in $OwnedKeys.Keys) {
    Set-RegistryProofStage $kind
    $lastWrite = [long]$record.evidence.keys[$kind].lastWrite
    if ($lastWrite -lt $registrationStart -or $lastWrite -gt $registrationEnd) {
      throw 'Profile key lacks registration provenance.'
    }
  }
  $Proof.stage = 'profile-package'
  $Proof.reason = 'root-count'
  $storage = $record.evidence.folders[$record.name]
  if ($record.evidence.folders.Count -ne 1 -or $null -eq $storage) {
    throw 'Profile package root is unproved.'
  }
  $Proof.reason = 'root-volume'
  if ($storage.volume -cne $LocalBinding.volume) { throw 'Profile package root is unproved.' }
  $Proof.reason = 'root-creation-window'
  if ([long]$storage.creationTime -lt $registrationStart -or [long]$storage.creationTime -gt $registrationEnd) {
    throw 'Profile storage lacks registration provenance.'
  }
  $Proof.reason = 'retained-root-binding'
  $openedStorage = Open-Path $storage.path 0x10081 3
  if ($openedStorage[0] -eq [IntPtr](-1)) { Stop-NativeProfile 'storage-open' $openedStorage[1] }
  $Owned.storage = $openedStorage[0]
  $current = Get-Binding $Owned.storage $storage.path $true
  if ((ConvertTo-Json -Compress $current) -cne (ConvertTo-Json -Compress $storage)) {
    throw 'Profile storage custody changed.'
  }
  $Proof.Remove('reason')
  $Proof.stage = 'profile-inventory'
  $applicationPath = [IO.Path]::Combine($storage.path, 'AC')
  $initialDirectories = @($applicationPath, ($applicationPath + '\INetCache'), ($applicationPath + '\INetCookies'),
    ($applicationPath + '\INetHistory'), ($applicationPath + '\Temp'))
  $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  Collect-StorageChildren $Owned.storage $storage.path $Children $seen $true
  if ($seen.Count -ne $initialDirectories.Count) { throw 'Profile storage inventory is incomplete.' }
  $application = $Children[$applicationPath].binding
  $record.evidence['registrationWindow'] = @{ start = [string]$registrationStart; end = [string]$registrationEnd }
  $record.evidence['storageChildren'] = @($Children.Values | ForEach-Object { $_.binding })
  Assert-ProfileEvidence $record
  $record.phase = 'registered'
  Write-Record $record
  $canRetireUnlaunched = $true

  # Path admission supplies no deletion authority.
  Assert-ProfileFolder $sid $application
  $Proof.stage = 'profile-protocol'
  Send ([ordered]@{
    type = 'profile'; account = $Account.Value; sid = $sid; local = $Local; roaming = $Roaming
    userProfile = $UserProfile; package = $storage; storage = $application
    registry = $record.evidence.keys['registry-name'].path
  })

  :custodyLoop while ($null -ne ($line = $Reader.ReadLine())) {
    $Proof.stage = 'profile-protocol'
    $message = ConvertFrom-Json $line
    switch -CaseSensitive ($message.type) {
      'bind-filesystem' {
        if ($null -ne $record.filesystem -or $null -ne $record.launch -or
            -not (Test-RecoveryFields $message @('type', 'filesystem'))) { throw 'Invalid filesystem binding request.' }
        Assert-ProfileEvidence $record
        $target = Open-QueryFilesystemProcess $message.filesystem
        try {
          # A failed write can leave a torn or complete unacknowledged binding.
          # Neither permits deletion through this exchange.
          $canRetireUnlaunched = $false
          $record.filesystem = $message.filesystem
          Write-Record $record
          $canRetireUnlaunched = $true
          $Proof.stage = 'profile-filesystem'
          $copy = Copy-QueryPackageHandle $Owned.storage $target $Out
          Send @{ type = 'filesystem-bound'; filesystem = $record.filesystem; handle = $copy }
        } finally { Close-Native $target }
        continue custodyLoop
      }
      'authorize' {
        if ($null -eq $record.filesystem -or $null -ne $record.launch) { throw 'Invalid launch custody.' }
        Assert-ProfileEvidence $record
        # A failed journal write could still have persisted launch intent.
        $canRetireUnlaunched = $false
        $record.launch = [pscustomobject]@{ host = $message.host; primary = $null; control = $null }
        Write-Record $record
      }
      'authorize-control' {
        if ($null -eq $record.launch -or $null -ne $record.launch.control) { throw 'Invalid control launch.' }
        $record.launch.control = $message.host
        Write-Record $record
      }
      'release' {
        if ($null -eq $record.launch -or $null -ne $record.launch.primary) { throw 'Invalid payload release.' }
        if ($null -ne $record.launch.control -and
            ($message.stationRetirement -cne 'recipient-exited' -or
             -not (Test-LaunchRetired $message.controlRetirement $null $true) -or
             $message.controlRetirement.stationRetirement -cne 'duplicate-closed')) {
          throw 'Station transfer is not settled for release.'
        }
        Assert-ProfileEvidence $record
        $record.launch.primary = $message.primary
        Write-Record $record
      }
      'retired' {
        if ($null -eq $record.launch) { throw 'No launch custody to settle.' }
        # The closed native exchange is required for every retirement.
        # Noncreation can settle Job custody even when projection closure fails.
        $noncreation = Assert-LaunchRetired $record.launch $message.receipt
        Assert-ProfileEvidence $record
        $record.launch | Add-Member -NotePropertyName retirement -NotePropertyValue $message.receipt
        Write-Record $record
        $record.launch = $null
        Write-Record $record
        # If acknowledgement is lost, EOF can settle this proved noncreation
        # with the same held handles, after proving filesystem host exit.
        $canRetireUnlaunched = $noncreation
      }
      'finish' {
        if ($null -ne $record.launch) { throw 'Profile launch remains unresolved.' }
        $canRetireUnlaunched = $false
        Remove-Profile $record
        Send @{ type = 'retired' }
        $State.code = 0
        return
      }
      default { throw 'Unknown profile custody operation.' }
    }
    Send @{ type = 'recorded' }
  }
  if ($canRetireUnlaunched) {
    $canRetireUnlaunched = $false
    Remove-Profile $record
    Send @{ type = 'prelaunch-retired' }
    $State.code = 0
  }
} catch {
  if ($canRetireUnlaunched) {
    $refusal = $Proof.Clone()
    $Proof.Remove('status')
    $Proof.Remove('reason')
    try {
      Remove-Profile $record
      $refusal.settlement = 'retired'
      $State.code = 0
    } catch {
      $refusal.settlement = 'unproved'
      $refusal.cleanup = $Proof
    }
    Send $refusal
    return
  }
  Send $Proof
  throw
} finally {
  Close-StorageChildren $Children
  foreach ($key in $OwnedKeys.Values) { $key.Dispose() }
  if ($Owned.storage -ne $Zero) { Close-Native $Owned.storage }
  if ($null -ne $Journal) { $Journal.Dispose() }
  foreach ($handle in $Held.Values) { Close-Native $handle }
  $Marshal::FreeHGlobal($Out)
  $Marshal::FreeHGlobal($Buffer)
}
`.trim();
