import { BOOT_SEQUENCE_SCRIPT } from "./process-facts/index.js";
import { APP_CONTAINER_KEY } from "./query-storage.js";

export const QUERY_RECOVERY_NATIVE_SIGNATURES = {
  IsWow64Process2: ["B", "H", "H", "H"],
  OpenProcess: ["H", "D", "B", "D"],
  GetProcessTimes: ["B", "H", "H", "H", "H", "H"],
  WaitForSingleObject: ["D", "H", "D"],
};

export const QUERY_RECOVERY_SCRIPT = String.raw`
${BOOT_SEQUENCE_SCRIPT}

function Test-RecoveryFields($Object, [string[]]$Names) {
  if ($Object -isnot [pscustomobject]) { return $false }
  $actual = @($Object.PSObject.Properties.Name)
  if ($actual.Count -ne $Names.Count) { return $false }
  foreach ($name in $Names) {
    if ($actual -cnotcontains $name) { return $false }
  }
  return $true
}

function Same-RecoveryValue($Left, $Right) {
  return [string]::Equals((ConvertTo-Json -Compress -Depth 16 -InputObject $Left),
    (ConvertTo-Json -Compress -Depth 16 -InputObject $Right), [StringComparison]::Ordinal)
}

function Test-RecoveryTicks($Value) {
  $ticks = [uint64]0
  return ($Value -is [string] -and $Value -cmatch '^[1-9][0-9]{0,19}\z' -and [uint64]::TryParse($Value, [ref]$ticks))
}

function Test-RecoveryInteger($Value) {
  return ($Value -is [int] -or $Value -is [long])
}

function Assert-QueryFilesystemGeneration($Generation) {
  if (-not (Test-RecoveryFields $Generation @('pid', 'bootId', 'startTicks')) -or
      -not (Test-RecoveryInteger $Generation.pid) -or $Generation.pid -le 0 -or
      $Generation.pid -gt [uint32]::MaxValue -or
      $Generation.bootId -isnot [string] -or
      -not (Test-RecoveryTicks $Generation.startTicks)) {
    throw 'Invalid profile filesystem generation.'
  }
  $boot = Get-BootSequence
  if ($null -eq $boot -or
      -not [string]::Equals($Generation.bootId, ('00000001-{0:x4}-0000-0000-{1:x12}' -f $boot.build, $boot.bootSequence), [StringComparison]::Ordinal)) {
    throw 'Profile filesystem boot identity is unproved.'
  }
}

function Get-QueryProcessCreation($Handle) {
  $call = Invoke-Native GetProcessTimes $Handle $Buffer ([IntPtr]::Add($Buffer, 8)) ([IntPtr]::Add($Buffer, 16)) ([IntPtr]::Add($Buffer, 24))
  if ($call[0] -eq 0) { Stop-NativeProfile $Proof.stage $call[1] }
  $created = [BitConverter]::ToUInt64([BitConverter]::GetBytes($Marshal::ReadInt64($Buffer)), 0)
  if ($created -eq 0) { throw 'Process creation time is unproved.' }
  return [string]$created
}

function Get-RecoveryProof($Generation, $Observation) {
  if ($Observation.Contains('openError') -and $Observation.openError -eq 87) { return 'absent' }
  if ($Observation.creationTime -cne $Generation.startTicks) { return 'replaced' }
  if ($Observation.Contains('wait') -and $Observation.wait -eq 0) { return 'exited' }
  throw 'Profile process retirement is unproved.'
}

function Get-FilesystemExit($Generation) {
  $Proof.stage = 'profile-retirement'
  Assert-QueryFilesystemGeneration $Generation
  return (Get-RecoveryProof $Generation (Get-RecoveryProcessObservation $Generation))
}

function Assert-RecoveryDirectory($Entry, $Path, $Volume, $Start, $End) {
  if (-not (Test-RecoveryFields $Entry @('path', 'kind', 'volume', 'fileId', 'creationTime', 'links')) -or
      $Entry.path -isnot [string] -or $Entry.path -cne $Path -or
      $Entry.kind -cne 'directory' -or $Entry.volume -cne $Volume -or
      $Entry.fileId -isnot [string] -or $Entry.fileId -cnotmatch '^[0-9a-f]{32}\z' -or
      $Entry.links -isnot [string] -or $Entry.links -cnotmatch '^[1-9][0-9]{0,9}\z' -or
      -not (Test-RecoveryTicks $Entry.creationTime) -or
      [uint64]$Entry.creationTime -lt $Start -or [uint64]$Entry.creationTime -gt $End) {
    throw 'Invalid released package directory binding.'
  }
}

function Get-RecoveryBindings($Record) {
  $Proof.stage = 'profile-journal'
  $evidence = $Record.evidence
  if (-not (Test-RecoveryFields $evidence @('keys', 'folders', 'registrationWindow', 'storageChildren')) -or
      -not (Test-RecoveryFields $evidence.registrationWindow @('start', 'end')) -or
      -not (Test-RecoveryTicks $evidence.registrationWindow.start) -or
      -not (Test-RecoveryTicks $evidence.registrationWindow.end)) { throw 'Invalid registration evidence.' }
  $start = [uint64]$evidence.registrationWindow.start
  $end = [uint64]$evidence.registrationWindow.end
  $kinds = @('mapping', 'mapping-children', 'registry-name', 'registry-children')
  if (-not (Test-RecoveryFields $evidence.keys $kinds) -or
      -not (Test-RecoveryFields $evidence.folders @($Record.name))) { throw 'Invalid released profile inventory.' }
  $keys = [ordered]@{}
  foreach ($kind in $kinds) {
    Set-RegistryProofStage $kind
    $key = $evidence.keys.$kind
    $fields = @('path', 'lastWrite', 'subkeys', 'values')
    if ($kind -ceq 'mapping') { $fields += @('display', 'moniker') }
    if (-not (Test-RecoveryFields $key $fields) -or $key.path -isnot [string] -or
        -not (Test-RecoveryInteger $key.subkeys) -or -not (Test-RecoveryInteger $key.values) -or
        -not (Test-RecoveryTicks $key.lastWrite) -or
        [uint64]$key.lastWrite -lt $start -or [uint64]$key.lastWrite -gt $end) {
      throw 'Invalid released registry binding.'
    }
    $keys[$kind] = $key
  }
  Assert-RegistryLayout $Record $keys
  $Proof.stage = 'profile-package'
  $root = [IO.Path]::Combine($Local, 'Packages', $Record.name)
  $storage = $evidence.folders.($Record.name)
  Assert-RecoveryDirectory $storage $root $LocalBinding.volume $start $end
  $Proof.stage = 'profile-inventory'
  $paths = @('AC', 'AC\INetCache', 'AC\INetCookies', 'AC\INetHistory', 'AC\Temp') |
    ForEach-Object { [IO.Path]::Combine($root, $_) }
  $bindings = [Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
  if ($evidence.storageChildren -isnot [array] -or $evidence.storageChildren.Count -ne $paths.Count) {
    throw 'Incomplete released package inventory.'
  }
  foreach ($path in $paths) {
    $entries = @($evidence.storageChildren | Where-Object { $_.path -ceq $path })
    if ($entries.Count -ne 1) { throw 'Released package path is unproved.' }
    Assert-RecoveryDirectory $entries[0] $path $storage.volume $start $end
    $bindings.Add($path, $entries[0])
  }
  return @{ keys = $keys; storage = $storage; children = $bindings }
}

function Get-RecoveryProcessObservation($Generation) {
  # PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, on one
  # non-inheritable handle. The adapter classifies these native facts.
  $call = Invoke-Native OpenProcess 0x101000 0 ([uint32]$Generation.pid)
  if ($call[0] -eq $Zero) {
    if ($call[1] -eq 87) { return @{ openError = $call[1] } }
    Stop-NativeProfile 'profile-retirement' $call[1]
  }
  $handle = $call[0]
  try {
    $created = Get-QueryProcessCreation $handle
    if ($created -cne $Generation.startTicks) { return @{ creationTime = $created } }
    $call = Invoke-Native WaitForSingleObject $handle 0
    if ($call[0] -notin @(0, 258)) { Stop-NativeProfile 'profile-retirement' $call[1] }
    return @{ creationTime = $created; wait = $call[0] }
  } finally { Close-Native $handle }
}

function Assert-RecoveryRegistryParents($Bindings) {
  # A missing leaf must be observed under the original per-account native
  # namespace. OPEN_LINK rejects a link leaf, and exact native paths reject
  # redirection through an ancestor.
  foreach ($kind in @('mapping', 'registry-name')) {
    Set-RegistryProofStage $kind
    $leaf = $Bindings.keys[$kind].path
    $expected = $leaf.Substring(0, $leaf.LastIndexOf('\'))
    $subkey = if ($kind -ceq 'mapping') { 'Mappings' } else { 'Storage' }
    $key = Open-ProfileKey ('${APP_CONTAINER_KEY}\' + $subkey)
    if ($null -eq $key) { throw 'Released registry parent is unproved.' }
    try {
      if ((Get-RegistryBinding $key).path -cne $expected) { throw 'Released registry parent changed.' }
    } finally { $key.Dispose() }
  }
}

function Open-ReleasedProfile($Record, $Bindings) {
  $current = Get-ProfileEvidence $Record $true
  Assert-RegistryLayout $Record $current.keys
  foreach ($kind in $Bindings.keys.Keys) {
    Set-RegistryProofStage $kind
    if (-not (Same-RecoveryValue $current.keys[$kind] $Bindings.keys[$kind])) {
      throw 'Released registry binding changed.'
    }
  }
  $Proof.stage = 'profile-package'
  $storage = $Bindings.storage
  if ($current.folders.Count -ne 1 -or -not (Same-RecoveryValue $current.folders[$Record.name] $storage)) {
    throw 'Released package root changed.'
  }
  $call = Open-Path $storage.path 0x10081 3
  if ($call[0] -eq [IntPtr](-1)) { Stop-NativeProfile 'storage-open' $call[1] }
  $Owned.storage = $call[0]
  if (-not (Same-RecoveryValue (Get-Binding $Owned.storage $storage.path $true $true) $storage)) {
    throw 'Released package root lost its binding.'
  }
  $Proof.stage = 'profile-inventory'
  $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  Collect-StorageChildren $Owned.storage $storage.path $Children $seen $true $Bindings.children
  if ($seen.Count -ne $Bindings.children.Count) { throw 'Released package inventory is incomplete.' }
  Assert-ProfileEvidence $Record
}

function Wait-RecoveryCommand($Type, $InputLine) {
  $Proof.stage = 'profile-protocol'
  if ($null -eq $InputLine) { return $null }
  $command = ConvertFrom-Json $InputLine
  if ($command.type -cne $Type) { throw 'Unexpected released recovery command.' }
  return $command
}

function Assert-RecoveryJournalText($Text) {
  $Proof.stage = 'profile-journal'
  if (-not [string]::Equals((Read-JournalText), $Text, [StringComparison]::Ordinal)) {
    throw 'Released recovery journal changed.'
  }
}

function Sync-RecoveryRow($Text, $Stored, [string]$Expected) {
  Assert-RecoveryJournalText $Text
  if ($null -eq $Stored) {
    Add-JournalRow $Expected
    $Text += $Expected
  } elseif (-not [string]::Equals($Stored, $Expected, [StringComparison]::Ordinal)) {
    throw 'Released recovery row changed.'
  }
  # Complete bytes can survive in the file cache after an interrupted flush.
  # Fence the effect on this exclusive handle even for a replayed row.
  $Journal.Flush($true)
  Assert-RecoveryJournalText $Text
  return $Text
}

function Assert-RecoveryAbsent($Record, $Bindings) {
  if ($Record.version -eq 2) { $null = Get-FilesystemExit $Record.filesystem }
  Assert-RecoveryRegistryParents $Bindings
  $remaining = Get-ProfileEvidence $Record
  $Proof.stage = 'profile-retirement'
  if (-not (Test-Absent $remaining)) { throw 'Released retirement is unverified.' }
}

function Get-RecoveryDigest([string]$Text) {
  $hash = [Security.Cryptography.SHA256]::Create()
  try { return [BitConverter]::ToString($hash.ComputeHash($Encoding.GetBytes($Text))).Replace('-', '').ToLowerInvariant() }
  finally { $hash.Dispose() }
}

function Read-ReleasedPrefix($Lines, $Request) {
  $first = ConvertFrom-Json $Lines[0]
  if (-not (Test-RecoveryInteger $first.version) -or $first.version -notin @(1, 2)) {
    throw 'Unknown released profile version.'
  }
  $count = if ($first.version -eq 2) { 6 } else { 5 }
  if ($Lines.Count -lt $count -or $Lines.Count -gt $count + 2 -or
      (Get-RecoveryDigest ($Encoding.GetString($Header) + ($Lines[0..($count - 1)] -join [char]10) + [char]10)) -cne $Request.prefixSha256) {
    throw 'Released profile prefix digest changed.'
  }
  $rows = @($Lines[0..($count - 1)] | ForEach-Object { ConvertFrom-Json $_ })
  Assert-CustodyRows $rows
  $record = $rows[-1]
  if ($record.name -cne $Request.name -or $record.sid -cne $Request.sid -or
      $record.account -cne $Request.account -or $null -eq $record.evidence) {
    throw 'Released profile identity changed.'
  }
  for ($i = 1; $i -lt $count; $i++) {
    $row = $rows[$i]
    if ($row.phase -cne 'registered' -or
        -not (Same-RecoveryValue $row.evidence $record.evidence) -or
        ($i -lt $count - 3 -and $null -ne $row.launch)) { throw 'Invalid released profile prefix.' }
  }
  $authorized = $rows[$count - 3].launch
  $control = $rows[$count - 2].launch
  foreach ($launch in @($authorized, $control, $record.launch)) {
    if (-not (Test-RecoveryFields $launch @('host', 'control', 'primary')) -or
        -not (Same-RecoveryValue $launch.host $record.launch.host)) {
      throw 'Invalid released launch prefix.'
    }
  }
  if ($null -ne $authorized.control -or $null -ne $authorized.primary -or
      $null -ne $control.primary -or $null -eq $record.launch.primary -or
      $null -eq $record.launch.control -or -not (Same-RecoveryValue $control.control $record.launch.control)) {
    throw 'Invalid released launch sequence.'
  }
  return @{ record = $record; count = $count }
}

function Assert-ReleasedIntent($Row, $Record, $Request, $Generations, $Observations) {
  $intent = ConvertFrom-Json $Row
  if (-not (Test-RecoveryFields $intent @('type', 'version', 'prefixSha256', 'processes')) -or
      $intent.type -cne 'recovery-delete-intent' -or -not (Test-RecoveryInteger $intent.version) -or
      $intent.version -ne $Record.version -or $intent.prefixSha256 -cne $Request.prefixSha256 -or
      -not (Test-RecoveryFields $intent.processes @($Generations.Keys))) { throw 'Invalid released deletion intent.' }
  foreach ($role in $Generations.Keys) {
    if ($intent.processes.$role -cnotin @('absent', 'replaced', 'exited') -or
        ($null -ne $Observations -and
          $intent.processes.$role -cne (Get-RecoveryProof $Generations[$role] $Observations[$role]))) {
      throw 'Invalid released process proof.'
    }
  }
}

function Invoke-ReleasedRecovery($Request, $AdmissionRead) {
  $Proof.stage = 'profile-journal'
  $text = Read-JournalText
  $Proof.stage = 'derive'
  $sid = Invoke-Profile 'derive' $Request.name
  Send @{
    type = 'recovery-journal'; text = $text; account = $Account.Value; sid = $sid
    local = $Local; localBinding = $LocalBinding; boot = (Get-BootSequence)
  }

  # The private adapter validates the exact journal and native binding before
  # requesting an inspection. The host retains the lock and derives every
  # resource path and process generation from that same journal.
  if ($null -eq (Wait-RecoveryCommand 'inspect-recovery' ($AdmissionRead.GetAwaiter().GetResult()))) { return }
  Assert-RecoveryJournalText $text
  $lines = Read-CustodyLines $text
  $prefix = Read-ReleasedPrefix $lines $Request
  $record = $prefix.record
  $intent = if ($lines.Count -gt $prefix.count) { $lines[$prefix.count] + [char]10 }
  $completion = if ($lines.Count -eq $prefix.count + 2) { $lines[$prefix.count + 1] + [char]10 }
  $generations = [ordered]@{ host = $record.launch.host; control = $record.launch.control; primary = $record.launch.primary }
  if ($record.version -eq 2) { $generations['filesystem'] = $record.filesystem }
  if ($null -ne $intent) { Assert-ReleasedIntent $intent $record $Request $generations $null }
  $bindings = Get-RecoveryBindings $record
  Assert-RecoveryRegistryParents $bindings
  $absent = Test-Absent (Get-ProfileEvidence $record)
  $processes = $null
  if ($record.version -eq 2 -or (-not $absent -and $null -eq $completion)) {
    $Proof.stage = 'profile-retirement'
    $processes = [ordered]@{}
    foreach ($role in $generations.Keys) {
      if (($absent -or $null -ne $completion) -and $role -cne 'filesystem') { continue }
      $processes[$role] = Get-RecoveryProcessObservation $generations[$role]
      $null = Get-RecoveryProof $generations[$role] $processes[$role]
    }
  }
  if (-not $absent -and $null -eq $completion) { Open-ReleasedProfile $record $bindings }
  Send @{ type = 'recovery-inspected'; absent = $absent; processes = $processes }

  if ($null -eq $completion) {
    $command = Wait-RecoveryCommand 'persist-recovery-intent' ($Reader.ReadLine())
    if ($null -eq $command) { return }
    if ($null -eq $intent -and -not $absent) {
      Assert-ReleasedIntent $command.row $record $Request $generations $processes
    }
    if ($absent) {
      if ($null -eq $intent) { throw 'Released absence has no durable deletion intent.' }
      Assert-RecoveryAbsent $record $bindings
    } else {
      Assert-RecoveryRegistryParents $bindings
      Assert-ProfileEvidence $record
    }
    $text = Sync-RecoveryRow $text $intent $command.row
    $intent = $command.row
    Send @{ type = 'recovery-intent-durable' }
  }

  if (-not $absent) {
    if ($null -ne $completion) { throw 'Completed recovery resources reappeared.' }
    if ($null -eq (Wait-RecoveryCommand 'delete-released-profile' ($Reader.ReadLine()))) { return }
    Assert-RecoveryJournalText $text
    Assert-RecoveryRegistryParents $bindings
    Assert-ProfileEvidence $record
    if ($record.version -eq 2) {
      $Proof.stage = 'profile-retirement'
      foreach ($generation in $generations.Values) {
        $null = Get-RecoveryProof $generation (Get-RecoveryProcessObservation $generation)
      }
    }
    Remove-HeldProfile $record
    Send @{ type = 'recovery-deleted' }
  }
  if ($null -eq $intent) { throw 'Released absence has no durable deletion intent.' }
  $command = Wait-RecoveryCommand 'persist-recovery-completion' ($Reader.ReadLine())
  if ($null -eq $command) { return }
  Assert-RecoveryAbsent $record $bindings
  $text = Sync-RecoveryRow $text $completion $command.row
  $checkpoint = ConvertFrom-Json $command.row
  $checkpoint | Add-Member -NotePropertyName intentRow -NotePropertyValue $intent
  Send @{ type = 'recovery-completion-durable' }

  if ($null -eq (Wait-RecoveryCommand 'publish-recovery' ($Reader.ReadLine()))) { return }
  Assert-RecoveryJournalText $text
  Assert-RecoveryAbsent $record $bindings
  Send $checkpoint
  $ack = $Reader.ReadLine()
  if ($null -eq $ack) { return }
  $expected = '{"type":"acknowledge-recovery","prefixSha256":"' + $checkpoint.prefixSha256 +
    '","intentSha256":"' + $checkpoint.intentSha256 + '"}'
  if (-not [string]::Equals($ack, $expected, [StringComparison]::Ordinal)) {
    $Proof.stage = 'profile-protocol'
    throw 'Released recovery acknowledgement changed.'
  }

  Assert-RecoveryJournalText $text
  Assert-RecoveryAbsent $record $bindings
  Clear-ProfileJournal
  Send @{ type = 'recovery-acknowledged' }
}
`.trim();
