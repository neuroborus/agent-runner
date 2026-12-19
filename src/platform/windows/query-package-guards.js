import { PACKAGE_FENCE_SCRIPT } from "./query-package-fences.js";
import { PACKAGE_ENTRY_LIMIT, PACKAGE_SLICE_MS } from "./query-packages.js";

// The volume stream also contains unrelated file-name changes. Budget those
// IDs separately while inventory membership is still being established.
const PACKAGE_VOLUME_EVENT_LIMIT = 4 * PACKAGE_ENTRY_LIMIT;

export const PACKAGE_GUARD_SIGNATURES = {
  ReadDirectoryChangesExW: ["B", "H", "H", "D", "B", "D", "H", "H", "H", "D"],
  CancelIoEx: ["B", "H", "H"],
  GetOverlappedResultEx: ["B", "H", "H", "H", "D", "B"],
};

export const PACKAGE_GUARD_SCRIPT = String.raw`
# Two path watches cover Packages and its entry in its parent. The volume
# watch detects name changes to bound objects through any same-volume link.
$PackageGuards = [Collections.Generic.List[object]]::new()
$PackageGuardState = @{
  root = $null; owned = $null; route = $null; coverage = $null
  volumeWatch = $null; collecting = $true
}
$PackageForeignIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$PackageOwnedEventIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$PackageVolumeEventIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)

function Format-PackageRetirement($Retirement) {
  if ($null -ne $Retirement) {
    return (',"retirementStage":"' + $Retirement.stage + '","retirementStatus":' + [string]$Retirement.status)
  }
  return ''
}

function Send-PackageNativeRefusal($Id, [string]$Reason, [string]$Stage, [uint32]$Status, $CloseStatus = $null, $Retirement = $null) {
  $cleanup = if ($null -eq $CloseStatus) { '' } else { ',"closeStatus":' + [string]$CloseStatus }
  Send-Line ('{"id":' + [string]$Id + ',"type":"refused","reason":"' + $Reason +
    '","stage":"' + $Stage + '","nativeStatus":' + [string]$Status + $cleanup +
    (Format-PackageRetirement $Retirement) + '}')
}

function Add-PackageCoverageFailure([string]$Stage, [uint32]$Status) {
  if ($null -eq $PackageGuardState.coverage) {
    $PackageGuardState.coverage = @{ stage = $Stage; status = $Status }
  }
}

function Submit-PackageWatch($Guard) {
  # OVERLAPPED and transfer count occupy the first 36 bytes. Only one
  # request at a time owns this buffer. Rearm on the same file object so
  # NTFS retains its notification buffer across completions.
  $Marshal::Copy([byte[]]::new(36), 0, $Guard.storage, 36)
  $Guard.pending = $true
  $call = Invoke-Native ReadDirectoryChangesExW $Guard.handle $Guard.buffer $Guard.capacity ([int]$Guard.recursive) $Guard.filter $Zero $Guard.storage $Zero 2
  if ($call[0] -eq 0) {
    $Guard.pending = $call[1] -eq 997 -or $Marshal::ReadInt64($Guard.storage) -eq 0x103
    return @{ stage = 'query-package-watch-submit'; status = $call[1] }
  }
}

function Open-DirectoryWatch($Entry, $Guards, [bool]$Recursive, [uint32]$Filter, [int]$Capacity) {
  # Reopen asynchronously without following reparses or waiting for oplocks.
  $opened = Open-Native $Entry '' $DirectoryAccess $ShareAll 0x200101
  if ($null -eq $opened.handle) {
    return @{ failure = @{ stage = 'query-package-guard-open'; status = $opened.status } }
  }
  $guard = @{
    handle = $opened.handle; storage = $Zero; pending = $false
    recursive = $Recursive; fileId = $Entry.fileId; buffer = $Zero
    witness = $null; witnessName = $null; witnessSeen = $false
    filter = $Filter; capacity = $Capacity
  }
  $Guards.Add($guard)
  $observation = Get-HeldObservation @{
    handle = $guard.handle; volume = $Entry.volume; fileId = $Entry.fileId; path = $Entry.path
  }
  if ($opened.status -ne 0 -or $null -eq $observation -or
      -not (Test-Same $observation.kind 'directory') -or
      $observation.creationTime -cne $Entry.creationTime -or
      $Entry.fileId -cnotmatch '^0000000000000000[0-9a-f]{16}\z') {
    return @{ failure = @{ stage = 'query-package-guard-open'; status = $opened.status } }
  }
  $guard.storage = $Marshal::AllocHGlobal(40 + $guard.capacity)
  $guard.buffer = [IntPtr]::Add($guard.storage, 40)
  return @{ guard = $guard; failure = $null }
}

function Start-PackageWatch($Entry, [string]$Scope) {
  $volume = $Scope -ceq 'volume'
  $filter = if ($volume) { 1 } else { 0x107 }
  $capacity = if ($volume) { 65536 } else { 16384 }
  $opened = Open-DirectoryWatch $Entry $PackageGuards ($Scope -cne 'parent') $filter $capacity
  if ($null -ne $opened.failure) { return $opened.failure }
  $guard = $opened.guard
  $guard.scope = $Scope
  if ($volume) { $PackageGuardState.volumeWatch = $guard }
  return (Submit-PackageWatch $guard)
}

function Read-DirectoryWatchRecord($Guard, [uint32]$Bytes, [int]$Offset) {
  if ($Bytes -gt $Guard.capacity -or $Bytes - $Offset -lt 84) { return $null }
  $record = [IntPtr]::Add($Guard.buffer, $Offset)
  $next = Read-UInt32 $record 0
  $action = Read-UInt32 $record 4
  $nameBytes = Read-UInt32 $record 80
  $length = 84 + [long]$nameBytes
  $remaining = $Bytes - $Offset
  $span = if ($next -eq 0) { $remaining } else { $next }
  if ($action -lt 1 -or $action -gt 5 -or $nameBytes -eq 0 -or $nameBytes % 2 -ne 0 -or
      $span -lt $length -or $span -gt $remaining -or $span - $length -gt 7 -or
      ($next -ne 0 -and $next % 4 -ne 0)) { return $null }
  $fileId = '0000000000000000' + $Marshal::ReadInt64($record, 64).ToString('x16')
  if ($fileId -ceq '00000000000000000000000000000000') { return $null }
  return @{
    pointer = $record; next = $next; action = $action; nameBytes = $nameBytes; fileId = $fileId
    parentId = '0000000000000000' + $Marshal::ReadInt64($record, 72).ToString('x16')
  }
}

function Test-PackageWatchRecords($Guard, [uint32]$Bytes) {
  # FILE_NOTIFY_EXTENDED_INFORMATION. Zero bytes means lost notifications
  # even on successful I/O. Malformed or ambiguous records fail closed.
  $root = Get-Leaf (Get-Anchor $PackageGuardState.root 'directory')
  $owned = if ($null -ne $PackageGuardState.owned) {
    Get-Leaf (Get-Anchor $PackageGuardState.owned 'directory')
  }
  $offset = 0
  while ($true) {
    $decoded = Read-DirectoryWatchRecord $Guard $Bytes $offset
    if ($null -eq $decoded) { return $false }
    $record = $decoded.pointer
    $next = $decoded.next
    $action = $decoded.action
    $nameBytes = $decoded.nameBytes
    $fileId = $decoded.fileId
    if ($PackageForeignIds.Contains($fileId)) {
      if ($Guard.scope -ceq 'volume') {
        Add-PackageCoverageFailure 'query-package-link-change' 0
      }
      return $false
    }
    if ($null -ne $Guard.witness -and $fileId -ceq $Guard.witness.fileId) {
      if (-not (Test-PackageWatchWitness $Guard $record $action $nameBytes)) { return $false }
      if ($next -eq 0) { return $true }
      $offset += $next
      continue
    }
    if ($Guard.scope -ceq 'volume') {
      # Reduce this stream to object identity. Names outside the watched
      # Packages paths neither grant coverage nor leave the native host.
      if ($PackageGuardState.collecting -and -not $PackageVolumeEventIds.Contains($fileId)) {
        if ($PackageVolumeEventIds.Count -ge ${PACKAGE_VOLUME_EVENT_LIMIT}) {
          Add-PackageCoverageFailure 'query-package-guard-complete' 234
          return $false
        }
        $null = $PackageVolumeEventIds.Add($fileId)
      }
      if ($next -eq 0) { return $true }
      $offset += $next
      continue
    }
    $name = $Marshal::PtrToStringUni([IntPtr]::Add($record, 84), [int]($nameBytes / 2))
    $parts = $name.Split([char]92)
    try { foreach ($part in $parts) { Assert-Component $part } } catch { return $false }
    $parentId = $decoded.parentId
    if ($parentId -ceq '00000000000000000000000000000000') { return $false }

    if ($Guard.recursive) {
      if ($null -eq $owned -or $parts.Length -lt 2) { return $false }
      # NTFS reports physical descendants on this held root. An alias or
      # ambiguous root spelling never qualifies for the exclusion.
      if (-not (Test-Same $parts[0] $owned.name) -or $fileId -ceq $owned.fileId -or
          $parentId -ceq $root.fileId -or ($parts.Length -eq 2 -and $parentId -cne $owned.fileId)) {
        return $false
      }
      # A path below the owned root can still name a foreign hard link.
      # Check both already bound IDs and IDs bound after an initial drain.
      $null = $PackageOwnedEventIds.Add($fileId)
      if ($PackageOwnedEventIds.Count -gt ${PACKAGE_ENTRY_LIMIT}) { return $false }
    } else {
      $equal = Compare-OrdinalName $name $root.name
      if ($parts.Length -ne 1 -or $parentId -cne $Guard.fileId -or
          $null -eq $equal -or $equal -or $fileId -ceq $root.fileId) { return $false }
    }
    if ($next -eq 0) { return $true }
    $offset += $next
  }
  return $false
}

function Observe-PackageWatch($Guard, [uint32]$Wait) {
  $count = [IntPtr]::Add($Guard.storage, 32)
  $Marshal::WriteInt32($count, 0)
  $call = Invoke-Native GetOverlappedResultEx $Guard.handle $Guard.storage $count $Wait 0
  if ($Marshal::ReadInt64($Guard.storage) -eq 0x103 -or
      ($call[0] -eq 0 -and $call[1] -in @(258, 996, 1460))) {
    return @{ pending = $true; status = $call[1]; bytes = 0 }
  }
  $Guard.pending = $false
  $status = if ($call[0] -ne 0) { 0 } elseif ($call[1] -eq 0) { 13 } else { $call[1] }
  return @{ pending = $false; status = $status; bytes = (Read-UInt32 $count 0) }
}

function Test-PackageWatchCompletion($Guard, $Result) {
  if ($Result.status -eq 0 -and (Test-PackageWatchRecords $Guard $Result.bytes)) { return $true }
  $status = if ($Result.status -eq 0 -and $Result.bytes -eq 0) { 1022 } else { $Result.status }
  Add-PackageCoverageFailure 'query-package-guard-complete' $status
  return $false
}

function Read-PackageRoute($Entry) {
  $buffer = $Marshal::AllocHGlobal(65536)
  try {
    # FILE_NAME_NORMALIZED | VOLUME_NAME_NT. Keep the system NT namespace.
    $call = Invoke-Native GetFinalPathNameByHandleW $Entry.handle $buffer 32768 2
    if ($call[0] -eq 0 -or $call[0] -ge 32768) {
      return @{ path = $null; status = $(if ($call[0] -eq 0) { $call[1] } else { 122 }) }
    }
    return @{ path = $Marshal::PtrToStringUni($buffer, [int]$call[0]); status = 0 }
  } finally { $Marshal::FreeHGlobal($buffer) }
}

function Test-PackageWatchBinding {
  $root = Get-Leaf (Get-Anchor $PackageGuardState.root 'directory')
  $route = Read-PackageRoute $root
  $observed = Get-HeldObservation $root
  if ($null -eq $route.path -or -not (Test-Same $route.path $PackageGuardState.route) -or
      $null -eq $observed -or $observed.creationTime -cne $root.creationTime -or
      $observed.links -cne $root.links -or -not (Test-NameBinding $root $root.name)) {
    Add-PackageCoverageFailure 'query-package-root-path' $route.status
    return
  }
  if ($null -ne $PackageGuardState.owned) {
    $owned = Get-Leaf (Get-Anchor $PackageGuardState.owned 'directory')
    $observed = Get-HeldObservation $owned
    if ($null -eq $observed -or $observed.creationTime -cne $owned.creationTime -or
        $observed.links -cne $owned.links -or -not (Test-NameBinding $owned $owned.name)) {
      Add-PackageCoverageFailure 'query-package-guard-complete' 13
    }
  }
}

function Drain-PackageWatch($Guard, $Clock, [long]$Budget) {
  while ($null -eq $PackageGuardState.coverage) {
    if (-not $Guard.pending -or $Clock.ElapsedMilliseconds -ge $Budget) {
      Add-PackageCoverageFailure 'query-package-guard-complete' 1460
      return
    }
    $result = Observe-PackageWatch $Guard 0
    if ($result.pending) {
      if ($result.status -notin @(258, 996, 1460)) {
        Add-PackageCoverageFailure 'query-package-guard-complete' $result.status
      }
      return
    }
    if (-not (Test-PackageWatchCompletion $Guard $result)) { return }
    $failure = Submit-PackageWatch $Guard
    if ($null -ne $failure) { Add-PackageCoverageFailure $failure.stage $failure.status }
  }
}

function Update-PackageWatchState([long]$Budget) {
  $clock = [Diagnostics.Stopwatch]::StartNew()
  if ($PackageGuards.Count -ne 3) {
    Add-PackageCoverageFailure 'query-package-guard-complete' 1168
  }
  if ($null -eq $PackageGuardState.coverage) { Test-PackageWatchBinding }
  foreach ($guard in $PackageGuards) {
    Drain-PackageWatch $guard $clock $Budget
  }
}

function Send-PackageGuardState($Request, [bool]$CompleteCollection = $false) {
  if ($CompleteCollection -and (-not $PackageGuardState.collecting -or
      $Request['anchor'] -ne $PackageGuardState.root)) { throw 'Invalid package collection boundary.' }
  Update-PackageWatchState $Request['budget']
  $id = $Request['id']
  $failure = $PackageGuardState.coverage
  if ($null -ne $failure) {
    Send-PackageNativeRefusal $id 'package-break' $failure.stage $failure.status
    return
  }
  if ($CompleteCollection) {
    foreach ($listing in $Listings.Values) {
      if ($listing.package) { throw 'Package listing still held at collection boundary.' }
    }
    # All accepted files now have bound IDs. Keep the same subscriptions
    # armed and retire only the history of IDs that did not match.
    $PackageGuardState.collecting = $false
    $PackageVolumeEventIds.Clear()
  }
  Send-Line ('{"id":' + [string]$id + ',"type":"packages-guarded"}')
}

${PACKAGE_FENCE_SCRIPT}

function Close-DirectoryWatch($Guard, $Clock, [long]$Budget) {
  if ($Guard.pending) {
    $null = Invoke-Native CancelIoEx $Guard.handle $Guard.storage
    $remaining = [uint32][Math]::Max(0, $Budget - $Clock.ElapsedMilliseconds)
    # ERROR_NOT_FOUND can race with completion. The actual result settles I/O.
    $result = Observe-PackageWatch $Guard $remaining
    if ($result.pending) {
      return @{ stage = 'query-package-guard-complete'; status = $result.status }
    }
  }
  if ($Guard.storage -ne $Zero) {
    $Marshal::FreeHGlobal($Guard.storage)
    $Guard.storage = $Zero
  }
  $call = Invoke-Native CloseHandle $Guard.handle
  if ($call[0] -eq 0) { return @{ stage = 'query-package-guard-close'; status = $call[1] } }
}

function Close-PackageGuards([long]$Budget, [bool]$CheckCoverage = $false) {
  # Terminal checks now own all remaining drains, including retirement retries.
  $PackageGuardState.volumeWatch = $null
  $clock = [Diagnostics.Stopwatch]::StartNew()
  $retirement = $null
  if ($CheckCoverage -and $null -eq $PackageGuardState.coverage) {
    if ($PackageGuards.Count -ne 3) { Add-PackageCoverageFailure 'query-package-guard-complete' 1168 }
    else { Test-PackageWatchBinding }
    if ($null -eq $PackageGuardState.coverage) {
      # Leave part of the same bound for checked cancellation if proof fails.
      $proofBudget = $Budget - [Math]::Min(1000, [long][Math]::Floor($Budget / 2))
      Confirm-PackageWatchFences $clock $proofBudget
    }
  }
  foreach ($guard in $PackageGuards.ToArray()) {
    if ($CheckCoverage -and -not $guard.witnessSeen) {
      Add-PackageCoverageFailure 'query-package-watch-fence' 1168
    }
    $failure = Close-DirectoryWatch $guard $clock $Budget
    if ($null -eq $failure) { $null = $PackageGuards.Remove($guard) }
    elseif ($null -eq $retirement) { $retirement = $failure }
  }
  $witnessFailure = Close-PackageWatchWitnesses
  if ($null -eq $retirement) { $retirement = $witnessFailure }
  $coverage = if ($CheckCoverage) { $PackageGuardState.coverage }
  return @{ coverage = $coverage; retirement = $retirement }
}

function Complete-PackageGuards($Request, [bool]$CheckCoverage) {
  $id = $Request['id']
  $result = Close-PackageGuards $Request['budget'] $CheckCoverage
  $listingFailure = Close-PackageListings
  if ($null -eq $result.retirement) { $result.retirement = $listingFailure }
  if ($null -ne $result.coverage) {
    $failure = $result.coverage
    Send-PackageNativeRefusal $id 'package-break' $failure.stage $failure.status $null $result.retirement
    return
  }
  if ($null -ne $result.retirement) {
    $failure = $result.retirement
    Send-PackageNativeRefusal $id 'package-retirement' $failure.stage $failure.status
    return
  }
  Send-Line ('{"id":' + [string]$id + ',"type":"package-guards-retired"}')
}

function Send-PackageRoot($Request) {
  $id = $Request['id']
  $anchor = Get-Anchor $Request['anchor'] 'directory'
  $entry = Get-Leaf $anchor
  if ($null -ne $PackageGuardState.root -or $null -eq $entry.parent) {
    Send-Refusal $id 'package-guard'
    return
  }
  $ownedId = $Request['owned']
  # A guard-only probe has neither a custody binding nor an owned anchor.
  # A witness-capable guard requires the anchor admitted against that binding.
  if (($null -ne $ownedId -or $null -ne $PackageCustody.binding) -and
      ($null -eq $PackageCustody.binding -or $null -eq $ownedId -or
        $ownedId -ne $PackageCustody.anchor)) {
    Send-Refusal $id 'changed'
    return
  }
  if ($null -ne $ownedId) {
    $owned = Get-Leaf (Get-Anchor $ownedId 'directory')
    if (-not [object]::ReferenceEquals($owned.parent, $entry)) { Send-Refusal $id 'changed'; return }
  }
  $PackageGuardState.root = $Request['anchor']
  $PackageGuardState.owned = $ownedId
  $volume = $anchor.chain[0]
  $volumeRoute = Read-PackageRoute $volume
  $route = Read-PackageRoute $entry
  if ($null -eq $route.path -or $null -eq $volumeRoute.path) {
    $status = if ($null -eq $route.path) { $route.status } else { $volumeRoute.status }
    Send-PackageNativeRefusal $id 'package-path' 'query-package-root-path' $status
    return
  }
  if ($volume.volume -cne $entry.volume -or
      $volumeRoute.path -cnotmatch '^\\Device\\[^\\]+\\?$' -or
      -not $route.path.StartsWith(($volumeRoute.path.TrimEnd([char]92) + '\'), [StringComparison]::Ordinal)) {
    Send-PackageNativeRefusal $id 'package-path' 'query-package-root-path' 13
    return
  }
  $failure = Start-PackageWatch $entry.parent 'parent'
  if ($null -eq $failure) { $failure = Start-PackageWatch $entry 'packages' }
  if ($null -eq $failure) { $failure = Start-PackageWatch $volume 'volume' }
  if ($null -ne $failure) {
    Send-PackageNativeRefusal $id 'package-guard' $failure.stage $failure.status
    return
  }
  $observation = Get-HeldObservation $entry
  if ($null -eq $observation) { Send-Refusal $id 'changed'; return }
  $PackageGuardState.route = $route.path
  Update-PackageWatchState ${PACKAGE_SLICE_MS}
  $failure = $PackageGuardState.coverage
  if ($null -ne $failure) {
    Send-PackageNativeRefusal $id 'package-break' $failure.stage $failure.status
    return
  }
  Send-Line ('{"id":' + [string]$id + ',"type":"package-root","path":"' +
    (Format-ListingName $route.path) + '","observation":' + $observation.json + '}')
}
`.trim();
