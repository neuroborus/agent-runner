import {
  PACKAGE_BIND_SLICE,
  PACKAGE_ENTRY_LIMIT,
  PACKAGE_LIST_SLICE,
} from "./query-packages.js";

export const PACKAGE_BATCH_SCRIPT = String.raw`
$PackageUnclosed = [Collections.Generic.List[IntPtr]]::new()
$PackageBindings = [Collections.Generic.Dictionary[long, object]]::new()
$PackageNames = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)

# Only the next input byte is read while a batch executes. The client
# withholds other requests until the batch settles, so ! is an out-of-band
# cancellation of this slice. Ordinary frame parsing retains its byte limit.
$PackageInput = @{
  buffer = [char[]]::new(1); read = $null; cancelled = $false; lateCancel = $false
  clock = $null; budget = 0
}

function Read-PackageInput {
  $watch = $PackageGuardState.volumeWatch
  while (($null -ne $watch -and $null -eq $PackageGuardState.coverage) -or
      ($StockSeal.identities.Count -ne 0 -and -not $StockSeal.finished -and $null -eq $StockSeal.coverage)) {
    if ($null -eq $PackageInput.read) {
      $PackageInput.read = $Reader.ReadAsync($PackageInput.buffer, 0, 1)
    }
    # Keep one input read pending while draining both busy volume streams.
    # A drain also runs between requests so a queue of fast requests cannot
    # starve it. A package bind publishes its IDs before the next drain.
    if ($null -ne $watch -and $null -eq $PackageGuardState.coverage -and
        $Marshal::ReadInt64($watch.storage) -ne 0x103) {
      Drain-PackageWatch $watch ([Diagnostics.Stopwatch]::StartNew()) 100
    }
    Drain-StockWatches
    if ($PackageInput.read.Wait(100)) { break }
  }
  if ($null -eq $PackageInput.read) { return $Reader.Read() }
  $count = $PackageInput.read.GetAwaiter().GetResult()
  $PackageInput.read = $null
  if ($count -eq 0) { return -1 }
  $code = [int]$PackageInput.buffer[0]
  if ($code -ne 33) { $PackageInput.lateCancel = $false }
  return $code
}

function Complete-LatePackageCancel {
  if (-not $PackageInput.lateCancel) { throw 'Unexpected package cancellation.' }
  $PackageInput.lateCancel = $false
}

function Get-PackageTime {
  if ($null -ne $PackageInput.read -and $PackageInput.read.IsCompleted) {
    $count = $PackageInput.read.GetAwaiter().GetResult()
    if ($count -eq 0 -or $PackageInput.buffer[0] -eq [char]33) {
      $PackageInput.cancelled = $true
      if ($count -ne 0) { $PackageInput.read = $null; $PackageInput.lateCancel = $false }
    }
  }
  if ($PackageInput.cancelled) { return 0 }
  return [Math]::Max(0, $PackageInput.budget - $PackageInput.clock.ElapsedMilliseconds)
}

function Assert-PackageWork {
  if ($null -ne $PackageInput.clock -and (Get-PackageTime) -le 0) {
    throw [OperationCanceledException]::new('Package work stopped.')
  }
}

function Invoke-PackageWork($Request) {
  $PackageInput.clock = [Diagnostics.Stopwatch]::StartNew()
  $PackageInput.budget = $Request['budget']
  $PackageInput.cancelled = $false
  $PackageInput.lateCancel = $true
  $PackageInput.read = $Reader.ReadAsync($PackageInput.buffer, 0, 1)
  try {
    switch -CaseSensitive ($Request['type']) {
      'package-bind' { Bind-PackageChildren $Request }
      'package-list-batch' { Send-PackageListings $Request }
      'package-held' { Confirm-PackageHandles $Request }
    }
  } catch [OperationCanceledException] {
    if (Test-Same $Request['type'] 'package-list-batch') {
      Send-PackageListingRefusal $Request['id'] 'package-deadline'
    } else { Send-Refusal $Request['id'] 'package-deadline' }
  } finally { $PackageInput.clock = $null }
}

function Close-PackageHandle([IntPtr]$Handle) {
  $call = Invoke-Native CloseHandle $Handle
  if ($call[0] -eq 0) {
    $PackageUnclosed.Add($Handle)
    return $call[1]
  }
}

function Wait-PackageListing($Listing, [ref]$Io) {
  # The cursor owns the buffer until the kernel completion is observed.
  # Teardown can drain it even if polling cancellation or waiting throws.
  $Listing.pending = $Io.Value
  $Io.Value = $Zero
  do {
    $time = Get-PackageTime
    $wait = Invoke-Native WaitForSingleObject $Listing.handle ([uint32][Math]::Min(25, $time))
  } while ($time -gt 0 -and $wait[0] -eq 258)
  if ($wait[0] -eq 0 -and (Read-UInt32 $Listing.pending 0) -ne 0x103) {
    $Io.Value = $Listing.pending
    $Listing.pending = $Zero
  }
  return ,$wait
}

function Stop-PackageListing($Listing) {
  # Only this enumeration is outstanding on the asynchronous listing handle.
  $cancel = Invoke-Native CancelIoEx $Listing.handle $Zero
  $wait = Invoke-Native WaitForSingleObject $Listing.handle 100
  if ($wait[0] -ne 0 -or (Read-UInt32 $Listing.pending 0) -eq 0x103) {
    if ($wait[0] -eq 0xFFFFFFFFL) { return $wait[1] }
    if ($wait[0] -eq 0 -and $cancel[0] -eq 0) { return $cancel[1] }
    if ($wait[0] -eq 0) { return 0x103 }
    return $wait[0]
  }
  $Marshal::FreeHGlobal($Listing.pending)
  $Listing.pending = $Zero
}

function Get-PackageParent([long]$Id) {
  $anchor = Get-Anchor $Id 'directory'
  if ($Id -ne $PackageGuardState.root -and -not $PackageBindings.ContainsKey($Id)) {
    throw 'Directory is outside the held package inventory.'
  }
  return $anchor
}

function Convert-PackageId([string]$Id) {
  if ($Id -cnotmatch '^[1-9][0-9]{0,15}\z') { throw 'Invalid package anchor or cursor.' }
  return [long]::Parse($Id, $Invariant)
}

function Send-PackageWorkRefusal($Id, [string]$Reason, $Retirement) {
  Send-Line ('{"id":' + [string]$Id + ',"type":"refused","reason":"' + $Reason + '"' +
    (Format-PackageRetirement $Retirement) + '}')
}

function Bind-PackageChildren($Request) {
  if (-not $PackageGuardState.collecting) { throw 'Package collection already complete.' }
  $id = $Request['id']
  $parent = Get-PackageParent $Request['parent']
  $base = Get-Leaf $parent
  $members = $Request['members']
  if ($members -isnot [string[]] -or $members.Length -eq 0 -or
      $members.Length % 3 -ne 0 -or $members.Length -gt (3 * ${PACKAGE_BIND_SLICE})) {
    throw 'Invalid package binding slice.'
  }
  if ($PackageBindings.Count + $members.Length / 3 -gt ${PACKAGE_ENTRY_LIMIT}) {
    Send-Refusal $id 'limit'
    return
  }
  $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  for ($i = 0; $i -lt $members.Length; $i += 3) {
    $name = $members[$i]
    Assert-Component $name
    if ($members[$i + 1] -cnotmatch '^(directory|file)\z' -or
        $members[$i + 2] -cnotmatch '^[a-f0-9]{32}\z' -or
        -not $names.Add($name) -or $PackageNames.Contains((Join-Component $base.path $name))) {
      throw 'Invalid or repeated package member.'
    }
  }
  $failure = $PackageGuardState.coverage
  if ($null -ne $failure) {
    Send-PackageNativeRefusal $id 'package-break' $failure.stage $failure.status
    return
  }

  $acquired = [Collections.Generic.List[object]]::new()
  $bound = $false
  $reason = $null
  $status = $null
  $retirement = $null
  try {
    for ($i = 0; $i -lt $members.Length; $i += 3) {
      if ((Get-PackageTime) -le 0) { $reason = 'package-deadline'; break }
      $name = $members[$i]
      $kind = $members[$i + 1]
      $directory = Test-Same $kind 'directory'
      $entry = Open-Entry $base $name (Join-Component $base.path $name) $directory $false $acquired $false $Zero $true
      if ($entry -is [string]) { $reason = $entry; break }
      if ($entry.ContainsKey('nativeOpenFailure')) {
        $reason = 'package-open'; $status = $entry.nativeOpenFailure; break
      }
      if (-not (Test-Same $entry.kind $kind) -or -not (Test-Same $entry.fileId $members[$i + 2]) -or
          $entry.fileId -cnotmatch '^0000000000000000[0-9a-f]{16}\z' -or
          $PackageOwnedEventIds.Contains($entry.fileId)) {
        $reason = 'changed'; break
      }
      if ($PackageVolumeEventIds.Contains($entry.fileId)) {
        Add-PackageCoverageFailure 'query-package-link-change' 0
        $reason = 'package-break'; break
      }
      # A path watch cannot certify mutations through a different hard link.
      if (-not $directory -and -not (Test-Same $entry.links '1')) {
        $reason = 'links'; break
      }
    }
    if ($null -eq $reason -and (Get-PackageTime) -le 0) {
      $reason = 'package-deadline'
    }
    if ($null -eq $reason) {
      $result = [Collections.Generic.List[string]]::new()
      foreach ($entry in $acquired) {
        $anchor = $Sequence.anchor + $result.Count
        $result.Add(('{"name":"' + (Format-ListingName $entry.name) + '","anchor":' +
          [string]$anchor + ',"observation":' + $entry.observation + '}'))
      }
      Assert-PackageWork
      for ($i = 0; $i -lt $acquired.Count; $i++) {
        $entry = $acquired[$i]
        $anchor = $Sequence.anchor
        $Sequence.anchor += 1
        $kind = $members[3 * $i + 1]
        $chain = @($parent.chain) + @($entry)
        foreach ($held in $chain) { $held.refs += 1 }
        $Entries.Add($entry)
        $Anchors.Add($anchor, @{ kind = $kind; chain = $chain })
        $PackageBindings.Add($anchor, $entry)
        $null = $PackageNames.Add($entry.path)
        $null = $PackageForeignIds.Add($entry.fileId)
      }
      $bound = $true
      # Once registered, these handles belong to checked session teardown.
      Assert-PackageWork
      Send-Line ('{"id":' + [string]$id + ',"type":"package-bound","parent":' +
        [string]$Request['parent'] + ',"members":[' + ($result -join ',') + ']}')
    }
  } catch [OperationCanceledException] {
    $reason = 'package-deadline'
  } finally {
    if (-not $bound) {
      foreach ($entry in $acquired) {
        $failure = Close-PackageHandle $entry.handle
        if ($null -eq $retirement -and $null -ne $failure) {
          $retirement = @{ stage = 'query-package-bind-close'; status = $failure }
        }
      }
    }
  }
  if ($reason -eq 'package-open') {
    Send-PackageNativeRefusal $id $reason 'query-package-open' $status $null $retirement
  } elseif ($reason -eq 'package-break') {
    $failure = $PackageGuardState.coverage
    Send-PackageNativeRefusal $id $reason $failure.stage $failure.status $null $retirement
  } elseif ($null -ne $reason) { Send-PackageWorkRefusal $id $reason $retirement }
}

function Send-PackageListings($Request) {
  $batch = @{ pages = [Collections.Generic.List[string]]::new() }
  $members = $Request['members']
  if ($members -isnot [string[]] -or $members.Length -eq 0 -or
      $members.Length % 2 -ne 0 -or $members.Length -gt (2 * ${PACKAGE_LIST_SLICE})) {
    throw 'Invalid package listing slice.'
  }
  $id = $Request['id']
  $parents = [Collections.Generic.HashSet[long]]::new()
  $open = [Collections.Generic.HashSet[long]]::new()
  foreach ($listing in $Listings.Values) {
    if ($listing.package -and -not $listing.retiring) { $null = $open.Add($listing.anchor) }
  }
  for ($i = 0; $i -lt $members.Length; $i += 2) {
    $parent = Convert-PackageId $members[$i]
    $null = Get-PackageParent $parent
    if (-not $parents.Add($parent)) { throw 'Repeated package listing parent.' }
    if ($members[$i + 1] -eq '') {
      if (-not $open.Add($parent) -or $open.Count -gt ${PACKAGE_LIST_SLICE}) {
        throw 'Package listing cursor limit.'
      }
    } else {
      $cursor = Convert-PackageId $members[$i + 1]
      $listing = Get-Listing $cursor
      if (-not $listing.package -or $listing.retiring -or $listing.anchor -ne $parent) { throw 'Unbound package listing cursor.' }
    }
  }
  for ($i = 0; $i -lt $members.Length; $i += 2) {
    if ((Get-PackageTime) -le 0) { Send-PackageListingRefusal $id 'package-deadline'; return }
    if ($members[$i + 1] -eq '') {
      Start-Listing @{ id = $id; anchor = [long]$members[$i] } $batch
    } else {
      Send-Listing $id ([long]$members[$i + 1]) $batch
    }
    if ($batch.pages.Count -ne ($i / 2 + 1)) { return }
  }
  $frame = '{"id":' + [string]$id + ',"type":"package-pages","pages":[' + ($batch.pages -join ',') + ']}'
  if ($frame.Length -gt $FrameLimit) { throw 'Package pages exceed the frame limit.' }
  Assert-PackageWork
  Send-Line $frame
}

function Confirm-PackageHandles($Request) {
  $id = $Request['id']
  $members = $Request['members']
  if ($members -isnot [string[]] -or $members.Length -eq 0 -or $members.Length -gt ${PACKAGE_BIND_SLICE}) {
    throw 'Invalid package recheck slice.'
  }
  $previous = 0
  foreach ($value in $members) {
    $anchor = Convert-PackageId $value
    if ($anchor -le $previous -or -not $PackageBindings.ContainsKey($anchor) -or -not $Anchors.ContainsKey($anchor)) {
      throw 'Invalid package recheck order.'
    }
    $previous = $anchor
  }
  foreach ($value in $members) {
    if ((Get-PackageTime) -le 0) { Send-Refusal $id 'package-deadline'; return }
    $entry = $PackageBindings[[long]$value]
    $observation = Get-Observation $entry.handle
    if (-not (Test-Identity $entry $observation) -or -not (Test-Same $observation.links $entry.links)) {
      Send-Refusal $id 'changed'
      return
    }
  }
  if ((Get-PackageTime) -le 0) { Send-Refusal $id 'package-deadline'; return }
  Send-Line ('{"id":' + [string]$id + ',"type":"package-held"}')
}

function Send-PackageListingRefusal($Id, [string]$Reason, $Stage = $null, $Status = $null, $CloseStatus = $null, $Retirement = $null) {
  $groupRetirement = Close-PackageListings $false
  if ($null -eq $Retirement) { $Retirement = $groupRetirement }
  if ($null -ne $Stage) {
    Send-PackageNativeRefusal $Id $Reason $Stage $Status $CloseStatus $retirement
  } else { Send-PackageWorkRefusal $Id $Reason $retirement }
}

function Close-PackageListings([bool]$Retry = $true) {
  $failure = $null
  foreach ($cursor in @($Listings.Keys)) {
    $listing = $Listings[$cursor]
    if (-not $listing.package -or ($listing.retiring -and -not $Retry)) { continue }
    $status = Close-ListingCursor $cursor $true
    if ($null -eq $failure -and $null -ne $status) {
      $failure = @{ stage = 'query-package-list-close'; status = $status }
    }
  }
  return $failure
}

function Cancel-PackageListings($Id) {
  $failure = Close-PackageListings
  if ($null -ne $failure) {
    Send-PackageNativeRefusal $Id 'package-retirement' $failure.stage $failure.status
  } else { Send-Line ('{"id":' + [string]$Id + ',"type":"package-listings-cancelled"}') }
}

function Close-PackageResources {
  $failure = (Close-PackageGuards 2000).retirement
  $listingFailure = Close-PackageListings
  if ($null -eq $failure) { $failure = $listingFailure }
  if ($null -ne $failure) { return $failure }
  foreach ($handle in $PackageUnclosed.ToArray()) {
    $call = Invoke-Native CloseHandle $handle
    if ($call[0] -ne 0) { $null = $PackageUnclosed.Remove($handle) }
    elseif ($null -eq $failure) { $failure = @{ stage = 'query-package-bind-close'; status = $call[1] } }
  }
  foreach ($anchor in @($PackageBindings.Keys)) {
    $status = Close-PackageHandle $PackageBindings[$anchor].handle
    $null = $PackageBindings.Remove($anchor)
    if ($null -eq $failure -and $null -ne $status) {
      $failure = @{ stage = 'query-package-bind-close'; status = $status }
    }
  }
  return $failure
}
`.trim();
