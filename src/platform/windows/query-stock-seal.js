import { STOCK_DLL_DENIALS } from "./query-stock-directory.js";

export const STOCK_SEAL_SCRIPT = String.raw`
$StockWatches = [Collections.Generic.List[object]]::new()
$StockWitnesses = [Collections.Generic.List[object]]::new()
$StockSeal = @{
  chain = $null; security = $null; sid = $null; images = @{}; identities = @{}
  coverage = $null; finished = $false; prepared = $false; postJob = $false; verified = $false
}

function Set-StockSealFailure([string]$Stage, [uint32]$Status) {
  if ($null -eq $StockSeal.coverage) {
    $StockSeal.coverage = @{ stage = $Stage; status = $Status }
  }
}

function Close-StockProbe([IntPtr]$Handle) {
  # Failed closes remain in the filesystem host's retirement inventory.
  $status = Close-PackageHandle $Handle
  if ($null -eq $status) { return $true }
  Set-StockSealFailure 'query-stock-seal-handle-close' $status
  return $false
}

function Add-StockWatch($Root, $Targets, [bool]$Recursive, [bool]$Volume) {
  $filter = if ($Volume) { 1 } else { 7 }
  $capacity = if ($Recursive) { 65536 } else { 16384 }
  $opened = Open-DirectoryWatch $Root $StockWatches $Recursive $filter $capacity
  if ($null -ne $opened.failure) {
    Set-StockSealFailure 'query-stock-seal-watch-open' $opened.failure.status
    return
  }
  $watch = $opened.guard
  $watch.root = $Root
  $watch.targets = $Targets
  $watch.scope = if ($Volume) { 'stock-volume' } else { 'stock-route' }
  $failure = Submit-PackageWatch $watch
  if ($null -ne $failure) { Set-StockSealFailure 'query-stock-seal-watch-submit' $failure.status }
}

function Start-StockSeal($Anchor, [string]$Sid) {
  $chain = $Anchor.chain
  $leaf = Get-Leaf $Anchor
  if ($chain.Count -lt 5 -or $chain.Count -gt 32 -or $leaf.path -cnotmatch
      '\\agent-runner-query-[0-9a-f]{32}\\distribution\\ucrt64\\bin\z' -or
      -not $leaf.scratch -or -not $leaf.parent.scratch -or -not $leaf.parent.parent.scratch -or
      -not $leaf.parent.parent.parent.scratch) { throw 'Invalid stock seal route.' }
  $StockSeal.chain = $chain
  foreach ($entry in $chain) { $entry.stockSeal = $true }
  $volume = $chain[0]
  # The root has no parent to notify on its own entry. Require the existing
  # trusted-owner and restricted-root DACL proof for that held handle.
  if (-not (Test-ImageSourceSecurity $volume $true $ImageOwners)) {
    Set-StockSealFailure 'query-stock-seal-route' 13
    return
  }
  $parentRoute = Read-PackageRoute $leaf
  $volumeRoute = Read-PackageRoute $volume
  if ($null -eq $volumeRoute.path -or $null -eq $parentRoute.path -or
      $volumeRoute.path -cnotmatch '^\\Device\\[^\\]+\\?$' -or
      -not $parentRoute.path.StartsWith(($volumeRoute.path.TrimEnd([char]92) + '\'), [StringComparison]::Ordinal)) {
    Set-StockSealFailure 'query-stock-seal-watch-open' 13
    return
  }
  $StockSeal.sid = $Sid
  $StockSeal.security = New-StockSealSecurity $Sid
  $higher = [Collections.Generic.List[object]]::new()
  for ($i = 1; $i -lt $chain.Count; $i++) {
    $entry = $chain[$i]
    if ($entry.parent.scratch) { Add-StockWatch $entry.parent @($entry) $false $false }
    else { $higher.Add($entry) }
    if ($null -ne $StockSeal.coverage) { return }
  }
  Add-StockWatch $higher[0].parent $higher $true $false
  if ($null -eq $StockSeal.coverage) { Add-StockWatch $volume @() $true $true }
  if ($null -eq $StockSeal.coverage -and -not (Test-StockRoute)) {
    Set-StockSealFailure 'query-stock-seal-route' 13
  }
}

function Test-StockRoute {
  foreach ($entry in $StockSeal.chain) {
    $observed = Get-HeldObservation $entry
    if ($null -eq $observed -or $observed.kind -cne 'directory' -or
        $observed.creationTime -cne $entry.creationTime -or $observed.links -cne $entry.links -or
        -not (Test-NameBinding $entry $entry.name) -or
        ($null -eq $entry.parent -and -not (Test-ImageSourceSecurity $entry $false $ImageOwners))) { return $false }
  }
  return $true
}

function Test-StockWatchRecords($Watch, [uint32]$Bytes) {
  $offset = 0
  while ($true) {
    $record = Read-DirectoryWatchRecord $Watch $Bytes $offset
    if ($null -eq $record -or $record.parentId -ceq '00000000000000000000000000000000') { return $false }
    if ($null -ne $Watch.witness -and $record.fileId -ceq $Watch.witness.fileId) {
      if (-not (Test-PackageWatchWitness $Watch $record.pointer $record.action $record.nameBytes)) { return $false }
    } elseif ($Watch.scope -ceq 'stock-volume') {
      $image = $StockSeal.identities[$record.fileId]
      if ($null -ne $image) {
        # The only admissible name event is the original exclusive create.
        $name = $Marshal::PtrToStringUni([IntPtr]::Add($record.pointer, 84), [int]($record.nameBytes / 2))
        $parent = $StockSeal.chain[$StockSeal.chain.Count - 1]
        $path = Join-Component $parent.path $image.writer.name
        $expected = $path.Substring($Watch.root.path.TrimEnd([char]92).Length + 1)
        if ($image.createdSeen -or $record.action -ne 1 -or
            $record.parentId -cne $parent.fileId -or $name -cne $expected) {
          Set-StockSealFailure 'query-stock-seal-link-change' 0
          return $false
        }
        $image.createdSeen = $true
      }
    } else {
      $name = $Marshal::PtrToStringUni([IntPtr]::Add($record.pointer, 84), [int]($record.nameBytes / 2))
      $parts = $name.Split([char]92)
      if (-not $Watch.recursive -and ($parts.Length -ne 1 -or $record.parentId -cne $Watch.fileId)) {
        return $false
      }
      # Unrelated names can contain extended NTFS spellings.
      if ($name -cmatch '(^|\\)\.{1,2}(\\|$)|(^|\\)\\|^$|\\$|[:/\x00]') { return $false }
      foreach ($target in $Watch.targets) {
        $relative = $target.path.Substring($Watch.root.path.TrimEnd([char]92).Length + 1)
        if ($record.fileId -ceq $target.fileId -or
            [string]::Equals($name, $relative, [StringComparison]::OrdinalIgnoreCase) -or
            ($record.parentId -ceq $target.parent.fileId -and
              [string]::Equals($parts[-1], $target.name, [StringComparison]::OrdinalIgnoreCase))) {
          $stage = if ($record.action -eq 3 -and $record.fileId -ceq $target.fileId -and
            $record.parentId -ceq $target.parent.fileId -and $name -ceq $relative) {
            'query-stock-seal-route-attributes'
          } else { 'query-stock-seal-route' }
          Set-StockSealFailure $stage 0
          return $false
        }
      }
    }
    if ($record.next -eq 0) { return $true }
    $offset += $record.next
  }
}

function Read-StockWatch($Watch, $Clock, [long]$Budget, [bool]$Fence = $false) {
  while ($null -eq $StockSeal.coverage) {
    $remaining = $Budget - $Clock.ElapsedMilliseconds
    if (-not $Watch.pending -or $remaining -le 0) {
      Set-StockSealFailure 'query-stock-seal-watch-complete' 1460
      return
    }
    $wait = if ($Fence) { $remaining } else { 0 }
    $result = Observe-PackageWatch $Watch ([uint32]$wait)
    if ($result.pending) {
      if ($Fence -or $result.status -notin @(258, 996, 1460)) {
        Set-StockSealFailure 'query-stock-seal-watch-complete' $result.status
      }
      return
    }
    if ($result.status -ne 0 -or -not (Test-StockWatchRecords $Watch $result.bytes)) {
      $status = if ($result.status -eq 0 -and $result.bytes -eq 0) { 1022 } else { $result.status }
      Set-StockSealFailure 'query-stock-seal-watch-complete' $status
      return
    }
    if ($Watch.witnessSeen) { return }
    $failure = Submit-PackageWatch $Watch
    if ($null -ne $failure) { Set-StockSealFailure 'query-stock-seal-watch-submit' $failure.status }
  }
}

function Drain-StockWatches {
  if ($StockSeal.identities.Count -eq 0 -or $StockSeal.finished -or $null -ne $StockSeal.coverage) { return }
  $clock = [Diagnostics.Stopwatch]::StartNew()
  foreach ($watch in $StockWatches) {
    if ($Marshal::ReadInt64($watch.storage) -ne 0x103) { Read-StockWatch $watch $clock 100 }
  }
}

function Get-StockReaderObservation($Image, $Entry) {
  if ($null -eq $Image -or $null -eq $Entry -or -not $Image.writerClosed -or
      -not [object]::ReferenceEquals($Entry.parent, $Image.writer.parent) -or
      $Entry.name -cne $Image.writer.name -or $Entry.volume -cne $Image.writer.volume -or
      $Entry.fileId -cne $Image.writer.fileId -or $Entry.creationTime -cne $Image.writer.creationTime) { return $null }
  $observation = Get-ReadGuard $Entry 'single' $Entry.name
  if ($observation -is [string] -or $observation.creationTime -cne $Entry.creationTime -or
      -not (Test-StockSealSecurity $Entry.handle $StockSeal.security)) { return $null }
  return $observation
}

function Test-StockReaders {
  foreach ($image in $StockSeal.images.Values) {
    if ($null -eq (Get-StockReaderObservation $image $image.reader)) { return $false }
  }
  return ($StockSeal.images.Count -gt 0)
}

# Take a pair on the held reader only after all custody reads have completed.
# The adapter compares both shared observations before issuing Job release.
function Save-StockReleaseSamples($Request) {
  if ($StockSeal.prepared -or $StockSeal.finished -or $StockSeal.images.Count -eq 0) {
    throw 'Invalid stock release sample.'
  }
  if ($null -ne $StockSeal.coverage) { Send-StockSealRefusal $Request['id']; return }
  $samples = @(foreach ($image in $StockSeal.images.Values) {
    if (-not $image.createdSeen) {
      Set-StockSealFailure 'query-stock-seal-fence' 1168
      Send-StockSealRefusal $Request['id']
      return
    }
    $record = $image.reader.readRecord
    $observation = Get-StockReaderObservation $image $image.reader
    if ($null -eq $record -or $record.links -cne 'single' -or
        $null -eq $observation -or [long]$observation.lastAccessTime -lt 0) {
      Send-Refusal $Request['id'] 'changed'
      return
    }
    $image.record = $record
    $image.before = @{
      lastAccessTime = $observation.lastAccessTime; changeTime = $observation.changeTime
    }
    $image.terminal = @{}
    @{
      name = $image.reader.name
      frozen = $record.observation
      observed = $observation.json
    }
  })
  $StockSeal.prepared = $true
  $json = ConvertTo-Json -InputObject $samples -Compress -Depth 3
  Send-Line ('{"id":' + [string]$Request['id'] + ',"type":"stock-sampled","samples":' + $json + '}')
}

function Add-StockTerminalObservation($Entry, $Record, [string]$Stage) {
  $image = $StockSeal.images[$Entry.name]
  if ($null -ne $StockSeal.coverage -or $null -eq $image -or
      -not [object]::ReferenceEquals($Entry, $image.reader) -or
      $null -eq $image.before -or -not [object]::ReferenceEquals($Record, $image.record) -or
      $image.before.changeTime -cne $Record.changeTime -or
      $image.terminal.ContainsKey($Stage)) { return $false }
  $observation = Get-StockReaderObservation $image $Entry
  if ($null -eq $observation -or $observation.shared -cne $Record.shared) { return $false }
  $pair = @{
    lastAccessTime = $observation.lastAccessTime; changeTime = $observation.changeTime
  }
  $expected = switch -CaseSensitive ($Stage) {
    'prehash' { $image.before }
    'postEof' { $image.terminal['prehash'] }
    'final' { $image.terminal['postEof'] }
  }
  if ($null -eq $expected) { return $false }
  $same = $pair.lastAccessTime -ceq $expected.lastAccessTime -and $pair.changeTime -ceq $expected.changeTime
  if ($Stage -ceq 'postEof') {
    # The same-handle digest and EOF reread can advance LastAccessTime.
    if ($pair.changeTime -cne $expected.changeTime -or
        [long]$pair.lastAccessTime -lt [long]$expected.lastAccessTime) { return $false }
  } elseif (-not $same -and ($Stage -cne 'prehash' -or
      [long]$pair.lastAccessTime -le [long]$expected.lastAccessTime -or
      [long]$pair.changeTime -le [long]$expected.changeTime)) { return $false }
  $image.terminal.Add($Stage, $pair)
  return $true
}

function Send-StockTerminalProof($Request) {
  if (-not $StockSeal.verified -or $StockSeal.finished) { throw 'Invalid stock terminal proof.' }
  if ($null -ne $StockSeal.coverage) { Send-StockSealRefusal $Request['id']; return }
  $images = @(foreach ($image in $StockSeal.images.Values) {
    $entry = $image.reader
    @{
      name = $entry.name; volume = $entry.volume; fileId = $entry.fileId; parentId = $entry.parent.fileId
      createdSeen = $image.createdSeen
      creationTime = $entry.creationTime; links = $entry.links; writerClosed = $image.writerClosed
      frozenChangeTime = $image.record.changeTime; before = $image.before; terminal = $image.terminal
    }
  })
  $json = ConvertTo-Json -InputObject $images -Compress -Depth 5
  Send-Line ('{"id":' + [string]$Request['id'] + ',"type":"stock-verified","images":' + $json + '}')
}

function Test-StockWriteDenials($Entry, $Rights = @(${STOCK_DLL_DENIALS.join(", ")})) {
  # Share checks do not exclude attribute-only or security-only opens.
  foreach ($right in $Rights) {
    $opened = Open-Native $Entry.parent $Entry.name $right $ShareAll 0x200140
    if ($null -ne $opened.handle) {
      $null = Close-StockProbe $opened.handle
      return $false
    }
    if ($opened.status -ne 0xC0000022L) { return $false }
  }
  return $true
}

function Confirm-StockFences($Clock, [long]$Budget) {
  if (-not (Test-StockRoute) -or -not (Test-StockReaders)) {
    Set-StockSealFailure 'query-stock-seal-route' 13
    return
  }
  $parent = $StockSeal.chain[$StockSeal.chain.Count - 1]
  $fail = { param($Status) Set-StockSealFailure 'query-stock-seal-fence' $Status }
  $witness = New-DirectoryWatchWitness $parent ('agent-runner-stock-fence-' + [guid]::NewGuid().ToString('N')) $StockWitnesses $fail
  if ($null -eq $witness) { return }
  foreach ($watch in $StockWatches) {
    if ($Clock.ElapsedMilliseconds -ge $Budget) {
      Set-StockSealFailure 'query-stock-seal-fence' 1460
      return
    }
    $watch.witness = if ($watch.recursive) { $witness } else {
      New-DirectoryWatchWitness $watch.root ('agent-runner-stock-fence-' + [guid]::NewGuid().ToString('N')) $StockWitnesses $fail
    }
    if ($null -eq $watch.witness) { return }
    $watch.witnessName = if ($watch.recursive) {
      (Join-Component $parent.path $witness.name).Substring($watch.root.path.TrimEnd([char]92).Length + 1)
    } else { $watch.witness.name }
    Read-StockWatch $watch $Clock $Budget $true
    if ($null -ne $StockSeal.coverage) { return }
    if (-not $watch.witnessSeen) { Set-StockSealFailure 'query-stock-seal-fence' 1168; return }
  }
  foreach ($image in $StockSeal.images.Values) {
    if (-not $image.createdSeen) { Set-StockSealFailure 'query-stock-seal-fence' 1168 }
  }
  foreach ($witness in $StockWitnesses) {
    if (-not (Test-PackageWitnessBinding $witness (Get-Observation $witness.handle))) {
      Set-StockSealFailure 'query-stock-seal-fence' 13
    }
  }
}

function Close-StockWatches($Clock, [long]$Budget) {
  $StockSeal.finished = $true
  $retirement = $null
  foreach ($watch in $StockWatches.ToArray()) {
    $failure = Close-DirectoryWatch $watch $Clock $Budget
    if ($null -eq $failure) { $null = $StockWatches.Remove($watch) }
    elseif ($null -eq $retirement) { $retirement = $failure }
  }
  $witnessFailure = Close-DirectoryWatchWitnesses $StockWitnesses
  if ($null -eq $retirement) { $retirement = $witnessFailure }
  return $retirement
}

function Close-StockAnchors {
  # Close children before the pinned route. Keep successfully closed handles
  # marked so an unsuccessful retirement can be retried without reusing them.
  $held = foreach ($image in $StockSeal.images.Values) { @($image.reader, $image.writer) }
  $held = @($held)
  if ($null -ne $StockSeal.chain) {
    for ($i = $StockSeal.chain.Count - 1; $i -ge 0; $i--) { $held += $StockSeal.chain[$i] }
  }
  foreach ($entry in $held) {
    if ($null -eq $entry -or $entry.handle -eq $Zero) { continue }
    $call = Invoke-Native CloseHandle $entry.handle
    if ($call[0] -eq 0) { return @{ stage = 'query-stock-seal-handle-close'; status = $call[1] } }
    $entry.handle = $Zero
  }
}

function Send-StockGuard($Request, [bool]$Finish) {
  $clock = [Diagnostics.Stopwatch]::StartNew()
  $budget = $Request['budget']
  if ($StockSeal.finished -or $StockSeal.images.Count -eq 0) { throw 'Invalid stock seal guard.' }
  $retirement = $null
  if ($Finish) {
    try {
      if ($null -eq $StockSeal.coverage) { Confirm-StockFences $clock ($budget - 1000) }
    } finally { $retirement = Close-StockWatches $clock $budget }
  } else {
    if (-not (Test-StockRoute) -or -not (Test-StockReaders)) { Set-StockSealFailure 'query-stock-seal-route' 13 }
    foreach ($watch in $StockWatches) { Read-StockWatch $watch $clock $budget }
  }
  if ($null -ne $retirement) {
    Send-PackageNativeRefusal $Request['id'] 'package-retirement' $retirement.stage $retirement.status
  } elseif ($null -ne $StockSeal.coverage) {
    Send-StockSealRefusal $Request['id']
  } else {
    Send-Line ('{"id":' + [string]$Request['id'] + ',"type":"stock-guarded"}')
  }
}

function Send-StockSealRefusal($Id) {
  $failure = $StockSeal.coverage
  Send-PackageNativeRefusal $Id 'stock-seal' $failure.stage $failure.status
}
`.trim();
