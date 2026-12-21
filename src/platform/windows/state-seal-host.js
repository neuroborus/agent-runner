export const STATE_SEAL_SCRIPT = String.raw`
# Seal on one parent-relative handle that excludes writers. Retire that
# handle before taking a read-shared custody handle to the same observation.
function Seal-StateEntry($Request) {
  $id = $Request['id']
  $rootId = $Request['root']
  $anchorId = $Request['anchor']
  if ($rootId -isnot [long] -or $anchorId -isnot [long] -or
      -not $Anchors.ContainsKey($rootId) -or -not $Anchors.ContainsKey($anchorId)) {
    Send-Refusal $id 'changed'; return
  }
  $root = Get-Leaf $Anchors[$rootId]
  $anchor = $Anchors[$anchorId]
  $entry = Get-Leaf $anchor
  $directory = $entry.kind -ceq 'directory'
  if ($anchor.kind -cne $Request['kind'] -or $root.kind -cne 'directory' -or
      -not $root.scratch -or $null -eq $root.parent -or $root.parent.name -cne 'payloads' -or
      -not (Test-Same $root.parent['statePolicy'] 'private') -or
      -not [object]::ReferenceEquals($root.parent.parent, $StateRoot.entry) -or
      $root.name -cnotmatch '^\.payload-[a-f0-9]{64}-[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}\z' -or
      -not $anchor.chain.Contains($root) -or -not $anchor.chain.Contains($StateRoot.entry) -or
      -not (Test-Same $entry['statePolicy'] 'private') -or $anchor.writeAccess -ne 0 -or
      ($directory -and -not $entry.scratch) -or (-not $directory -and $entry['continuity'] -ne $true)) {
    Send-Refusal $id 'changed'; return
  }

  $size = $Request['size']
  $digest = $Request['digest']
  if (($directory -and ($Request.Contains('size') -or $Request.Contains('digest'))) -or
      (-not $directory -and ($size -isnot [long] -or $size -lt 0 -or $digest -isnot [string] -or
        $digest -cnotmatch '^[a-f0-9]{64}\z'))) { throw 'Invalid state seal proof.' }
  $parentChain = @{ chain = $anchor.chain.GetRange(0, $anchor.chain.Count - 1) }
  $access = if ($directory) { $DirectoryAccess } else { $FileAccess }
  $kind = if ($directory) { 1 } else { 0x40 }
  # GENERIC_WRITE for FlushFileBuffers, plus READ_CONTROL and WRITE_DAC.
  $opened = Open-Native $entry.parent $entry.name ($access -bor 0x40060000) 1 ($OpenOptions -bor $kind)
  if ($null -eq $opened.handle) {
    $reason = Get-OpenRefusal $opened.status
    if ($reason -cnotin @('sharing', 'denied')) { $reason = 'changed' }
    Send-Refusal $id $reason; return
  }
  try {
    $handle = $opened.handle
    $candidate = $entry.Clone()
    $candidate.handle = $handle
    if (-not (Test-StateChain $parentChain) -or -not (Test-FinalPath $handle $entry.path)) {
      Send-Refusal $id 'changed'; return
    }
    $before = Get-Observation $handle
    $before.handle = $handle
    if ($before.kind -cne $entry.kind -or -not (Test-StateNameBinding $candidate)) {
      Send-Refusal $id 'changed'; return
    }
    if (-not (Test-StateSecurity $candidate $true)) { Send-Refusal $id 'denied'; return }
    if (-not $directory -and $before.links -cne '1') { Send-Refusal $id 'links'; return }
    $streams = if ($directory) { Test-NoDirectoryStreams $handle } else { Test-DefaultStream $handle }
    if (-not $streams) { Send-Refusal $id 'streams'; return }
    if (-not (Test-Identity $entry $before) -or $entry.creationTime -cne $before.creationTime -or
        (-not $directory -and -not (Test-StateContents $before $digest $size))) {
      Send-Refusal $id 'changed'; return
    }

    $dacl = New-SealedSecurity $SealedAccess
    try {
      # SE_FILE_OBJECT, PROTECTED_DACL_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION.
      if ((Invoke-Native SetSecurityInfo $handle 1 ([uint32]2147483652L) $Zero $Zero $dacl $Zero)[0] -ne 0) {
        Send-Refusal $id 'denied'; return
      }
    } finally { $Marshal::FreeHGlobal($dacl) }
    $candidate.daclDigest = Get-StateSealedDigest $candidate
    if ($null -eq $candidate.daclDigest -or -not (Test-StateSealedEntry $candidate)) {
      Send-Refusal $id 'changed'; return
    }
    if ((Invoke-Native FlushFileBuffers $handle)[0] -eq 0) { Send-Refusal $id 'flush'; return }
    $sealed = Get-Observation $handle
    $sealedDigest = Get-StateSealedDigest $candidate
    if (-not (Test-Identity $entry $sealed) -or $sealed.creationTime -cne $entry.creationTime -or
        -not (Test-Same $sealedDigest $candidate.daclDigest)) { Send-Refusal $id 'changed'; return }
  } finally {
    if ((Invoke-Native CloseHandle $opened.handle)[0] -eq 0) { throw 'Seal handle retirement failed.' }
  }

  $acquired = [Collections.Generic.List[object]]::new()
  $held = $false
  try {
    if (-not (Test-StateChain $parentChain)) { Send-Refusal $id 'changed'; return }
    $custody = Open-Entry $entry.parent $entry.name $entry.path $directory $false $acquired $false $Zero $false 0 $true
    if ($custody -is [string] -or -not (Test-SameObservation $sealed.raw $custody.raw)) {
      Send-Refusal $id 'changed'; return
    }
    $custody.statePolicy = 'sealed'
    $custody.daclDigest = $sealedDigest
    $observed = @{ handle = $custody.handle; size = $custody.raw[5]; json = $custody.observation }
    if (-not (Test-StateSealedEntry $custody) -or
        (-not $directory -and -not (Test-StateContents $observed $digest $size)) -or
        -not (Test-SameObservation $sealed.raw (Read-RawObservation $custody.handle))) {
      Send-Refusal $id 'changed'; return
    }
    if ($directory) {
      # Descendants hold the same entry object as their parent. Switch it to
      # the custody handle and sealed policy without changing its identity.
      if ((Invoke-Native CloseHandle $entry.handle)[0] -eq 0) { throw 'Directory handle retirement failed.' }
      foreach ($field in @('handle', 'statePolicy', 'daclDigest', 'raw', 'observation')) {
        $entry[$field] = $custody[$field]
      }
    } else {
      $custody.sealedDigest = $digest
      $chain = $parentChain.chain
      $chain.Add($custody)
      foreach ($member in $chain) { $member.refs += 1 }
      $Entries.Add($custody)
      $anchorId = $Sequence.anchor
      $Sequence.anchor += 1
      $Anchors.Add($anchorId, @{ kind = 'file'; chain = $chain; writeAccess = 0; protectedState = $false })
    }
    $held = $true
    if (-not $root.ContainsKey('sealedAnchors')) {
      $root.sealedAnchors = [Collections.Generic.List[long]]::new()
    }
    $root.sealedAnchors.Add($anchorId)
    Send-Line ('{"id":' + [string]$id + ',"type":"anchor","anchor":' + [string]$anchorId +
      ',"observation":' + $custody.observation + ',"daclDigest":"' + $sealedDigest + '"}')
  } finally {
    if (-not $held) { foreach ($item in $acquired) { Close-Native $item.handle } }
  }
}

# Check exact membership with the same parser as the paged listing. Each
# expected member is a seal-time entry, and the cursor is local to this call.
function Test-SealedListing($Anchor, $Entry, $Expected) {
  $opened = Open-Native $Entry '' $DirectoryAccess $ShareHeld ($OpenOptions -bor 1)
  if ($null -eq $opened.handle) { return $false }
  $cursor = $Sequence.listing
  $Sequence.listing += 1
  $registered = $false
  try {
    $initial = Get-Observation $opened.handle
    if (-not (Test-SameObservation $Entry.raw $initial.raw)) { return $false }
    $Listings.Add($cursor, @{
      anchor = $Anchor; entry = $Entry; handle = $opened.handle; initial = $initial
      started = $false; package = $false; expected = $Expected
    })
    $registered = $true
    return (Send-Listing $null $cursor)
  } finally {
    if ($Listings.ContainsKey($cursor)) {
      if ($null -ne (Close-ListingCursor $cursor $true)) { throw 'Listing retirement failed.' }
    } elseif (-not $registered -and (Invoke-Native CloseHandle $opened.handle)[0] -eq 0) {
      throw 'Listing retirement failed.'
    }
  }
}

function Test-StateReferenceBytes($Entry, [byte[]]$Expected) {
  $before = Read-RawObservation $Entry.handle
  if ($before[5] -ne $Expected.Length) { return $false }
  $buffer = $Marshal::AllocHGlobal($Sizes.Overlapped + 4 + $Expected.Length)
  try {
    $count = [IntPtr]::Add($buffer, $Sizes.Overlapped)
    $data = [IntPtr]::Add($count, 4)
    if ((Read-At $Entry.handle $data 0 $Expected.Length $buffer $count) -ne $Expected.Length) {
      return $false
    }
    for ($index = 0; $index -lt $Expected.Length; $index++) {
      if ($Marshal::ReadByte($data, $index) -ne $Expected[$index]) { return $false }
    }
    return (Test-SameObservation $before (Read-RawObservation $Entry.handle))
  } finally { $Marshal::FreeHGlobal($buffer) }
}

function Test-PreparedPayload($Root, $Parent, [string]$Destination) {
  if (-not (Test-StateChain $Parent)) { return $false }
  $directories = [Collections.Generic.Dictionary[object, object]]::new()
  $members = [Collections.Generic.List[object]]::new()
  foreach ($anchorId in $Root.sealedAnchors) {
    if (-not $Anchors.ContainsKey($anchorId)) { return $false }
    $entry = Get-Leaf $Anchors[$anchorId]
    if ($entry.kind -ceq 'directory') {
      $directories.Add($entry, @{
        anchor = $anchorId
        children = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
      })
    }
    $members.Add($entry)
  }
  if (-not $directories.ContainsKey($Root)) { return $false }
  foreach ($entry in $members) {
    if ([object]::ReferenceEquals($entry, $Root)) { continue }
    if (-not $directories.ContainsKey($entry.parent) -or
        $directories[$entry.parent].children.ContainsKey($entry.name)) { return $false }
    $directories[$entry.parent].children.Add($entry.name, $entry)
  }
  $manifest = $directories[$Root].children['release-manifest.json']
  if ($null -eq $manifest -or $manifest['sealedDigest'] -cne $Destination) { return $false }
  foreach ($entry in $directories.Keys) {
    $directory = $directories[$entry]
    if (-not (Test-SealedListing $directory.anchor $entry $directory.children)) { return $false }
  }
  foreach ($entry in $members) {
    if (-not (Test-StateSealedEntry $entry) -or
        -not (Test-SameObservation $entry.raw (Read-RawObservation $entry.handle))) { return $false }
  }
  return (Test-StateChain $Parent)
}

function Publish-StatePayload($Request) {
  $id = $Request['id']
  $parent = Get-Anchor $Request['parent'] 'directory'
  $base = Get-Leaf $parent
  $root = Get-Leaf (Get-Anchor $Request['root'] 'directory')
  $destination = $Request['destination']
  $name = $Request['name']
  $uuid = '[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'
  if ($destination -isnot [string] -or $destination -cnotmatch '^[a-f0-9]{64}\z' -or
      $name -cnotmatch ('^\.reference-' + $destination + '-' + $uuid + '\z')) {
    throw 'Invalid payload publication names.'
  }
  if ($base.name -cne 'payloads' -or
      -not [object]::ReferenceEquals($base.parent, $StateRoot.entry) -or
      -not [object]::ReferenceEquals($root.parent, $base) -or
      -not $root.scratch -or -not $root.ContainsKey('sealedAnchors') -or
      $root.name -cnotmatch ('^\.payload-' + $destination + '-' + $uuid + '\z') -or
      -not (Test-StateChain $parent)) { Send-Refusal $id 'changed'; return }

  $source = Open-StateFile $base $name 0x10102 $true
  if ($source -is [string]) { Send-Refusal $id $source; return }
  $collision = $false
  try {
    $expected = [Text.Encoding]::ASCII.GetBytes($root.name)
    if ($source.volume -cne $Request['volume'] -or $source.fileId -cne $Request['fileId'] -or
        $source.creationTime -cne $Request['creationTime'] -or
        -not (Test-StateReferenceBytes $source $expected) -or
        -not (Test-PreparedPayload $root $parent $destination) -or
        -not (Test-StateEntry $source $true)) { Send-Refusal $id 'changed'; return }

    $status = Rename-StateFile $source.handle $base $destination
    if ($status -eq 0) {
      $source.name = $destination
      $source.path = Join-Component $base.path $destination
      if (-not (Confirm-StateSuccessor $source) -or
          -not (Test-StateEntry $source $true) -or
          -not (Test-PreparedPayload $root $parent $destination) -or
          -not (Test-StateReferenceBytes $source $expected) -or
          -not (Test-StateEntry $source $true)) { Send-Refusal $id 'changed'; return }
    } else {
      $collision = $status -eq 0xC0000035L
      if ($status -eq 0xC0000043L) {
        # A concurrent rename handle may cause sharing rather than collision.
        # Require a positive destination name lookup before removing anything.
        $winner = Open-Native $base $destination $ProbeAccess $ShareAll $ProbeOptions
        if ($null -ne $winner.handle) { Close-Native $winner.handle; $collision = $true }
      }
      if (-not $collision) {
        Send-Refusal $id (Get-OpenRefusal $status); return
      }
      if (-not (Test-StateChain $parent) -or -not (Test-StateEntry $source $true)) {
        Send-Refusal $id 'changed'; return
      }
      if ((Set-StateDisposition $source.handle) -ne 0) { Send-Refusal $id 'denied'; return }
    }
  } finally {
    if ((Invoke-Native CloseHandle $source.handle)[0] -eq 0) { throw 'Reference handle retirement failed.' }
  }
  if ($collision) {
    $remaining = Open-Native $base $name $ProbeAccess $ShareAll $ProbeOptions
    if ($null -ne $remaining.handle) { Close-Native $remaining.handle }
    if ($MissingStatuses -notcontains $remaining.status -or -not (Test-StateChain $parent)) {
      Send-Refusal $id 'changed'; return
    }
    Send-Refusal $id 'exists'; return
  }
  Send-Line ('{"id":' + [string]$id + ',"type":"state-verified"}')
}
`.trim();
