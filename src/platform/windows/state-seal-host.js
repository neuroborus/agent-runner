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
      $chain = $parentChain.chain
      $chain.Add($custody)
      foreach ($member in $chain) { $member.refs += 1 }
      $Entries.Add($custody)
      $anchorId = $Sequence.anchor
      $Sequence.anchor += 1
      $Anchors.Add($anchorId, @{ kind = 'file'; chain = $chain; writeAccess = 0; protectedState = $false })
    }
    $held = $true
    Send-Line ('{"id":' + [string]$id + ',"type":"anchor","anchor":' + [string]$anchorId +
      ',"observation":' + $custody.observation + ',"daclDigest":"' + $sealedDigest + '"}')
  } finally {
    if (-not $held) { foreach ($item in $acquired) { Close-Native $item.handle } }
  }
}
`.trim();
