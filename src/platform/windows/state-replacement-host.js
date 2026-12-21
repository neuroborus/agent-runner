// TxF keeps the verified disposition and no-replace rename invisible until
// one commit, including when the filesystem host exits between the effects.
export const STATE_REPLACEMENT_SCRIPT = String.raw`
function Open-TransactedStateFile($Parent, [string]$Name, [IntPtr]$Transaction, [uint32]$ExtraAccess = 0,
    [bool]$CheckContents = $false) {
  # OPEN_EXISTING and OPEN_REPARSE_POINT. The Win32 transactional open takes a
  # DOS name. Bind the actual returned handle before granting any file effect.
  $path = $Marshal::StringToHGlobalUni(('\\?\' + (Join-Component $Parent.path $Name)))
  try {
    $share = if ($CheckContents) { [uint32]1 } else { $ShareHeld }
    $opened = Invoke-Native CreateFileTransactedW $path (0x130081 -bor $ExtraAccess) $share $Zero 3 0x200000 $Zero $Transaction $Zero $Zero
    if ($opened[0] -eq [IntPtr]::new(-1)) {
      if ($opened[1] -eq 32) { return 'sharing' }
      if ($opened[1] -in @(2, 3, 303)) { return 'changed' }
      return 'denied'
    }
    return (Bind-StateFile $Parent $Name $opened[0])
  } finally { $Marshal::FreeHGlobal($path) }
}

function Invoke-StateReplacement($Request, $Anchor, [IntPtr]$Transaction, $Source) {
  $parent = Get-Leaf $Anchor
  $destination = $Request['destination']
  if ($source.volume -cne $Request['volume'] -or $source.fileId -cne $Request['fileId'] -or
      $source.creationTime -cne $Request['creationTime'] -or
      -not (Test-StateContents $source $Request['sourceDigest'] $Request['sourceSize'])) { return 'changed' }
  if ($Request.Contains('priorVolume')) {
    $checkContents = $Request.Contains('expectedDigest')
    $prior = Open-TransactedStateFile $parent $destination $Transaction 0 $checkContents
    if ($prior -is [string]) { return $prior }
    try {
      if ($prior.volume -cne $Request['priorVolume'] -or $prior.fileId -cne $Request['priorFileId'] -or
          $prior.creationTime -cne $Request['priorCreationTime'] -or
          ($checkContents -and -not (Test-StateContents $prior $Request['expectedDigest'] $Request['expectedSize'])) -or
          -not (Test-StateChain $Anchor)) { return 'changed' }
      $status = Set-StateDisposition $prior.handle
      if ($status -ne 0) { return (Get-OpenRefusal $status) }
    } finally {
      if ((Invoke-Native CloseHandle $prior.handle)[0] -eq 0) { throw 'Target handle retirement failed.' }
    }
  }
  $status = Rename-StateFile $source.handle $parent $destination
  if ($status -ne 0) { return (Get-OpenRefusal $status) }
  if (-not (Confirm-StateSuccessor $source)) { return 'changed' }
  return 'ready'
}

function Test-StatePublicationWitnesses($Request, $Parent) {
  if (-not $Request.Contains('witnesses')) { return $true }
  $witnesses = $Request['witnesses']
  if ($witnesses -isnot [string[]] -or $witnesses.Length -lt 1 -or $witnesses.Length -gt 1024) {
    throw 'Invalid publication witnesses.'
  }
  foreach ($value in $witnesses) {
    if ($value -cnotmatch '^[1-9][0-9]{0,15}\z') { throw 'Invalid publication witness.' }
    $witness = Get-Anchor ([long]$value) 'file'
    if ($witness.ContainsKey('opening')) { throw 'Observation cannot witness publication.' }
    $leaf = Get-Leaf $witness
    if (-not $witness.ContainsKey('protectedState') -or -not $witness.protectedState -or
        -not [object]::ReferenceEquals($leaf.parent, $Parent) -or
        -not (Test-StateChain $witness) -or
        -not (Test-Same $witness.publicationObservation (Get-Observation $leaf.handle).json)) {
      return $false
    }
  }
  return $true
}

function Replace-StateName($Request) {
  $id = $Request['id']
  $anchor = Get-Anchor $Request['parent'] 'directory'
  $destination = $Request['destination']
  Assert-Component $destination
  $parent = Get-Leaf $anchor
  if (-not $anchor.chain.Contains($StateRoot.entry) -or -not (Test-StateChain $anchor) -or
      -not (Test-StatePublicationWitnesses $Request $parent)) {
    Send-Refusal $id 'changed'; return
  }
  # A local synchronous transaction. No fallback may introduce a name gap.
  $transaction = (Invoke-Native CreateTransaction $Zero $Zero 0 0 0 0 $Zero)[0]
  if ($transaction -eq $Zero -or $transaction -eq [IntPtr]::new(-1)) {
    Send-Refusal $id 'denied'; return
  }
  $committed = $false
  $source = $null
  try {
    Assert-Component $Request['name']
    $source = Open-TransactedStateFile $parent $Request['name'] $transaction 0x100 $true
    if ($source -is [string]) { $outcome = $source }
    else { $outcome = Invoke-StateReplacement $Request $anchor $transaction $source }
    if ($outcome -ceq 'ready') {
      if (-not (Test-StateChain $anchor) -or -not (Test-StatePublicationWitnesses $Request $parent)) {
        $outcome = 'changed'
      }
      else {
        $committed = (Invoke-Native CommitTransaction $transaction)[0] -ne 0
        if (-not $committed) { $outcome = 'flush' }
      }
    }
  } finally {
    try {
      if (-not $committed -and (Invoke-Native RollbackTransaction $transaction)[0] -eq 0) {
        $outcome = 'flush'
      }
    } finally {
      try {
        if ($null -ne $source -and $source -isnot [string] -and
            (Invoke-Native CloseHandle $source.handle)[0] -eq 0) {
          throw 'Source handle retirement failed.'
        }
      } finally {
        if ((Invoke-Native CloseHandle $transaction)[0] -eq 0) { throw 'Transaction retirement failed.' }
      }
    }
  }
  if (-not $committed) { Send-Refusal $id $outcome; return }
  Send-Line ('{"id":' + [string]$id + ',"type":"state-verified"}')
}
`.trim();
