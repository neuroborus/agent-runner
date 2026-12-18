// The durable profile name and held local directory reserve the sibling
// path before either native host can create a terminal witness.
const QUERY_WITNESS_NAME_SCRIPT = String.raw`
function Get-QueryWitnessName([string]$ProfileName) {
  if ($ProfileName -cnotmatch '^runnerquery[0-9a-f]{32}\z') { throw 'Invalid witness profile name.' }
  return ('agent-runner-query-fence-' + $ProfileName)
}
`.trim();

export const QUERY_WITNESS_CUSTODY_SIGNATURES = {
  NtOpenFile: ["D", "H", "D", "H", "H", "D", "D"],
};

export const QUERY_WITNESS_CUSTODY_SCRIPT = String.raw`
${QUERY_WITNESS_NAME_SCRIPT}

function Assert-QueryWitnessAbsent([IntPtr]$Parent, [string]$ProfileName) {
  $name = Get-QueryWitnessName $ProfileName
  # x64 OBJECT_ATTRIBUTES (48), UNICODE_STRING (16), IO_STATUS_BLOCK
  # (16), and the returned handle (8). Anchor this open to the held parent.
  $buffer = $Marshal::AllocHGlobal(88)
  $text = $Zero
  try {
    $text = $Marshal::StringToHGlobalUni($name)
    $Marshal::Copy([byte[]]::new(88), 0, $buffer, 88)
    $unicode = [IntPtr]::Add($buffer, 48)
    $io = [IntPtr]::Add($buffer, 64)
    $out = [IntPtr]::Add($buffer, 80)
    $Marshal::WriteInt32($buffer, 0, 48)
    $Marshal::WriteIntPtr($buffer, 8, $Parent)
    $Marshal::WriteIntPtr($buffer, 16, $unicode)
    $Marshal::WriteInt32($buffer, 24, 0x40) # OBJ_CASE_INSENSITIVE
    $Marshal::WriteInt16($unicode, 0, [int16]($name.Length * 2))
    $Marshal::WriteInt16($unicode, 2, [int16]($name.Length * 2))
    $Marshal::WriteIntPtr($unicode, 8, $text)
    # Attribute-only open, full sharing, no reparse traversal or oplock wait.
    $call = Invoke-Native NtOpenFile $out 0x80 $buffer $io 7 0x200100
    if ($call[0] -in @(0xC000000FL, 0xC0000034L)) { return }
    if ($call[0] -lt 0x80000000L) {
      $closed = Invoke-Native CloseHandle ($Marshal::ReadIntPtr($out))
      if ($closed[0] -eq 0) { Stop-NativeProfile 'profile-witness' $closed[1] }
      Stop-NativeProfile 'profile-witness' 183
    }
    Stop-NativeProfile 'profile-witness' $call[0]
  } finally {
    $Marshal::FreeHGlobal($text)
    $Marshal::FreeHGlobal($buffer)
  }
}
`.trim();

// Terminal proof uses FIFO notification records written after the final
// input proof. Native cancellation is only a way to retire failed proofs.
export const PACKAGE_FENCE_SCRIPT = String.raw`
${QUERY_WITNESS_NAME_SCRIPT}

$PackageWatchWitnesses = [Collections.Generic.List[object]]::new()

function Test-PackageWitnessBinding($Witness, $Observed) {
  return ($Observed.kind -ceq 'file' -and $Observed.fileId -ceq $Witness.fileId -and
    $Observed.volume -ceq $Witness.parent.volume -and $Observed.links -ceq '1' -and
    (Test-FinalPath $Witness.handle (Join-Component $Witness.parent.path $Witness.name)))
}

function New-PackageWatchWitness($Parent, [string]$Name) {
  if ($null -eq (Get-HeldObservation $Parent) -or -not (Test-NameBinding $Parent $Parent.name)) {
    Add-PackageCoverageFailure 'query-package-watch-fence' 13
    return
  }
  $security = New-ScratchSecurity $false
  try {
    # Exclusive create, DELETE | SYNCHRONIZE | FILE_READ_ATTRIBUTES,
    # OPEN_REPARSE_POINT | DELETE_ON_CLOSE | NON_DIRECTORY | SYNCHRONOUS.
    $opened = Open-Native $Parent $name 0x110080 0 0x201060 2 $security
  } finally { $Marshal::FreeHGlobal($security) }
  if ($null -eq $opened.handle) {
    Add-PackageCoverageFailure 'query-package-watch-fence' $opened.status
    return
  }
  $witness = @{
    handle = $opened.handle; parent = $Parent; name = $name; fileId = $null
  }
  $PackageWatchWitnesses.Add($witness)
  $observed = Get-Observation $witness.handle
  $witness.fileId = $observed.fileId
  if ($opened.status -ne 0 -or -not (Test-PackageWitnessBinding $witness $observed)) {
    Add-PackageCoverageFailure 'query-package-watch-fence' 13
    return
  }
  return $witness
}

function Test-PackageWatchWitness($Guard, $Record, [uint32]$Action, [uint32]$NameBytes) {
  if ($Action -ne 1 -or $Guard.witnessSeen) { return $false }
  $name = $Marshal::PtrToStringUni([IntPtr]::Add($Record, 84), [int]($NameBytes / 2))
  if ($Guard.scope -ceq 'volume') { $name = $name.Substring($name.LastIndexOf([char]92) + 1) }
  $parentId = '0000000000000000' + $Marshal::ReadInt64($Record, 72).ToString('x16')
  if ($parentId -cne $Guard.witness.parent.fileId -or -not (Test-Same $name $Guard.witnessName)) {
    return $false
  }
  $Guard.witnessSeen = $true
  return $true
}

function Confirm-PackageWatchFences($Clock, [long]$Budget) {
  if ($Clock.ElapsedMilliseconds -ge $Budget) {
    Add-PackageCoverageFailure 'query-package-watch-fence' 1460
    return
  }
  if ($null -eq $PackageGuardState.owned) {
    # The low-level probe can exercise existing coverage failures without
    # an owned package. It has no authority to create a sibling witness.
    foreach ($guard in $PackageGuards) { Drain-PackageWatch $guard $Clock $Budget }
    Add-PackageCoverageFailure 'query-package-watch-fence' 1168
    return
  }
  $owned = Get-Leaf (Get-Anchor $PackageGuardState.owned 'directory')
  $name = Get-QueryWitnessName $owned.name
  $ownedWitness = New-PackageWatchWitness $owned $name
  if ($null -eq $ownedWitness) { return }
  if ($Clock.ElapsedMilliseconds -ge $Budget) {
    Add-PackageCoverageFailure 'query-package-watch-fence' 1460
    return
  }
  # The private witness must succeed first. For a sealed query the duplicate
  # keeps the package's original no-delete sharing in force until host exit.
  $root = Get-Leaf (Get-Anchor $PackageGuardState.root 'directory')
  $parentWitness = New-PackageWatchWitness $root.parent $name
  if ($null -eq $parentWitness) { return }
  # The parent witness also appears on the volume's file-name stream.
  foreach ($scope in @('parent', 'volume', 'packages')) {
    foreach ($guard in $PackageGuards) {
      if ($guard.scope -cne $scope) { continue }
      if ($scope -ceq 'packages') {
        $guard.witness = $ownedWitness
        $guard.witnessName = $ownedWitness.parent.name + '\' + $ownedWitness.name
      } else {
        $guard.witness = $parentWitness
        $guard.witnessName = $parentWitness.name
      }
      while ($null -eq $PackageGuardState.coverage) {
        $remaining = $Budget - $Clock.ElapsedMilliseconds
        if (-not $guard.pending -or $remaining -le 0) {
          Add-PackageCoverageFailure 'query-package-watch-fence' 1460
          return
        }
        $result = Observe-PackageWatch $guard ([uint32]$remaining)
        if ($result.pending) {
          Add-PackageCoverageFailure 'query-package-watch-fence' $result.status
          return
        }
        if (-not (Test-PackageWatchCompletion $guard $result) -or $guard.witnessSeen) { break }
        $failure = Submit-PackageWatch $guard
        if ($null -ne $failure) { Add-PackageCoverageFailure $failure.stage $failure.status }
      }
      if ($null -ne $PackageGuardState.coverage) { return }
    }
  }
  foreach ($witness in $PackageWatchWitnesses) {
    if (-not (Test-PackageWitnessBinding $witness (Get-Observation $witness.handle))) {
      Add-PackageCoverageFailure 'query-package-watch-fence' 13
      return
    }
  }
}

function Close-PackageWatchWitnesses {
  $retirement = $null
  foreach ($witness in $PackageWatchWitnesses.ToArray()) {
    if ($witness.handle -ne $Zero) {
      $call = Invoke-Native CloseHandle $witness.handle
      if ($call[0] -eq 0) {
        if ($null -eq $retirement) { $retirement = @{ stage = 'query-package-witness-close'; status = $call[1] } }
        continue
      }
      $witness.handle = $Zero
    }
    $opened = Open-Native $witness.parent $witness.name $ProbeAccess $ShareAll $ProbeOptions
    if ($null -eq $opened.handle -and (Get-OpenRefusal $opened.status) -ceq 'missing') {
      $null = $PackageWatchWitnesses.Remove($witness)
    } else {
      if ($null -ne $opened.handle) { $null = Close-PackageHandle $opened.handle }
      if ($null -eq $retirement) {
        $status = if ($null -ne $opened.handle) { 183 } else { $opened.status }
        $retirement = @{ stage = 'query-package-witness-close'; status = $status }
      }
    }
  }
  return $retirement
}
`.trim();
