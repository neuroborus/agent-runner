import { PACKAGE_ENTRY_LIMIT } from "./query-packages.js";

export const PACKAGE_GUARD_SIGNATURES = {
  DeviceIoControl: ["B", "H", "D", "H", "D", "H", "D", "H", "H"],
  CancelIoEx: ["B", "H", "H"],
  GetOverlappedResultEx: ["B", "H", "H", "H", "D", "B"],
};

export const PACKAGE_GUARD_SCRIPT = String.raw`
# One asynchronous file handle and one read-cache oplock per distinct
# directory inside Packages. Normal no-delete directory anchors pin the
# nonempty ancestry separately.
$PackageGuards = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
$PackageGuardState = @{ root = $null; failure = $null }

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

function Send-PackageGuardRefusal($Id, $Retirement = $null) {
  $failure = $PackageGuardState.failure
  if ($null -eq $failure) { Send-PackageWorkRefusal $Id 'package-guard' $Retirement }
  else { Send-PackageNativeRefusal $Id 'package-guard' $failure.stage $failure.status $null $Retirement }
}

function Start-PackageGuard($Entry) {
  $PackageGuardState.failure = $null
  $identity = $Entry.volume + ':' + $Entry.fileId
  if ($PackageGuards.ContainsKey($identity)) { return }
  if ($PackageGuards.Count -ge (1 + ${PACKAGE_ENTRY_LIMIT})) { throw 'Package guard limit.' }

  # Open the held object asynchronously, with OPEN_REPARSE_POINT,
  # DIRECTORY_FILE and COMPLETE_IF_OPLOCKED. A pending break is a refusal.
  $opened = Open-Native $Entry '' $DirectoryAccess $ShareAll 0x200101
  if ($opened.status -ne 0) {
    $PackageGuardState.failure = @{ stage = 'query-package-guard-open'; status = $opened.status }
  }
  if ($null -eq $opened.handle) { throw 'Package guard open refused.' }
  $handle = $opened.handle
  $storage = $Zero
  $pending = $false
  $guard = @{ handle = $handle; storage = $Zero }
  $PackageGuards.Add($identity, $guard)
  try {
    $observed = Get-Observation $handle
    if ($opened.status -ne 0 -or -not (Test-Identity $Entry $observed) -or
        -not (Test-Same $observed.kind 'directory')) { throw 'Package guard identity mismatch.' }
    # OVERLAPPED (32), REQUEST_OPLOCK_INPUT_BUFFER (12),
    # REQUEST_OPLOCK_OUTPUT_BUFFER (24), and one DWORD (4).
    $storage = $Marshal::AllocHGlobal(72)
    $Marshal::Copy([byte[]]::new(72), 0, $storage, 72)
    $inputBuffer = [IntPtr]::Add($storage, 32)
    $outputBuffer = [IntPtr]::Add($storage, 44)
    $count = [IntPtr]::Add($storage, 68)
    $Marshal::WriteInt16($inputBuffer, 0, 1)
    $Marshal::WriteInt16($inputBuffer, 2, 12)
    $Marshal::WriteInt32($inputBuffer, 4, 1) # OPLOCK_LEVEL_CACHE_READ
    $Marshal::WriteInt32($inputBuffer, 8, 1) # REQUEST_OPLOCK_INPUT_FLAG_REQUEST
    Assert-PackageWork
    $call = Invoke-Native DeviceIoControl $handle 0x90240 $inputBuffer 12 $outputBuffer 24 $count $storage
    if ($call[0] -ne 0 -or $call[1] -ne 997) {
      if ($call[0] -eq 0) {
        $PackageGuardState.failure = @{ stage = 'query-package-oplock'; status = $call[1] }
      }
      throw 'Package read oplock was not pending.'
    }
    $pending = $true
    $guard.storage = $storage
  } finally {
    if (-not $pending) {
      if ($storage -ne $Zero) { $Marshal::FreeHGlobal($storage) }
      if ((Invoke-Native CloseHandle $handle)[0] -eq 0) { throw 'Package guard close failed.' }
      $null = $PackageGuards.Remove($identity)
    }
  }
}

function Send-PackageGuardState($Id) {
  foreach ($guard in $PackageGuards.Values) {
    # OVERLAPPED.Internal latches even an unacknowledged read-only break.
    $status = if ($guard.storage -eq $Zero) { 1168 } else { Read-UInt32 $guard.storage 0 }
    if ($status -ne 0x103) {
      Send-PackageNativeRefusal $Id 'package-break' 'query-package-guard-complete' $status
      return
    }
  }
  if ($PackageGuards.Count -eq 0) { Send-Refusal $Id 'package-break'; return }
  Send-Line ('{"id":' + [string]$Id + ',"type":"packages-guarded"}')
}

function Close-PackageGuards([long]$Budget, [bool]$CheckCoverage = $false, $Selected = $null) {
  $clock = [Diagnostics.Stopwatch]::StartNew()
  $retirement = $null
  $coverage = $null
  $identities = if ($null -eq $Selected) { @($PackageGuards.Keys) } else { $Selected }
  if ($CheckCoverage -and $PackageGuards.Count -eq 0) {
    $coverage = @{ stage = 'query-package-guard-complete'; status = 1168 }
  }
  foreach ($identity in $identities) {
    $guard = $PackageGuards[$identity]
    if ($guard.storage -eq $Zero) {
      if ($CheckCoverage -and $null -eq $coverage) {
        $coverage = @{ stage = 'query-package-guard-complete'; status = 1168 }
      }
      continue
    }
    $pending = $Marshal::ReadInt64($guard.storage) -eq 0x103
    $call = Invoke-Native CancelIoEx $guard.handle $guard.storage
    $guard.cancelled = $pending -and $call[0] -ne 0
    if ($call[0] -eq 0 -and $call[1] -ne 1168 -and $null -eq $retirement) {
      $retirement = @{ stage = 'query-package-guard-cancel'; status = $call[1] }
    }
  }
  foreach ($identity in $identities) {
    $guard = $PackageGuards[$identity]
    if ($guard.storage -ne $Zero) {
      $remaining = [uint32][Math]::Max(0, $Budget - $clock.ElapsedMilliseconds)
      $count = [IntPtr]::Add($guard.storage, 68)
      $call = Invoke-Native GetOverlappedResultEx $guard.handle $guard.storage $count $remaining 0
      if ($Marshal::ReadInt64($guard.storage) -eq 0x103) {
        if ($CheckCoverage -and $null -eq $coverage) {
          $coverage = @{ stage = 'query-package-guard-complete'; status = $call[1] }
        }
        if ($null -eq $retirement) {
          $retirement = @{ stage = 'query-package-guard-complete'; status = $call[1] }
        }
        continue
      }
      # The one-shot oplock break completes the request before the conflicting
      # filesystem operation can proceed. Only a canceled operation still
      # owned at cancellation can certify an unbroken final check. Always
      # inspect its completion, including after ERROR_NOT_FOUND.
      if ($CheckCoverage -and $null -eq $coverage) {
        if ($call[0] -ne 0 -or $call[1] -ne 995) {
          $status = if ($call[0] -ne 0) { 0 } else { $call[1] }
          $coverage = @{ stage = 'query-package-guard-complete'; status = $status }
        } elseif (-not $guard.cancelled) {
          $coverage = @{ stage = 'query-package-guard-cancel'; status = 1168 }
        }
      }
      $Marshal::FreeHGlobal($guard.storage)
      $guard.storage = $Zero
    }
    $call = Invoke-Native CloseHandle $guard.handle
    if ($call[0] -ne 0) { $null = $PackageGuards.Remove($identity) }
    elseif ($null -eq $retirement) {
      $retirement = @{ stage = 'query-package-guard-close'; status = $call[1] }
    }
  }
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
  if ($null -ne $PackageGuardState.root) {
    Send-Refusal $id 'package-guard'
    return
  }
  $entry = Get-Leaf $anchor
  $PackageGuardState.root = $Request['anchor']
  try {
    Start-PackageGuard $entry
  } catch {
    Send-PackageGuardRefusal $id
    return
  }
  $observation = Get-HeldObservation $entry
  if ($null -eq $observation) { Send-Refusal $id 'changed'; return }
  $buffer = $Marshal::AllocHGlobal(65536)
  try {
    # FILE_NAME_NORMALIZED | VOLUME_NAME_NT. Keep the system NT namespace.
    $call = Invoke-Native GetFinalPathNameByHandleW $entry.handle $buffer 32768 2
    if ($call[0] -eq 0) {
      Send-PackageNativeRefusal $id 'package-path' 'query-package-root-path' $call[1]
      return
    }
    if ($call[0] -ge 32768) { Send-Refusal $id 'package-path'; return }
    $path = $Marshal::PtrToStringUni($buffer, [int]$call[0])
    Send-Line ('{"id":' + [string]$id + ',"type":"package-root","path":"' +
      (Format-ListingName $path) + '","observation":' + $observation.json + '}')
  } finally { $Marshal::FreeHGlobal($buffer) }
}
`.trim();
