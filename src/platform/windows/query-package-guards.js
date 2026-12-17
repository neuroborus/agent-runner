import { PACKAGE_ENTRY_LIMIT } from "./query-packages.js";

export const PACKAGE_GUARD_SIGNATURES = {
  DeviceIoControl: ["B", "H", "D", "H", "D", "H", "D", "H", "H"],
  CancelIoEx: ["B", "H", "H"],
  GetOverlappedResultEx: ["B", "H", "H", "H", "D", "B"],
};

export const PACKAGE_GUARD_SCRIPT = String.raw`
# One asynchronous file handle and one read-cache oplock per distinct
# directory. The cap allows the inventory plus its actual held ancestry.
$PackageGuards = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
$PackageGuardState = @{ limit = 0; failure = $null }

function Send-PackageNativeRefusal($Id, [string]$Reason, [string]$Stage, [uint32]$Status, $CloseStatus = $null) {
  $cleanup = if ($null -eq $CloseStatus) { '' } else { ',"closeStatus":' + [string]$CloseStatus }
  Send-Line ('{"id":' + [string]$Id + ',"type":"refused","reason":"' + $Reason +
    '","stage":"' + $Stage + '","nativeStatus":' + [string]$Status + $cleanup + '}')
}

function Send-PackageGuardRefusal($Id) {
  $failure = $PackageGuardState.failure
  if ($null -eq $failure) { Send-Refusal $Id 'package-guard' }
  else { Send-PackageNativeRefusal $Id 'package-guard' $failure.stage $failure.status }
}

function Start-PackageGuard($Entry) {
  $PackageGuardState.failure = $null
  $identity = $Entry.volume + ':' + $Entry.fileId
  if ($PackageGuards.ContainsKey($identity)) { return }
  if ($PackageGuards.Count -ge $PackageGuardState.limit) { throw 'Package guard limit.' }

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

function Assert-PackageGuards {
  foreach ($guard in $PackageGuards.Values) {
    # OVERLAPPED.Internal latches completion, including an unacknowledged
    # read-only break. There is only one operation on this asynchronous handle.
    if ($guard.storage -eq $Zero -or $Marshal::ReadInt64($guard.storage) -ne 0x103) { return $false } # STATUS_PENDING
  }
  return ($PackageGuards.Count -ne 0)
}

function Close-PackageGuards([long]$Budget) {
  $clock = [Diagnostics.Stopwatch]::StartNew()
  $failure = $null
  foreach ($guard in $PackageGuards.Values) {
    if ($guard.storage -eq $Zero) { continue }
    $call = Invoke-Native CancelIoEx $guard.handle $guard.storage
    # ERROR_NOT_FOUND is expected after a break races cancellation.
    if ($null -eq $failure -and $call[0] -eq 0 -and $call[1] -ne 1168) {
      $failure = @{ stage = 'query-package-guard-cancel'; status = $call[1] }
    }
  }
  foreach ($identity in @($PackageGuards.Keys)) {
    $guard = $PackageGuards[$identity]
    if ($guard.storage -ne $Zero) {
      $remaining = [uint32][Math]::Max(0, $Budget - $clock.ElapsedMilliseconds)
      $count = [IntPtr]::Add($guard.storage, 68)
      $call = Invoke-Native GetOverlappedResultEx $guard.handle $guard.storage $count $remaining 0
      if ($call[0] -eq 0 -and $call[1] -ne 995) { # ERROR_OPERATION_ABORTED
        if ($null -eq $failure) {
          $failure = @{ stage = 'query-package-guard-complete'; status = $call[1] }
        }
        if ($Marshal::ReadInt64($guard.storage) -eq 0x103) { continue }
      }
      $Marshal::FreeHGlobal($guard.storage)
      $guard.storage = $Zero
    }
    $call = Invoke-Native CloseHandle $guard.handle
    if ($call[0] -ne 0) { $null = $PackageGuards.Remove($identity) }
    elseif ($null -eq $failure) {
      $failure = @{ stage = 'query-package-guard-close'; status = $call[1] }
    }
  }
  return $failure
}

function Send-PackageRoot($Request) {
  $id = $Request['id']
  $anchor = Get-Anchor $Request['anchor'] 'directory'
  if ($PackageGuardState.limit -ne 0) {
    Send-Refusal $id 'package-guard'
    return
  }
  $PackageGuardState.limit = $anchor.chain.Count + ${PACKAGE_ENTRY_LIMIT}
  try {
    foreach ($entry in $anchor.chain) { Start-PackageGuard $entry }
  } catch {
    Send-PackageGuardRefusal $id
    return
  }
  $entry = Get-Leaf $anchor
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
