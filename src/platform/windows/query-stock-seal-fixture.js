import { AsyncLocalStorage } from "node:async_hooks";

const stockFixture = new AsyncLocalStorage();

export function withStockSealFixture(mode, observe, run) {
  return stockFixture.run({ mode, observe }, run);
}

export function currentStockSealFixture() {
  return stockFixture.getStore();
}

// Loaded only by the separately selected stock continuity fixture.
export const STOCK_SEAL_FIXTURE_SIGNATURES = {
  CreateFileMappingW: ["H", "H", "H", "D", "D", "D", "H"],
  DeviceIoControl: ["B", "H", "D", "H", "D", "H", "D", "H", "H"],
};

export const STOCK_SEAL_FIXTURE_SCRIPT = String.raw`
$StockSample = @{ before = $false; after = $false }

function Send-StockSample($Request) {
  $id = $Request['id']
  if (-not (Test-StockReader)) { Send-Refusal $id 'changed'; return }
  $entry = $StockSeal.reader
  if (-not (Test-StockWriteDenials $entry @(256))) {
    Set-StockSealFailure 'query-stock-seal-security' 13
    Send-StockSealRefusal $id
    return
  }
  # The writer was the only data-write handle ever admitted. Verify the
  # held reader cannot back a writable mapping, even under the full account.
  $mapping = Invoke-Native CreateFileMappingW $entry.handle $Zero 4 0 0 $Zero
  if ($mapping[0] -ne $Zero) {
    $status = Close-PackageHandle $mapping[0]
    if ($null -ne $status) { Set-StockSealFailure 'query-stock-seal-handle-close' $status }
    Send-Refusal $id 'changed'
    return
  }
  if ($mapping[1] -ne 5) { Send-Refusal $id 'changed'; return }
  $observed = Get-Observation $entry.handle
  if ($null -eq $entry.readRecord -or $StockSample.after -or
      (-not $StockSample.before -and $observed.json -cne $entry.readRecord.observation)) {
    Send-Refusal $id 'changed'
    return
  }
  $StockSample.after = $StockSample.before
  $StockSample.before = $true
  Send-Line ('{"id":' + [string]$id + ',"type":"stock-sample","observation":' + $observed.json +
    ',"lastAccessTime":"' + $observed.lastAccessTime + '"}')
}

function Invoke-StockReparseControl {
  # Only the disposable empty bin created by this session is eligible.
  $entry = $StockSeal.chain[$StockSeal.chain.Count - 1]
  $parent = $entry.parent
  $opened = Open-Native $parent $entry.name 0x40100080 $ShareAll 0x200021
  if ($opened.status -ne 0 -or $null -eq $opened.handle) {
    if ($null -ne $opened.handle) { $null = Close-PackageHandle $opened.handle }
    Set-StockSealFailure 'query-stock-seal-fixture' $opened.status
    return
  }
  $handle = $opened.handle
  $buffer = $Zero
  $set = $false
  $confirmed = $false
  try {
    $before = Get-Observation $handle
    if (-not (Test-Identity $entry $before) -or -not (Test-FinalPath $handle $entry.path)) {
      Set-StockSealFailure 'query-stock-seal-fixture' 13
      return
    }
    # Bind the mount-point target to the owned fixture scratch itself.
    $target = [Text.Encoding]::Unicode.GetBytes(('\??\' + $parent.parent.parent.path))
    $length = 20 + $target.Length
    $buffer = $Marshal::AllocHGlobal($length + 4)
    $Marshal::Copy([byte[]]::new($length + 4), 0, $buffer, $length + 4)
    $count = [IntPtr]::Add($buffer, $length)
    $tag = -1610612733 # IO_REPARSE_TAG_MOUNT_POINT (0xa0000003)
    $Marshal::WriteInt32($buffer, 0, $tag)
    $Marshal::WriteInt16($buffer, 4, [int16]($length - 8))
    $Marshal::WriteInt16($buffer, 10, [int16]$target.Length)
    $Marshal::WriteInt16($buffer, 12, [int16]($target.Length + 2))
    $Marshal::Copy($target, 0, [IntPtr]::Add($buffer, 16), $target.Length)
    $call = Invoke-Native DeviceIoControl $handle 0x900a4 $buffer $length $Zero 0 $count $Zero
    if ($call[0] -eq 0) { Set-StockSealFailure 'query-stock-seal-fixture' $call[1]; return }
    $set = $true
    $afterSet = Get-Observation $handle
    $confirmed = $afterSet.kind -ceq 'reparse' -and $afterSet.fileId -ceq $before.fileId -and
      $afterSet.volume -ceq $before.volume -and $afterSet.creationTime -ceq $before.creationTime
  } finally {
    try {
      if ($set) {
        $Marshal::WriteInt32($buffer, 4, 0)
        $call = Invoke-Native DeviceIoControl $handle 0x900ac $buffer 8 $Zero 0 ([IntPtr]::Add($buffer, $length)) $Zero
        if ($call[0] -eq 0) { Set-StockSealFailure 'query-stock-seal-fixture' $call[1] }
        elseif (-not $confirmed -or -not (Test-Identity $entry (Get-Observation $handle)) -or -not (Test-StockRoute)) {
          Set-StockSealFailure 'query-stock-seal-fixture' 13
        }
      }
    } finally {
      if ($buffer -ne $Zero) { $Marshal::FreeHGlobal($buffer) }
      $status = Close-PackageHandle $handle
      if ($null -ne $status) { Set-StockSealFailure 'query-stock-seal-handle-close' $status }
    }
  }
  if ($null -ne $StockSeal.coverage) { return }
  $watch = $StockWatches | Where-Object { -not $_.recursive -and $_.fileId -ceq $parent.fileId }
  $fail = { param($Status) Set-StockSealFailure 'query-stock-seal-fixture' $Status }
  $watch.witness = New-DirectoryWatchWitness $parent ('agent-runner-stock-fence-' + [guid]::NewGuid().ToString('N')) $StockWitnesses $fail
  if ($null -eq $watch.witness) { return }
  $watch.witnessName = $watch.witness.name
  Read-StockWatch $watch ([Diagnostics.Stopwatch]::StartNew()) 4000 $true
  # A witness arriving without the in-place attribute notification is a
  # distinct qualification failure, never an authorization to launch.
  Set-StockSealFailure 'query-stock-seal-fixture' 1168
}
`.trim();
