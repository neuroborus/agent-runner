// Fixed Windows PowerShell 5.1 sources for the private Job Object launcher.
// `job-launch.js` is their only consumer: it passes the shared bootstrap
// through -EncodedCommand and the host script over stdin, so neither is
// written to disk. The host emits its kernel32 P/Invoke stubs in memory
// through the shared prelude, compiles no C# and loads no file. It reads the
// shared boot evidence but no System-process time, and offers no recovery
// entry point.
// Its stdin and stdout carry only control frames; a stream launch's payload
// bytes use separate host-created named pipes.
import { QUERY_DESKTOP_SCRIPT } from "./query-desktop.js";
import { QUERY_LIBRARIES, QUERY_POLICY } from "./query-policy.js";
import { QUERY_PACKAGE_POLICY } from "./query-package-policy.js";
import { SEALED_JOB_LINE_LIMIT } from "./query-packages.js";
import { QUERY_STORAGE_SCRIPT } from "./query-storage.js";
import {
  STOCK_DIRECTORY_DENIALS,
  STOCK_GIT_PROJECTION,
  STOCK_DLL_NAMES_SCRIPT,
  STOCK_DLL_PARENT,
} from "./query-stock-directory.js";
import { STOCK_SEAL_SECURITY_SCRIPT } from "./query-stock-seal-security.js";
import { BOOT_SEQUENCE_SCRIPT, nativePrelude } from "./process-facts/index.js";

import {
  PROJECTION_BINDING_SCRIPT,
  PROJECTION_SIGNATURES,
} from "./query-file-binding.js";

// Return type first, then parameters, in the prelude's type letters.
const HOST_SIGNATURES = {
  IsWow64Process2: ["B", "H", "H", "H"],
  CreateJobObjectW: ["H", "H", "H"],
  SetInformationJobObject: ["B", "H", "D", "H", "D"],
  QueryInformationJobObject: ["B", "H", "D", "H", "D", "H"],
  TerminateJobObject: ["B", "H", "D"],
  IsProcessInJob: ["B", "H", "H", "H"],
  CreateIoCompletionPort: ["H", "H", "H", "H", "D"],
  GetQueuedCompletionStatus: ["B", "H", "H", "H", "H", "D"],
  InitializeProcThreadAttributeList: ["B", "H", "D", "D", "H"],
  UpdateProcThreadAttribute: ["B", "H", "D", "H", "H", "H", "H", "H"],
  DeleteProcThreadAttributeList: ["V", "H"],
  CreateProcessW: ["B", "H", "H", "H", "H", "B", "D", "H", "H", "H", "H"],
  ResumeThread: ["D", "H"],
  TerminateProcess: ["B", "H", "D"],
  DuplicateHandle: ["B", "H", "H", "H", "H", "D", "B", "D"],
  GetProcessId: ["D", "H"],
  ProcessIdToSessionId: ["B", "D", "H"],
  OpenProcess: ["H", "D", "B", "D"],
  GetProcessTimes: ["B", "H", "H", "H", "H", "H"],
  QueryFullProcessImageNameW: ["B", "H", "D", "H", "H"],
  GetExitCodeProcess: ["B", "H", "H"],
  GetHandleInformation: ["B", "H", "H"],
  WaitForSingleObject: ["D", "H", "D"],
  CloseHandle: ["B", "H"],
  LocalFree: ["H", "H"],
  CreateNamedPipeW: ["H", "H", "D", "D", "D", "D", "D", "D", "H"],
  GetNamedPipeInfo: ["B", "H", "H", "H", "H", "H"],
  GetNamedPipeClientProcessId: ["B", "H", "H"],
  GetFileType: ["D", "H"],
  ...PROJECTION_SIGNATURES,
};

// Fixed nonzero exit code for every termination request the host makes.
export const TERMINATION_CODE = 0x4a4f4221;
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
export const JOB_LIMIT_FLAGS = 0x2400;
// Add ACTIVE_PROCESS and JOB_MEMORY bounds only to sealed query jobs.
export const QUERY_JOB_LIMIT_FLAGS = JOB_LIMIT_FLAGS | 0x208;
const QUERY_JOB_MEMORY = 384 * 1024 * 1024;
export const MAX_JOB_MEMBERS = 64;

// The host creates no job or process until the parent confirms the ready
// frame it received. The .NET console stream can hide broken-pipe write
// errors, so a returned write alone never opens that gate. A stream request
// first creates three single-instance named pipes, each with one fixed
// direction, and checks them before ready. After the confirmation it requires
// the parent as each pipe's client, and the target inherits exactly those
// three server ends as its standard handles. Payload bytes never cross the
// host's stdin or stdout. Custody reports the
// suspended primary's identity from its retained handle. After custody it
// accepts release (once), inspect and stop; stdin EOF counts as stop. After
// release it reports the primary's exit once with a non-terminal `exited`
// frame, and a failed wait retires the job at stage `wait`. Exactly one
// terminal frame precedes a deliberate exit.
function createJobHostScript() {
  const stockGitSuffix = `\\${STOCK_GIT_PROJECTION.replaceAll("/", "\\")}`;
  const stockDllParent = `\\${STOCK_DLL_PARENT.replaceAll("/", "\\")}`;
  return String.raw`
param($Reader, $Writer, $Encoding, $State)
Set-StrictMode -Version 2.0
$Marshal = [Runtime.InteropServices.Marshal]
$Zero = [IntPtr]::Zero
$FrameLimit = 262144
$ImageLimit = 2048
$PipeBufferSize = 65536
$MaxMembers = ${MAX_JOB_MEMBERS}
$Limits = [uint32]${JOB_LIMIT_FLAGS}
$TerminationCode = [uint32]${TERMINATION_CODE}

# Documented x64 sizes, derived from their field layouts.
$P = [IntPtr]::Size
$Sizes = @{
  StartupInfoEx = 112; ProcessInformation = 24; ExtendedLimit = 144
  Accounting = 48; CompletionPort = 16; ProcessIdList = 520
}
if (-not [Environment]::Is64BitProcess -or $P -ne 8 -or
  (48 + 8 * $P) -ne $Sizes.StartupInfoEx -or
  (2 * $P + 8) -ne $Sizes.ProcessInformation -or
  (64 + 48 + 4 * $P) -ne $Sizes.ExtendedLimit -or
  (4 * 8 + 4 * 4) -ne $Sizes.Accounting -or
  (2 * $P) -ne $Sizes.CompletionPort -or
  (8 + $MaxMembers * $P) -ne $Sizes.ProcessIdList) {
  throw 'Unexpected x64 structure layout.'
}

${nativePrelude({
  ...QUERY_LIBRARIES,
  kernel32: { ...HOST_SIGNATURES, ...QUERY_LIBRARIES.kernel32 },
  advapi32: {
    ...QUERY_LIBRARIES.advapi32,
    OpenProcessToken: ["B", "H", "D", "H"],
    GetSecurityDescriptorDacl: ["B", "H", "H", "H", "H"],
    SetSecurityInfo: ["D", "H", "D", "D", "H", "H", "H", "H"],
    GetTokenInformation: ["B", "H", "D", "H", "D", "H"],
    ConvertSidToStringSidW: ["B", "H", "H"],
  },
})}
${BOOT_SEQUENCE_SCRIPT}
${PROJECTION_BINDING_SCRIPT}
${STOCK_SEAL_SECURITY_SCRIPT}

function Close-StockProjectionProbe([IntPtr]$Handle, [bool]$SecurityProbe = $true) {
  try { $closed = Invoke-Native CloseHandle $Handle }
  catch { $closed = @(0, 6) }
  if ($closed[0] -eq 0) {
    $Policy.fileCloseUnproved = $true
    $status = if ($closed[1] -eq 0) { [uint32]6 } else { $closed[1] }
    if ($SecurityProbe) { $Policy.fileCloseStatus = $status }
    elseif ($Policy.status -eq 0) { $Policy.status = $status }
  }
}

# Restriction has no write grants, and OWNER RIGHTS suppresses the implicit
# WRITE_DAC grant if the restricted process has the same user as the owner.
function Protect-Projection($Restriction) {
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  try { $user = $identity.User } finally { $identity.Dispose() }
  $sid = [Security.Principal.SecurityIdentifier]::new($Restriction.sid)
  $owner = [Security.Principal.SecurityIdentifier]::new('S-1-3-4')
  $sealSecurity = if ($StockDlls.Count -ne 0) { New-StockSealSecurity $Restriction.sid }
  foreach ($leaf in $Restriction.entries) {
    $directory = $leaf.kind -ceq 'directory'
    $access = [Security.AccessControl.FileSystemRights]::Read
    if ($directory -or $leaf.kind -ceq 'image') {
      $access = [Security.AccessControl.FileSystemRights]::ReadAndExecute
    }
    if ($StockDlls.ContainsKey($leaf.path)) {
      $opened = Open-BoundProjectionEntry $leaf 0x20080 -CloseRejected {
        param($Handle)
        Close-StockProjectionProbe $Handle
      }
      if ($opened[0] -eq $Zero) {
        if ($opened[1] -ne 0) { return [uint32]$opened[1] }
        return [uint32]13
      }
      $status = [uint32]0
      try {
        if (-not (Test-StockSealSecurity $opened[0] $sealSecurity)) {
          $status = [uint32]13
        }
      } finally { Close-StockProjectionProbe $opened[0] }
      if ($status -ne 0 -or $Policy.fileCloseUnproved) { return $status }
      continue
    }
    $security = if ($directory) { [Security.AccessControl.DirectorySecurity]::new() }
      else { [Security.AccessControl.FileSecurity]::new() }
    $security.SetAccessRuleProtection($true, $false)
    $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($user, 'FullControl', 'Allow'))
    $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($owner, $access, 'Allow'))
    $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, $access, 'Allow'))
    $bytes = $security.GetSecurityDescriptorBinaryForm()
    # WRITE_DAC | READ_CONTROL | FILE_READ_ATTRIBUTES, on the verified handle.
    $opened = Open-BoundProjectionEntry $leaf 0x60080
    if ($opened[0] -eq $Zero) {
      if ($opened[1] -ne 0) { return [uint32]$opened[1] }
      throw 'Projection open or binding failed.'
    }
    $handle = $opened[0]
    $descriptor = $Zero
    try {
      $descriptor = $Marshal::AllocHGlobal($bytes.Length)
      $Marshal::Copy($bytes, 0, $descriptor, $bytes.Length)
      $daclOut = [IntPtr]::Add($ScratchBuffer, 8)
      $defaulted = [IntPtr]::Add($ScratchBuffer, 16)
      $call = Invoke-Native GetSecurityDescriptorDacl $descriptor $ScratchBuffer $daclOut $defaulted
      if ($call[0] -eq 0) {
        if ($call[1] -ne 0) { return [uint32]$call[1] }
        throw 'Projection DACL is unavailable.'
      }
      $dacl = $Marshal::ReadIntPtr($daclOut)
      if ($Marshal::ReadInt32($ScratchBuffer) -eq 0 -or $dacl -eq $Zero) {
        throw 'Projection DACL is unavailable.'
      }
      # SE_FILE_OBJECT, PROTECTED_DACL_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION.
      $call = Invoke-Native SetSecurityInfo $handle 1 ([uint32]2147483652L) $Zero $Zero $dacl $Zero
      if ($call[0] -ne 0) { return [uint32]$call[0] }
      $readback = [IntPtr]::Add($ScratchBuffer, 24)
      $call = Invoke-Native GetSecurityInfo $handle 1 5 $Zero $Zero $Zero $Zero $readback
      if ($call[0] -ne 0) { return [uint32]$call[0] }
      $native = $Marshal::ReadIntPtr($readback)
      try {
        $length = (Invoke-Native GetSecurityDescriptorLength $native)[0]
        if ($length -lt 20 -or $length -gt 4096) { return [uint32]13 }
        $actualBytes = [byte[]]::new($length)
        $Marshal::Copy($native, $actualBytes, 0, $length)
        $actual = [Security.AccessControl.RawSecurityDescriptor]::new($actualBytes, 0)
        $expected = [Security.AccessControl.RawSecurityDescriptor]::new($bytes, 0)
        if ($actual.Owner -ne $user -or
            ($actual.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -eq 0 -or
            -not (Test-ExactAcl $expected.DiscretionaryAcl $actual.DiscretionaryAcl)) { return [uint32]13 }
      } finally { $null = Invoke-Native LocalFree $native }
    } finally {
      if ($descriptor -ne $Zero) { $Marshal::FreeHGlobal($descriptor) }
      Close-Native $handle
    }
  }
  return [uint32]0
}

${QUERY_DESKTOP_SCRIPT}
${QUERY_PACKAGE_POLICY}
${QUERY_STORAGE_SCRIPT}
${QUERY_POLICY}

function Test-QueryIdentity($Restriction) {
  $image = $Members[0].image
  return ($null -ne $image -and
    [string]::Equals($image, $Request.file, [StringComparison]::OrdinalIgnoreCase) -and
    (Test-QueryToken $Restriction))
}

function Read-UInt32([IntPtr]$Pointer, [int]$Offset) {
  return [uint32]([long]$Marshal::ReadInt32($Pointer, $Offset) -band 0xFFFFFFFFL)
}

function Clear-Buffer([IntPtr]$Pointer, [int]$Size) {
  $Marshal::Copy([byte[]]::new($Size), 0, $Pointer, $Size)
}

function New-Buffer([int]$Size) {
  $pointer = $Marshal::AllocHGlobal($Size)
  $Buffers.Add($pointer)
  Clear-Buffer $pointer $Size
  return $pointer
}

function Assert-Text($Value) {
  if ($Value -isnot [string] -or $Value.IndexOf([char]0) -ge 0) { throw 'Invalid request text.' }
}

# Serializes, bounds, writes and flushes one frame, or throws.
function Send-Frame($Frame) {
  $json = ConvertTo-Json -InputObject $Frame -Compress -Depth 8
  if ($Encoding.GetByteCount($json) + 1 -gt $FrameLimit) { throw 'Frame exceeds its limit.' }
  $Writer.WriteLine($json)
  $Writer.Flush()
}

function Send-Refused([string]$Stage, [uint32]$Code) {
  Close-QueryStationSource
  Close-QueryDesktop
  Send-Frame ([ordered]@{ type = 'refused'; stage = $Stage; error = $Code })
  $State.code = 0
}

# Only written while no process exists, so it proves no target was created.
function Send-Stopped([string]$Stage) {
  Close-QueryStationSource
  Close-QueryDesktop
  Send-Frame ([ordered]@{ type = 'refused'; stage = $Stage; error = 0; reason = 'stop' })
  $State.code = 0
}

# At most one stdin read is outstanding, so setup can observe stop or EOF
# without blocking.
function Read-Command {
  if ($null -eq $S.read) { $S.read = $Reader.ReadLineAsync() }
  $task = $S.read
  $S.read = $null
  return $task.GetAwaiter().GetResult()
}

function Test-StopRequested {
  if ($null -eq $S.read) { $S.read = $Reader.ReadLineAsync() }
  if (-not $S.read.IsCompleted) { return $false }
  $command = Read-Command
  if ($null -eq $command -or $command -ceq 'stop') { return $true }
  throw 'Invalid command.'
}

# After release, keeps one stdin read outstanding and waits on the retained
# primary handle between checks of it. A signaled primary is reported once.
# Returns the Win32 error of a failed wait, otherwise $null.
function Wait-Command {
  if ($null -eq $S.read) { $S.read = $Reader.ReadLineAsync() }
  while ($S.resume -ceq 'resumed' -and -not $S.exited -and -not $S.read.IsCompleted) {
    $call = Invoke-Native WaitForSingleObject $Process 100
    if ($call[0] -eq 0) {
      Send-Frame ([ordered]@{ type = 'exited' })
      $S.exited = $true
    } elseif ($call[0] -ne 258) { return $call[1] }
  }
  return $null
}

function Test-Signaled($Handle) {
  return ((Invoke-Native WaitForSingleObject $Handle 0)[0] -eq 0)
}

function Get-CreationTime($Handle) {
  $call = Invoke-Native GetProcessTimes $Handle $ScratchBuffer ([IntPtr]::Add($ScratchBuffer, 8)) ([IntPtr]::Add($ScratchBuffer, 16)) ([IntPtr]::Add($ScratchBuffer, 24))
  if ($call[0] -eq 0) { return $null }
  return $Marshal::ReadInt64($ScratchBuffer, 0)
}

function Get-ProcessImagePath($Handle) {
  $Marshal::WriteInt32($ImageSizeBuffer, 0, 32768)
  $call = Invoke-Native QueryFullProcessImageNameW $Handle 0 $ImageBuffer $ImageSizeBuffer
  if ($call[0] -eq 0) { return $null }
  return $Marshal::PtrToStringUni($ImageBuffer, $Marshal::ReadInt32($ImageSizeBuffer, 0))
}

function Get-ImageName($Handle) {
  $image = Get-ProcessImagePath $Handle
  if ($null -eq $image) { return $null }
  try { $size = $Encoding.GetByteCount((ConvertTo-Json -InputObject $image -Compress)) } catch { return $null }
  if ($size -gt $ImageLimit) { return $null }
  return $image
}

function Assert-ProviderIdentity($Identity) {
  if ($Identity -isnot [Management.Automation.PSCustomObject] -or
      @($Identity.PSObject.Properties).Count -ne 2 -or
      $Identity.volume -isnot [string] -or $Identity.volume -cnotmatch '^[0-9a-f]{16}\z' -or
      $Identity.fileId -isnot [string] -or $Identity.fileId -cnotmatch '^[0-9a-f]{32}\z') {
    throw 'Invalid provider launch identity.'
  }
}

function Test-ProviderPath([IntPtr]$Path, $Expected) {
  # FILE_READ_ATTRIBUTES, full sharing, OPEN_EXISTING, BACKUP_SEMANTICS.
  $call = Invoke-Native CreateFileW $Path 0x80 7 $Zero 3 0x2000000 $Zero
  $handle = $call[0]
  if ($handle -eq [IntPtr]::new(-1)) { return $false }
  try {
    $read = Read-FileIdInfo $handle $ScratchBuffer
    $actual = $read[0]
  } finally { $closed = Invoke-Native CloseHandle $handle }
  return ($closed[0] -ne 0 -and $null -ne $actual -and
    $actual.volume -ceq $Expected.volume -and $actual.fileId -ceq $Expected.fileId)
}

function Get-JobAccounting {
  $call = Invoke-Native QueryInformationJobObject $Job 1 $AccountingBuffer $Sizes.Accounting $Zero
  if ($call[0] -eq 0) { return $null }
  return @{ total = (Read-UInt32 $AccountingBuffer 36); active = (Read-UInt32 $AccountingBuffer 40) }
}

function Get-JobProcessIds {
  Clear-Buffer $IdListBuffer $Sizes.ProcessIdList
  $call = Invoke-Native QueryInformationJobObject $Job 3 $IdListBuffer $Sizes.ProcessIdList $Zero
  # ERROR_MORE_DATA still fills the buffer; any other failure lists nothing.
  if ($call[0] -eq 0 -and $call[1] -ne 234) {
    $S.truncated = $true
    return ,([uint32[]]::new(0))
  }
  $assigned = Read-UInt32 $IdListBuffer 0
  $listed = [Math]::Min([long](Read-UInt32 $IdListBuffer 4), [long]$MaxMembers)
  if ($assigned -gt $listed) { $S.truncated = $true }
  $ids = [uint32[]]::new($listed)
  for ($i = 0; $i -lt $listed; $i++) {
    $ids[$i] = [uint32]($Marshal::ReadInt64($IdListBuffer, 8 + 8 * $i) -band 0xFFFFFFFFL)
  }
  return ,$ids
}

# Closes every payload server end the host still holds.
function Close-Pipes {
  if ($null -eq $Pipes) { return }
  foreach ($role in @($Pipes.Keys)) {
    if ($Pipes[$role] -ne $Zero) { Close-Native $Pipes[$role]; $Pipes[$role] = $Zero }
  }
}

function Add-Unverified { if ($S.unverified -lt 2147483647) { $S.unverified += 1 } }

function Add-JobMember($ProcessId, $Handle, $Created) {
  $Members.Add(@{
    id = $S.nextId; pid = [uint32]$ProcessId; creationTime = $Created
    image = (Get-ImageName $Handle); handle = $Handle; exitedBeforeStop = $false
  })
  $S.nextId += 1
}

# Retained handles are the only membership evidence. Creation times only
# deduplicate members within this launch.
function Update-Members {
  foreach ($processId in (Get-JobProcessIds)) {
    $live = $false
    foreach ($member in $Members) {
      if ($member.pid -eq $processId -and -not (Test-Signaled $member.handle)) { $live = $true; break }
    }
    if ($live) { continue }
    $call = Invoke-Native OpenProcess ([uint32]0x101000) 0 $processId
    if ($call[0] -eq $Zero) { Add-Unverified; continue }
    $handle = $call[0]
    $call = Invoke-Native IsProcessInJob $handle $Job $ScratchBuffer
    if ($call[0] -eq 0) { Close-Native $handle; Add-Unverified; continue }
    # A reused PID says nothing about the listed member.
    if ($Marshal::ReadInt32($ScratchBuffer, 0) -eq 0) { Close-Native $handle; Add-Unverified; continue }
    $created = Get-CreationTime $handle
    if ($null -eq $created) { Close-Native $handle; Add-Unverified; continue }
    $same = $false
    foreach ($member in $Members) {
      if ($member.pid -eq $processId -and $member.creationTime -eq $created) { $same = $true }
    }
    if ($same) { Close-Native $handle; continue }
    if ($Members.Count -ge $MaxMembers) {
      Close-Native $handle
      Add-Unverified
      $S.capped = $true
      continue
    }
    Add-JobMember $processId $handle $created
  }
}

function Send-Members {
  Update-Members
  $list = [Collections.Generic.List[object]]::new()
  foreach ($member in $Members) {
    $list.Add([ordered]@{
      id = [int]$member.id; pid = [uint32]$member.pid
      image = $member.image; imageOmitted = ($null -eq $member.image)
    })
  }
  Send-Frame ([ordered]@{
    type = 'members'; truncated = [bool]$S.truncated; capped = [bool]$S.capped
    unverified = [int]$S.unverified; members = $list.ToArray()
  })
}

# Writes no frame. One 5 s deadline bounds every step: it is checked before
# each termination request and before any evidence is accepted. The job is
# asked to terminate at most once.
function Invoke-Settlement {
  $clock = [Diagnostics.Stopwatch]::StartNew()
  $late = @{ ok = $false; reason = 'deadline' }
  Update-Members
  foreach ($member in $Members) { $member.exitedBeforeStop = (Test-Signaled $member.handle) }
  if ($clock.ElapsedMilliseconds -ge 5000) { return $late }
  # The suspended primary may be outside the job after a setup failure.
  if ($S.resume -ceq 'not-attempted') { $null = Invoke-Native TerminateProcess $Process $TerminationCode }
  $totals = Get-JobAccounting
  if ($clock.ElapsedMilliseconds -ge 5000) { return $late }
  if ($null -eq $totals -or $totals.active -gt 0) {
    $null = Invoke-Native TerminateJobObject $Job $TerminationCode
  }
  while ($true) {
    $totals = Get-JobAccounting
    $signaled = $true
    foreach ($member in $Members) {
      if (-not (Test-Signaled $member.handle)) { $signaled = $false; break }
    }
    $remaining = 5000 - $clock.ElapsedMilliseconds
    if ($remaining -le 0) {
      # A complete sample that arrives too late is still a missed deadline.
      if ($null -ne $totals -and $totals.active -eq 0 -and -not $signaled) { return @{ ok = $false; reason = 'unsignaled-member' } }
      return $late
    }
    if ($null -ne $totals -and $totals.active -eq 0 -and $signaled) { break }
    # The completion port only wakes the poll early.
    $null = Invoke-Native GetQueuedCompletionStatus $Port $PortScratchBuffer ([IntPtr]::Add($PortScratchBuffer, 8)) ([IntPtr]::Add($PortScratchBuffer, 16)) ([uint32][Math]::Min([long]50, $remaining))
  }
  $list = [Collections.Generic.List[object]]::new()
  foreach ($member in $Members) {
    $call = Invoke-Native GetExitCodeProcess $member.handle $ScratchBuffer
    if ($call[0] -eq 0) { return @{ ok = $false; reason = 'unsignaled-member' } }
    $list.Add([ordered]@{
      id = [int]$member.id; pid = [uint32]$member.pid
      image = $member.image; imageOmitted = ($null -eq $member.image)
      exitCode = [uint32](Read-UInt32 $ScratchBuffer 0)
      exitedBeforeStop = [bool]$member.exitedBeforeStop
    })
  }
  if ($clock.ElapsedMilliseconds -ge 5000) { return $late }
  $receipt = [ordered]@{
    resume = $S.resume; terminationCode = $TerminationCode; activeProcesses = 0
    totalProcesses = [uint32]$totals.total; truncated = [bool]$S.truncated
    capped = [bool]$S.capped; unverified = [int]$S.unverified; members = $list.ToArray()
  }
  $remaining = 5000 - $clock.ElapsedMilliseconds
  if ($remaining -le 0 -or -not (Wait-QueryStationRecipient $remaining)) { return $late }
  Close-QueryDesktop
  if ($null -ne $Restriction -and $null -ne $Restriction.decoy) {
    $receipt['stationRetirement'] = if ($Restriction.control) { 'duplicate-closed' }
      elseif ($Transfer.retired) { 'recipient-exited' } else { 'not-transferred' }
  }
  if ($clock.ElapsedMilliseconds -ge 5000) { return $late }
  return @{ ok = $true; receipt = $receipt }
}

function Send-Unsettled([string]$Stage, [string]$Reason, $Code = $null, $CloseStatus = $null) {
  $frame = [ordered]@{ type = 'unsettled'; stage = $Stage; reason = $Reason; resume = $S.resume }
  if ($null -ne $Code) { $frame['error'] = $Code }
  if ($null -ne $CloseStatus) { $frame['closeStatus'] = $CloseStatus }
  Send-Frame $frame
  $State.code = 1
}

function Complete-Retirement([string]$Stage, [uint32]$Code) {
  $result = Invoke-Settlement
  if (-not $result.ok) {
    $status = if ($Stage -cin @('query-station-duplicate', 'query-stock-directory')) { $Code } else { $null }
    Send-Unsettled $Stage $result.reason $status
    return
  }
  Send-Frame ([ordered]@{ type = 'failed'; stage = $Stage; error = $Code; retirement = $result.receipt })
  $State.code = 0
}

function Complete-Stop {
  $result = Invoke-Settlement
  if (-not $result.ok) { Send-Unsettled 'stop' $result.reason; return }
  $frame = [ordered]@{ type = 'settled' }
  foreach ($key in $result.receipt.Keys) { $frame[$key] = $result.receipt[$key] }
  Send-Frame $frame
  $State.code = 0
}

function Test-Custody {
  $call = Invoke-Native IsProcessInJob $Process $Job $ScratchBuffer
  if ($call[0] -eq 0) { return $call[1] }
  if ($Marshal::ReadInt32($ScratchBuffer, 0) -eq 0) { return [uint32]0 }
  $ids = Get-JobProcessIds
  if ($S.truncated -or $ids.Count -ne 1 -or $ids[0] -ne $PrimaryId) { return [uint32]0 }
  $totals = Get-JobAccounting
  if ($null -eq $totals -or $totals.total -ne 1 -or $totals.active -ne 1) { return [uint32]0 }
  $call = Invoke-Native GetHandleInformation $Job $ScratchBuffer
  if ($call[0] -eq 0) { return $call[1] }
  if (((Read-UInt32 $ScratchBuffer 0) -band 1) -ne 0) { return [uint32]0 }
  # Identity evidence: the creation time read through the retained primary
  # handle and the current boot evidence.
  $created = $Members[0].creationTime
  if ($null -eq $created -or $created -eq 0) { return [uint32]0 }
  $S.boot = Get-BootSequence
  if ($null -eq $S.boot) { return [uint32]0 }
  return $null
}

$Buffers = [Collections.Generic.List[IntPtr]]::new()
$Members = [Collections.Generic.List[hashtable]]::new()
$S = @{ truncated = $false; capped = $false; unverified = 0; nextId = 0; resume = 'not-attempted'; read = $null; boot = $null; exited = $false }
$Job = $Zero
$Port = $Zero
$Process = $Zero
$Thread = $Zero
$PrimaryId = [uint32]0
$AttributeList = $Zero
$AttributesReady = $false
$Pipes = $null
try {
  $AccountingBuffer = New-Buffer $Sizes.Accounting
  $IdListBuffer = New-Buffer $Sizes.ProcessIdList
  $LimitBuffer = New-Buffer $Sizes.ExtendedLimit
  $PortBuffer = New-Buffer $Sizes.CompletionPort
  $StartupBuffer = New-Buffer $Sizes.StartupInfoEx
  $ProcessBuffer = New-Buffer $Sizes.ProcessInformation
  $ScratchBuffer = New-Buffer 32
  $PortScratchBuffer = New-Buffer 24
  $ImageSizeBuffer = New-Buffer 4
  $ImageBuffer = New-Buffer 65536
  $JobListBuffer = New-Buffer 8

  $line = $Reader.ReadLine()
  if ($null -eq $line) { throw 'Missing request.' }
  $Request = ConvertFrom-Json -InputObject $line
  $fields = @($Request.PSObject.Properties | ForEach-Object { $_.Name })
  foreach ($field in $fields) {
    if ($field -cnotin @('file', 'commandLine', 'cwd', 'env', 'streams', 'testFailure', 'restriction', 'imageIdentity', 'cwdIdentity')) { throw 'Unexpected request field.' }
  }
  $PipeRequest = $null
  if ($fields -ccontains 'streams') {
    $PipeRequest = $Request.streams
    if ($PipeRequest -isnot [Management.Automation.PSCustomObject]) { throw 'Invalid streams.' }
    $streamFields = @($PipeRequest.PSObject.Properties | ForEach-Object { $_.Name })
    if ($streamFields.Count -ne 4) { throw 'Invalid streams.' }
    foreach ($field in $streamFields) {
      if ($field -cnotin @('stdin', 'stdout', 'stderr', 'clientPid')) { throw 'Invalid streams.' }
    }
    # Every name carries its own role and one shared nonce.
    $nonce = $null
    foreach ($role in @('stdin', 'stdout', 'stderr')) {
      $name = $PipeRequest.$role
      Assert-Text $name
      if (-not ($name -cmatch ('^\\\\\.\\pipe\\agent-runner-([0-9a-f]{32})-' + $role + '\z'))) { throw 'Invalid stream name.' }
      if ($null -ne $nonce -and $Matches[1] -cne $nonce) { throw 'Invalid stream name.' }
      $nonce = $Matches[1]
    }
    $ClientPid = $PipeRequest.clientPid
    if (($ClientPid -isnot [int] -and $ClientPid -isnot [long]) -or $ClientPid -lt 1 -or $ClientPid -gt 4294967295) {
      throw 'Invalid client PID.'
    }
    $ClientPid = [uint32]$ClientPid
  }
  $TestFailure = $null
  if ($fields -ccontains 'testFailure') { $TestFailure = $Request.testFailure }
  if ($TestFailure -cnotin @($null, 'before-create', 'after-create', 'station-reply-loss')) { throw 'Invalid test failure.' }
  Assert-Text $Request.file
  Assert-Text $Request.commandLine
  Assert-Text $Request.cwd
  # Drive-rooted or fully qualified UNC paths only; device paths are refused.
  $AbsolutePath = '^(?:[A-Za-z]:\\|\\\\[^\\?.][^\\]*\\[^\\]+)'
  if ($Request.file -cnotmatch $AbsolutePath -or $Request.cwd -cnotmatch $AbsolutePath) {
    throw 'Request paths must be absolute.'
  }
  $BoundProvider = $fields -ccontains 'imageIdentity' -or $fields -ccontains 'cwdIdentity'
  if ($BoundProvider) {
    if ($fields -ccontains 'restriction' -or
        $Request.file -cnotmatch '^[A-Za-z]:\\' -or $Request.cwd -cnotmatch '^[A-Za-z]:\\') {
      throw 'Invalid provider launch request.'
    }
    Assert-ProviderIdentity $Request.imageIdentity
    Assert-ProviderIdentity $Request.cwdIdentity
  }
  $Restriction = $null
  $StockDirectory = $null
  $StockDlls = @{}
  $Packages = $null
  if ($fields -ccontains 'restriction') {
    $Restriction = $Request.restriction
    try {
      if ($Encoding.GetByteCount($line) + 1 -gt ${SEALED_JOB_LINE_LIMIT}) { throw 'Sealed request limit.' }
      $Packages = Read-PackageRequest $Restriction.packages
    } catch { Send-Refused 'query-package-request' 0; return }
    if ($null -eq $PipeRequest -or $Restriction.profile.sid -cnotmatch '^S-1-15-2-(?:[0-9]{1,10}-){6}[0-9]{1,10}\z' -or
      $Restriction.control -isnot [bool] -or ($Restriction.control -and $null -eq $Restriction.decoy) -or
      @($Restriction.entries).Count -notin (1..256)) { throw 'Invalid restriction.' }
    $stockGit = -not $Restriction.control -and [string]::Equals($Request.file,
      ($Request.cwd.TrimEnd([char]92) + '${stockGitSuffix}'), [StringComparison]::OrdinalIgnoreCase)
    $stockFields = @($Restriction.PSObject.Properties.Name | Where-Object {
      $_ -in @('stockDirectory', 'stockDirectoryRights', 'stockImages')
    })
    if (($stockGit -and ($stockFields.Count -ne 2 -or $stockFields -cnotcontains 'stockDirectory' -or
          $stockFields -cnotcontains 'stockImages')) -or
        (-not $stockGit -and $stockFields.Count -ne 0)) { throw 'Invalid stock restriction.' }
    if ($stockGit) {
      $StockDirectory = $Restriction.stockDirectory
      if ($null -eq $StockDirectory -or $Restriction.stockImages -isnot [array]) { throw 'Invalid stock restriction.' }
      $parent = $Request.cwd.TrimEnd([char]92) + '${stockDllParent}'
      $parents = @($Restriction.entries | Where-Object { $_.path -eq $parent })
      $ids = @{}
      foreach ($name in @(${STOCK_DLL_NAMES_SCRIPT})) {
        $path = $parent + '\' + $name
        $projections = @($Restriction.entries | Where-Object { $_.path -eq $path })
        $bindings = @($Restriction.stockImages | Where-Object { $_.path -eq $path })
        if ($projections.Count -eq 0 -and $bindings.Count -eq 0) { continue }
        if ($projections.Count -ne 1 -or $bindings.Count -ne 1) { throw 'Ambiguous stock image.' }
        $entry = $projections[0]
        $binding = $bindings[0]
        $fields = @('path', 'kind', 'volume', 'fileId', 'creationTime', 'links')
        if (@($binding.PSObject.Properties).Count -ne ($fields.Count + 1) -or
            $binding.PSObject.Properties.Name -cnotcontains 'parentId' -or
            $binding.parentId -isnot [string] -or $binding.parentId -cnotmatch '^[0-9a-f]{32}\z' -or
            $parents.Count -ne 1 -or $parents[0].path -cne $parent -or $parents[0].kind -cne 'directory' -or
            $parents[0].volume -cne $entry.volume -or $parents[0].fileId -cne $binding.parentId -or
            $entry.path -cne $path -or $entry.kind -cne 'image' -or $entry.links -cne '1') {
          throw 'Invalid stock seal binding.'
        }
        foreach ($field in $fields) {
          if ($binding.PSObject.Properties.Name -cnotcontains $field -or
              $binding.$field -isnot [string] -or $binding.$field -cne $entry.$field) { throw 'Invalid stock image identity.' }
        }
        $identity = $entry.volume + ':' + $entry.fileId
        $aliases = @($Restriction.entries | Where-Object { $_.volume -ceq $entry.volume -and $_.fileId -ceq $entry.fileId })
        if ($ids.ContainsKey($identity) -or $aliases.Count -ne 1) { throw 'Duplicate stock image identity.' }
        $ids.Add($identity, $true)
        $StockDlls.Add($path, $entry)
      }
      if ($StockDlls.Count -ne $Restriction.stockImages.Count) { throw 'Extra stock image binding.' }
    }
    foreach ($leaf in @($Restriction.entries) + @($Restriction.profile.storage) + @($Restriction.decoy | Where-Object { $null -ne $_ })) {
      Assert-Text $leaf.path
      if ($leaf.path -cnotmatch '^[A-Za-z]:\\' -or $leaf.kind -cnotin @('directory', 'data', 'image') -or
        $leaf.volume -cnotmatch '^[0-9a-f]{16}\z' -or $leaf.fileId -cnotmatch '^[0-9a-f]{32}\z' -or
        $leaf.creationTime -cnotmatch '^[0-9]{1,19}\z' -or $leaf.links -cnotmatch '^[0-9]{1,10}\z') {
        throw 'Invalid projection entry.'
      }
    }
    if ($stockGit) {
      Assert-Text $StockDirectory.path
      if ($StockDirectory.path.Length -gt 32755 -or $StockDirectory.path -cnotmatch '^[A-Za-z]:\\' -or
          $StockDirectory.volume -cnotmatch '^[0-9a-f]{16}\z' -or
          $StockDirectory.fileId -cnotmatch '^[0-9a-f]{32}\z') { throw 'Invalid stock directory identity.' }
    }
  }
  $Environment = @($Request.env)
  foreach ($entry in $Environment) {
    Assert-Text $entry
    if ($entry.IndexOf('=') -lt 1) { throw 'Invalid environment entry.' }
  }

  # A pipe failure throws before any frame, so the parent sees no target.
  if ($null -ne $PipeRequest) {
    $Pipes = [ordered]@{ stdin = $Zero; stdout = $Zero; stderr = $Zero }
    # An inheritable SECURITY_ATTRIBUTES with a null security descriptor.
    $SecurityBuffer = New-Buffer 24
    $Marshal::WriteInt32($SecurityBuffer, 0, 24)
    $Marshal::WriteInt32($SecurityBuffer, 16, 1)
    foreach ($role in @($Pipes.Keys)) {
      # FILE_FLAG_FIRST_PIPE_INSTANCE with PIPE_ACCESS_INBOUND for stdin and
      # PIPE_ACCESS_OUTBOUND for stdout and stderr. The server end of stdin
      # only reads; the others only write.
      $access = [uint32]0x80002
      if ($role -ceq 'stdin') { $access = [uint32]0x80001 }
      $name = $Marshal::StringToHGlobalUni($PipeRequest.$role)
      try {
        # Byte type, byte read mode, waiting mode and PIPE_REJECT_REMOTE_CLIENTS.
        $call = Invoke-Native CreateNamedPipeW $name $access 8 1 $PipeBufferSize $PipeBufferSize 0 $SecurityBuffer
      } finally {
        $Marshal::FreeHGlobal($name)
      }
      if ($call[0] -eq $Zero -or $call[0] -eq [IntPtr]::new(-1)) { throw 'Payload pipe creation failed.' }
      $Pipes[$role] = $call[0]
      # GetNamedPipeInfo needs GENERIC_READ, or GENERIC_WRITE with
      # FILE_READ_ATTRIBUTES, and CreateNamedPipeW grants an outbound server
      # end only GENERIC_WRITE. Check only the inbound stdin end with
      # GetNamedPipeInfo. Buffer sizes are advisory requests and are never
      # compared. Check outbound ends only with GetFileType, which needs no
      # access right. Compare only PIPE_SERVER_END (0x1, set) and
      # PIPE_TYPE_MESSAGE (0x4, clear): other returned bits, such as the one
      # that comes with remote-client rejection, are not part of the byte-mode
      # server-end contract.
      if ($role -ceq 'stdin') {
        $call = Invoke-Native GetNamedPipeInfo $Pipes[$role] $ScratchBuffer $Zero $Zero ([IntPtr]::Add($ScratchBuffer, 4))
        if ($call[0] -eq 0 -or ((Read-UInt32 $ScratchBuffer 0) -band 5) -ne 1 -or
          (Read-UInt32 $ScratchBuffer 4) -ne 1) {
          throw 'Unexpected payload pipe.'
        }
      } elseif ((Invoke-Native GetFileType $Pipes[$role])[0] -ne 3) {
        throw 'Unexpected payload pipe.'
      }
    }
  }

  if ($null -eq $Restriction) {
    Send-Frame ([ordered]@{ type = 'ready' })
  } else {
    $HostLogon = Get-QueryLogon ([IntPtr](-1))
    if ($HostLogon.account -cne $Restriction.profile.account) { throw 'Query host account disagrees.' }
    $hostBoot = Get-BootSequence
    $hostCreated = Get-CreationTime ([IntPtr](-1))
    if ($null -eq $hostBoot -or $null -eq $hostCreated -or $hostCreated -le 0) { throw 'Query host generation unproved.' }
    Send-Frame ([ordered]@{
      type = 'ready'; pid = [uint32]$PID; creationTime = [string]$hostCreated
      build = [uint32]$hostBoot.build; bootSequence = [uint32]$hostBoot.bootSequence
    })
  }

  # The control receives its offer on the private command channel. Its
  # acknowledgement must reach the launcher before payload confirmation.
  $confirmation = Read-Command
  if ($null -eq $confirmation -or $confirmation -ceq 'stop') { Send-Stopped 'job'; return }
  $isControl = $null -ne $Restriction -and $Restriction.control
  if ($isControl) {
    if (-not $confirmation.StartsWith('station:', [StringComparison]::Ordinal)) { throw 'Missing station offer.' }
  } elseif ($confirmation -cne 'ready') { throw 'Invalid command.' }
  if ($null -ne $Pipes) {
    # One instance per name, so a matching client is the only peer.
    foreach ($role in @($Pipes.Keys)) {
      $call = Invoke-Native GetNamedPipeClientProcessId $Pipes[$role] $ScratchBuffer
      if ($call[0] -eq 0) { Send-Refused 'streams' $call[1]; return }
      if ((Read-UInt32 $ScratchBuffer 0) -ne $ClientPid) { Send-Refused 'streams' 0; return }
    }
  }
  if ($isControl) {
    $envelope = $confirmation.Substring(8)
    Receive-QueryStation $envelope
    $desktopFailure = New-QueryDesktop
    if ($null -ne $desktopFailure) { Send-Refused $Policy.stage $desktopFailure; return }
    Send-Frame ([ordered]@{ type = 'station-accepted'; envelope = $envelope })
    $confirmation = Read-Command
    if ($null -eq $confirmation -or $confirmation -ceq 'stop') { Send-Stopped 'job'; return }
    if ($confirmation -cne 'ready') { throw 'Invalid command.' }
    Confirm-QueryStationSource
  }
  $call = Invoke-Native CreateJobObjectW $Zero $Zero
  if ($call[0] -eq $Zero) { Send-Refused 'job' $call[1]; return }
  $Job = $call[0]
  $call = Invoke-Native CreateIoCompletionPort ([IntPtr]::new(-1)) $Zero $Zero 1
  if ($call[0] -eq $Zero) { Send-Refused 'job' $call[1]; return }
  $Port = $call[0]
  $Marshal::WriteIntPtr($PortBuffer, 0, $Job)
  $Marshal::WriteIntPtr($PortBuffer, 8, $Port)
  $call = Invoke-Native SetInformationJobObject $Job 7 $PortBuffer $Sizes.CompletionPort
  if ($call[0] -eq 0) { Send-Refused 'job' $call[1]; return }

  if ($null -ne $Restriction) {
    $Limits = [uint32]${QUERY_JOB_LIMIT_FLAGS}
    $Marshal::WriteInt32($LimitBuffer, 40, 1)
    $Marshal::WriteInt64($LimitBuffer, 120, ${QUERY_JOB_MEMORY})
  }
  $Marshal::WriteInt32($LimitBuffer, 16, [int]$Limits)
  $call = Invoke-Native SetInformationJobObject $Job 9 $LimitBuffer $Sizes.ExtendedLimit
  if ($call[0] -eq 0) { Send-Refused 'limits' $call[1]; return }
  Clear-Buffer $LimitBuffer $Sizes.ExtendedLimit
  $call = Invoke-Native QueryInformationJobObject $Job 9 $LimitBuffer $Sizes.ExtendedLimit $Zero
  if ($call[0] -eq 0) { Send-Refused 'limits' $call[1]; return }
  if ((Read-UInt32 $LimitBuffer 16) -ne $Limits -or ($null -ne $Restriction -and
    ((Read-UInt32 $LimitBuffer 40) -ne 1 -or $Marshal::ReadInt64($LimitBuffer, 120) -ne ${QUERY_JOB_MEMORY}))) {
    Send-Refused 'limits' 0
    return
  }

  if ($TestFailure -ceq 'before-create') { Send-Refused 'create' 0; return }

  $AttributeCount = 1
  if ($null -ne $Pipes) { $AttributeCount = 2 }
  if ($null -ne $Restriction) {
    $AttributeCount += 1
    if (-not $Restriction.control) { $AttributeCount += 1 }
  }
  $SizeOut = [IntPtr]::Add($ScratchBuffer, 8)
  $call = Invoke-Native InitializeProcThreadAttributeList $Zero $AttributeCount 0 $SizeOut
  $attributeSize = $Marshal::ReadInt64($SizeOut)
  if ($call[0] -ne 0 -or $call[1] -ne 122 -or $attributeSize -le 0 -or $attributeSize -gt 4096) {
    Send-Refused 'create' $call[1]
    return
  }
  $AttributeList = New-Buffer ([int]$attributeSize)
  $call = Invoke-Native InitializeProcThreadAttributeList $AttributeList $AttributeCount 0 $SizeOut
  if ($call[0] -eq 0) { Send-Refused 'create' $call[1]; return }
  $AttributesReady = $true
  $Marshal::WriteIntPtr($JobListBuffer, 0, $Job)
  # PROC_THREAD_ATTRIBUTE_JOB_LIST with exactly one job handle.
  $call = Invoke-Native UpdateProcThreadAttribute $AttributeList 0 ([IntPtr]0x2000D) $JobListBuffer ([IntPtr]8) $Zero $Zero
  if ($call[0] -eq 0) { Send-Refused 'create' $call[1]; return }
  $Marshal::WriteInt32($StartupBuffer, 0, $Sizes.StartupInfoEx)
  $Marshal::WriteIntPtr($StartupBuffer, 104, $AttributeList)
  # Only listed handles are inherited, so the job handle and the control
  # pipes never are.
  $Inherit = 0
  if ($null -ne $Pipes) {
    $HandleListBuffer = New-Buffer 24
    $Marshal::WriteIntPtr($HandleListBuffer, 0, $Pipes.stdin)
    $Marshal::WriteIntPtr($HandleListBuffer, 8, $Pipes.stdout)
    $Marshal::WriteIntPtr($HandleListBuffer, 16, $Pipes.stderr)
    # PROC_THREAD_ATTRIBUTE_HANDLE_LIST with exactly the three server ends.
    $call = Invoke-Native UpdateProcThreadAttribute $AttributeList 0 ([IntPtr]0x20002) $HandleListBuffer ([IntPtr]24) $Zero $Zero
    if ($call[0] -eq 0) { Send-Refused 'create' $call[1]; return }
    # STARTF_USESTDHANDLES, then hStdInput, hStdOutput and hStdError.
    $Marshal::WriteInt32($StartupBuffer, 60, 0x100)
    $Marshal::WriteIntPtr($StartupBuffer, 80, $Pipes.stdin)
    $Marshal::WriteIntPtr($StartupBuffer, 88, $Pipes.stdout)
    $Marshal::WriteIntPtr($StartupBuffer, 96, $Pipes.stderr)
    $Inherit = 1
  }

  if ($null -ne $Restriction) {
    # CreateProcessW also runs under the inbox host's deliberately minimal
    # environment. Set its required account values from the verified profile.
    $env:USERPROFILE = $Restriction.profile.userProfile
    $env:APPDATA = $Restriction.profile.roaming
    $env:LOCALAPPDATA = $Restriction.profile.local
    if (-not $isControl) {
      $desktopFailure = New-QueryDesktop
      if ($null -ne $desktopFailure) { Send-Refused $Policy.stage $desktopFailure; return }
    }
    $attributes = Add-QueryAttributes
    if ($attributes[0] -eq 0) { Send-Refused 'query-attributes' $attributes[1]; return }
  }

  $block = [string][char]0
  if ($Environment.Count -gt 0) {
    $block = ''
    foreach ($entry in $Environment) { $block += $entry + [char]0 }
  }
  # Ordinary Jobs use CREATE_NO_WINDOW. Restricted queries use explicit
  # streams and DETACHED_PROCESS to avoid console helpers in their Jobs.
  $consoleFlag = if ($null -eq $Restriction) { 0x8000000 } else { 0x8 }
  # CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT
  $flags = [uint32](0x4 -bor 0x80000 -bor 0x400 -bor $consoleFlag)
  if (Test-StopRequested) { Send-Stopped 'create'; return }
  $strings = [Collections.Generic.List[IntPtr]]::new()
  try {
    $strings.Add($Marshal::StringToHGlobalUni($Request.file))
    $strings.Add($Marshal::StringToHGlobalUni($Request.commandLine))
    $strings.Add($Marshal::StringToHGlobalUni($block))
    $strings.Add($Marshal::StringToHGlobalUni($Request.cwd))
    if ($null -eq $Restriction) {
      if ($BoundProvider -and (-not (Test-ProviderPath $strings[0] $Request.imageIdentity) -or
          -not (Test-ProviderPath $strings[3] $Request.cwdIdentity))) {
        Send-Refused 'create' 13
        return
      }
      $call = Invoke-Native CreateProcessW $strings[0] $strings[1] $Zero $Zero $Inherit $flags $strings[2] $strings[3] $StartupBuffer $ProcessBuffer
    } else {
      try { $aclError = Protect-QueryProjection }
      catch { $aclError = 31 } # ERROR_GEN_FAILURE when no native status is available.
      if ($Policy.fileCloseUnproved) {
        Send-Unsettled 'query-stock-seal-security' 'file-handle-close' $aclError $Policy.fileCloseStatus
        return
      }
      if ($aclError -ne 0) { Send-Refused 'create' $aclError; return }
      $call = Start-QueryProcess $strings
    }
  } finally {
    $null = Invoke-Native DeleteProcThreadAttributeList $AttributeList
    $AttributesReady = $false
    foreach ($pointer in $strings) { $Marshal::FreeHGlobal($pointer) }
    # Payload EOF then depends only on job members.
    Close-Pipes
  }
  if ($call[0] -eq 0) {
    $stage = 'create'
    if ($null -ne $Restriction) { $stage = 'query-create' }
    Send-Refused $stage $call[1]
    return
  }
  $Process = $Marshal::ReadIntPtr($ProcessBuffer, 0)
  $Thread = $Marshal::ReadIntPtr($ProcessBuffer, 8)
  $PrimaryId = Read-UInt32 $ProcessBuffer 16
  Add-JobMember $PrimaryId $Process (Get-CreationTime $Process)

  if ($TestFailure -ceq 'after-create') { Complete-Retirement 'custody' 0; return }
  if ($BoundProvider) {
    $actualImage = Get-ProcessImagePath $Process
    if (-not [string]::Equals($actualImage, $Request.file, [StringComparison]::OrdinalIgnoreCase)) {
      Complete-Retirement 'custody' 13
      return
    }
    $imagePath = $Marshal::StringToHGlobalUni($actualImage)
    try { $matchesImage = Test-ProviderPath $imagePath $Request.imageIdentity }
    finally { $Marshal::FreeHGlobal($imagePath) }
    if (-not $matchesImage) { Complete-Retirement 'custody' 13; return }
  }
  if ($null -ne $Restriction -and -not (Test-QueryIdentity $Restriction)) {
    if ($Policy.fileCloseUnproved) {
      # Attempt Job retirement, but withhold the receipt while native
      # file-handle retirement is unproved.
      $null = Invoke-Settlement
      Send-Unsettled $Policy.stage 'file-handle-close' $Policy.status $Policy.fileCloseStatus
    } else {
      Complete-Retirement $Policy.stage $Policy.status
    }
    return
  }
  $failure = Test-Custody
  if ($null -ne $failure) { Complete-Retirement 'custody' $failure; return }
  # A stop that arrives once the target exists retires it before custody.
  if (Test-StopRequested) { Complete-Retirement 'custody' 0; return }
  # The creation FILETIME is unsigned.
  $created = [BitConverter]::ToUInt64([BitConverter]::GetBytes([long]$Members[0].creationTime), 0)
  $custodyFrame = [ordered]@{
    type = 'custody'; pid = [uint32]$PrimaryId; limits = $Limits; jobHandleInheritable = $false
    creationTime = [string]$created; build = [uint32]$S.boot.build; bootSequence = [uint32]$S.boot.bootSequence
  }
  if ($null -ne $Restriction) {
    $mode = if ($Restriction.control) { 'appcontainer' } else { 'lpac' }
    $custodyFrame['policy'] = [ordered]@{
      mode = $mode; packageSid = $Restriction.profile.sid
      capability = 'registryRead'; optOutProof = $Policy.optOutProof
    }
  }
  if ($null -ne $StockDirectory) {
    $denied = @( ${STOCK_DIRECTORY_DENIALS.join(", ")} )
    $listGrant = $Policy.stockDirectoryOutcome
    if ($listGrant -cnotin @('verified-list-grant', 'all-denied')) {
      Complete-Retirement 'query-stock-directory' 13
      return
    }
    if ($listGrant -ceq 'all-denied') { $denied = @(1) + $denied }
    $custodyFrame['stockDirectoryRights'] = [ordered]@{
      volume = $StockDirectory.volume; fileId = $StockDirectory.fileId
      generation = [ordered]@{
        pid = $custodyFrame.pid; creationTime = $custodyFrame.creationTime
        build = $custodyFrame.build; bootSequence = $custodyFrame.bootSequence
      }
      listGrant = $listGrant; denied = $denied
    }
  }
  Send-Frame $custodyFrame

  while ($true) {
    $failure = Wait-Command
    if ($null -ne $failure) { Complete-Retirement 'wait' $failure; return }
    $command = Read-Command
    if ($null -eq $command -or $command -ceq 'stop') { Complete-Stop; return }
    if ($command -ceq 'inspect') { Send-Members; continue }
    if ($command.StartsWith('duplicate:', [StringComparison]::Ordinal)) {
      $duplicateFailure = Send-QueryStation $command.Substring(10)
      if ($null -ne $duplicateFailure) {
        Complete-Retirement 'query-station-duplicate' $duplicateFailure
        return
      }
      continue
    }
    if ($command -ceq 'settle-station' -and $Transfer.recipient -ne $Zero -and $S.resume -ceq 'not-attempted') {
      if (-not (Wait-QueryStationRecipient 4000)) { throw 'Station recipient is still live.' }
      Send-Frame ([ordered]@{ type = 'station-retired'; proof = 'recipient-exited' })
      continue
    }
    if ($command -ceq 'release' -and $isControl) {
      Complete-Retirement 'query-control-release' 5
      return
    }
    if ($command -cne 'release' -or $S.resume -cne 'not-attempted' -or
        ($null -ne $Restriction -and $null -ne $Restriction.decoy -and -not $Transfer.retired)) {
      throw 'Invalid command.'
    }
    $call = Invoke-Native ResumeThread $Thread
    if ($call[0] -ne 1) {
      $S.resume = 'uncertain'
      $code = [uint32]0
      if ($call[0] -eq [uint32]::MaxValue) { $code = $call[1] }
      Complete-Retirement 'release' $code
      return
    }
    $S.resume = 'resumed'
    Close-Native $Thread
    $Thread = $Zero
    Send-Frame ([ordered]@{ type = 'released' })
  }
} finally {
  if ($AttributesReady) { $null = Invoke-Native DeleteProcThreadAttributeList $AttributeList }
  # Never leave a suspended primary behind, even outside the job.
  if ($Process -ne $Zero -and $S.resume -ceq 'not-attempted') {
    $null = Invoke-Native TerminateProcess $Process $TerminationCode
  }
  if ($Thread -ne $Zero) { Close-Native $Thread }
  foreach ($member in $Members) { Close-Native $member.handle }
  if ($Port -ne $Zero) { Close-Native $Port }
  if ($Job -ne $Zero) { Close-Native $Job }
  Close-Pipes
  Close-QueryStationSource
  if (Wait-QueryStationRecipient 0) { Close-QueryDesktop }
  foreach ($pointer in $Buffers) { $Marshal::FreeHGlobal($pointer) }
}
`.trim();
}

export const HOST_SCRIPT = createJobHostScript();
