// Fixed Windows PowerShell 5.1 sources for the private Job Object launcher.
// `job-launch.js` is their only consumer: it passes the bootstrap through
// -EncodedCommand and the host script over stdin, so neither is written to
// disk. The host emits its kernel32 P/Invoke stubs in memory, compiles no C#
// and loads no file. It reads no System-process time or boot identity and
// offers no recovery entry point.

// Fixed nonzero exit code for every termination request the host makes.
export const TERMINATION_CODE = 0x4a4f4221;
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
export const JOB_LIMIT_FLAGS = 0x2400;
export const MAX_JOB_MEMBERS = 64;

// The language-mode check runs first and touches no .NET type. Every later
// error, including a .NET method exception, exits with status 2.
export const BOOTSTRAP_SCRIPT = String.raw`
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
  Write-Output '{"type":"refused","stage":"host","error":0,"reason":"language-mode"}'
  exit 0
}
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$code = 2
try {
  $encoding = [Text.UTF8Encoding]::new($false, $true)
  $reader = [IO.StreamReader]::new([Console]::OpenStandardInput(), $encoding, $false)
  $writer = [IO.StreamWriter]::new([Console]::OpenStandardOutput(), $encoding)
  $writer.NewLine = [string][char]10
  $source = $reader.ReadLine()
  if ($null -eq $source) { throw 'Missing host script.' }
  $state = @{ code = 2 }
  $hostScript = [ScriptBlock]::Create($encoding.GetString([Convert]::FromBase64String($source)))
  $null = & $hostScript $reader $writer $encoding $state
  $code = $state.code
} catch {
  exit 2
}
exit $code
`.trim();

// The host creates no job or process until the parent confirms the ready
// frame it received. The .NET console stream can hide broken-pipe write
// errors, so a returned write alone never opens that gate. After custody it
// accepts release (once), inspect and stop; stdin EOF counts as stop. Exactly
// one terminal frame precedes a deliberate exit.
export const HOST_SCRIPT = String.raw`
param($Reader, $Writer, $Encoding, $State)
Set-StrictMode -Version 2.0
$Marshal = [Runtime.InteropServices.Marshal]
$Zero = [IntPtr]::Zero
$FrameLimit = 262144
$ImageLimit = 2048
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

$Builder = [AppDomain]::CurrentDomain.DefineDynamicAssembly(
  [Reflection.AssemblyName]::new('AgentRunnerJobHost'),
  [Reflection.Emit.AssemblyBuilderAccess]::Run)
$TypeBuilder = $Builder.DefineDynamicModule('AgentRunnerJobHost').DefineType(
  'AgentRunnerJobHost.Kernel32', 'Public, Abstract, Sealed')
$Import = [Runtime.InteropServices.DllImportAttribute]
$ImportConstructor = $Import.GetConstructor([Type[]]@([string]))
$ImportFields = [Reflection.FieldInfo[]]@(
  $Import.GetField('EntryPoint'), $Import.GetField('SetLastError'),
  $Import.GetField('CharSet'), $Import.GetField('ExactSpelling'),
  $Import.GetField('PreserveSig'))
$H = [IntPtr]
$D = [uint32]
$B = [int]
$V = [Type]::GetType('System.Void')
# Return type first, then parameters. BOOL is Int32 and DWORD is UInt32.
$Signatures = [ordered]@{
  CreateJobObjectW = @($H, $H, $H)
  SetInformationJobObject = @($B, $H, $D, $H, $D)
  QueryInformationJobObject = @($B, $H, $D, $H, $D, $H)
  TerminateJobObject = @($B, $H, $D)
  IsProcessInJob = @($B, $H, $H, $H)
  CreateIoCompletionPort = @($H, $H, $H, $H, $D)
  GetQueuedCompletionStatus = @($B, $H, $H, $H, $H, $D)
  InitializeProcThreadAttributeList = @($B, $H, $D, $D, $H)
  UpdateProcThreadAttribute = @($B, $H, $D, $H, $H, $H, $H, $H)
  DeleteProcThreadAttributeList = @($V, $H)
  CreateProcessW = @($B, $H, $H, $H, $H, $B, $D, $H, $H, $H, $H)
  ResumeThread = @($D, $H)
  TerminateProcess = @($B, $H, $D)
  OpenProcess = @($H, $D, $B, $D)
  GetProcessTimes = @($B, $H, $H, $H, $H, $H)
  QueryFullProcessImageNameW = @($B, $H, $D, $H, $H)
  GetExitCodeProcess = @($B, $H, $H)
  GetHandleInformation = @($B, $H, $H)
  WaitForSingleObject = @($D, $H, $D)
  CloseHandle = @($B, $H)
}
foreach ($Name in $Signatures.Keys) {
  $Types = $Signatures[$Name]
  $Stub = $TypeBuilder.DefineMethod($Name, 'Public, Static, PinvokeImpl',
    $Types[0], [Type[]]@($Types[1..($Types.Count - 1)]))
  $Stub.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new(
    $ImportConstructor, [object[]]@('kernel32.dll'), $ImportFields,
    [object[]]@($Name, $true, [Runtime.InteropServices.CharSet]::Unicode, $true, $true)))
}
$Kernel32 = $TypeBuilder.CreateType()
$Methods = @{}
foreach ($Name in $Signatures.Keys) { $Methods[$Name] = $Kernel32.GetMethod($Name) }

# Every native call goes through here; the last error is read immediately.
function Invoke-Native([string]$Name) {
  $method = $Methods[$Name]
  $parameters = $method.GetParameters()
  if ($args.Count -ne $parameters.Count) { throw 'Native argument count mismatch.' }
  $values = [object[]]::new($parameters.Count)
  for ($i = 0; $i -lt $parameters.Count; $i++) {
    $values[$i] = [Management.Automation.LanguagePrimitives]::ConvertTo(
      $args[$i], $parameters[$i].ParameterType)
  }
  $value = $method.Invoke($null, $values)
  $lastError = $Marshal::GetLastWin32Error()
  return ,@($value, [uint32]([long]$lastError -band 0xFFFFFFFFL))
}

function Close-Native($Handle) { $null = Invoke-Native CloseHandle $Handle }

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
  Send-Frame ([ordered]@{ type = 'refused'; stage = $Stage; error = $Code })
  $State.code = 0
}

# Only written while no process exists, so it proves no target was created.
function Send-Stopped([string]$Stage) {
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

function Test-Signaled($Handle) {
  return ((Invoke-Native WaitForSingleObject $Handle 0)[0] -eq 0)
}

function Get-CreationTime($Handle) {
  $call = Invoke-Native GetProcessTimes $Handle $ScratchBuffer ([IntPtr]::Add($ScratchBuffer, 8)) ([IntPtr]::Add($ScratchBuffer, 16)) ([IntPtr]::Add($ScratchBuffer, 24))
  if ($call[0] -eq 0) { return $null }
  return $Marshal::ReadInt64($ScratchBuffer, 0)
}

function Get-ImageName($Handle) {
  $Marshal::WriteInt32($ImageSizeBuffer, 0, 32768)
  $call = Invoke-Native QueryFullProcessImageNameW $Handle 0 $ImageBuffer $ImageSizeBuffer
  if ($call[0] -eq 0) { return $null }
  $image = $Marshal::PtrToStringUni($ImageBuffer, $Marshal::ReadInt32($ImageSizeBuffer, 0))
  try { $size = $Encoding.GetByteCount((ConvertTo-Json -InputObject $image -Compress)) } catch { return $null }
  if ($size -gt $ImageLimit) { return $null }
  return $image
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
  return @{ ok = $true; receipt = $receipt }
}

function Send-Unsettled([string]$Stage, [string]$Reason) {
  Send-Frame ([ordered]@{ type = 'unsettled'; stage = $Stage; reason = $Reason; resume = $S.resume })
  $State.code = 1
}

function Complete-Retirement([string]$Stage, [uint32]$Code) {
  $result = Invoke-Settlement
  if (-not $result.ok) { Send-Unsettled $Stage $result.reason; return }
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
  return $null
}

$Buffers = [Collections.Generic.List[IntPtr]]::new()
$Members = [Collections.Generic.List[hashtable]]::new()
$S = @{ truncated = $false; capped = $false; unverified = 0; nextId = 0; resume = 'not-attempted'; read = $null }
$Job = $Zero
$Port = $Zero
$Process = $Zero
$Thread = $Zero
$PrimaryId = [uint32]0
$AttributeList = $Zero
$AttributesReady = $false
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
    if ($field -cnotin @('file', 'commandLine', 'cwd', 'env', 'testFailure')) { throw 'Unexpected request field.' }
  }
  $TestFailure = $null
  if ($fields -ccontains 'testFailure') { $TestFailure = $Request.testFailure }
  if ($TestFailure -cnotin @($null, 'before-create', 'after-create')) { throw 'Invalid test failure.' }
  Assert-Text $Request.file
  Assert-Text $Request.commandLine
  Assert-Text $Request.cwd
  # Drive-rooted or fully qualified UNC paths only; device paths are refused.
  $AbsolutePath = '^(?:[A-Za-z]:\\|\\\\[^\\?.][^\\]*\\[^\\]+)'
  if ($Request.file -cnotmatch $AbsolutePath -or $Request.cwd -cnotmatch $AbsolutePath) {
    throw 'Request paths must be absolute.'
  }
  $Environment = @($Request.env)
  foreach ($entry in $Environment) {
    Assert-Text $entry
    if ($entry.IndexOf('=') -lt 1) { throw 'Invalid environment entry.' }
  }

  Send-Frame ([ordered]@{ type = 'ready' })

  # Only the parent's confirmation proves that ready was delivered.
  $confirmation = Read-Command
  if ($null -eq $confirmation -or $confirmation -ceq 'stop') { Send-Stopped 'job'; return }
  if ($confirmation -cne 'ready') { throw 'Invalid command.' }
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

  $Marshal::WriteInt32($LimitBuffer, 16, [int]$Limits)
  $call = Invoke-Native SetInformationJobObject $Job 9 $LimitBuffer $Sizes.ExtendedLimit
  if ($call[0] -eq 0) { Send-Refused 'limits' $call[1]; return }
  Clear-Buffer $LimitBuffer $Sizes.ExtendedLimit
  $call = Invoke-Native QueryInformationJobObject $Job 9 $LimitBuffer $Sizes.ExtendedLimit $Zero
  if ($call[0] -eq 0) { Send-Refused 'limits' $call[1]; return }
  if ((Read-UInt32 $LimitBuffer 16) -ne $Limits) { Send-Refused 'limits' 0; return }

  if ($TestFailure -ceq 'before-create') { Send-Refused 'create' 0; return }

  $SizeOut = [IntPtr]::Add($ScratchBuffer, 8)
  $call = Invoke-Native InitializeProcThreadAttributeList $Zero 1 0 $SizeOut
  $attributeSize = $Marshal::ReadInt64($SizeOut)
  if ($call[0] -ne 0 -or $call[1] -ne 122 -or $attributeSize -le 0 -or $attributeSize -gt 4096) {
    Send-Refused 'create' $call[1]
    return
  }
  $AttributeList = New-Buffer ([int]$attributeSize)
  $call = Invoke-Native InitializeProcThreadAttributeList $AttributeList 1 0 $SizeOut
  if ($call[0] -eq 0) { Send-Refused 'create' $call[1]; return }
  $AttributesReady = $true
  $Marshal::WriteIntPtr($JobListBuffer, 0, $Job)
  # PROC_THREAD_ATTRIBUTE_JOB_LIST with exactly one job handle.
  $call = Invoke-Native UpdateProcThreadAttribute $AttributeList 0 ([IntPtr]0x2000D) $JobListBuffer ([IntPtr]8) $Zero $Zero
  if ($call[0] -eq 0) { Send-Refused 'create' $call[1]; return }
  $Marshal::WriteInt32($StartupBuffer, 0, $Sizes.StartupInfoEx)
  $Marshal::WriteIntPtr($StartupBuffer, 104, $AttributeList)

  $block = [string][char]0
  if ($Environment.Count -gt 0) {
    $block = ''
    foreach ($entry in $Environment) { $block += $entry + [char]0 }
  }
  # CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW
  $flags = [uint32](0x4 -bor 0x80000 -bor 0x400 -bor 0x8000000)
  if (Test-StopRequested) { Send-Stopped 'create'; return }
  $strings = [Collections.Generic.List[IntPtr]]::new()
  try {
    $strings.Add($Marshal::StringToHGlobalUni($Request.file))
    $strings.Add($Marshal::StringToHGlobalUni($Request.commandLine))
    $strings.Add($Marshal::StringToHGlobalUni($block))
    $strings.Add($Marshal::StringToHGlobalUni($Request.cwd))
    $call = Invoke-Native CreateProcessW $strings[0] $strings[1] $Zero $Zero 0 $flags $strings[2] $strings[3] $StartupBuffer $ProcessBuffer
  } finally {
    $null = Invoke-Native DeleteProcThreadAttributeList $AttributeList
    $AttributesReady = $false
    foreach ($pointer in $strings) { $Marshal::FreeHGlobal($pointer) }
  }
  if ($call[0] -eq 0) { Send-Refused 'create' $call[1]; return }
  $Process = $Marshal::ReadIntPtr($ProcessBuffer, 0)
  $Thread = $Marshal::ReadIntPtr($ProcessBuffer, 8)
  $PrimaryId = Read-UInt32 $ProcessBuffer 16
  Add-JobMember $PrimaryId $Process (Get-CreationTime $Process)

  if ($TestFailure -ceq 'after-create') { Complete-Retirement 'custody' 0; return }
  $failure = Test-Custody
  if ($null -ne $failure) { Complete-Retirement 'custody' $failure; return }
  # A stop that arrives once the target exists retires it before custody.
  if (Test-StopRequested) { Complete-Retirement 'custody' 0; return }
  Send-Frame ([ordered]@{ type = 'custody'; pid = [uint32]$PrimaryId; limits = $Limits; jobHandleInheritable = $false })

  while ($true) {
    $command = Read-Command
    if ($null -eq $command -or $command -ceq 'stop') { Complete-Stop; return }
    if ($command -ceq 'inspect') { Send-Members; continue }
    if ($command -cne 'release' -or $S.resume -cne 'not-attempted') { throw 'Invalid command.' }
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
  foreach ($pointer in $Buffers) { $Marshal::FreeHGlobal($pointer) }
}
`.trim();
