export const QUERY_DESKTOP_SCRIPT = String.raw`
function New-UserObjectSecurity($Descriptor) {
  $bytes = [byte[]]::new($Descriptor.BinaryLength)
  $Descriptor.GetBinaryForm($bytes, 0)
  $descriptorPointer = New-Buffer $bytes.Length
  $Marshal::Copy($bytes, 0, $descriptorPointer, $bytes.Length)
  $attributes = New-Buffer 24
  $Marshal::WriteInt32($attributes, 24)
  $Marshal::WriteIntPtr($attributes, 8, $descriptorPointer)
  return $attributes
}

function Test-ExactAcl($Expected, $Actual) {
  if ($null -eq $Actual -or $Actual.BinaryLength -ne $Expected.BinaryLength) { return $false }
  $left = [byte[]]::new($Expected.BinaryLength)
  $right = [byte[]]::new($Actual.BinaryLength)
  $Expected.GetBinaryForm($left, 0)
  $Actual.GetBinaryForm($right, 0)
  return ([Convert]::ToBase64String($left) -ceq [Convert]::ToBase64String($right))
}

function Get-UserObjectName($Handle) {
  $buffer = New-Buffer 512
  $size = New-Buffer 4
  $Policy.stage = 'query-desktop-name'
  $call = Invoke-Native GetUserObjectInformationW $Handle 2 $buffer 512 $size
  if ($call[0] -eq 0) { $Policy.status = $call[1]; return $null }
  return $Marshal::PtrToStringUni($buffer)
}

function Test-UserObject($Handle, $Name, $Descriptor, [bool]$Station) {
  if ((Get-UserObjectName $Handle) -cne $Name) { return $false }
  if ($Station) {
    $buffer = New-Buffer 12
    $size = New-Buffer 4
    $Policy.stage = 'query-desktop-flags'
    $call = Invoke-Native GetUserObjectInformationW $Handle 1 $buffer 12 $size
    if ($call[0] -eq 0) { return (Refuse-QueryNative $Policy.stage $call[1]) }
    if (($Marshal::ReadInt32($buffer, 8) -band 1) -ne 0) { return $false }
  }
  # SE_WINDOW_OBJECT, OWNER | DACL | LABEL. Compare the owner,
  # exact ACEs, protected DACL, and the Low mandatory label on readback.
  $out = New-Buffer 8
  $Policy.stage = 'query-desktop-security'
  $call = Invoke-Native GetSecurityInfo $Handle 7 21 $Zero $Zero $Zero $Zero $out
  if ($call[0] -ne 0) { return (Refuse-QueryNative $Policy.stage $call[0]) }
  $native = $Marshal::ReadIntPtr($out)
  try {
    $length = (Invoke-Native GetSecurityDescriptorLength $native)[0]
    if ($length -lt 20 -or $length -gt 4096) { return $false }
    $bytes = [byte[]]::new($length)
    $Marshal::Copy($native, $bytes, 0, $length)
    $actual = [Security.AccessControl.RawSecurityDescriptor]::new($bytes, 0)
    return ($actual.Owner -eq $Descriptor.Owner -and
      ($actual.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -ne 0 -and
      (Test-ExactAcl $Descriptor.DiscretionaryAcl $actual.DiscretionaryAcl) -and
      (Test-ExactAcl $Descriptor.SystemAcl $actual.SystemAcl))
  } finally { $null = Invoke-Native LocalFree $native }
}

function Get-QueryLogon($ProcessHandle) {
  $out = New-Buffer 8
  if ((Invoke-Native OpenProcessToken $ProcessHandle 8 $out)[0] -eq 0) { throw 'Query host token unavailable.' }
  $token = $Marshal::ReadIntPtr($out)
  try {
    $info = New-Buffer 128
    $size = New-Buffer 4
    if ((Invoke-Native GetTokenInformation $token 1 $info 128 $size)[0] -eq 0) { throw 'Query account unavailable.' }
    $account = [Security.Principal.SecurityIdentifier]::new($Marshal::ReadIntPtr($info)).Value
    # TOKEN_STATISTICS.AuthenticationId is a LUID at offset 8.
    if ((Invoke-Native GetTokenInformation $token 10 $info 56 $size)[0] -eq 0) { throw 'Query logon unavailable.' }
    $low = Read-UInt32 $info 8
    $high = Read-UInt32 $info 12
    if ((Invoke-Native GetTokenInformation $token 12 $info 4 $size)[0] -eq 0) { throw 'Query session unavailable.' }
    $session = Read-UInt32 $info 0
    $processId = (Invoke-Native GetProcessId $ProcessHandle)[0]
    if ($processId -eq 0 -or (Invoke-Native ProcessIdToSessionId $processId $info)[0] -eq 0 -or
        (Read-UInt32 $info 0) -ne $session) { throw 'Query process session disagrees.' }
    return @{ account = $account; low = $low; high = $high; session = $session }
  } finally { Close-Native $token }
}

function Get-DerivedStationName($Logon) {
  return ('Service-0x{0:x}-{1:x}$' -f $Logon.high, $Logon.low)
}

function Test-LocalQueryGeneration($Generation) {
  return ($Generation.pid -eq $PID -and $Generation.creationTime -ceq [string]$hostCreated -and
    $Generation.build -eq $hostBoot.build -and $Generation.bootSequence -eq $hostBoot.bootSequence)
}

function Open-QueryPeer($Generation, [uint32]$Rights) {
  if ($Generation.pid -eq $PID -or $Generation.build -ne $hostBoot.build -or
      $Generation.bootSequence -ne $hostBoot.bootSequence) { throw 'Query peer generation disagrees.' }
  $peer = (Invoke-Native OpenProcess $Rights 0 ([uint32]$Generation.pid))[0]
  if ($peer -eq $Zero) { throw 'Query peer unavailable.' }
  try {
    if ((Invoke-Native GetProcessId $peer)[0] -ne $Generation.pid -or
        [string](Get-CreationTime $peer) -cne $Generation.creationTime -or
        (Invoke-Native WaitForSingleObject $peer 0)[0] -ne 258) { throw 'Query peer is not live.' }
    $logon = Get-QueryLogon $peer
    foreach ($field in @('account', 'low', 'high', 'session')) {
      if ($logon[$field] -cne $HostLogon[$field]) { throw 'Query peer logon disagrees.' }
    }
    if ((Invoke-Native WaitForSingleObject $peer 0)[0] -ne 258) { throw 'Query peer exited.' }
  } catch {
    Close-Native $peer
    throw
  }
  return $peer
}

# READ_CONTROL | WINSTA_READATTRIBUTES | WINSTA_CREATEDESKTOP.
$StationTransferAccess = [uint32]0x0002000a
$Transfer = @{ attempted = $false; source = $Zero; recipient = $Zero; retired = $false }

function Send-QueryStation($Command) {
  if ($null -eq $Restriction -or $Restriction.control -or $null -eq $Restriction.decoy -or
      $S.resume -cne 'not-attempted' -or $Transfer.attempted -or $Policy.station -eq $Zero) {
    throw 'Station transfer refused.'
  }
  $Transfer.attempted = $true
  $request = ConvertFrom-Json $Command
  if ($request.query -cne $Restriction.profile.sid -or -not (Test-LocalQueryGeneration $request.source)) {
    throw 'Station transfer binding disagrees.'
  }
  $out = New-Buffer 8
  # SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_DUP_HANDLE.
  try { $peer = Open-QueryPeer $request.recipient 0x00101040 }
  catch {
    # The control may already have stopped. No duplicate call ran, so the
    # caller can retire the primary with nontransfer evidence.
    return [uint32]0
  }
  $duplicated = $false
  try {
    $call = Invoke-Native DuplicateHandle ([IntPtr](-1)) $Policy.station $peer $out $StationTransferAccess 0 0
    if ($call[0] -eq 0) { return [uint32]$call[1] }
    # Keep the exact recipient pinned even if framing, delivery or acknowledgement fails.
    $Transfer.recipient = $peer
    $duplicated = $true
    # The disposable native loss control withholds only the sender reply.
    if ($TestFailure -ceq 'station-reply-loss') { return }
    $envelope = ConvertTo-Json -Compress -Depth 4 ([ordered]@{
      query = $request.query; source = $request.source; recipient = $request.recipient
      handle = [string]($Marshal::ReadIntPtr($out).ToInt64())
    })
    Send-Frame ([ordered]@{ type = 'station-transfer'; envelope = $envelope })
  } finally {
    if (-not $duplicated) { Close-Native $peer }
  }
}

function Receive-QueryStation($Envelope) {
  $offer = ConvertFrom-Json $Envelope
  if ($offer.query -cne $Restriction.profile.sid -or
      -not (Test-LocalQueryGeneration $offer.recipient) -or
      $offer.handle -cnotmatch '^[1-9][0-9]{0,18}\z') { throw 'Station offer binding disagrees.' }
  # Hold the verified source through acknowledgement and payload confirmation.
  $Transfer.source = Open-QueryPeer $offer.source 0x00101000
  $Policy.station = [IntPtr]::new([long]$offer.handle)
  $flags = New-Buffer 4
  if ((Invoke-Native GetHandleInformation $Policy.station $flags)[0] -eq 0 -or
      (Read-UInt32 $flags 0) -ne 0) { throw 'Station offer handle flags disagree.' }
  # PUBLIC_OBJECT_BASIC_INFORMATION. Read GrantedAccess on this exact handle.
  $basic = New-Buffer 56
  if ((Invoke-Native NtQueryObject $Policy.station 0 $basic 56 $flags)[0] -ne 0 -or
      (Read-UInt32 $basic 4) -ne $StationTransferAccess) { throw 'Station offer access disagrees.' }
}

function Confirm-QueryStationSource {
  if ((Invoke-Native WaitForSingleObject $Transfer.source 0)[0] -ne 258) {
    throw 'Station source is no longer live.'
  }
  Close-QueryStationSource
}

function Close-QueryStationSource {
  if ($Transfer.source -eq $Zero) { return }
  if ((Invoke-Native CloseHandle $Transfer.source)[0] -eq 0) { throw 'Station source handle retirement unverified.' }
  $Transfer.source = $Zero
}

function Wait-QueryStationRecipient([uint32]$Timeout) {
  if ($Transfer.recipient -eq $Zero) { return $true }
  $wait = (Invoke-Native WaitForSingleObject $Transfer.recipient $Timeout)[0]
  if ($wait -eq 258) { return $false }
  if ($wait -ne 0) { throw 'Station duplicate retirement unverified.' }
  if ((Invoke-Native CloseHandle $Transfer.recipient)[0] -eq 0) {
    throw 'Station recipient handle retirement unverified.'
  }
  $Transfer.recipient = $Zero
  $Transfer.retired = $true
  return $true
}

function New-QueryDesktop {
  $owner = $Restriction.profile.account
  $sid = $Restriction.profile.sid
  $expectedName = Get-DerivedStationName $HostLogon
  $stationSd = [Security.AccessControl.RawSecurityDescriptor]::new(
    "O:$($owner)D:P(A;;0x000f037f;;;$($owner))(A;;0x00020123;;;$($sid))S:(ML;;NW;;;LW)")
  $desktopSd = [Security.AccessControl.RawSecurityDescriptor]::new(
    "O:$($owner)D:P(A;;0x000f01ff;;;$($owner))(A;;0x000200c7;;;$($sid))S:(ML;;NW;;;LW)")
  if (-not $Restriction.control) {
    $Policy.stage = 'query-station-create'
    # CWF_CREATE_ONLY. The OS derives the name from this process's logon.
    $created = Invoke-Native CreateWindowStationW $Zero 1 0x000f037f (New-UserObjectSecurity $stationSd)
    $Policy.station = $created[0]
    if ($Policy.station -eq $Zero) { return [uint32]$created[1] }
  }
  $Policy.stage = 'query-desktop-name'
  $name = Get-UserObjectName $Policy.station
  if ($null -eq $name -or $name -ine $expectedName) { return $Policy.status }
  if (-not (Test-UserObject $Policy.station $name $stationSd $true)) { return $Policy.status }

  $role = if ($Restriction.control) { 'Control' } else { 'Query' }
  $leaf = $role + [Guid]::NewGuid().ToString('N')
  $desktopName = $Marshal::StringToHGlobalUni($leaf)
  try {
    $Policy.stage = 'query-desktop'
    $current = Invoke-Native GetProcessWindowStation
    $prior = $current[0]
    if ($prior -eq $Zero) { return [uint32]$current[1] }
    $switched = Invoke-Native SetProcessWindowStation $Policy.station
    if ($switched[0] -eq 0) { return [uint32]$switched[1] }
    try {
      if ((Invoke-Native GetProcessWindowStation)[0] -ne $Policy.station) { throw 'Private window station association unverified.' }
      $createdDesktop = Invoke-Native CreateDesktopW $desktopName $Zero $Zero 0 0x000f01ff (New-UserObjectSecurity $desktopSd)
      $Policy.desktop = $createdDesktop[0]
    } finally {
      if ((Invoke-Native SetProcessWindowStation $prior)[0] -eq 0 -or
          (Invoke-Native GetProcessWindowStation)[0] -ne $prior) {
        throw 'Prior window station restoration unverified.'
      }
    }
    if ($Policy.desktop -eq $Zero) { return [uint32]$createdDesktop[1] }
    if (-not (Test-UserObject $Policy.desktop $leaf $desktopSd $false)) { return $Policy.status }
    $liveLeaf = Get-UserObjectName $Policy.desktop
    if ($liveLeaf -cne $leaf) { return $Policy.status }
    $qualified = "$name\$liveLeaf"
    $buffer = New-Buffer (2 * ($qualified.Length + 1))
    $bytes = [Text.Encoding]::Unicode.GetBytes($qualified)
    $Marshal::Copy($bytes, 0, $buffer, $bytes.Length)
    $Marshal::WriteIntPtr($StartupBuffer, 16, $buffer)
    return $null
  } finally { $Marshal::FreeHGlobal($desktopName) }
}

function Close-QueryDesktop {
  if ($Policy.desktop -ne $Zero) {
    if ((Invoke-Native CloseDesktop $Policy.desktop)[0] -eq 0) { throw 'Private desktop retirement unverified.' }
    $Policy.desktop = $Zero
  }
  if ($Policy.station -ne $Zero) {
    if ((Invoke-Native CloseWindowStation $Policy.station)[0] -eq 0) { throw 'Private station retirement unverified.' }
    $Policy.station = $Zero
  }
}
`.trim();
