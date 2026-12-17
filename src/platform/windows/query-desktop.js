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

function Test-UserObject($Handle, $Name, $Descriptor, [bool]$Station) {
  $buffer = New-Buffer 512
  $size = New-Buffer 4
  $Policy.stage = 'query-desktop-name'
  $call = Invoke-Native GetUserObjectInformationW $Handle 2 $buffer 512 $size
  if ($call[0] -eq 0) { return (Refuse-QueryNative $Policy.stage $call[1]) }
  if ($Marshal::PtrToStringUni($buffer) -cne $Name) { return $false }
  if ($Station) {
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

function New-QueryDesktop {
  $owner = $Restriction.profile.account
  $sid = $Restriction.profile.sid
  $name = $Restriction.station
  # The station needs only the rights for a windowed runtime to use this
  # desktop. The private desktop admits ordinary window creation and use.
  $stationSd = [Security.AccessControl.RawSecurityDescriptor]::new(
    "O:$($owner)D:P(A;;0x000f037f;;;$($owner))(A;;0x00020123;;;$($sid))S:(ML;;NW;;;LW)")
  $desktopSd = [Security.AccessControl.RawSecurityDescriptor]::new(
    "O:$($owner)D:P(A;;0x000f01ff;;;$($owner))(A;;0x000200c7;;;$($sid))S:(ML;;NW;;;LW)")
  $stationName = $Marshal::StringToHGlobalUni($name)
  $desktopName = $Marshal::StringToHGlobalUni('Query')
  try {
    $Policy.stage = 'query-desktop'
    $created = Invoke-Native CreateWindowStationW $stationName 0 0x000f037f (New-UserObjectSecurity $stationSd)
    $Policy.station = $created[0]
    if ($Policy.station -eq $Zero -or $created[1] -eq 183) { return [uint32]$created[1] }
    if (-not (Test-UserObject $Policy.station $name $stationSd $true)) { return $Policy.status }
    $Policy.stage = 'query-desktop'
    $current = Invoke-Native GetProcessWindowStation
    $prior = $current[0]
    if ($prior -eq $Zero) { return [uint32]$current[1] }
    $switched = Invoke-Native SetProcessWindowStation $Policy.station
    if ($switched[0] -eq 0) { return [uint32]$switched[1] }
    try {
      $createdDesktop = Invoke-Native CreateDesktopW $desktopName $Zero $Zero 0 0x000f01ff (New-UserObjectSecurity $desktopSd)
      $Policy.desktop = $createdDesktop[0]
    } finally {
      if ((Invoke-Native SetProcessWindowStation $prior)[0] -eq 0) {
        throw 'Private window station could not be detached.'
      }
    }
    if ($Policy.desktop -eq $Zero) { return [uint32]$createdDesktop[1] }
    if (-not (Test-UserObject $Policy.desktop 'Query' $desktopSd $false)) { return $Policy.status }
    $qualified = "$name\Query"
    $buffer = New-Buffer (2 * ($qualified.Length + 1))
    $bytes = [Text.Encoding]::Unicode.GetBytes($qualified)
    $Marshal::Copy($bytes, 0, $buffer, $bytes.Length)
    $Marshal::WriteIntPtr($StartupBuffer, 16, $buffer)
    return $null
  } finally {
    $Marshal::FreeHGlobal($desktopName)
    $Marshal::FreeHGlobal($stationName)
  }
}

function Close-QueryDesktop {
  $desktopClosed = $Policy.desktop -eq $Zero -or (Invoke-Native CloseDesktop $Policy.desktop)[0] -ne 0
  $stationClosed = $Policy.station -eq $Zero -or (Invoke-Native CloseWindowStation $Policy.station)[0] -ne 0
  if (-not $desktopClosed -or -not $stationClosed) { throw 'Private desktop retirement unverified.' }
}
`.trim();
