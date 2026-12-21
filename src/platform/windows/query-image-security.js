// Advapi32 signatures for the image security script, in the prelude's type letters.
export const IMAGE_SECURITY_ADVAPI32 = Object.freeze({
  GetSecurityInfo: ["D", "H", "D", "D", "H", "H", "H", "H", "H"],
  GetSecurityDescriptorLength: ["D", "H"],
});

export const QUERY_IMAGE_SECURITY = String.raw`
$ImageOwners = @(
  'S-1-5-18', # SYSTEM
  'S-1-5-32-544', # Administrators
  'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' # TrustedInstaller
)

# $Owners is both the accepted owner set and the trusted-writer set.
function Test-ImageSourceSecurity($Entry, [bool]$PinSecurity, [string[]]$Owners) {
  # Read the security descriptor through a handle to the same anchored NTFS
  # object. The original data/ancestry handle remains open without delete sharing.
  $opened = Open-Native $Entry.parent $Entry.name 0x20080 $ShareAll $ProbeOptions
  if ($null -eq $opened.handle) { return $false }
  $out = $Zero
  $native = $Zero
  try {
    if (-not (Test-Identity $Entry (Get-Observation $opened.handle)) -or
        -not (Test-FinalPath $opened.handle $Entry.path)) { return $false }
    $out = $Marshal::AllocHGlobal(8)
    $Marshal::WriteIntPtr($out, $Zero)
    # SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION.
    $call = Invoke-Native GetSecurityInfo $opened.handle 1 5 $Zero $Zero $Zero $Zero $out
    $native = $Marshal::ReadIntPtr($out)
    if ($call[0] -ne 0 -or $native -eq $Zero) { return $false }
    $length = (Invoke-Native GetSecurityDescriptorLength $native)[0]
    if ($length -lt 20 -or $length -gt 65536) { return $false }
    $bytes = [byte[]]::new($length)
    $Marshal::Copy($native, $bytes, 0, $length)
    $security = [Security.AccessControl.RawSecurityDescriptor]::new($bytes, 0)
    if ($null -eq $security.Owner -or $security.Owner.Value -cnotin $Owners -or
        $null -eq $security.DiscretionaryAcl) { return $false }

    # GENERIC_ALL/WRITE, DELETE, WRITE_DAC/OWNER, write data/attributes/EA,
    # and DELETE_CHILD. At the volume root, adding new siblings alone does
    # not let a principal change or remove an existing bound path component.
    $mutating = if ($null -eq $Entry.parent) { 0x500d0150 } else { 0x500d0156 }
    foreach ($ace in $security.DiscretionaryAcl) {
      if (([int]$ace.AceFlags -band [int][Security.AccessControl.AceFlags]::InheritOnly) -ne 0) { continue }
      if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.IsCallback -or
          $ace.AceQualifier -notin @('AccessAllowed', 'AccessDenied')) { return $false }
      if ($ace.AceQualifier -eq 'AccessAllowed' -and
          ($ace.AccessMask -band $mutating) -ne 0 -and
          $ace.SecurityIdentifier.Value -cnotin $Owners) { return $false }
    }
  } finally {
    if ($native -ne $Zero) { $null = Invoke-Native LocalFree $native }
    if ($out -ne $Zero) { $Marshal::FreeHGlobal($out) }
    $closed = $true
    if ($Entry['stockSeal']) { $closed = Close-StockProbe $opened.handle }
    else { Close-Native $opened.handle }
  }
  if (-not $closed) { return $false }
  if ($Entry.ContainsKey('stockDirectorySecurity')) {
    return ($Entry.stockDirectorySecurity -ceq [Convert]::ToBase64String($bytes))
  }
  if ($PinSecurity) { $Entry.stockDirectorySecurity = [Convert]::ToBase64String($bytes) }
  return $true
}

function Confirm-ImageSourceSecurity($Request) {
  $anchor = Get-Anchor $Request['anchor'] $null
  $pinSecurity = $anchor.kind -ceq 'directory'
  foreach ($entry in $anchor.chain) {
    if (-not (Test-ImageSourceSecurity $entry $pinSecurity $ImageOwners)) {
      Send-Refusal $Request['id'] 'denied'
      return
    }
    $entry.protectedImageSource = $true
  }
  Send-Line ('{"id":' + [string]$Request['id'] + ',"type":"image-source-verified"}')
}
`.trim();
