export const STOCK_SEAL_SECURITY_SCRIPT = String.raw`
function New-StockSealSecurity([string]$PackageSid) {
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  try { $user = $identity.User.Value } finally { $identity.Dispose() }
  # FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, plus DELETE for the account.
  # OWNER RIGHTS removes the owner's implicit WRITE_DAC. The descriptor is
  # supplied at creation so there is no interval with a writable file ACL.
  return [Security.AccessControl.RawSecurityDescriptor]::new(
    "O:$($user)D:P(A;;0x1300a9;;;$($user))(A;;0x1200a9;;;OW)(A;;0x1200a9;;;$PackageSid)")
}

function ConvertTo-StockSealAcl($Acl) {
  $bytes = [byte[]]::new($Acl.BinaryLength)
  $Acl.GetBinaryForm($bytes, 0)
  return [Convert]::ToBase64String($bytes)
}

function Test-StockSealSecurity([IntPtr]$Handle, $Expected) {
  $out = $Marshal::AllocHGlobal(8)
  $native = $Zero
  try {
    $Marshal::WriteIntPtr($out, $Zero)
    $call = Invoke-Native GetSecurityInfo $Handle 1 5 $Zero $Zero $Zero $Zero $out
    $native = $Marshal::ReadIntPtr($out)
    if ($call[0] -ne 0 -or $native -eq $Zero) { return $false }
    $length = (Invoke-Native GetSecurityDescriptorLength $native)[0]
    if ($length -lt 20 -or $length -gt 4096) { return $false }
    $bytes = [byte[]]::new($length)
    $Marshal::Copy($native, $bytes, 0, $length)
    $actual = [Security.AccessControl.RawSecurityDescriptor]::new($bytes, 0)
    return ($actual.Owner -eq $Expected.Owner -and $null -ne $actual.DiscretionaryAcl -and
      ($actual.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -ne 0 -and
      (ConvertTo-StockSealAcl $actual.DiscretionaryAcl) -ceq (ConvertTo-StockSealAcl $Expected.DiscretionaryAcl))
  } finally {
    if ($native -ne $Zero) { $null = Invoke-Native LocalFree $native }
    $Marshal::FreeHGlobal($out)
  }
}
`.trim();
