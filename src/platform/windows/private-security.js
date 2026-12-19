export const PRIVATE_SECURITY_SCRIPT = String.raw`
function New-PrivateSecurity([bool]$Directory) {
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  try { $user = $identity.User } finally { $identity.Dispose() }
  if ($Directory) {
    $security = [Security.AccessControl.DirectorySecurity]::new()
    $rule = [Security.AccessControl.FileSystemAccessRule]::new(
      $user, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')
  } else {
    $security = [Security.AccessControl.FileSecurity]::new()
    $rule = [Security.AccessControl.FileSystemAccessRule]::new($user, 'FullControl', 'Allow')
  }
  $security.SetOwner($user)
  $security.SetAccessRuleProtection($true, $false)
  $security.AddAccessRule($rule)
  $bytes = $security.GetSecurityDescriptorBinaryForm()
  $buffer = $Marshal::AllocHGlobal($bytes.Length)
  $Marshal::Copy($bytes, 0, $buffer, $bytes.Length)
  return $buffer
}
`.trim();
