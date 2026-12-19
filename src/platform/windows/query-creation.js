// Operations enabled only for the private projection session. All changes
// are relative to held directory handles or use the exclusive create handle.
export const QUERY_CREATION_SCRIPT = String.raw`
function New-ScratchSecurity([bool]$Directory) {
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

function Write-Scratch($Request) {
  $id = $Request['id']
  $entry = Get-Leaf (Get-Anchor $Request['anchor'] 'file')
  # Consume exactly the bounded chunk before a refusal can advance the
  # control protocol. ReadBlock keeps large images off the JSON parser.
  $length = $Request['length']
  if ($length -isnot [long] -or $length -lt 4 -or
      $length -gt (4 * [Math]::Ceiling($ReadChunk / 3)) -or $length % 4 -ne 0) {
    throw 'Invalid projection chunk length.'
  }
  $chars = [char[]]::new([int]$length)
  if ($Reader.ReadBlock($chars, 0, $chars.Length) -ne $chars.Length -or $Reader.Read() -ne 10) {
    throw 'Incomplete projection chunk.'
  }
  $data = [string]::new($chars)
  $bytes = [Convert]::FromBase64String($data)
  if ($bytes.Length -eq 0 -or $bytes.Length -gt $ReadChunk -or
      -not (Test-Same ([Convert]::ToBase64String($bytes)) $data)) { throw 'Invalid projection chunk.' }
  if (-not $entry.scratch) { Send-Refusal $id 'denied'; return }
  if ($entry.stockSeal -and
      [object]::ReferenceEquals($StockSeal.images[$entry.name].writer, $entry) -and
      -not (Test-StockSealSecurity $entry.handle $StockSeal.security)) {
    Set-StockSealFailure 'query-stock-seal-security' 13
    Send-StockSealRefusal $id
    return
  }
  $observed = Get-HeldObservation $entry
  if ($null -eq $observed -or $observed.links -cne '1' -or
      -not (Test-NameBinding $entry $entry.name)) { Send-Refusal $id 'changed'; return }
  $buffer = $Marshal::AllocHGlobal($bytes.Length + 4)
  try {
    $Marshal::Copy($bytes, 0, $buffer, $bytes.Length)
    $count = [IntPtr]::Add($buffer, $bytes.Length)
    $call = Invoke-Native WriteFile $entry.handle $buffer $bytes.Length $count $Zero
    if ($call[0] -eq 0 -or $Marshal::ReadInt32($count) -ne $bytes.Length) {
      Send-Refusal $id 'denied'
      return
    }
  } finally { $Marshal::FreeHGlobal($buffer) }
  Send-Line ('{"id":' + [string]$id + ',"type":"written"}')
}
`.trim();
