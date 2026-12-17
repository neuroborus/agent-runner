import { PACKAGE_ENTRY_LIMIT } from "./query-packages.js";

export const QUERY_PACKAGE_POLICY = String.raw`
$SharedFileRights = [uint32[]]@(1, 2, 4, 16, 64, 256, 65536, 262144, 524288)

function ConvertFrom-PackageName($Name) {
  if ($Name -isnot [string]) { throw 'Invalid package name.' }
  return [Text.RegularExpressions.Regex]::Replace($Name, '\x00(d[89a-f][0-9a-f]{2})', [Text.RegularExpressions.MatchEvaluator]{
    param($Match)
    return [string][char][Convert]::ToUInt16($Match.Groups[1].Value, 16)
  })
}

function Read-PackageRequest($Inventory) {
  if ($null -eq $Inventory -or $Inventory.names -isnot [array] -or
      $Inventory.names.Length -gt ${PACKAGE_ENTRY_LIMIT} -or
      $Inventory.volume -cnotmatch '^[0-9a-f]{16}\z' -or
      $Inventory.fileId -cnotmatch '^[0-9a-f]{32}\z' -or
      $Inventory.digest -cnotmatch '^[0-9a-f]{64}\z') { throw 'Invalid package inventory.' }
  $root = ConvertFrom-PackageName $Inventory.root
  if ($root -cnotmatch '^\\Device\\[^\\\x00]+\\' -or $root.Contains([char]0)) { throw 'Invalid package root.' }

  $names = [Collections.Generic.List[string]]::new()
  $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  foreach ($value in $Inventory.names) {
    $name = ConvertFrom-PackageName $value
    if ($name -cmatch '(^|\\)\.{1,2}(\\|$)|(^|\\)\\|^$|\\$|[:/\x00]' -or
        $root.Length + 1 + $name.Length -gt 32755 -or
        -not $seen.Add($name)) { throw 'Invalid relative package name.' }
    $names.Add($name)
  }

  $hash = [Security.Cryptography.SHA256]::Create()
  try {
    foreach ($name in @($root) + $names.ToArray()) {
      # Feed length in bytes followed by raw little-endian UTF-16 units.
      # Encoding.Unicode.GetBytes would replace an unpaired surrogate.
      $chars = $name.ToCharArray()
      $bytes = [byte[]]::new($chars.Length * 2)
      [Buffer]::BlockCopy($chars, 0, $bytes, 0, $bytes.Length)
      $length = [BitConverter]::GetBytes([uint32]$bytes.Length)
      $null = $hash.TransformBlock($length, 0, 4, $null, 0)
      $null = $hash.TransformBlock($bytes, 0, $bytes.Length, $null, 0)
    }
    $null = $hash.TransformFinalBlock([byte[]]::new(0), 0, 0)
    if ([BitConverter]::ToString($hash.Hash).Replace('-', '').ToLowerInvariant() -cne $Inventory.digest) {
      throw 'Package name transport changed.'
    }
  } finally { $hash.Dispose() }

  return @{ root = $root; names = $names; volume = $Inventory.volume; fileId = $Inventory.fileId }
}

function Test-NativePackageRoot($Packages) {
  $text = $Marshal::StringToHGlobalUni('\\?\GLOBALROOT' + $Packages.root)
  try {
    $call = Invoke-Native CreateFileW $text 0x80 7 $Zero 3 0x2200000 $Zero
    if ($call[0] -eq [IntPtr](-1)) { return (Refuse-QueryNative 'query-package-root' $call[1]) }
    $handle = $call[0]
    try {
      $data = $ImageBuffer
      $call = Invoke-Native GetFinalPathNameByHandleW $handle $data 32768 2
      if ($call[0] -eq 0) { return (Refuse-QueryNative 'query-package-root' $call[1]) }
      if ($call[0] -ne $Packages.root.Length -or
          -not [string]::Equals($Packages.root, $Marshal::PtrToStringUni($data, [int]$call[0]), [StringComparison]::Ordinal)) { return $false }
      $call = Invoke-Native GetFileInformationByHandleEx $handle 0 $data 40
      if ($call[0] -eq 0) { return (Refuse-QueryNative 'query-package-root' $call[1]) }
      if (((Read-UInt32 $data 32) -band 0x410) -ne 0x10) { return $false }
      $call = Invoke-Native GetFileInformationByHandleEx $handle 18 $data 24
      if ($call[0] -eq 0) { return (Refuse-QueryNative 'query-package-root' $call[1]) }
      $identity = [byte[]]::new(24)
      $Marshal::Copy($data, $identity, 0, 24)
      $id = [byte[]]::new(16)
      [Array]::Copy($identity, 8, $id, 0, 16)
      [Array]::Reverse($id)
      return ($Packages.volume -ceq [BitConverter]::ToUInt64($identity, 0).ToString('x16') -and
        $Packages.fileId -ceq [BitConverter]::ToString($id).Replace('-', '').ToLowerInvariant())
    } finally { Close-Native $handle }
  } finally { $Marshal::FreeHGlobal($text) }
}

function Test-NativePackageDenials($Packages) {
  # Bind arguments to the prelude's typed stub directly for the hot loop.
  # Each access remains a separate real open on the impersonating thread.
  $native = $Methods.CreateFileW.DeclaringType
  $invalid = [IntPtr](-1)
  $prefix = '\\?\GLOBALROOT' + $Packages.root
  $index = 0
  foreach ($name in @('') + $Packages.names.ToArray()) {
    if (($index % 32) -eq 0 -and (Test-StopRequested)) {
      return (Refuse-QueryNative 'query-package-stop' 0)
    }
    $index += 1
    $path = $prefix
    if ($name.Length -ne 0) { $path += '\' + $name }
    $text = $Marshal::StringToHGlobalUni($path)
    try {
      foreach ($right in $SharedFileRights) {
        $handle = $native::CreateFileW($text, $right, [uint32]7, $Zero, [uint32]3, [uint32]0x2200000, $Zero)
        $errorCode = $Marshal::GetLastWin32Error()
        if ($handle -ne $invalid) { Close-Native $handle; return $false }
        if ($errorCode -ne 5) { return (Refuse-QueryNative 'query-shared-file' $errorCode) }
      }
    } finally { $Marshal::FreeHGlobal($text) }
  }
  return $true
}
`.trim();
