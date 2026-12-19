import { QUERY_NATIVE_OPEN_LAYOUT } from "./query-native-open.js";
import { PACKAGE_ENTRY_LIMIT } from "./query-packages.js";
import { STOCK_DIRECTORY_SCRIPT } from "./query-stock-directory.js";

export const QUERY_PACKAGE_POLICY = String.raw`
${QUERY_NATIVE_OPEN_LAYOUT}
${STOCK_DIRECTORY_SCRIPT}

$SharedFileRights = [uint32[]]@(1, 2, 4, 16, 64, 256, 65536, 262144, 524288)

function Test-QueryFileDenials([string]$Path, $Native, [bool]$MayBeAbsent, $Rights = $SharedFileRights, $StockDirectory = $null) {
  $buffer = $Zero
  try {
    $buffer = New-QueryOpenName $Path $Zero
    $io = [IntPtr]::Add($buffer, 64)
    $out = [IntPtr]::Add($buffer, 80)
    $options = if ($null -eq $StockDirectory) { 0x200100 } else { 0x200101 } # FILE_DIRECTORY_FILE
    $listGranted = $false
    foreach ($right in $Rights) {
      $Marshal::WriteIntPtr($out, $Zero)
      # Full sharing, FILE_OPEN_REPARSE_POINT | FILE_COMPLETE_IF_OPLOCKED.
      # Keep the typed call on the hot path and request only this access bit.
      $status = $Native::NtOpenFile($out, $right, $buffer, $io, [uint32]7, [uint32]$options)
      $handle = $Marshal::ReadIntPtr($out)
      if ($handle -eq $Zero) {
        if ($status -eq 0xC0000022L) { continue } # STATUS_ACCESS_DENIED
        if ($MayBeAbsent -and $status -in @(0xC000000FL, 0xC0000034L, 0xC000003AL)) { continue }
        # A success status with no handle cannot prove a grant.
        if ($status -eq 0) { $status = 13 }
        return (Refuse-QueryNative $Policy.stage $status)
      }
      # User file handles are positive. Negative values include pseudo-handles.
      if ($handle.ToInt64() -lt 0) { return (Refuse-QueryNative $Policy.stage 13) }
      $Policy.fileCloseUnproved = $true
      $listing = $null -ne $StockDirectory -and $right -eq 1 -and $status -in @(0, 0x108)
      $bound = $null
      try {
        if ($listing) {
          $bound = Test-QueryEntryIdentity $handle $StockDirectory $ImageBuffer ('\\?\' + $StockDirectory.path) 0
        }
      } catch {
        $bound = @($false, 13)
      } finally {
        try { $closed = Invoke-Native CloseHandle $handle }
        catch { $closed = @(0, 6) }
      }
      if ($closed[0] -eq 0) {
        $closeStatus = if ($closed[1] -eq 0) { 6 } else { $closed[1] }
        if ($null -ne $StockDirectory) {
          $Policy.fileCloseStatus = [uint32]$closeStatus
          if ($listing -and -not $bound[0]) { $status = $bound[1] }
          elseif ($status -eq 0x108) { $status = 0 }
        } else { $status = $closeStatus }
        return (Refuse-QueryNative $Policy.stage $status)
      }
      $Policy.fileCloseUnproved = $false
      if ($listing) {
        if (-not $bound[0]) { return (Refuse-QueryNative $Policy.stage $bound[1]) }
        $listGranted = $true
        continue
      }
      # STATUS_SUCCESS and STATUS_OPLOCK_BREAK_IN_PROGRESS with a handle
      # prove a grant. The checked close is the only operation on it.
      if ($status -in @(0, 0x108)) { return (Refuse-QueryNative $Policy.stage 0) }
      return (Refuse-QueryNative $Policy.stage $status)
    }
    if ($null -ne $StockDirectory) {
      $Policy.stockDirectoryOutcome = if ($listGranted) { 'verified-list-grant' } else { 'all-denied' }
    }
    return $true
  } catch {
    return (Refuse-QueryNative $Policy.stage 13)
  } finally {
    if ($buffer -ne $Zero) { $Marshal::FreeHGlobal($buffer) }
  }
}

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
  if ($root -cnotmatch '^\\Device\\[^\\\x00]+\\' -or $root.Length -gt 32755 -or $root.Contains([char]0)) { throw 'Invalid package root.' }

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
  $native = $Methods.NtOpenFile.DeclaringType
  $index = 0
  foreach ($name in @('') + $Packages.names.ToArray()) {
    if (($index % 32) -eq 0 -and (Test-StopRequested)) {
      return (Refuse-QueryNative 'query-package-stop' 0)
    }
    $index += 1
    $path = $Packages.root
    if ($name.Length -ne 0) { $path += '\' + $name }
    if (-not (Test-QueryFileDenials $path $native $false)) { return $false }
  }
  return $true
}
`.trim();
