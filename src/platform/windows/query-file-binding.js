export const PROJECTION_SIGNATURES = {
  CreateFileW: ["H", "H", "D", "D", "H", "D", "D", "H"],
  GetFileInformationByHandleEx: ["B", "H", "D", "H", "D"],
  GetFinalPathNameByHandleW: ["D", "H", "H", "D", "D"],
};

export function queryEntryBinding({ path, kind, stat }) {
  return {
    path,
    kind,
    volume: stat.dev.toString(16).padStart(16, "0"),
    fileId: stat.ino.toString(16).padStart(32, "0"),
    creationTime: (stat.birthtimeNs / 100n + 116444736000000000n).toString(),
    links: stat.nlink.toString(),
  };
}

// Returns a verified handle and zero, or a zero handle and the native status.
// Structural mismatches throw. Only the verified handle may be used.
// A caller that needs checked closure supplies cleanup for a rejected handle.
export const PROJECTION_BINDING_SCRIPT = String.raw`
function Read-FileIdInfo($handle, $buffer) {
  $call = Invoke-Native GetFileInformationByHandleEx $handle 18 $buffer 24
  if ($call[0] -eq 0) { return ,@($null, $call[1]) }
  $identity = [byte[]]::new(24)
  $Marshal::Copy($buffer, $identity, 0, 24)
  $id = [byte[]]::new(16)
  [Array]::Copy($identity, 8, $id, 0, 16)
  [Array]::Reverse($id)
  return ,@(@{
    volume = [BitConverter]::ToUInt64($identity, 0).ToString('x16')
    fileId = [BitConverter]::ToString($id).Replace('-', '').ToLowerInvariant()
  }, [uint32]0)
}

# Checks the path and FILE_ID_INFO on the original handle without needing a
# second open or adding FILE_READ_ATTRIBUTES to the requested access mask.
function Test-QueryEntryIdentity($handle, $entry, $buffer, [string]$expected, [uint32]$finalMode) {
  $call = Invoke-Native GetFinalPathNameByHandleW $handle $buffer 32768 $finalMode
  $length = $call[0]
  if ($length -eq 0) { return ,@($false, $call[1]) }
  if ($length -ne $expected.Length) { throw 'Projection identity mismatch.' }
  $final = $Marshal::PtrToStringUni($buffer, [int]$length)
  if ($finalMode -eq 2) {
    if (-not [string]::Equals($final, $expected, [StringComparison]::Ordinal)) { throw 'Projection identity mismatch.' }
  } elseif (-not [string]::Equals($final.Substring(0, 5), $expected.Substring(0, 5), [StringComparison]::OrdinalIgnoreCase) -or
      -not [string]::Equals($final.Substring(5), $expected.Substring(5), [StringComparison]::Ordinal)) { throw 'Projection identity mismatch.' }
  $read = Read-FileIdInfo $handle $buffer
  if ($null -eq $read[0]) { return ,@($false, $read[1]) }
  if ($read[0].volume -cne $entry.volume -or $read[0].fileId -cne $entry.fileId) { throw 'Projection identity mismatch.' }
  return ,@($true, [uint32]0)
}

function Open-BoundProjectionEntry($entry, [uint32]$access, [uint32]$share = 3, [string]$nativePath = '',
    [scriptblock]$CloseRejected) {
  $expected = '\\?\' + $entry.path
  $finalMode = 0
  $openPath = $expected
  if ($nativePath.Length -ne 0) {
    $expected = $nativePath
    $openPath = '\\?\GLOBALROOT' + $nativePath
    $finalMode = 2 # VOLUME_NAME_NT
  }
  $path = $Marshal::StringToHGlobalUni($openPath)
  try {
    # READ/WRITE sharing, OPEN_EXISTING, OPEN_REPARSE_POINT, BACKUP_SEMANTICS.
    $call = Invoke-Native CreateFileW $path $access $share $Zero 3 0x2200000 $Zero
  } finally { $Marshal::FreeHGlobal($path) }
  $handle = $call[0]
  if ($handle -eq [IntPtr]::new(-1)) {
    return ,@($Zero, $call[1])
  }
  $buffer = $Zero
  $verified = $false
  try {
    $buffer = $Marshal::AllocHGlobal(65536)
    $bound = Test-QueryEntryIdentity $handle $entry $buffer $expected $finalMode
    if (-not $bound[0]) { return ,@($Zero, $bound[1]) }

    $call = Invoke-Native GetFileInformationByHandleEx $handle 0 $buffer 40
    if ($call[0] -eq 0) { return ,@($Zero, $call[1]) }
    $attributes = $Marshal::ReadInt32($buffer, 32)
    if (($attributes -band 0x400) -ne 0 -or
        (($attributes -band 0x10) -ne 0) -ne ($entry.kind -ceq 'directory') -or
        $Marshal::ReadInt64($buffer, 0).ToString([Globalization.CultureInfo]::InvariantCulture) -cne $entry.creationTime) { throw 'Projection identity mismatch.' }
    $call = Invoke-Native GetFileInformationByHandleEx $handle 1 $buffer 24
    if ($call[0] -eq 0) { return ,@($Zero, $call[1]) }
    if ($Marshal::ReadInt32($buffer, 16).ToString([Globalization.CultureInfo]::InvariantCulture) -cne $entry.links) {
      throw 'Projection identity mismatch.'
    }
    $verified = $true
    return ,@($handle, [uint32]0)
  } finally {
    try {
      if (-not $verified) {
        if ($null -eq $CloseRejected) { Close-Native $handle }
        else { $null = & $CloseRejected $handle }
      }
    } finally {
      if ($buffer -ne $Zero) { $Marshal::FreeHGlobal($buffer) }
    }
  }
}
`.trim();
