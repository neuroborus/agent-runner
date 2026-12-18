export const NT_OPEN_FILE_SIGNATURE = ["D", "H", "D", "H", "H", "D", "D"];

export const QUERY_NATIVE_OPEN_LAYOUT = String.raw`
# x64 OBJECT_ATTRIBUTES (48), UNICODE_STRING (16), IO_STATUS_BLOCK
# (16), and the returned handle (8), followed by the counted name.
function New-QueryOpenName([string]$Name, [IntPtr]$Parent) {
  if ($Name.Length -eq 0 -or $Name.Length -gt 32767 -or $Name.Contains([char]0)) {
    throw 'Invalid native open name.'
  }
  $bytes = [uint16]($Name.Length * 2)
  $buffer = $Marshal::AllocHGlobal(88 + $bytes)
  try {
    $Marshal::Copy([byte[]]::new(88), 0, $buffer, 88)
    $unicode = [IntPtr]::Add($buffer, 48)
    $text = [IntPtr]::Add($buffer, 88)
    $Marshal::Copy($Name.ToCharArray(), 0, $text, $Name.Length)
    # Marshal writes signed Int16. Preserve the checked unsigned bit pattern.
    $length = [BitConverter]::ToInt16([BitConverter]::GetBytes($bytes), 0)
    $Marshal::WriteInt16($unicode, 0, $length)
    $Marshal::WriteInt16($unicode, 2, $length)
    $Marshal::WriteIntPtr($unicode, 8, $text)
    $Marshal::WriteInt32($buffer, 0, 48)
    $Marshal::WriteIntPtr($buffer, 8, $Parent)
    $Marshal::WriteIntPtr($buffer, 16, $unicode)
    $Marshal::WriteInt32($buffer, 24, 0x40) # OBJ_CASE_INSENSITIVE
    return $buffer
  } catch {
    $Marshal::FreeHGlobal($buffer)
    throw
  }
}
`.trim();
