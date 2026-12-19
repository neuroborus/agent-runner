export const QUERY_CUSTODY_JOURNAL_SCRIPT = String.raw`
function Add-JournalRow([string]$Row) {
  $Proof.stage = 'profile-journal'
  $bytes = $Encoding.GetBytes($Row)
  if ($bytes.Length -gt 32768 -or $Journal.Length + $bytes.Length -gt 524288) { throw 'Profile custody record is too large.' }
  $Journal.Position = $Journal.Length
  $Journal.Write($bytes, 0, $bytes.Length)
}

function Write-Record($Record) {
  Add-JournalRow ((ConvertTo-Json -Compress -Depth 16 -InputObject $Record) + [char]10)
  $Journal.Flush($true)
}

function Read-JournalText {
  if ($Journal.Length -lt $Header.Length -or $Journal.Length -gt 524288) { throw 'Invalid profile custody length.' }
  $Journal.Position = 0
  $bytes = [byte[]]::new($Journal.Length)
  $offset = 0
  while ($offset -lt $bytes.Length) {
    $count = $Journal.Read($bytes, $offset, $bytes.Length - $offset)
    if ($count -eq 0) { throw 'Incomplete profile custody.' }
    $offset += $count
  }
  $content = $Encoding.GetString($bytes)
  if (-not $content.StartsWith($Encoding.GetString($Header), [StringComparison]::Ordinal)) {
    throw 'Profile custody header is unproved.'
  }
  return $content
}

function Read-CustodyLines($content) {
  if ($content.Length -le $Header.Length) { throw 'Profile custody rows are missing.' }
  $lines = $content.Substring($Header.Length).Split([char]10)
  if ($lines[-1] -cne '' -or $content.Contains([char]13)) { throw 'Interrupted profile custody write.' }
  $rows = $lines[0..($lines.Length - 2)]
  foreach ($line in $rows) {
    if (-not $line.StartsWith('{', [StringComparison]::Ordinal) -or
        -not $line.EndsWith('}', [StringComparison]::Ordinal) -or
        $Encoding.GetByteCount($line) -ge 32768) { throw 'Invalid profile custody row.' }
  }
  return ,$rows
}

function Assert-CustodyRows($Rows) {
  $first = $Rows[0]
  if ($first.phase -cne 'registering' -or $null -ne $first.evidence -or $null -ne $first.launch -or
      $first.name -isnot [string] -or $first.name -cnotmatch '^runnerquery[0-9a-f]{32}\z') {
    throw 'Missing profile registration intent.'
  }
  $version = $first.version
  if (-not (Test-RecoveryInteger $version) -or $version -notin @(1, 2)) { throw 'Unknown profile custody version.' }
  $fields = @('version', 'name', 'sid', 'account', 'local', 'localBinding', 'priorAbsent', 'phase', 'evidence', 'launch')
  if ($version -eq 2) { $fields += 'filesystem' }
  $filesystem = $null
  for ($i = 0; $i -lt $Rows.Count; $i++) {
    $row = $Rows[$i]
    $required = $fields
    if ($version -eq 2 -and $row.phase -ceq 'deleting') { $required += 'filesystemExit' }
    if (-not (Test-RecoveryFields $row $required) -or -not (Test-RecoveryInteger $row.version) -or
        $row.version -ne $version -or $row.name -cne $first.name -or
        $row.sid -cne $first.sid -or $row.account -cne $Account.Value -or
        $row.local -cne $Local -or $row.priorAbsent -isnot [bool] -or -not $row.priorAbsent -or
        -not (Same-RecoveryValue $row.localBinding $LocalBinding) -or
        $row.phase -cnotin @('registering', 'registered', 'deleting')) { throw 'Invalid profile custody binding.' }
    if ($version -eq 1) { continue }
    if ($i -lt 2) {
      if ($null -ne $row.filesystem -or $null -ne $row.launch -or
          ($i -eq 1 -and ($row.phase -cne 'registered' -or $null -eq $row.evidence))) {
        throw 'Invalid profile registration prefix.'
      }
      continue
    }
    if ($i -eq 2 -and $row.phase -ceq 'registered') {
      if ($null -ne $row.launch) { throw 'Profile launch preceded filesystem binding.' }
      $filesystem = $row.filesystem
      Assert-QueryFilesystemGeneration $filesystem
    }
    if (-not (Same-RecoveryValue $row.evidence $Rows[1].evidence) -or
        -not (Same-RecoveryValue $row.filesystem $filesystem) -or
        ($row.phase -ceq 'registered' -and $null -eq $filesystem) -or
        $row.phase -ceq 'registering') { throw 'Invalid profile filesystem binding.' }
    if ($row.phase -ceq 'deleting' -and
        ($i -ne $Rows.Count - 1 -or $null -ne $row.launch -or $null -ne $Rows[$i - 1].launch -or
          ($null -eq $filesystem -and ($i -ne 2 -or $null -ne $row.filesystemExit)) -or
          ($null -ne $filesystem -and $row.filesystemExit -cnotin @('absent', 'replaced', 'exited')))) {
      throw 'Invalid profile deletion intent.'
    }
  }
}

function Read-Record {
  $content = Read-JournalText
  if ($content.Length -eq $Header.Length) { return $null }
  $rows = @((Read-CustodyLines $content) | ForEach-Object { ConvertFrom-Json $_ })
  Assert-CustodyRows $rows
  return $rows[-1]
}

function Clear-ProfileJournal {
  $Proof.stage = 'profile-journal'
  $Journal.SetLength($Header.Length)
  $Journal.Flush($true)
}

function Remove-Profile($Record) {
  # Ordinary retirement cannot reacquire a lost registry binding. Its
  # interrupted deletion path settles only verified total absence.
  $Proof.stage = 'profile-retirement'
  $filesystemExit = if ($Record.version -eq 2 -and $null -ne $Record.filesystem) {
    Get-FilesystemExit $Record.filesystem
  }
  $missing = $KeyDeletionOrder | Where-Object { -not $OwnedKeys.ContainsKey($_) }
  if ($Owned.storage -eq $Zero -or $missing) {
    if ($Record.phase -ceq 'deleting') {
      # Bind absence to the recorded local namespace. The original handles
      # are gone, so an intact or partly deleted profile cannot be retired.
      if ($Record.version -eq 2) { Assert-RecoveryRegistryParents (Get-RecoveryBindings $Record) }
      $remaining = Get-ProfileEvidence $Record
      $Proof.stage = 'profile-retirement'
      if (Test-Absent $remaining) {
        Clear-ProfileJournal
        return
      }
    }
    throw 'Profile deletion lacks continuous object custody.'
  }
  Assert-ProfileEvidence $Record
  $Record.phase = 'deleting'
  if ($Record.version -eq 2) {
    $Record | Add-Member -NotePropertyName filesystemExit -NotePropertyValue $filesystemExit
  }
  Write-Record $Record
  Remove-HeldProfile $Record
  Clear-ProfileJournal
}
`.trim();
