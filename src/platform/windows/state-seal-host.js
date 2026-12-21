export const STATE_ENTRY_SEAL_SCRIPT = String.raw`
class StateEntrySeal : StateFileCreation {
  [int] $ReadChunk
  [hashtable] $DaclHash
  [object] $AceAllowed
  [object] $AceDenied
  [int] $AceInheritOnly
  [object] $DaclProtected
  [uint32] $SealedAccess

  [void] Close([IntPtr]$Handle) {
    $kernel = $this.KernelNative
    if ($Handle -ne [IntPtr]::Zero) { $null = $kernel::CloseHandle($Handle) }
  }

  [void] Retire([IntPtr]$Handle, [string]$Failure) {
    $kernel = $this.KernelNative
    if ($kernel::CloseHandle($Handle) -eq 0) { throw $Failure }
  }

  [bool] FullAccess([IntPtr]$Descriptor, [IntPtr]$Token) {
    $securityApi = $this.SecurityNative
    $buffer = [IntPtr]::Add($this.SecurityBuffer, 16)
    [Runtime.InteropServices.Marshal]::WriteIntPtr($buffer, [IntPtr]::Zero)
    if ($securityApi::DuplicateToken($Token, [uint32]2, $buffer) -eq 0) { return $false }
    $duplicate = [Runtime.InteropServices.Marshal]::ReadIntPtr($buffer)
    $granted = $false
    try {
      [Runtime.InteropServices.Marshal]::WriteInt32($buffer, 0, 0x120089)
      [Runtime.InteropServices.Marshal]::WriteInt32($buffer, 4, 0x120116)
      [Runtime.InteropServices.Marshal]::WriteInt32($buffer, 8, 0x1200a0)
      [Runtime.InteropServices.Marshal]::WriteInt32($buffer, 12, 0x1f01ff)
      [Runtime.InteropServices.Marshal]::WriteInt32($buffer, 16, 96)
      [Runtime.InteropServices.Marshal]::WriteInt32($buffer, 20, 0)
      [Runtime.InteropServices.Marshal]::WriteInt32($buffer, 24, 0)
      $result = $securityApi::AccessCheck($Descriptor, $duplicate, [uint32]0x1f01ff, $buffer,
        [IntPtr]::Add($buffer, 32), [IntPtr]::Add($buffer, 16), [IntPtr]::Add($buffer, 20), [IntPtr]::Add($buffer, 24))
      $granted = ($result -ne 0 -and [Runtime.InteropServices.Marshal]::ReadInt32($buffer, 24) -ne 0 -and
        [Runtime.InteropServices.Marshal]::ReadInt32($buffer, 20) -eq 0x1f01ff)
    } finally { $this.Close($duplicate) }
    return $granted
  }

  [bool] CheckSecurity([hashtable]$Entry, [bool]$Private, [bool]$Sealed) {
    if ($Sealed) {
      $digest = $this.SealedDigest($Entry)
      return ($null -ne $digest -and $digest -ceq $Entry.daclDigest)
    }

    $kernel = $this.KernelNative
    $securityApi = $this.SecurityNative
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $buffer = $this.SecurityBuffer
    $zero = [IntPtr]::Zero
    $descriptor = $zero
    $allowed = $false
    try {
      [Runtime.InteropServices.Marshal]::WriteIntPtr($buffer, $zero)
      # SE_FILE_OBJECT with OWNER, GROUP and DACL.
      $result = $securityApi::GetSecurityInfo($Entry.handle, [uint32]1, [uint32]7,
        $zero, $zero, $zero, $zero, $buffer)
      $descriptor = [Runtime.InteropServices.Marshal]::ReadIntPtr($buffer)
      if ($result -ne 0 -or $descriptor -eq $zero) { return $false }
      $length = $securityApi::GetSecurityDescriptorLength($descriptor)
      if ($length -lt 20 -or $length -gt 65536) { return $false }
      $bytes = [byte[]]::new($length)
      [Runtime.InteropServices.Marshal]::Copy($descriptor, $bytes, 0, $length)
      $security = [Security.AccessControl.RawSecurityDescriptor]::new($bytes, 0)
      $account = $identity.User.Value
      $acl = $security.DiscretionaryAcl
      if ($null -eq $security.Owner -or $null -eq $security.Group -or $null -eq $acl) { return $false }
      $owner = $security.Owner.Value
      if ($Private) {
        if ($account -cin $this.TrustedAncestors -or $owner -cne $account -or
            ($security.ControlFlags -band $this.DaclProtected) -eq 0) { return $false }
      } elseif ($owner -cne $account -and $owner -cnotin $this.TrustedAncestors) { return $false }

      foreach ($ace in $acl) {
        if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.IsCallback) { return $false }
        $qualifier = $ace.AceQualifier
        if ($qualifier -ne $this.AceAllowed -and $qualifier -ne $this.AceDenied) { return $false }
        $sid = $ace.SecurityIdentifier.Value
        if ($Private) {
          if ($sid -cne $account -or $qualifier -ne $this.AceAllowed -or $ace.IsInherited) { return $false }
        } elseif ($qualifier -eq $this.AceAllowed -and
            ([int]$ace.AceFlags -band $this.AceInheritOnly) -eq 0 -and
            ($ace.AccessMask -band 0x500d0150) -ne 0 -and
            $sid -cne $account -and $sid -cnotin $this.TrustedAncestors) { return $false }
      }
      $allowed = -not $Private -or $this.FullAccess($descriptor, $identity.Token)
    } finally {
      try { if ($descriptor -ne $zero) { $null = $kernel::LocalFree($descriptor) } }
      finally { $identity.Dispose() }
    }
    return $allowed
  }

  [object] SealedDigest([hashtable]$Entry) {
    $kernel = $this.KernelNative
    $securityApi = $this.SecurityNative
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $buffer = $this.SecurityBuffer
    $zero = [IntPtr]::Zero
    $descriptor = $zero
    $digest = $null
    try {
      [Runtime.InteropServices.Marshal]::WriteIntPtr($buffer, $zero)
      $daclPointer = [IntPtr]::Add($buffer, 8)
      [Runtime.InteropServices.Marshal]::WriteIntPtr($daclPointer, $zero)
      # SE_FILE_OBJECT with OWNER and DACL.
      $result = $securityApi::GetSecurityInfo($Entry.handle, [uint32]1, [uint32]5,
        $zero, $zero, $daclPointer, $zero, $buffer)
      $descriptor = [Runtime.InteropServices.Marshal]::ReadIntPtr($buffer)
      $dacl = [Runtime.InteropServices.Marshal]::ReadIntPtr($daclPointer)
      if ($result -ne 0 -or $descriptor -eq $zero -or $dacl -eq $zero) { return $null }
      $length = $securityApi::GetSecurityDescriptorLength($descriptor)
      if ($length -lt 20 -or $length -gt 65536) { return $null }
      $bytes = [byte[]]::new($length)
      [Runtime.InteropServices.Marshal]::Copy($descriptor, $bytes, 0, $length)
      $security = [Security.AccessControl.RawSecurityDescriptor]::new($bytes, 0)
      $account = $identity.User.Value
      $acl = $security.DiscretionaryAcl
      if ($account -cin $this.TrustedAncestors -or $null -eq $security.Owner -or
          $security.Owner.Value -cne $account -or $null -eq $acl -or $acl.Count -ne 1 -or
          ($security.ControlFlags -band $this.DaclProtected) -eq 0) { return $null }
      $ace = @($acl)[0]
      if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.IsCallback -or
          $ace.AceQualifier -ne $this.AceAllowed -or $ace.IsInherited -or
          ([int]$ace.AceFlags -band $this.AceInheritOnly) -ne 0 -or
          $ace.SecurityIdentifier.Value -cne $account -or $ace.AccessMask -ne $this.SealedAccess) { return $null }

      # Hash the native ACL bytes, including its header and any padding.
      $size = [int][Runtime.InteropServices.Marshal]::ReadInt16($dacl, 2) -band 0xffff
      if ($size -lt $acl.BinaryLength -or $size -gt $length) { return $null }
      $bytes = [byte[]]::new($size)
      [Runtime.InteropServices.Marshal]::Copy($dacl, $bytes, 0, $size)
      if ($null -eq $this.DaclHash.hash) {
        $this.DaclHash.hash = [Security.Cryptography.SHA256CryptoServiceProvider]::new()
      }
      $digest = [BitConverter]::ToString($this.DaclHash.hash.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
    } finally {
      try { if ($descriptor -ne $zero) { $null = $kernel::LocalFree($descriptor) } }
      finally { $identity.Dispose() }
    }
    return $digest
  }

  static [bool] SameObservation([long[]]$Left, [long[]]$Right) {
    # The wire observation excludes the last-access time.
    for ($i = 0; $i -lt 9; $i++) {
      if ($Left[$i] -ne $Right[$i]) { return $false }
    }
    return $true
  }

  static [bool] SameBinding([hashtable]$Binding, [long[]]$Raw) {
    return (($Raw[0] -band 0x400) -eq 0 -and $Raw[1] -eq $Binding.volume -and
      $Raw[2] -eq $Binding.fileIdLow -and $Raw[3] -eq $Binding.fileIdHigh -and $Raw[6] -eq $Binding.creationTime)
  }

  [bool] Contents([IntPtr]$Handle, [long[]]$Raw, [long]$Size, [string]$Digest) {
    if ($Raw[5] -ne $Size) { return $false }
    $kernel = $this.KernelNative
    $bytes = [byte[]]::new($this.ReadChunk)
    $overlapped = [IntPtr]::Add($this.IoBuffer, $this.ReadChunk)
    $byteCount = [IntPtr]::Add($overlapped, $this.OverlappedZeros.Length)
    $hash = [Security.Cryptography.SHA256CryptoServiceProvider]::new()
    $unchanged = $false
    try {
      for ($offset = [long]0; $offset -lt $Size; $offset += $length) {
        $length = [int][Math]::Min([long]$this.ReadChunk, $Size - $offset)
        [Runtime.InteropServices.Marshal]::Copy($this.OverlappedZeros, 0, $overlapped, $this.OverlappedZeros.Length)
        [Runtime.InteropServices.Marshal]::WriteInt64($overlapped, 16, $offset)
        [Runtime.InteropServices.Marshal]::WriteInt32($byteCount, 0)
        $result = $kernel::ReadFile($Handle, $this.IoBuffer, [uint32]$length, $byteCount, $overlapped)
        $lastError = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        if ($result -eq 0) {
          if ($lastError -ne 38) { throw 'File read failed.' }
          $count = 0 # ERROR_HANDLE_EOF
        } else { $count = [Runtime.InteropServices.Marshal]::ReadInt32($byteCount) }
        if ($count -lt 0 -or $count -gt $length) { throw 'Invalid read byte count.' }
        if ($count -ne $length) { return $false }
        [Runtime.InteropServices.Marshal]::Copy($this.IoBuffer, $bytes, 0, $length)
        $null = $hash.TransformBlock($bytes, 0, $length, $bytes, 0)
      }
      $null = $hash.TransformFinalBlock([byte[]]::new(0), 0, 0)
      $actual = [BitConverter]::ToString($hash.Hash).Replace('-', '').ToLowerInvariant()
      if ($actual -cne $Digest) { return $false }
      $unchanged = [StateEntrySeal]::SameObservation($Raw, $this.Observe($Handle))
    } finally { $hash.Dispose() }
    return $unchanged
  }

  [hashtable] Seal([Collections.Generic.List[object]]$ParentEntries, [hashtable]$StateRoot,
      [hashtable]$Entry, [bool]$Directory, [long]$Size, [string]$Digest, [uint32]$Access,
      [uint32]$Options, [scriptblock]$NewSealedSecurity) {
    $zero = [IntPtr]::Zero
    [IntPtr]$handle = $zero
    $receipt = $null
    try {
      $status = $this.Open($Entry.parent.handle, $Entry.name, $Access, 1, $Options, 1, $zero, [ref]$handle)
      if ($handle -eq $zero) { return @{ status = $status } }
      $receipt = @{ handle = $handle; refusal = 'changed' }
      if (-not $this.CheckChain($ParentEntries, $StateRoot, $null) -or
          -not $this.MatchesPath($handle, $Entry.path)) { return $receipt }

      $before = $this.Observe($handle)
      $kind = 'file'
      if (($before[0] -band 0x400) -ne 0) { $kind = 'reparse' }
      elseif (($before[0] -band 0x10) -ne 0) { $kind = 'directory' }
      if ($kind -cne $Entry.kind) { return $receipt }
      $candidate = $Entry.Clone()
      $candidate.handle = $handle
      if (-not $this.Probe($candidate, $false)) { return $receipt }
      if (-not $this.CheckSecurity($candidate, $true, $false)) {
        $receipt.refusal = 'denied'; return $receipt
      }
      if (-not $Directory -and $before[4] -ne 1) { $receipt.refusal = 'links'; return $receipt }
      if (-not $this.CheckStreams($handle, $Directory)) { $receipt.refusal = 'streams'; return $receipt }
      if (-not [StateEntrySeal]::SameBinding($Entry.stateBinding, $before) -or
          (-not $Directory -and -not $this.Contents($handle, $before, $Size, $Digest))) { return $receipt }

      $securityApi = $this.SecurityNative
      $dacl = [IntPtr]$NewSealedSecurity.InvokeReturnAsIs()
      try {
        # SE_FILE_OBJECT, PROTECTED_DACL_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION.
        if ($securityApi::SetSecurityInfo($handle, [uint32]1, [uint32]2147483652L,
            $zero, $zero, $dacl, $zero) -ne 0) {
          $receipt.refusal = 'denied'
          $receipt.dacl = $dacl
          $dacl = $zero # transfer to the wrapper for cleanup after the refusal
          return $receipt
        }
      } finally {
        if ($dacl -ne $zero) { [Runtime.InteropServices.Marshal]::FreeHGlobal($dacl) }
      }

      $candidate.daclDigest = $this.SealedDigest($candidate)
      if ($null -eq $candidate.daclDigest) { return $receipt }
      $candidate.statePolicy = 'sealed'
      if (-not $this.CheckEntry($candidate, $true)) { return $receipt }
      if (-not $this.Flush($handle)) { $receipt.refusal = 'flush'; return $receipt }
      $sealed = $this.Observe($handle)
      $sealedDigest = $this.SealedDigest($candidate)
      if (-not [StateEntrySeal]::SameBinding($Entry.stateBinding, $sealed) -or
          $sealedDigest -cne $candidate.daclDigest) { return $receipt }
      $receipt = @{ handle = $handle; sealed = $sealed; digest = $sealedDigest }
    } catch {
      $receipt = $null # no handle transfers to the wrapper on an exception
      throw
    } finally {
      if ($handle -ne $zero -and $null -eq $receipt) {
        $this.Retire($handle, 'Seal handle retirement failed.')
      }
    }
    return $receipt
  }

  [hashtable] Custody([Collections.Generic.List[object]]$ParentEntries, [hashtable]$StateRoot,
      [hashtable]$Entry, [bool]$Directory, [long]$Size, [string]$Digest, [uint32]$Access,
      [uint32]$Options, [long[]]$SealedRaw, [string]$SealedDigest) {
    if (-not $this.CheckChain($ParentEntries, $StateRoot, $null)) { return @{ refusal = 'changed' } }
    $zero = [IntPtr]::Zero
    [IntPtr]$handle = $zero
    try {
      $null = $this.Open($Entry.parent.handle, $Entry.name, $Access, 1, $Options, 1, $zero, [ref]$handle)
      if ($handle -eq $zero) { return @{ refusal = 'changed' } }
      $refusal = @{ handle = $handle; refusal = 'changed' }
      $custody = $this.Bind($Entry.parent, $handle, $Entry.name, $Entry.path)
      if ($custody.ContainsKey('refusal') -or
          -not [StateEntrySeal]::SameObservation($SealedRaw, $custody.raw)) { return $refusal }
      $custody.statePolicy = 'sealed'
      $custody.daclDigest = $SealedDigest
      if (-not $this.CheckEntry($custody, $true) -or
          (-not $Directory -and -not $this.Contents($handle, $custody.raw, $Size, $Digest)) -or
          -not [StateEntrySeal]::SameObservation($SealedRaw, $this.Observe($handle))) { return $refusal }
      $receipt = @{ handle = $handle; custody = $custody }
    } catch {
      $this.Close($handle)
      throw
    }
    return $receipt
  }
}
`.trim();

export const STATE_SEAL_SCRIPT = String.raw`
# Seal on one parent-relative handle that excludes writers. Retire that
# handle before taking a read-shared custody handle to the same observation.
function Seal-StateEntry($Request) {
  $id = $Request['id']
  $rootId = $Request['root']
  $anchorId = $Request['anchor']
  if ($rootId -isnot [long] -or $anchorId -isnot [long] -or
      -not $Anchors.ContainsKey($rootId) -or -not $Anchors.ContainsKey($anchorId)) {
    Send-Refusal $id 'changed'; return
  }
  $root = Get-Leaf $Anchors[$rootId]
  $anchor = $Anchors[$anchorId]
  $entry = Get-Leaf $anchor
  $directory = $entry.kind -ceq 'directory'
  if ($anchor.kind -cne $Request['kind'] -or $root.kind -cne 'directory' -or
      -not $root.scratch -or $null -eq $root.parent -or $root.parent.name -cne 'payloads' -or
      -not (Test-Same $root.parent['statePolicy'] 'private') -or
      -not [object]::ReferenceEquals($root.parent.parent, $StateRoot.entry) -or
      $root.name -cnotmatch '^\.payload-[a-f0-9]{64}-[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}\z' -or
      -not $anchor.chain.Contains($root) -or -not $anchor.chain.Contains($StateRoot.entry) -or
      -not (Test-Same $entry['statePolicy'] 'private') -or $anchor.writeAccess -ne 0 -or
      ($directory -and -not $entry.scratch) -or (-not $directory -and $entry['continuity'] -ne $true)) {
    Send-Refusal $id 'changed'; return
  }

  $size = $Request['size']
  $digest = $Request['digest']
  if (($directory -and ($Request.Contains('size') -or $Request.Contains('digest'))) -or
      (-not $directory -and ($size -isnot [long] -or $size -lt 0 -or $digest -isnot [string] -or
        $digest -cnotmatch '^[a-f0-9]{64}\z'))) { throw 'Invalid state seal proof.' }
  $parentChain = @{ chain = $anchor.chain.GetRange(0, $anchor.chain.Count - 1) }
  $access = if ($directory) { $DirectoryAccess } else { $FileAccess }
  $kind = if ($directory) { 1 } else { 0x40 }
  # GENERIC_WRITE for FlushFileBuffers, plus READ_CONTROL and WRITE_DAC.
  Initialize-StateTypedOperations
  $seal = $StateCreation.seal
  $sealing = $seal.Seal($parentChain.chain, $StateRoot.entry, $entry, $directory, $size, $digest,
    ($access -bor 0x40060000), ($OpenOptions -bor $kind), { New-SealedSecurity $SealedAccess })
  if ($sealing.ContainsKey('status')) {
    $reason = Get-OpenRefusal $sealing.status
    if ($reason -cnotin @('sharing', 'denied')) { $reason = 'changed' }
    Send-Refusal $id $reason; return
  }
  try {
    if ($sealing.ContainsKey('refusal')) {
      try { Send-Refusal $id $sealing.refusal }
      finally {
        if ($sealing.ContainsKey('dacl')) { $Marshal::FreeHGlobal($sealing.dacl) }
      }
      return
    }
  } finally { $seal.Retire($sealing.handle, 'Seal handle retirement failed.') }

  $held = $false
  $custodyResult = $null
  $sealedDigest = $sealing.digest
  try {
    $custodyResult = $seal.Custody($parentChain.chain, $StateRoot.entry, $entry, $directory, $size, $digest,
      ($access -bor 0x20000), ($OpenOptions -bor $kind), $sealing.sealed, $sealedDigest)
    if ($custodyResult.ContainsKey('refusal')) { Send-Refusal $id 'changed'; return }
    $custody = $custodyResult.custody
    $observation = Format-Observation $custody.raw -CaptureStateBinding
    foreach ($field in @('kind', 'volume', 'fileId', 'creationTime', 'links', 'raw', 'stateBinding')) {
      $custody[$field] = $observation[$field]
    }
    $custody.observation = $observation.json
    $custody.refs = 0
    $custody.scratch = $false
    $custody.protectedImageSource = $false
    $custody.providerImageSource = $false
    $custody.package = $false
    $custody.stockSeal = $false
    $custody.fault = $null
    $custody.readRecord = $null
    $custody.statePolicy = 'sealed'
    $custody.daclDigest = $sealedDigest
    if ($directory) {
      # Descendants hold the same entry object as their parent. Switch it to
      # the custody handle and sealed policy without changing its identity.
      if ((Invoke-Native CloseHandle $entry.handle)[0] -eq 0) { throw 'Directory handle retirement failed.' }
      foreach ($field in @('handle', 'statePolicy', 'daclDigest', 'raw', 'observation')) {
        $entry[$field] = $custody[$field]
      }
    } else {
      $custody.sealedDigest = $digest
      $chain = $parentChain.chain
      $chain.Add($custody)
      foreach ($member in $chain) { $member.refs += 1 }
      $Entries.Add($custody)
      $anchorId = $Sequence.anchor
      $Sequence.anchor += 1
      $Anchors.Add($anchorId, @{ kind = 'file'; chain = $chain; writeAccess = 0; protectedState = $false })
    }
    $held = $true
    if (-not $root.ContainsKey('sealedAnchors')) {
      $root.sealedAnchors = [Collections.Generic.List[long]]::new()
    }
    $root.sealedAnchors.Add($anchorId)
    Send-Line ('{"id":' + [string]$id + ',"type":"anchor","anchor":' + [string]$anchorId +
      ',"observation":' + $custody.observation + ',"daclDigest":"' + $sealedDigest + '"}')
  } finally {
    if (-not $held -and $null -ne $custodyResult -and $custodyResult.ContainsKey('handle')) {
      $seal.Close($custodyResult.handle)
    }
  }
}

# Check exact membership with the same parser as the paged listing. Each
# expected member is a seal-time entry, and the cursor is local to this call.
function Test-SealedListing($Anchor, $Entry, $Expected) {
  $opened = Open-Native $Entry '' $DirectoryAccess $ShareHeld ($OpenOptions -bor 1)
  if ($null -eq $opened.handle) { return $false }
  $cursor = $Sequence.listing
  $Sequence.listing += 1
  $registered = $false
  try {
    $initial = Get-Observation $opened.handle
    if (-not (Test-SameObservation $Entry.raw $initial.raw)) { return $false }
    $Listings.Add($cursor, @{
      anchor = $Anchor; entry = $Entry; handle = $opened.handle; initial = $initial
      started = $false; package = $false; expected = $Expected
    })
    $registered = $true
    return (Send-Listing $null $cursor)
  } finally {
    if ($Listings.ContainsKey($cursor)) {
      if ($null -ne (Close-ListingCursor $cursor $true)) { throw 'Listing retirement failed.' }
    } elseif (-not $registered -and (Invoke-Native CloseHandle $opened.handle)[0] -eq 0) {
      throw 'Listing retirement failed.'
    }
  }
}

function Test-StateReferenceBytes($Entry, [byte[]]$Expected) {
  $before = Read-RawObservation $Entry.handle
  if ($before[5] -ne $Expected.Length) { return $false }
  $buffer = $Marshal::AllocHGlobal($Sizes.Overlapped + 4 + $Expected.Length)
  try {
    $count = [IntPtr]::Add($buffer, $Sizes.Overlapped)
    $data = [IntPtr]::Add($count, 4)
    if ((Read-At $Entry.handle $data 0 $Expected.Length $buffer $count) -ne $Expected.Length) {
      return $false
    }
    for ($index = 0; $index -lt $Expected.Length; $index++) {
      if ($Marshal::ReadByte($data, $index) -ne $Expected[$index]) { return $false }
    }
    return (Test-SameObservation $before (Read-RawObservation $Entry.handle))
  } finally { $Marshal::FreeHGlobal($buffer) }
}

function Test-PreparedPayload($Root, $Parent, [string]$Destination) {
  if (-not (Test-StateChain $Parent)) { return $false }
  $directories = [Collections.Generic.Dictionary[object, object]]::new()
  $members = [Collections.Generic.List[object]]::new()
  foreach ($anchorId in $Root.sealedAnchors) {
    if (-not $Anchors.ContainsKey($anchorId)) { return $false }
    $entry = Get-Leaf $Anchors[$anchorId]
    if ($entry.kind -ceq 'directory') {
      $directories.Add($entry, @{
        anchor = $anchorId
        children = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
      })
    }
    $members.Add($entry)
  }
  if (-not $directories.ContainsKey($Root)) { return $false }
  foreach ($entry in $members) {
    if ([object]::ReferenceEquals($entry, $Root)) { continue }
    if (-not $directories.ContainsKey($entry.parent) -or
        $directories[$entry.parent].children.ContainsKey($entry.name)) { return $false }
    $directories[$entry.parent].children.Add($entry.name, $entry)
  }
  $manifest = $directories[$Root].children['release-manifest.json']
  if ($null -eq $manifest -or $manifest['sealedDigest'] -cne $Destination) { return $false }
  foreach ($entry in $directories.Keys) {
    $directory = $directories[$entry]
    if (-not (Test-SealedListing $directory.anchor $entry $directory.children)) { return $false }
  }
  foreach ($entry in $members) {
    if (-not (Test-StateSealedEntry $entry) -or
        -not (Test-SameObservation $entry.raw (Read-RawObservation $entry.handle))) { return $false }
  }
  return (Test-StateChain $Parent)
}

function Publish-StatePayload($Request) {
  $id = $Request['id']
  $parent = Get-Anchor $Request['parent'] 'directory'
  $base = Get-Leaf $parent
  $root = Get-Leaf (Get-Anchor $Request['root'] 'directory')
  $destination = $Request['destination']
  $name = $Request['name']
  $uuid = '[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'
  if ($destination -isnot [string] -or $destination -cnotmatch '^[a-f0-9]{64}\z' -or
      $name -cnotmatch ('^\.reference-' + $destination + '-' + $uuid + '\z')) {
    throw 'Invalid payload publication names.'
  }
  if ($base.name -cne 'payloads' -or
      -not [object]::ReferenceEquals($base.parent, $StateRoot.entry) -or
      -not [object]::ReferenceEquals($root.parent, $base) -or
      -not $root.scratch -or -not $root.ContainsKey('sealedAnchors') -or
      $root.name -cnotmatch ('^\.payload-' + $destination + '-' + $uuid + '\z') -or
      -not (Test-StateChain $parent)) { Send-Refusal $id 'changed'; return }

  $source = Open-StateFile $base $name 0x10102 $true
  if ($source -is [string]) { Send-Refusal $id $source; return }
  $collision = $false
  try {
    $expected = [Text.Encoding]::ASCII.GetBytes($root.name)
    if ($source.volume -cne $Request['volume'] -or $source.fileId -cne $Request['fileId'] -or
        $source.creationTime -cne $Request['creationTime'] -or
        -not (Test-StateReferenceBytes $source $expected) -or
        -not (Test-PreparedPayload $root $parent $destination) -or
        -not (Test-StateEntry $source $true)) { Send-Refusal $id 'changed'; return }

    $status = Rename-StateFile $source.handle $base $destination
    if ($status -eq 0) {
      $source.name = $destination
      $source.path = Join-Component $base.path $destination
      if (-not (Confirm-StateSuccessor $source) -or
          -not (Test-StateEntry $source $true) -or
          -not (Test-PreparedPayload $root $parent $destination) -or
          -not (Test-StateReferenceBytes $source $expected) -or
          -not (Test-StateEntry $source $true)) { Send-Refusal $id 'changed'; return }
    } else {
      $collision = $status -eq 0xC0000035L
      if ($status -eq 0xC0000043L) {
        # A concurrent rename handle may cause sharing rather than collision.
        # Require a positive destination name lookup before removing anything.
        $winner = Open-Native $base $destination $ProbeAccess $ShareAll $ProbeOptions
        if ($null -ne $winner.handle) { Close-Native $winner.handle; $collision = $true }
      }
      if (-not $collision) {
        Send-Refusal $id (Get-OpenRefusal $status); return
      }
      if (-not (Test-StateChain $parent) -or -not (Test-StateEntry $source $true)) {
        Send-Refusal $id 'changed'; return
      }
      if ((Set-StateDisposition $source.handle) -ne 0) { Send-Refusal $id 'denied'; return }
    }
  } finally {
    if ((Invoke-Native CloseHandle $source.handle)[0] -eq 0) { throw 'Reference handle retirement failed.' }
  }
  if ($collision) {
    $remaining = Open-Native $base $name $ProbeAccess $ShareAll $ProbeOptions
    if ($null -ne $remaining.handle) { Close-Native $remaining.handle }
    if ($MissingStatuses -notcontains $remaining.status -or -not (Test-StateChain $parent)) {
      Send-Refusal $id 'changed'; return
    }
    Send-Refusal $id 'exists'; return
  }
  Send-Line ('{"id":' + [string]$id + ',"type":"state-verified"}')
}
`.trim();
