// The private host compiles this PowerShell class in memory. Keep wire
// formatting and the shared anchor table at the host boundary.
export const STATE_FILE_CREATION_SCRIPT = String.raw`
class StateFileCreation {
  [type] $KernelNative
  [type] $NtNative
  [type] $SecurityNative
  [IntPtr] $IoBuffer
  [IntPtr] $Basic
  [IntPtr] $Standard
  [IntPtr] $IdentityBuffer
  [IntPtr] $FinalPath
  [IntPtr] $Streams
  [IntPtr] $SecurityBuffer
  [int] $PathCapacity
  [int] $StreamCapacity
  [byte[]] $OpenZeros
  [byte[]] $OverlappedZeros
  [byte[]] $StreamZeros
  [string[]] $TrustedAncestors

  [void] Close([IntPtr]$Handle) {
    $kernel = $this.KernelNative
    if ($Handle -ne [IntPtr]::Zero -and $kernel::CloseHandle($Handle) -eq 0) {
      throw 'State file handle retirement failed.'
    }
  }

  # Io starts with OBJECT_ATTRIBUTES, UNICODE_STRING, IO_STATUS_BLOCK
  # and the out handle. Write reuses the same scratch after the open.
  [uint32] Open([IntPtr]$Parent, [string]$Name, [uint32]$Access, [uint32]$Share,
      [uint32]$Options, [uint32]$Disposition, [IntPtr]$Security, [ref]$Handle) {
    $nt = $this.NtNative
    $zero = [IntPtr]::Zero
    $text = [Runtime.InteropServices.Marshal]::StringToHGlobalUni($Name)
    [uint32]$code = 0xC0000001L # STATUS_UNSUCCESSFUL
    try {
      $buffer = $this.IoBuffer
      $unicode = [IntPtr]::Add($buffer, 48)
      $status = [IntPtr]::Add($unicode, 16)
      $result = [IntPtr]::Add($status, 16)
      [Runtime.InteropServices.Marshal]::Copy($this.OpenZeros, 0, $buffer, $this.OpenZeros.Length)
      [Runtime.InteropServices.Marshal]::WriteInt16($unicode, 0, [int16]($Name.Length * 2))
      [Runtime.InteropServices.Marshal]::WriteInt16($unicode, 2, [int16]($Name.Length * 2))
      [Runtime.InteropServices.Marshal]::WriteIntPtr($unicode, 8, $text)
      [Runtime.InteropServices.Marshal]::WriteInt32($buffer, 0, 48)
      [Runtime.InteropServices.Marshal]::WriteIntPtr($buffer, 8, $Parent)
      [Runtime.InteropServices.Marshal]::WriteIntPtr($buffer, 16, $unicode)
      [Runtime.InteropServices.Marshal]::WriteInt32($buffer, 24, 0x40) # OBJ_CASE_INSENSITIVE
      [Runtime.InteropServices.Marshal]::WriteIntPtr($buffer, 32, $Security)
      $code = $nt::NtCreateFile($result, $Access, $buffer, $status, $zero,
        0, $Share, $Disposition, $Options, $zero, 0)
      if ($code -lt 0x80000000L) {
        $Handle.Value = [Runtime.InteropServices.Marshal]::ReadIntPtr($result)
        if ($Handle.Value -eq $zero) { throw 'Missing native open handle.' }
        if ($Disposition -eq 2 -and [Runtime.InteropServices.Marshal]::ReadInt64($status, 8) -ne 2) {
          throw 'Projection creation receipt mismatch.'
        }
      }
    } finally { [Runtime.InteropServices.Marshal]::FreeHGlobal($text) }
    return $code
  }

  [void] Query([IntPtr]$Handle) {
    $kernel = $this.KernelNative
    if ($kernel::GetFileInformationByHandleEx($Handle, 0, $this.Basic, 40) -eq 0 -or
        $kernel::GetFileInformationByHandleEx($Handle, 1, $this.Standard, 24) -eq 0 -or
        $kernel::GetFileInformationByHandleEx($Handle, 18, $this.IdentityBuffer, 24) -eq 0) {
      throw 'File information is unavailable.'
    }
    if ([Runtime.InteropServices.Marshal]::ReadInt64($this.Standard, 8) -lt 0 -or
        [Runtime.InteropServices.Marshal]::ReadInt64($this.Basic, 0) -lt 0 -or
        [Runtime.InteropServices.Marshal]::ReadInt64($this.Basic, 16) -lt 0 -or
        [Runtime.InteropServices.Marshal]::ReadInt64($this.Basic, 24) -lt 0) {
      throw 'Negative file information.'
    }
  }

  [long[]] Observe([IntPtr]$Handle) {
    $this.Query($Handle)
    return [long[]]@(
      ([long][Runtime.InteropServices.Marshal]::ReadInt32($this.Basic, 32) -band 0xffffffffL),
      [Runtime.InteropServices.Marshal]::ReadInt64($this.IdentityBuffer, 0),
      [Runtime.InteropServices.Marshal]::ReadInt64($this.IdentityBuffer, 8),
      [Runtime.InteropServices.Marshal]::ReadInt64($this.IdentityBuffer, 16),
      ([long][Runtime.InteropServices.Marshal]::ReadInt32($this.Standard, 16) -band 0xffffffffL),
      [Runtime.InteropServices.Marshal]::ReadInt64($this.Standard, 8),
      [Runtime.InteropServices.Marshal]::ReadInt64($this.Basic, 0),
      [Runtime.InteropServices.Marshal]::ReadInt64($this.Basic, 16),
      [Runtime.InteropServices.Marshal]::ReadInt64($this.Basic, 24),
      [Runtime.InteropServices.Marshal]::ReadInt64($this.Basic, 8))
  }

  [bool] MatchesPath([IntPtr]$Handle, [string]$Path) {
    $kernel = $this.KernelNative
    $capacity = $this.PathCapacity
    for ($attempt = 0; $attempt -lt 2; $attempt++) {
      $buffer = $this.FinalPath
      if ($attempt -gt 0) { $buffer = [Runtime.InteropServices.Marshal]::AllocHGlobal($capacity * 2) }
      try {
        $length = $kernel::GetFinalPathNameByHandleW($Handle, $buffer, $capacity, 0)
        if ($length -eq 0) { throw 'Final path is unavailable.' }
        if ($length -lt $capacity) {
          $final = [Runtime.InteropServices.Marshal]::PtrToStringUni($buffer, [int]$length)
          return ($final.Length -eq $Path.Length + 4 -and
            $final.StartsWith('\\?\', [StringComparison]::Ordinal) -and
            [string]::Compare($final, 4, $Path, 0, 1, [StringComparison]::OrdinalIgnoreCase) -eq 0 -and
            [string]::CompareOrdinal($final, 5, $Path, 1, $Path.Length - 1) -eq 0)
        }
        $capacity = [int]$length
      } finally {
        if ($attempt -gt 0) { [Runtime.InteropServices.Marshal]::FreeHGlobal($buffer) }
      }
    }
    throw 'Final path is unavailable.'
  }

  # A negative result indicates drift. Compare every field only when the
  # corresponding original binding check calls for it.
  [long] BindingLinks([hashtable]$Entry, [IntPtr]$Handle, [bool]$Path, [bool]$Creation) {
    $this.Query($Handle)
    $binding = $Entry.stateBinding
    if (([Runtime.InteropServices.Marshal]::ReadInt32($this.Basic, 32) -band 0x400) -ne 0 -or
        [Runtime.InteropServices.Marshal]::ReadInt64($this.IdentityBuffer, 0) -ne $binding.volume -or
        [Runtime.InteropServices.Marshal]::ReadInt64($this.IdentityBuffer, 8) -ne $binding.fileIdLow -or
        [Runtime.InteropServices.Marshal]::ReadInt64($this.IdentityBuffer, 16) -ne $binding.fileIdHigh -or
        ($Path -and -not $this.MatchesPath($Handle, $Entry.path)) -or
        ($Creation -and [Runtime.InteropServices.Marshal]::ReadInt64($this.Basic, 0) -ne $binding.creationTime)) {
      return -1
    }
    return ([long][Runtime.InteropServices.Marshal]::ReadInt32($this.Standard, 16) -band 0xffffffffL)
  }

  [bool] Probe([hashtable]$Entry, [bool]$DirectoryAccess) {
    $probe = [IntPtr]::Zero
    $bound = $false
    try {
      if ($DirectoryAccess) {
        $null = $this.Open($Entry.handle, '', 0x1201ff, 7, 0x200021, 1, [IntPtr]::Zero, [ref]$probe)
      } else {
        $parentHandle = [IntPtr]::Zero
        if ($null -ne $Entry.parent) { $parentHandle = $Entry.parent.handle }
        $null = $this.Open($parentHandle, $Entry.name, 0x80, 7, 0x200000, 1, [IntPtr]::Zero, [ref]$probe)
      }
      $bound = $probe -ne [IntPtr]::Zero -and $this.BindingLinks($Entry, $probe, $false, $DirectoryAccess) -ge 0
    } finally { $this.Close($probe) }
    return $bound
  }

  [bool] FullAccess([IntPtr]$Descriptor, [IntPtr]$Token) {
    $securityApi = $this.SecurityNative
    $buffer = [IntPtr]::Add($this.SecurityBuffer, 16)
    $duplicate = [IntPtr]::Zero
    $granted = $false
    try {
      [Runtime.InteropServices.Marshal]::WriteIntPtr($buffer, [IntPtr]::Zero)
      $result = $securityApi::DuplicateToken($Token, 2, $buffer) # SecurityImpersonation
      $duplicate = [Runtime.InteropServices.Marshal]::ReadIntPtr($buffer)
      if ($result -eq 0) { return $false }
      [Runtime.InteropServices.Marshal]::WriteInt32($buffer, 0, 0x120089)
      [Runtime.InteropServices.Marshal]::WriteInt32($buffer, 4, 0x120116)
      [Runtime.InteropServices.Marshal]::WriteInt32($buffer, 8, 0x1200a0)
      [Runtime.InteropServices.Marshal]::WriteInt32($buffer, 12, 0x1f01ff)
      [Runtime.InteropServices.Marshal]::WriteInt32($buffer, 16, 96)
      [Runtime.InteropServices.Marshal]::WriteInt32($buffer, 20, 0)
      [Runtime.InteropServices.Marshal]::WriteInt32($buffer, 24, 0)
      $result = $securityApi::AccessCheck($Descriptor, $duplicate, 0x1f01ff, $buffer,
        [IntPtr]::Add($buffer, 32), [IntPtr]::Add($buffer, 16), [IntPtr]::Add($buffer, 20), [IntPtr]::Add($buffer, 24))
      $granted = ($result -ne 0 -and [Runtime.InteropServices.Marshal]::ReadInt32($buffer, 24) -ne 0 -and
        [Runtime.InteropServices.Marshal]::ReadInt32($buffer, 20) -eq 0x1f01ff)
    } finally { $this.Close($duplicate) }
    return $granted
  }

  [bool] CheckSecurity([hashtable]$Entry, [bool]$Private, [bool]$Sealed) {
    $kernel = $this.KernelNative
    $securityApi = $this.SecurityNative
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $zero = [IntPtr]::Zero
    $descriptor = $zero
    $allowed = $false
    try {
      $buffer = $this.SecurityBuffer
      $daclOut = $zero
      $flags = 7 # OWNER, GROUP and DACL, for AccessCheck
      [Runtime.InteropServices.Marshal]::WriteIntPtr($buffer, $zero)
      if ($Sealed) {
        $flags = 5 # OWNER and DACL
        $daclOut = [IntPtr]::Add($buffer, 8)
        [Runtime.InteropServices.Marshal]::WriteIntPtr($daclOut, $zero)
      }
      $status = $securityApi::GetSecurityInfo($Entry.handle, 1, $flags, $zero, $zero, $daclOut, $zero, $buffer)
      $descriptor = [Runtime.InteropServices.Marshal]::ReadIntPtr($buffer)
      if ($status -ne 0 -or $descriptor -eq $zero) { return $false }
      $dacl = $zero
      if ($Sealed) {
        $dacl = [Runtime.InteropServices.Marshal]::ReadIntPtr($daclOut)
        if ($dacl -eq $zero) { return $false }
      }
      $length = $securityApi::GetSecurityDescriptorLength($descriptor)
      if ($length -lt 20 -or $length -gt 65536) { return $false }
      $bytes = [byte[]]::new($length)
      [Runtime.InteropServices.Marshal]::Copy($descriptor, $bytes, 0, $length)
      $security = [Security.AccessControl.RawSecurityDescriptor]::new($bytes, 0)
      $account = $identity.User.Value
      $acl = $security.DiscretionaryAcl
      if ($null -eq $security.Owner -or $null -eq $acl -or (-not $Sealed -and $null -eq $security.Group)) {
        return $false
      }
      $owner = $security.Owner.Value
      if ($Private) {
        if ($account -cin $this.TrustedAncestors -or $owner -cne $account -or
            ($security.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -eq 0) {
          return $false
        }
      } elseif ($owner -cne $account -and $owner -cnotin $this.TrustedAncestors) { return $false }

      if ($Sealed) {
        if ($acl.Count -ne 1) { return $false }
        $ace = @($acl)[0]
        if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.IsCallback -or
            $ace.AceQualifier -ne 'AccessAllowed' -or $ace.IsInherited -or
            ([int]$ace.AceFlags -band [int][Security.AccessControl.AceFlags]::InheritOnly) -ne 0 -or
            $ace.SecurityIdentifier.Value -cne $account -or $ace.AccessMask -ne 0x1200a9) { return $false }
        $size = [int][Runtime.InteropServices.Marshal]::ReadInt16($dacl, 2) -band 0xffff
        if ($size -lt $acl.BinaryLength -or $size -gt $length) { return $false }
        $aclBytes = [byte[]]::new($size)
        [Runtime.InteropServices.Marshal]::Copy($dacl, $aclBytes, 0, $size)
        $hash = [Security.Cryptography.SHA256CryptoServiceProvider]::new()
        try {
          $digest = [BitConverter]::ToString($hash.ComputeHash($aclBytes)).Replace('-', '').ToLowerInvariant()
          return ($digest -ceq $Entry.daclDigest)
        } finally { $hash.Dispose() }
      }

      foreach ($ace in $acl) {
        if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.IsCallback) { return $false }
        $allow = $ace.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessAllowed
        if (-not $allow -and $ace.AceQualifier -ne [Security.AccessControl.AceQualifier]::AccessDenied) {
          return $false
        }
        $sid = $ace.SecurityIdentifier.Value
        if ($Private) {
          if ($sid -cne $account -or -not $allow -or $ace.IsInherited) { return $false }
        } elseif ($allow -and
            ([int]$ace.AceFlags -band [int][Security.AccessControl.AceFlags]::InheritOnly) -eq 0 -and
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

  [bool] CheckStreams([IntPtr]$Handle, [bool]$Directory) {
    $buffer = $this.Streams
    if ($Directory) {
      $nt = $this.NtNative
      $statusBlock = [IntPtr]::Add($buffer, $this.StreamCapacity)
      [Runtime.InteropServices.Marshal]::WriteInt64($statusBlock, 8, 0)
      $status = $nt::NtQueryInformationFile($Handle, $statusBlock, $buffer, $this.StreamCapacity, 22)
      $count = [Runtime.InteropServices.Marshal]::ReadInt64($statusBlock, 8)
      if (($status -eq 0 -or $status -eq 0xc0000011L) -and $count -eq 0) { return $true }
      if ($status -ne 0 -or $count -lt 38 -or $count -gt $this.StreamCapacity) { return $false }
      return ([Runtime.InteropServices.Marshal]::ReadInt32($buffer) -eq 0 -and
        [Runtime.InteropServices.Marshal]::ReadInt32($buffer, 4) -eq 14 -and
        [string]::Equals([Runtime.InteropServices.Marshal]::PtrToStringUni([IntPtr]::Add($buffer, 24), 7),
          '::$DATA', [StringComparison]::Ordinal))
    }

    $kernel = $this.KernelNative
    [Runtime.InteropServices.Marshal]::Copy($this.StreamZeros, 0, $buffer, $this.StreamCapacity)
    $result = $kernel::GetFileInformationByHandleEx($Handle, 7, $buffer, $this.StreamCapacity)
    $errorCode = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
    if ($result -eq 0) {
      if ($errorCode -eq 234) { return $false }
      throw 'Stream information is unavailable.'
    }
    $offset = 0
    $defaultOnly = $false
    do {
      $remaining = $this.StreamCapacity - $offset
      if ($remaining -lt 24) { throw 'Truncated stream record.' }
      $record = [IntPtr]::Add($buffer, $offset)
      $next = [long][Runtime.InteropServices.Marshal]::ReadInt32($record) -band 0xffffffffL
      $length = [long][Runtime.InteropServices.Marshal]::ReadInt32($record, 4) -band 0xffffffffL
      if ($length -eq 0 -or $length % 2 -ne 0 -or $length -gt ($remaining - 24) -or
          ($next -ne 0 -and ($next % 8 -ne 0 -or $next -lt (24 + $length) -or $next -gt ($remaining - 24)))) {
        throw 'Invalid stream record.'
      }
      if ($offset -eq 0 -and $next -eq 0) {
        $name = [Runtime.InteropServices.Marshal]::PtrToStringUni([IntPtr]::Add($record, 24), [int]($length / 2))
        $defaultOnly = [string]::Equals($name, '::$DATA', [StringComparison]::Ordinal)
      }
      $offset += [int]$next
    } while ($next -ne 0)
    return $defaultOnly
  }

  [bool] CheckEntry([hashtable]$Entry, [bool]$Private) {
    $links = $this.BindingLinks($Entry, $Entry.handle, $true, $true)
    $sealed = $Private -and [string]::Equals($Entry['statePolicy'], 'sealed', [StringComparison]::Ordinal)
    if ($links -lt 0 -or -not $this.Probe($Entry, $false) -or -not $this.CheckSecurity($Entry, $Private, $sealed)) {
      return $false
    }
    if (-not $Private) { return $true }
    if (($Entry.stateBinding.kindBits -band 0x10) -ne 0) {
      return ($this.CheckStreams($Entry.handle, $true) -and ($sealed -or $this.Probe($Entry, $true)))
    }
    return ($links -eq 1 -and $this.CheckStreams($Entry.handle, $false))
  }

  [bool] CheckChain([Collections.Generic.List[object]]$Chain, [hashtable]$Root, [hashtable]$Leaf) {
    $private = $false
    foreach ($entry in $Chain) {
      if ([object]::ReferenceEquals($entry, $Root)) { $private = $true }
      if (-not $this.CheckEntry($entry, $private)) { return $false }
    }
    return ($null -eq $Leaf -or $this.CheckEntry($Leaf, $true))
  }

  # Bind an acquired file with the same initial path and identity guards as
  # Open-Entry. The shared formatter serializes it only after successful work.
  [hashtable] Bind([hashtable]$Base, [IntPtr]$Handle, [string]$Name, [string]$Path) {
    $raw = $this.Observe($Handle)
    if (($raw[0] -band 0x400) -ne 0) { return @{ refusal = 'reparse-point' } }
    if ($raw[1] -ne $Base.stateBinding.volume) { return @{ refusal = 'volume' } }
    if (-not $this.MatchesPath($Handle, $Path)) { return @{ refusal = 'alias' } }
    return @{
      handle = $Handle; parent = $Base; name = $Name; path = $Path; raw = $raw
      statePolicy = 'private'
      stateBinding = @{
        volume = $raw[1]; fileIdLow = $raw[2]; fileIdHigh = $raw[3]
        kindBits = $raw[0] -band 0x410; creationTime = $raw[6]
      }
    }
  }

  [bool] Write([IntPtr]$Handle, [byte[]]$Bytes) {
    $kernel = $this.KernelNative
    $count = [IntPtr]::Add($this.IoBuffer, 32)
    $data = [IntPtr]::Add($count, 4)
    [Runtime.InteropServices.Marshal]::Copy($this.OverlappedZeros, 0, $this.IoBuffer, 32)
    [Runtime.InteropServices.Marshal]::WriteInt32($count, 0)
    [Runtime.InteropServices.Marshal]::Copy($Bytes, 0, $data, $Bytes.Length)
    return ($kernel::WriteFile($Handle, $data, $Bytes.Length, $count, $this.IoBuffer) -ne 0 -and
      [Runtime.InteropServices.Marshal]::ReadInt32($count) -eq $Bytes.Length)
  }

  [bool] Flush([IntPtr]$Handle) {
    $kernel = $this.KernelNative
    return ($kernel::FlushFileBuffers($Handle) -ne 0)
  }

  [hashtable] Create([Collections.Generic.List[object]]$Chain, [hashtable]$Root,
      [string]$Name, [string]$Path, [byte[]]$Bytes, [scriptblock]$NewSecurity) {
    $zero = [IntPtr]::Zero
    [IntPtr]$writing = $zero
    [IntPtr]$continuity = $zero
    [uint32]$status = 0xC0000001L # STATUS_UNSUCCESSFUL
    [hashtable]$receipt = $null
    $base = $Chain[$Chain.Count - 1]
    try {
      if (-not $this.CheckChain($Chain, $Root, $null)) { return @{ refusal = 'changed' } }
      $descriptor = [IntPtr]$NewSecurity.InvokeReturnAsIs()
      try {
        # FILE_CREATE, FILE_NON_DIRECTORY_FILE, share read only.
        $status = $this.Open($base.handle, $Name, 0x120083, 1, 0x200060, 2, $descriptor, [ref]$writing)
      } finally { [Runtime.InteropServices.Marshal]::FreeHGlobal($descriptor) }
      if ($writing -eq $zero) { return @{ status = $status } }
      $written = $this.Bind($base, $writing, $Name, $Path)
      if ($written.ContainsKey('refusal')) { return $written }
      if (-not $this.CheckEntry($written, $true)) { return @{ refusal = 'denied' } }
      if (-not $this.CheckChain($Chain, $Root, $written)) { return @{ refusal = 'changed' } }
      if (-not $this.Write($writing, $Bytes)) { return @{ refusal = 'denied' } }
      if (-not $this.CheckChain($Chain, $Root, $written)) { return @{ refusal = 'changed' } }
      if (-not $this.Flush($writing)) { return @{ refusal = 'flush' } }
      # This fresh check also authorizes the following observation and reopen.
      if (-not $this.CheckChain($Chain, $Root, $written)) { return @{ refusal = 'changed' } }
      $writerObservation = $this.Observe($writing)

      # FILE_OPEN with read and write sharing while the writer is held.
      $status = $this.Open($base.handle, $Name, 0x120081, 3, 0x200060, 1, $zero, [ref]$continuity)
      if ($continuity -eq $zero) { return @{ status = $status } }
      $held = $this.Bind($base, $continuity, $Name, $Path)
      if ($held.ContainsKey('refusal')) { return $held }
      if (-not $this.CheckEntry($held, $true)) { return @{ refusal = 'denied' } }
      $writerBinding = $written.stateBinding
      $heldBinding = $held.stateBinding
      if ($writerBinding.volume -ne $heldBinding.volume -or
          $writerBinding.fileIdLow -ne $heldBinding.fileIdLow -or
          $writerBinding.fileIdHigh -ne $heldBinding.fileIdHigh -or
          $writerBinding.creationTime -ne $heldBinding.creationTime) { return @{ refusal = 'changed' } }
      $observed = $this.Observe($continuity)
      $closing = $writing
      $writing = $zero
      $this.Close($closing)
      if (-not $this.CheckChain($Chain, $Root, $held)) { return @{ refusal = 'changed' } }

      $receipt = @{ entry = $held; written = $writerObservation; observed = $observed }
      $continuity = $zero # transfer to the host for anchor registration
    } finally {
      try { $this.Close($writing) }
      finally { $this.Close($continuity) }
    }
    return $receipt
  }
}
`.trim();
