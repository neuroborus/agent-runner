import { STOCK_DLL_DENIALS } from "./query-stock-directory.js";
export const APP_CONTAINER_KEY = String.raw`Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer`;

export const QUERY_STORAGE_SCRIPT = String.raw`
function Test-SharedFile($Path, [bool]$MayBeAbsent, $Rights = $SharedFileRights) {
  if ($Path -cnotmatch '^[A-Za-z]:\\') { return (Refuse-QueryNative $Policy.stage 13) }
  return (Test-QueryFileDenials ('\??\' + $Path) $Methods.NtOpenFile.DeclaringType $MayBeAbsent $Rights)
}

function Add-SiblingStorageKeys($Parent, $Root, $OwnPath, $Keys) {
  foreach ($name in $Parent.GetSubKeyNames()) {
    $path = $Root + '\' + $name
    if ([string]::Equals($path, $OwnPath, [StringComparison]::OrdinalIgnoreCase)) { continue }
    if ($Keys.Count -ge 512) { throw 'Shared registry inventory exceeded its bound.' }
    $key = $Parent.OpenSubKey($name, $false)
    if ($null -eq $key) { throw 'Shared registry binding changed.' }
    try {
      $out = $ScratchBuffer
      $data = $ImageBuffer
      $call = Invoke-Native NtQueryKey ($key.Handle.DangerousGetHandle()) 3 $data 4096 $out
      if ($call[0] -ne 0) {
        $null = Refuse-QueryNative 'query-shared-registry' $call[0]
        throw 'Shared registry key name unavailable.'
      }
      $length = Read-UInt32 $data 0
      if ($length -eq 0 -or $length -gt 4092 -or $length % 2 -ne 0 -or
          -not [string]::Equals($path, $Marshal::PtrToStringUni([IntPtr]::Add($data, 4), $length / 2), [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Shared registry key path changed.'
      }
      $Keys.Add($path)
      Add-SiblingStorageKeys $key $path $OwnPath $Keys
    } finally { $key.Dispose() }
  }
}

function Get-SiblingStorageKeys($Root, $OwnPath) {
  $prefix = '\REGISTRY\USER\'
  if (-not $Root.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { throw 'Unexpected registry storage root.' }
  $parent = [Microsoft.Win32.Registry]::Users.OpenSubKey($Root.Substring($prefix.Length), $false)
  if ($null -eq $parent) { return }
  $keys = [Collections.Generic.List[string]]::new()
  try { Add-SiblingStorageKeys $parent $Root $OwnPath $keys }
  finally { $parent.Dispose() }
  return $keys.ToArray()
}

function Test-SharedRegistry($Root, [bool]$MayBeAbsent, [bool]$Sibling) {
  $prefix = '\REGISTRY\USER\'
  $path = $Marshal::StringToHGlobalUni($Root.Substring($prefix.Length))
  try {
    $out = New-Buffer 8
    $rights = @(2, 4, 32, 65536, 262144, 524288)
    if ($Sibling) { $rights += 1 }
    foreach ($right in $rights) {
      # HKEY_USERS, REG_OPTION_OPEN_LINK. Each check is an open only.
      $call = Invoke-Native RegOpenKeyExW ([IntPtr](-2147483645)) $path 8 $right $out
      if ($call[0] -eq 0) {
        $status = (Invoke-Native RegCloseKey ($Marshal::ReadIntPtr($out)))[0]
        if ($status -ne 0) { return (Refuse-QueryNative 'query-registry-close' $status) }
        return $false
      }
      if ($call[0] -eq 5 -or ($MayBeAbsent -and $call[0] -in @(2, 3))) { continue }
      return (Refuse-QueryNative $Policy.stage $call[0])
    }
    return $true
  } finally { $Marshal::FreeHGlobal($path) }
}

function Test-QueryStorage($Token) {
  $Policy.stage = 'query-package-root'
  $Policy.status = [uint32]0
  if (-not (Test-NativePackageRoot $Packages)) { return $false }
  $boundProfile = $Restriction.profile
  $registryRoot = $boundProfile.registry.Substring(0, $boundProfile.registry.LastIndexOf('\'))
  $Policy.stage = 'query-shared-registry'
  $siblings = @(Get-SiblingStorageKeys $registryRoot $boundProfile.registry)
  # The directory read checks access to the held AC child identified by
  # GetAppContainerFolderPath. The shared scan excludes the owned package.
  $duplicateBuffer = New-Buffer 8
  $call = Invoke-Native DuplicateToken $Token 2 $duplicateBuffer
  if ($call[0] -eq 0) { return (Refuse-QueryNative 'query-storage-token' $call[1]) }
  $duplicate = $Marshal::ReadIntPtr($duplicateBuffer)
  try {
    $call = Invoke-Native ImpersonateLoggedOnUser $duplicate
    if ($call[0] -eq 0) { return (Refuse-QueryNative 'query-storage-impersonate' $call[1]) }
    try {
      $Policy.stage = 'query-storage-binding'
      $Policy.status = [uint32]0
      $owned = Open-BoundProjectionEntry $boundProfile.storage 0x81 7
      if ($owned[0] -eq $Zero) { return (Refuse-QueryNative 'query-storage-open' $owned[1]) }
      Close-Native $owned[0]

      $Policy.stage = 'query-package-route'
      if ($boundProfile.storage.volume -cne $Packages.volume -or
          -not [string]::Equals($boundProfile.storage.path, ($boundProfile.package.path + '\AC'), [StringComparison]::Ordinal)) { return $false }
      $ownName = $boundProfile.package.path.Substring($boundProfile.package.path.LastIndexOf('\') + 1)
      $owned = Open-BoundProjectionEntry $boundProfile.storage 0x81 7 ($Packages.root + '\' + $ownName + '\AC')
      if ($owned[0] -eq $Zero) { return (Refuse-QueryNative 'query-package-route' $owned[1]) }
      Close-Native $owned[0]

      $Policy.stage = 'query-shared-file'
      if (-not (Test-NativePackageDenials $Packages)) { return $false }
      foreach ($path in $Restriction.shared) {
        if (-not (Test-SharedFile $path $false)) { return $false }
      }
      if ($null -ne $StockDirectory -and
          -not (Test-StockDirectoryDenials $StockDirectory)) { return $false }
      foreach ($image in $StockDlls.Values) {
        $Policy.stage = 'query-stock-seal-rights'
        $rights = [uint32[]]@(${STOCK_DLL_DENIALS.join(", ")})
        try {
          $opened = Open-BoundProjectionEntry $image 0x80 -CloseRejected {
            param($Handle)
            Close-StockProjectionProbe $Handle $false
          }
          if ($opened[0] -eq $Zero) { return (Refuse-QueryNative $Policy.stage $opened[1]) }
          try {
            $denied = Test-QueryFileDenials ('\??\' + $image.path) $Methods.NtOpenFile.DeclaringType $false $rights
          } finally { Close-StockProjectionProbe $opened[0] $false }
          if (-not $denied -or $Policy.fileCloseUnproved) { return $false }
        } catch {
          if ($Policy.status -eq 0) { $Policy.status = [uint32]13 }
          return $false
        }
      }
      if ($null -ne $Restriction.sharedProbe) {
        $Policy.stage = 'query-shared-child'
        # The opt-in fixture control proves FILE_READ_DATA on its child.
        if (-not (Test-SharedFile $Restriction.sharedProbe $false ([uint32]1))) { return $false }
      }
      $Policy.stage = 'query-live-input'
      foreach ($path in $Restriction.liveInputs) {
        if (-not (Test-SharedFile $path $false)) { return $false }
      }
      $Policy.stage = 'query-live-config'
      foreach ($path in $Restriction.liveConfigs) {
        if (-not (Test-SharedFile $path $true)) { return $false }
      }

      # Prove the suspended token can open the exact existing private key.
      # The Job host has no authority to materialize replacement storage.
      $Policy.stage = 'query-storage-location'
      $out = New-Buffer 8
      $prefix = '\REGISTRY\USER\'
      $path = $Marshal::StringToHGlobalUni($boundProfile.registry.Substring($prefix.Length))
      try {
        # HKEY_USERS, REG_OPTION_OPEN_LINK, KEY_QUERY_VALUE | KEY_SET_VALUE.
        $call = Invoke-Native RegOpenKeyExW ([IntPtr](-2147483645)) $path 8 3 $out
      } finally { $Marshal::FreeHGlobal($path) }
      if ($call[0] -ne 0) { return (Refuse-QueryNative 'query-storage-location' $call[0]) }
      $key = $Marshal::ReadIntPtr($out)
      try {
        $size = $ScratchBuffer
        $data = $ImageBuffer
        $call = Invoke-Native NtQueryKey $key 3 $data 4096 $size
        if ($call[0] -ne 0) { return (Refuse-QueryNative 'query-storage-key' $call[0]) }
        $length = Read-UInt32 $data 0
        if ($length -eq 0 -or $length -gt 4092 -or $length % 2 -ne 0) { return $false }
        $name = $Marshal::PtrToStringUni([IntPtr]::Add($data, 4), $length / 2)
        if (-not [string]::Equals($name, $boundProfile.registry, [StringComparison]::OrdinalIgnoreCase)) { return $false }
      } finally {
        $status = (Invoke-Native RegCloseKey $key)[0]
        if ($status -ne 0) {
          $null = Refuse-QueryNative 'query-registry-close' $status
          throw 'Profile registry handle retirement failed.'
        }
      }

      $Policy.stage = 'query-shared-registry'
      if (-not (Test-SharedRegistry $registryRoot $false $false)) { return $false }
      foreach ($path in $siblings) {
        if (-not (Test-SharedRegistry $path $false $true)) { return $false }
      }
    } finally {
      Restore-QueryThreadToken
    }
    $Policy.stage = 'query-package-root'
    $Policy.status = [uint32]0
    return (Test-NativePackageRoot $Packages)
  } finally { Close-Native $duplicate }
}
`.trim();
