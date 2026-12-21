// Provider image binding for a filesystem host started with `providerImage`.
// It composes the host's open, observation and image security primitives.
export const PROVIDER_IMAGE_SCRIPT = String.raw`
# One marked entry: a file keeps exactly one link, and every entry keeps the
# image security rules under the provider owner set.
function Test-ProviderImageSource($Entry) {
  if ((Test-Same $Entry.kind 'file') -and (Read-RawObservation $Entry.handle)[4] -ne 1) { return $false }
  return (Test-ImageSourceSecurity $Entry $false $ProviderImage.owners)
}

function Close-ProviderImageProbe([IntPtr]$Handle) {
  $call = Invoke-Native CloseHandle $Handle
  if ($call[0] -eq 0) { throw 'Provider image handle did not close.' }
}

# Reopens a held file anchor relative to its held parent without write or
# delete sharing. Success proves that no writer is open, and the handle blocks
# later write and delete opens until session retirement closes it.
function Bind-ProviderImage($Request) {
  $id = $Request['id']
  $anchorId = $Request['anchor']
  $anchor = Get-Anchor $anchorId 'file'
  if ($ProviderImages.ContainsKey($anchorId)) { throw 'Provider image is already bound.' }
  if ($null -eq $ProviderImage.owners) {
    # The account SID of this host's own process token.
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { $ProviderImage.owners = [string[]]($ImageOwners + @($identity.User.Value)) }
    finally { $identity.Dispose() }
  }
  $entry = Get-Leaf $anchor
  $opened = Open-Native $entry.parent $entry.name $ProviderImageAccess $ProviderImageShare ($OpenOptions -bor 0x40)
  if ($null -eq $opened.handle) {
    # STATUS_SHARING_VIOLATION
    if ($opened.status -eq 0xC0000043L) { Send-Refusal $id 'busy' }
    else { Send-Refusal $id 'changed' }
    return
  }
  $reason = $null
  try {
    $observation = Get-Observation $opened.handle
    if (-not (Test-Identity $entry $observation) -or -not (Test-FinalPath $opened.handle $entry.path)) {
      $reason = 'changed'
    } elseif (-not (Test-Same $observation.links '1')) { $reason = 'aliased' }
    else {
      foreach ($held in $anchor.chain) {
        if (-not (Test-ImageSourceSecurity $held $false $ProviderImage.owners)) { $reason = 'untrusted'; break }
      }
    }
  } catch {
    Close-ProviderImageProbe $opened.handle
    throw
  }
  if ($null -ne $reason) {
    Close-ProviderImageProbe $opened.handle
    Send-Refusal $id $reason
    return
  }
  $ProviderImages.Add($anchorId, @{ handle = $opened.handle })
  foreach ($held in $anchor.chain) { $held.providerImageSource = $true }
  Send-Line ('{"id":' + [string]$id + ',"type":"provider-image-bound","volume":"' + $observation.volume +
    '","fileId":"' + $observation.fileId + '","size":"' + $observation.raw[5].ToString($Invariant) +
    '","lastWrite":"' + $observation.raw[7].ToString($Invariant) + '"}')
}
`.trim();
