param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9a-f]{40}$')]
    [string]$ExpectedSha
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
. "$PSScriptRoot\windows-adapter-preflight.ps1"

$hostEvidence = Get-WindowsGateHost -Build 26300
$workspace = Get-CanonicalDirectory (Join-Path $PSScriptRoot '..')
$checkout = git rev-parse --show-toplevel
if ($LASTEXITCODE -ne 0 -or (Get-CanonicalDirectory $checkout) -ine $workspace -or
    (Get-CanonicalDirectory (Get-Location).Path) -ine $workspace) {
    throw 'Invoke this command from the repository root.'
}
$sha = git rev-parse --verify HEAD
if ($LASTEXITCODE -ne 0 -or $sha -cne $ExpectedSha) {
    throw 'The checkout does not match the reviewed SHA.'
}
# Porcelain status can omit changes to skip-worktree and assume-unchanged paths.
$indexEntries = @(git --no-optional-locks ls-files -v)
if ($LASTEXITCODE -ne 0) {
    throw 'Could not verify the checkout index flags.'
}
if ($indexEntries -cmatch '^(S|[a-z]) ') {
    throw 'Expected no skip-worktree or assume-unchanged paths in the reviewed checkout.'
}
$changes = git --no-optional-locks status --porcelain=v1 --untracked-files=all --ignore-submodules=none
if ($LASTEXITCODE -ne 0 -or $changes) {
    throw 'Expected a clean checkout after the dependency install.'
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$sid = $identity.User.Value
$session = (Get-Process -Id $PID).SessionId
$account = $env:AGENT_RUNNER_WINDOWS_LAB_ACCOUNT
if (-not $account -or -not $env:COMPUTERNAME -or
    $identity.Name -ine "$env:COMPUTERNAME\$account" -or -not $sid -or
    $null -eq $session -or $session -ne 0) {
    throw 'Expected the configured disposable local account in Session 0.'
}
$token = whoami.exe /groups /priv
if ($LASTEXITCODE -ne 0 -or -not ($token -cmatch '^\s*SeRestorePrivilege\s')) {
    throw 'The existing token must contain SeRestorePrivilege.'
}

$userProfile = Get-CanonicalDirectory $env:USERPROFILE
$profileRecords = @(Get-CimInstance Win32_UserProfile -Filter "SID = '$sid'")
$localAppData = Get-CanonicalDirectory ([Environment]::GetFolderPath('LocalApplicationData'))
$packages = Get-CanonicalDirectory (Join-Path $localAppData 'Packages')
if ($profileRecords.Count -ne 1 -or $profileRecords[0].Loaded -ne $true -or
    $userProfile -ine (Get-CanonicalDirectory $profileRecords[0].LocalPath) -or
    -not (Test-Inside $userProfile $localAppData) -or -not (Test-Inside $localAppData $packages)) {
    throw 'Expected Packages under LocalApplicationData in the loaded profile for this SID.'
}

$labParent = Get-CanonicalDirectory $env:AGENT_RUNNER_WINDOWS_LAB_PARENT
if ($labParent -ine $env:AGENT_RUNNER_WINDOWS_LAB_PARENT -or $labParent.Length -le 3) {
    throw 'Supply the canonical path of the provisioned lab parent.'
}
$originalTemp = Get-CanonicalDirectory ([IO.Path]::GetTempPath())
Assert-Outside $workspace $labParent
Assert-Outside $originalTemp $labParent
$labVolume = Get-LocalNtfsVolume $labParent

$root = New-GateFixtureRoot $labParent
Assert-Outside $workspace $root
Assert-Outside $originalTemp $root
$tempPath = Join-Path $root 'fixture-temp'
$null = New-Item -ItemType Directory -Path $tempPath
$temp = Get-CanonicalDirectory $tempPath
if ($temp -ine $tempPath -or -not (Test-Inside $root $temp)) {
    throw 'Expected the canonical temp directory strictly inside the lab root.'
}
foreach ($path in @($root, $temp)) {
    $volume = Get-LocalNtfsVolume $path
    if ($volume.UniqueId -ne $labVolume.UniqueId) {
        throw 'Expected fixture storage on the provisioned lab volume.'
    }
}

# Check actual 8.3 assignment without changing the volume configuration.
$fileSystem = New-Object -ComObject Scripting.FileSystemObject
$shortName = $fileSystem.GetFolder($temp).ShortName
if ($shortName -notmatch '^[A-Z0-9_~-]{1,8}(\.[A-Z0-9_~-]{1,3})?$') {
    throw 'The fresh NTFS temp directory did not receive an 8.3 name.'
}

$env:AGENT_RUNNER_TEST_WINDOWS_LPAC_ROOT = $root
$env:TEMP = $temp
$env:TMP = $temp
$receipt = @{
    gate = 'windows-adapter'
    testedSha = $sha
    cleanCheckout = $true
    host = $hostEvidence
    account = $identity.Name
    sid = $sid
    session = $session
    loadedProfile = $userProfile
    packages = $packages
    tokenEvidence = @($token)
    labRoot = $root
    temp = $temp
    fileSystem = $labVolume.FileSystem
    volume = $labVolume.UniqueId
    tempShortName = $shortName
}
Write-Host ($receipt | ConvertTo-Json -Depth 4 -Compress)
node scripts/test-gate.js windows-adapter
$gateExitCode = $LASTEXITCODE
Write-Host (@{ gate = 'windows-adapter'; testedSha = $sha; exitCode = $gateExitCode } | ConvertTo-Json -Compress)
exit $gateExitCode
