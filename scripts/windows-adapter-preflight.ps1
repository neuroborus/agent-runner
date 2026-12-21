function Get-CanonicalDirectory([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        throw 'Expected an existing directory.'
    }
    $resolved = (Resolve-Path -LiteralPath $Path).ProviderPath
    $canonical = node -e 'console.log(require(''node:fs'').realpathSync.native(process.argv[1]))' -- $resolved
    if ($LASTEXITCODE -ne 0 -or $canonical -isnot [string] -or $canonical -notmatch '^[A-Za-z]:\\[^\r\n]*$') {
        throw 'Could not prove a drive-rooted Node realpath.'
    }
    return $canonical
}

function Test-Inside([string]$Parent, [string]$Child) {
    $prefix = $Parent.TrimEnd('\') + '\'
    return $Child.Length -gt $prefix.Length -and $Child.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)
}

function Assert-Outside([string]$Parent, [string]$Child) {
    if ($Child -ieq $Parent -or (Test-Inside $Parent $Child)) {
        throw 'Fixture storage must be outside the excluded directory.'
    }
}

function Get-LocalNtfsVolume([string]$Path) {
    $volume = Get-Volume -FilePath $Path
    if ($volume.FileSystem -ne 'NTFS' -or $volume.DriveType -ne 'Fixed' -or -not $volume.UniqueId) {
        throw 'Expected fixture storage on a fixed local NTFS volume.'
    }
    return $volume
}

function New-GateFixtureRoot([string]$Parent) {
    $created = node -e 'console.log(require(''node:fs'').mkdtempSync(require(''node:path'').join(process.argv[1], ''agent-runner-gate-'')))' -- $Parent
    if ($LASTEXITCODE -ne 0 -or $created -isnot [string]) {
        throw 'Could not allocate a fresh fixture root.'
    }
    $root = Get-CanonicalDirectory $created
    if ($root -ine $created -or -not (Test-Inside $Parent $root)) {
        throw 'Expected the new fixture root strictly inside its canonical parent.'
    }
    return $root
}

function Get-WindowsGateHost([int]$Build) {
    $processors = @(Get-CimInstance Win32_Processor)
    $os = [Environment]::OSVersion.Version
    $cimOs = Get-CimInstance Win32_OperatingSystem
    $inboxPowerShell = Join-Path $cimOs.WindowsDirectory 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $shellPath = (Get-Process -Id $PID).Path
    if ($processors.Count -eq 0 -or ($processors | Where-Object { $_.Architecture -ne 9 }) -or
        $os.Major -ne 10 -or $os.Build -ne $Build -or $cimOs.BuildNumber -ne [string]$Build -or
        $PSVersionTable.PSEdition -cne 'Desktop' -or -not [Environment]::Is64BitProcess -or
        $shellPath -ine $inboxPowerShell) {
        throw "Expected inbox x64 Windows PowerShell on native Windows x64, OS major 10, build $Build."
    }
    $revision = Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name UBR
    $node = node -p "process.version + ' ' + process.platform + ' ' + process.arch"
    if ($LASTEXITCODE -ne 0 -or $node -cnotmatch '^v24\.\d+\.\d+ win32 x64$') {
        throw 'Expected Node 24 on win32/x64.'
    }
    $git = git --version
    if ($LASTEXITCODE -ne 0 -or $git -isnot [string]) {
        throw 'Could not read the Git version.'
    }
    return @{
        os = $cimOs.Caption
        build = $os.Build
        revision = $revision
        architecture = 'x64'
        node = $node
        git = $git
        powershell = $PSVersionTable.PSVersion.ToString()
        powershellPath = $shellPath
    }
}
