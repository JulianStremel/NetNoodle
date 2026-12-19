# netnoodle pull agent installer for Windows PowerShell 5.1.
#
# This script never connects to nn-server. In pull mode the server connects to
# the agent, so the agent host often cannot reach the server (for example in a
# DMZ). The operator copies this script (and, without internet access, the
# release archive) to the host. The pairing code comes from the Peers page.
#
#   $env:NN_PAIR_CODE = '<code>'
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\install-pull.ps1 -Version v0.1.0 `
#       -ServerFingerprint <hex> -Listen 10.1.2.3:7444 -AllowFrom 192.168.1.10 `
#       -SHA256 <hex>,<hex> [-Archive .\nn-agent_v0.1.0_windows_amd64.zip]
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\install-pull.ps1 -Uninstall
param(
    [string]$Version,
    [string]$ServerFingerprint,
    [string]$Listen,
    [string[]]$AllowFrom = @(),
    [string[]]$SHA256 = @(),
    [string]$Archive,
    [switch]$NewKey,
    [switch]$Uninstall
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

$ReleaseBase = 'https://github.com/JulianStremel/NetNoodle/releases/download'
$TaskName = 'nn-agent-serve'
$RuleName = 'netnoodle pull agent'
$BinaryRoot = Join-Path $env:ProgramFiles 'netnoodle'
$Binary = Join-Path $BinaryRoot 'nn-agent.exe'
# The defaults of nn-agent on Windows: config, pull.json (private key).
$DataRoot = Join-Path $env:ProgramData 'netnoodle'
$StateRoot = Join-Path $DataRoot 'agent'

# SYSTEM and Administrators: full control. LOCAL SERVICE (the task account):
# the given rights. No rights for Users. Never follow reparse points.
function Set-PrivateAcl([string]$Path, [string]$ServiceRights) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Refusing a reparse point: $Path" }
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    }
    if ($ServiceRights) {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier('S-1-5-19')), $ServiceRights, 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}
function New-PrivateDirectory([string]$Path, [string]$ServiceRights) {
    if (-not (Test-Path -LiteralPath $Path)) { $null = New-Item -ItemType Directory -Path $Path }
    Set-PrivateAcl $Path $ServiceRights
}
function Remove-Task {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Open PowerShell as Administrator first; this installer does not elevate itself.'
}

if ($Uninstall) {
    Remove-Task
    Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    if (Test-Path -LiteralPath $Binary) { Remove-Item -LiteralPath $Binary -Force }
    # pull.json holds the private key of the agent.
    $pull = Join-Path $StateRoot 'pull.json'
    if (Test-Path -LiteralPath $pull) { Remove-Item -LiteralPath $pull -Force }
    Write-Host 'Removed the pull agent: task, firewall rule, program and pull state.'
    Write-Host 'On the Peers page, disable or delete the pull agent.'
    exit 0
}

if ($Version -cnotmatch '^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$') { throw 'Invalid or missing -Version (for example v0.1.0).' }
if ($ServerFingerprint -cnotmatch '^[a-fA-F0-9]{64}$') { throw 'Invalid or missing -ServerFingerprint.' }
if ($Listen -cnotmatch '^([0-9]{1,3}(\.[0-9]{1,3}){3}|\[[0-9A-Fa-f:.]+\]):([0-9]{1,5})$') { throw 'Invalid or missing -Listen: use IP:port, for example 10.1.2.3:7444 or 0.0.0.0:7444.' }
$Port = [int]$Matches[3]
if ($Port -lt 1 -or $Port -gt 65535) { throw 'Invalid port in -Listen.' }
# Accept "a,b" as one argument too (for example from cmd.exe).
$AllowFrom = @($AllowFrom | ForEach-Object { $_ -split ',' } | Where-Object { $_ })
$SHA256 = @($SHA256 | ForEach-Object { $_ -split ',' } | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
foreach ($a in $AllowFrom) { if ($a -cnotmatch '^[0-9A-Fa-f:.]+(/[0-9]{1,3})?$') { throw "Invalid -AllowFrom: $a" } }
foreach ($h in $SHA256) { if ($h -cnotmatch '^[a-f0-9]{64}$') { throw "Invalid -SHA256: $h" } }
if ($SHA256.Count -eq 0) { throw 'Missing -SHA256. Copy the command from the Peers page, or take the value from SHA256SUMS of the release.' }

$arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
$goarch = switch ($arch) { 'AMD64' { 'amd64' } 'ARM64' { 'arm64' } default { throw 'Supported architectures: x86_64 and arm64.' } }
$package = "nn-agent_$($Version)_windows_$goarch"

$Code = $env:NN_PAIR_CODE
Remove-Item Env:NN_PAIR_CODE -ErrorAction SilentlyContinue
if (-not $Code) {
    $secure = Read-Host 'Paste the pairing code' -AsSecureString
    $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try { $Code = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr); $secure.Dispose() }
}
$Code = ($Code -replace '\s', '')
if ($Code -cnotmatch '^[A-Z2-7]{16,128}$') { throw 'Invalid pairing code.' }

$work = Join-Path ([IO.Path]::GetTempPath()) ('nn-pull-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $work
try {
    $zipPath = Join-Path $work 'release.zip'
    if ($Archive) {
        if (-not (Test-Path -LiteralPath $Archive -PathType Leaf)) { throw "Archive not found: $Archive" }
        Copy-Item -LiteralPath $Archive -Destination $zipPath
    } else {
        Write-Host "Downloading $package.zip from GitHub"
        $oldProtocol = [Net.ServicePointManager]::SecurityProtocol
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -UseBasicParsing -Uri "$ReleaseBase/$Version/$package.zip" -OutFile $zipPath
        } catch {
            throw 'Download failed. Without internet access, copy the release archive to this host and use -Archive.'
        } finally { [Net.ServicePointManager]::SecurityProtocol = $oldProtocol }
    }
    $sum = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($SHA256 -cnotcontains $sum) { throw 'SHA-256 check failed: the archive is not the expected release.' }

    New-PrivateDirectory $BinaryRoot 'ReadAndExecute'
    New-PrivateDirectory $DataRoot 'ReadAndExecute'
    New-PrivateDirectory $StateRoot 'Modify'
    Remove-Task

    # Extract a single known file to a fixed path. No archive path is used.
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($zipPath)
    try {
        $entries = @($zip.Entries | Where-Object { $_.FullName -ceq "$package/nn-agent.exe" })
        if ($entries.Count -ne 1 -or $entries[0].Length -gt 268435456) { throw "The archive is not $package.zip (wrong version or architecture?)." }
        $next = "$Binary.new"
        if (Test-Path -LiteralPath $next) { Remove-Item -LiteralPath $next -Force }
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entries[0], $next)
        Move-Item -LiteralPath $next -Destination $Binary -Force
    } finally { $zip.Dispose() }
    & $Binary --version
    if ($LASTEXITCODE -ne 0) { throw 'nn-agent.exe does not run on this host.' }

    # The code stays in the environment, not on the command line.
    $pairArgs = @('pair', '--server-fingerprint', $ServerFingerprint, '--listen', $Listen)
    foreach ($a in $AllowFrom) { $pairArgs += @('--allow-from', $a) }
    if ($NewKey) { $pairArgs += '--new-key' }
    $env:NN_PAIR_CODE = $Code
    try {
        & $Binary @pairArgs
        if ($LASTEXITCODE -ne 0) { throw 'Pairing setup failed.' }
    } finally { Remove-Item Env:NN_PAIR_CODE -ErrorAction SilentlyContinue; $Code = $null }
    # pair wrote pull.json as Administrator; reapply the directory ACL to it.
    Set-PrivateAcl $StateRoot 'Modify'
    Get-ChildItem -LiteralPath $StateRoot -Force | ForEach-Object {
        if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Refusing a reparse point: $($_.FullName)" }
        $acl = Get-Acl -LiteralPath $_.FullName
        $acl.SetAccessRuleProtection($false, $false)
        foreach ($rule in @($acl.Access | Where-Object { -not $_.IsInherited })) { $null = $acl.RemoveAccessRule($rule) }
        Set-Acl -LiteralPath $_.FullName -AclObject $acl
    }

    # Firewall: only the agent port, only from the server when given.
    Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    $remote = if ($AllowFrom.Count -gt 0) { $AllowFrom } else { @('Any') }
    $null = New-NetFirewallRule -DisplayName $RuleName -Direction Inbound -Protocol TCP -LocalPort $Port -RemoteAddress $remote -Program $Binary -Action Allow

    # LOCAL SERVICE has no admin rights. Use the well-known SID: account names
    # are localized (for example "NT-AUTORITAET\LOKALER DIENST").
    $action = New-ScheduledTaskAction -Execute $Binary -Argument 'serve' -WorkingDirectory $StateRoot
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
    $taskPrincipal = New-ScheduledTaskPrincipal -UserId 'S-1-5-19' -LogonType ServiceAccount -RunLevel Limited
    $null = Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $taskPrincipal
    Start-ScheduledTask -TaskName $TaskName
    Start-Sleep -Seconds 3
    if ((Get-ScheduledTask -TaskName $TaskName).State -ne 'Running') { throw "The task $TaskName did not start. Check the task history." }

    Write-Host ''
    Write-Host "The pull agent is running (task $TaskName, port $Port)."
    Write-Host "In the network firewall, permit TCP from the server to port $Port."
    Write-Host 'The server tries to pair each minute. The Peers page then shows "paired".'
    Write-Host 'Uninstall: powershell -NoProfile -ExecutionPolicy Bypass -File .\install-pull.ps1 -Uninstall'
} finally {
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
}
