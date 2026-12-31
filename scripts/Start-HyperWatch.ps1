# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference = 'Stop'
$HyperWatchConfigModule=Join-Path $PSScriptRoot 'HyperWatch.Config.psm1'
if(-not(Test-Path -LiteralPath $HyperWatchConfigModule -PathType Leaf)){throw 'HyperWatch literal config loader is missing.'}
Import-Module $HyperWatchConfigModule -Force -ErrorAction Stop
$Root = Split-Path -Parent $PSScriptRoot
$Config = Join-Path $Root 'config\hyperwatch.env.ps1'
if (-not (Test-Path $Config -PathType Leaf)) {
    throw "HyperWatch configuration file not found: $Config"
}
Import-HyperWatchLiteralEnvConfig -Path $Config | Out-Null
if (-not $env:HYPERWATCH_NODE_EXE) { throw 'Production config does not identify the private HyperWatch Node runtime.' }
$NodeExe=[IO.Path]::GetFullPath([string]$env:HYPERWATCH_NODE_EXE)
$ExpectedNode=[IO.Path]::GetFullPath((Join-Path $Root 'runtime\node\node.exe'))
if (-not $NodeExe.Equals($ExpectedNode,[StringComparison]::OrdinalIgnoreCase)) { throw 'HyperWatch refuses to start with a machine-wide or external Node runtime.' }
if (-not (Test-Path $NodeExe -PathType Leaf)) { throw "Private Node.js executable not found: $NodeExe" }

$DataPath = if ($env:HYPERWATCH_DATA_DIR) { $env:HYPERWATCH_DATA_DIR } else { Join-Path $Root 'data' }
if (Test-Path -LiteralPath (Join-Path $DataPath '.hyperwatch-lifecycle.lock')) { throw 'Lifecycle maintenance or recovery marker is present. Runtime startup is blocked.' }
$LogDir = if ($env:HYPERWATCH_LOG_DIR) { $env:HYPERWATCH_LOG_DIR } else { Join-Path $DataPath 'logs' }
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
$BootstrapLog = Join-Path $LogDir 'hyperwatch-bootstrap.log'

# Capture every terminating startup failure after the managed log path is known,
# including security/identity preflight failures that occur before Node launches.
# Without this, a replacement collection identity can die before bootstrap.mjs and
# leave only an opaque Task Scheduler stop with no HyperWatch-owned diagnostic.
trap {
    try {
        Add-Content -Path $BootstrapLog -Value "$(Get-Date -Format o) ERROR HyperWatch launcher preflight failed: $($_.Exception.Message)"
    } catch {}
    throw
}

# Mark only the installed scheduled-task runtime so startup can prove an
# identity handoff without making ordinary Node/dev test processes touch the
# privileged collection-identity helper.
$env:HYPERWATCH_MANAGED_RUNTIME = 'true'

# Stamp the authoritative Windows token identity into the managed Node process.
# USERDOMAIN/USERNAME are environment labels and are not reliable identity proof
# for service tokens such as LocalSystem or gMSA.
$runtimeIdentity=[System.Security.Principal.WindowsIdentity]::GetCurrent()
if(-not $runtimeIdentity -or -not $runtimeIdentity.User){
    throw 'HyperWatch could not resolve the managed runtime Windows token SID.'
}
$env:HYPERWATCH_RUNTIME_SID=[string]$runtimeIdentity.User.Value
$env:HYPERWATCH_RUNTIME_ACCOUNT=[string]$runtimeIdentity.Name

# The runtime trust model grants local Administrators recovery access to protected
# configuration/backups. The collection identity itself must therefore never carry
# that role in production, including through nested group membership. Check the
# effective logon token rather than mutable account/group names.
$runtimePrincipal=[System.Security.Principal.WindowsPrincipal]::new($runtimeIdentity)
$isLocalAdministrator=$runtimePrincipal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
$testLocalSystemAllowed=(
    $runtimeIdentity.User.Value -eq 'S-1-5-18' -and
    $env:NODE_ENV -eq 'test' -and
    $env:HYPERWATCH_COLLECTION_IDENTITY_TEST_MODE -eq 'true' -and
    $env:HYPERWATCH_COLLECTOR_MODE -eq 'mock' -and
    $env:HYPERWATCH_AUTH_MODE -eq 'disabled' -and
    $env:HYPERWATCH_ALLOW_UNAUTHENTICATED_LOOPBACK -eq 'true'
)
if(-not $testLocalSystemAllowed){
    # A managed production runtime must never inherit test/fault-injection state
    # from the service account profile or machine environment. Config loading is
    # complete at this point, so scrub both inherited and config-supplied test flags.
    [Environment]::SetEnvironmentVariable('NODE_ENV','production','Process')
    foreach($item in @(Get-ChildItem Env:)){
        $name=[string]$item.Name
        if($name -match '^HYPERWATCH_(?:TEST_|.*_TEST(?:_|$)|.*_INJECT(?:_|$))'){
            [Environment]::SetEnvironmentVariable($name,$null,'Process')
        }
    }

    if($isLocalAdministrator){
        throw 'HyperWatch collection identity must not be a member of the local Administrators group. Use a dedicated least-privilege domain identity or gMSA.'
    }

    # Direct user-right assignments can bypass NTFS ACLs even when the account is
    # not an Administrator. Refuse privileges that can read/replace protected
    # recovery material or take ownership of it.
    $WhoAmIExe=Join-Path ([Environment]::GetFolderPath('System')) 'whoami.exe'
    if(-not(Test-Path -LiteralPath $WhoAmIExe -PathType Leaf)){
        throw 'whoami.exe was not found in System32; HyperWatch cannot prove the collection token is least-privilege.'
    }
    $privilegeOutput=@(& $WhoAmIExe /priv /fo csv /nh 2>$null)
    if($LASTEXITCODE -ne 0){
        throw 'HyperWatch could not inspect the collection identity token privileges.'
    }
    $privilegeText=($privilegeOutput -join [Environment]::NewLine)
    foreach($privilege in @(
        'SeBackupPrivilege',
        'SeRestorePrivilege',
        'SeTakeOwnershipPrivilege',
        'SeDebugPrivilege',
        'SeTcbPrivilege',
        'SeLoadDriverPrivilege',
        'SeAssignPrimaryTokenPrivilege',
        'SeCreateTokenPrivilege',
        'SeTrustedCredManAccessPrivilege'
    )){
        if($privilegeText -match [regex]::Escape($privilege)){
            throw "HyperWatch collection identity carries forbidden Windows privilege $privilege. Use a dedicated least-privilege domain identity or gMSA."
        }
    }
}

# Prevent same-account environment injection from preloading code before the
# runtime acquires its singleton lease and establishes the trusted helper path.
foreach($name in @('NODE_OPTIONS','NODE_PATH')){
    [Environment]::SetEnvironmentVariable($name,$null,'Process')
}

Set-Location $Root
try {
    & $NodeExe (Join-Path $Root 'src\bootstrap.mjs')
    $Code = $LASTEXITCODE
    if ($Code -ne 0) {
        Add-Content -Path $BootstrapLog -Value "$(Get-Date -Format o) ERROR HyperWatch process exited with code $Code. See hyperwatch.log for application startup/runtime details."
    }
} catch {
    $Message = "$(Get-Date -Format o) ERROR HyperWatch launcher failed: $($_.Exception.Message)"
    Add-Content -Path $BootstrapLog -Value $Message
    throw
}
exit $Code
