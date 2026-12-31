# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [Parameter(Mandatory=$true)][string]$InstallPath,
    [string]$ExpectedVersion = '',
    [switch]$ServiceRuntime,
    [switch]$RestartService,
    [switch]$RuntimeStopped,
    [switch]$CollectorStopped,
    [switch]$HostHelperStopped,
    [switch]$HelperStopped,
    [switch]$VerifyManagedGateway,
    [string]$SetupStateRoot = ''
)
$ErrorActionPreference='Stop'
function ConvertTo-HyperWatchAssertionField([string]$Value){
    return [Text.Encoding]::UTF8.GetByteCount($Value).ToString([Globalization.CultureInfo]::InvariantCulture)+':'+$Value
}
function New-HyperWatchProxyAssertion([string]$Secret,[string]$Username,[string]$UserSid,[string]$Role){
    $timestamp=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds().ToString([Globalization.CultureInfo]::InvariantCulture)
    $nonceBytes=New-Object byte[] 16
    $random=[Security.Cryptography.RandomNumberGenerator]::Create()
    try{$random.GetBytes($nonceBytes)}finally{$random.Dispose()}
    $nonce=-join @($nonceBytes|ForEach-Object{$_.ToString('x2',[Globalization.CultureInfo]::InvariantCulture)})
    $payload='HW1'+(ConvertTo-HyperWatchAssertionField $timestamp)+(ConvertTo-HyperWatchAssertionField $nonce)+
        (ConvertTo-HyperWatchAssertionField $Username)+(ConvertTo-HyperWatchAssertionField $UserSid)+(ConvertTo-HyperWatchAssertionField $Role)
    $hmac=[Security.Cryptography.HMACSHA256]::new([Text.Encoding]::UTF8.GetBytes($Secret))
    try{$signature=-join @($hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($payload))|ForEach-Object{$_.ToString('x2',[Globalization.CultureInfo]::InvariantCulture)})}
    finally{$hmac.Dispose()}
    return 'v1.'+$timestamp+'.'+$nonce+'.'+$signature
}
function New-HyperWatchReadinessHeaders([string]$Secret,$Identity){
    $username=[string]$Identity.Name;$userSid=[string]$Identity.User.Value;$role='Admin'
    return @{
        'x-hyperwatch-user'=$username
        'x-hyperwatch-user-sid'=$userSid
        'x-hyperwatch-role'=$role
        'x-hyperwatch-proxy-secret'=(New-HyperWatchProxyAssertion $Secret $username $userSid $role)
    }
}
if($VerifyManagedGateway -and (-not $ServiceRuntime -or $RuntimeStopped -or $CollectorStopped -or $HostHelperStopped -or $HelperStopped)){
    throw 'Managed gateway online verification requires all three Windows services.'
}
function Assert-HyperWatchManagedPublication($Ledger,$Manifest,[string]$InstallPath,[string]$DataPath,[string]$Origin,[string]$BundleSha256){
    if($Ledger.pendingAction -or $Ledger.packageVersion -cne $Manifest.packageVersion -or
       $Ledger.installPath -ine $InstallPath -or $Ledger.dataPath -ine $DataPath -or
       $Ledger.gateway.mode -cne 'LocalManagedWsl' -or
       $Ledger.gateway.sourceCommit -cne $Manifest.sourceCommit -or
       $Ledger.gateway.sourceCommit -cne $Manifest.gatewayOwner.sourceCommit -or
       $Ledger.gateway.sourceTree -cnotmatch '\A[0-9a-f]{40}\z' -or
       $Ledger.gateway.sourceTree -cne $Manifest.gatewayOwner.sourceTree -or
       $Ledger.gateway.bundleManifestSha256 -cne $BundleSha256 -or
       $Origin -cne (New-HyperWatchPublicationOrigin ([string]$Ledger.iis.hostName))){
        throw 'Managed gateway Setup ownership and the installed HTTPS publication do not match.'
    }
}
$HyperWatchConfigModule=Join-Path $PSScriptRoot 'HyperWatch.Config.psm1'
if(-not(Test-Path -LiteralPath $HyperWatchConfigModule -PathType Leaf)){throw 'HyperWatch literal config loader is missing.'}
Import-Module $HyperWatchConfigModule -Force -ErrorAction Stop

$InstallPath=(Resolve-Path $InstallPath).Path
if($VerifyManagedGateway){
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
    Assert-HyperWatchInstalledExecutionTrust $InstallPath
}
$ConfigPath=Join-Path $InstallPath 'config\hyperwatch.env.ps1'
$PackagePath=Join-Path $InstallPath 'package.json'
if (-not (Test-Path $ConfigPath -PathType Leaf)) { throw "HyperWatch config is missing: $ConfigPath" }
if (-not (Test-Path $PackagePath -PathType Leaf)) { throw "HyperWatch package is missing: $PackagePath" }

$package=Get-Content $PackagePath -Raw | ConvertFrom-Json
if ($ExpectedVersion -and $package.version -ne $ExpectedVersion) {
    throw "Installed version $($package.version) does not match expected version $ExpectedVersion."
}

Import-HyperWatchLiteralEnvConfig -Path $ConfigPath | Out-Null
$bind=if ($env:HYPERWATCH_BIND) { [string]$env:HYPERWATCH_BIND } else { '127.0.0.1' }
if ($bind -notin @('127.0.0.1','::1','localhost')) { throw "Built-in listener is not loopback-only: $bind" }

if(-not $env:HYPERWATCH_NODE_EXE){throw 'Installed config does not identify the private Node runtime.'}
$node=[IO.Path]::GetFullPath([string]$env:HYPERWATCH_NODE_EXE)
$expectedNode=[IO.Path]::GetFullPath((Join-Path $InstallPath 'runtime\node\node.exe'))
if(-not $node.Equals($expectedNode,[StringComparison]::OrdinalIgnoreCase)){throw 'Installed HyperWatch is not pinned to its private Node runtime.'}
if(-not (Test-Path $node -PathType Leaf)){throw 'Installed private Node runtime is missing.'}
$nodeVersion=([string](& $node --version)).Trim().TrimStart('v')
if($LASTEXITCODE -ne 0 -or $nodeVersion -ne '24.24.0'){throw "Installed private Node runtime is not the pinned 24.24.0 build. Found $nodeVersion."}
$statusRaw=& $node (Join-Path $InstallPath 'scripts\hyperwatch-lifecycle.mjs') status
if ($LASTEXITCODE -ne 0) { throw 'Lifecycle status check failed.' }
$status=$statusRaw | ConvertFrom-Json
if (-not $status.database.ok) { throw "Database health check failed: $($status.database.result)" }
if ($status.schema.current -ne 9 -or $status.schema.migrationRequired) {
    throw "Schema state is not ready: current=$($status.schema.current), migrationRequired=$($status.schema.migrationRequired)"
}
if (-not (Test-Path $status.dataDir -PathType Container)) { throw "Data directory is missing: $($status.dataDir)" }
$logDir=if ($env:HYPERWATCH_LOG_DIR) { [string]$env:HYPERWATCH_LOG_DIR } else { Join-Path $status.dataDir 'logs' }
if (-not (Test-Path $logDir -PathType Container)) { throw "Log directory is missing: $logDir" }

if($ServiceRuntime){
    $serviceRaw=& $env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $InstallPath 'scripts\Manage-HyperWatchServices.ps1') -Mode Status -InstallPath $InstallPath -StartupType Automatic
    if($LASTEXITCODE -ne 0){throw 'HyperWatch owned-service status validation failed.'}
    try{$serviceStatus=$serviceRaw | Select-Object -Last 1 | ConvertFrom-Json -ErrorAction Stop}
    catch{throw "HyperWatch owned-service status is invalid: $($_.Exception.Message)"}
    if(-not $serviceStatus.ok -or @($serviceStatus.services).Count -ne 3){throw 'HyperWatch owned-service status is incomplete.'}
    foreach($entry in @($serviceStatus.services)){
        $expectedRunning=switch([string]$entry.Name){
            'HyperWatchCore' {-not $RuntimeStopped}
            'HyperWatchCollector' {-not $CollectorStopped}
            'HyperWatchHostHelper' {-not $HostHelperStopped}
            default {throw "Unexpected HyperWatch service in status response: $($entry.Name)"}
        }
        $actualRunning=[string]$entry.State -eq 'Running'
        if($actualRunning -ne $expectedRunning){
            $expected=if($expectedRunning){'Running'}else{'Stopped'}
            throw "HyperWatch service $($entry.Name) state mismatch. Expected=$expected State=$($entry.State)"
        }
    }
}else{
foreach ($taskName in @('HyperWatch','HyperWatch Identity Helper')) {
    $task=Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction Stop
    $info=Get-ScheduledTaskInfo -TaskName $taskName -TaskPath '\' -ErrorAction Stop
    $expectedRunning=if ($taskName -eq 'HyperWatch') { -not $RuntimeStopped } else { -not $HelperStopped }
    if (($task.State -eq 'Running') -ne $expectedRunning) {
        $expectedState=if($expectedRunning){'Running'}else{'Stopped'}
        throw "$taskName state mismatch. Expected=$expectedState, State=$($task.State), LastTaskResult=$($info.LastTaskResult)"
    }
}

}

if ($RestartService) {
    if ($RuntimeStopped -or $HelperStopped -or $CollectorStopped -or $HostHelperStopped) { throw 'Restart smoke requires every managed runtime component to be running.' }
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Offline.psm1') -Force -ErrorAction Stop
    $offline=Enter-HyperWatchOffline -InstallPath $InstallPath -DataPath $status.dataDir
    Assert-HyperWatchOffline $offline
    Exit-HyperWatchOffline $offline
}

if ($RuntimeStopped -or ($ServiceRuntime -and ($CollectorStopped -or $HostHelperStopped))) {
    Write-Host 'Offline/degraded installation validation passed; prior intentionally stopped service state preserved. No full online runtime smoke is claimed.'
    exit 0
}

$port=if ($env:PORT) { [int]$env:PORT } else { 8787 }
$uri="http://127.0.0.1:$port/api/health"
$lastStatus=$null
$lastBody=''
# Managed collection-identity startup proof can consume several bounded helper
# attempts before the runtime clears its fail-closed readiness pause. Give that
# supported startup path enough time instead of falsely failing after ~7.5s.
for ($attempt=0; $attempt -lt 300; $attempt++) {
    try {
        $response=Invoke-WebRequest -Uri $uri -UseBasicParsing -TimeoutSec 3
        $lastStatus=[int]$response.StatusCode
        $lastBody=[string]$response.Content
    }
    catch {
        if ($_.Exception.Response) { $lastStatus=[int]$_.Exception.Response.StatusCode }
        else { $lastStatus=$null }
    }
    if ($lastStatus -in @(200,401)) { break }
    Start-Sleep -Milliseconds 250
}
if (-not $ServiceRuntime -and $HelperStopped) {
    # A deliberately stopped legacy identity helper must keep the runtime fail-closed.
    # Task state, package/schema, database, data and log checks above have already
    # proven the installation itself; 503 is the expected readiness boundary.
    if ($lastStatus -ne 503) {
        throw "Stopped identity helper did not hold health fail-closed. Expected HTTP=503, observed HTTP=$lastStatus"
    }
}
elseif ($env:HYPERWATCH_INSTALL_TEST_MODE -eq 'true' -and -not $ServiceRuntime) {
    if ($lastStatus -ne 200) { throw "Test-mode health endpoint did not become healthy. HTTP=$lastStatus" }
    $health=$lastBody | ConvertFrom-Json
    if (-not $health.ok -or $health.version -ne $package.version -or -not $health.database.ok) {
        throw 'Test-mode health response did not prove installed application/database usability.'
    }
}
elseif ($lastStatus -ne 401) {
    throw "Production loopback listener did not enforce authentication boundary. HTTP=$lastStatus"
}

if($ServiceRuntime){
    if(-not $env:HYPERWATCH_PROXY_SECRET){throw 'Authenticated native readiness requires the protected bridge secret.'}
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    $proxySecret=[string]$env:HYPERWATCH_PROXY_SECRET
    $ready=$false;$lastError='Native IPC not ready.'
    $watch=[Diagnostics.Stopwatch]::StartNew()
    do{
        try{
            $health=Invoke-RestMethod -Uri $uri -Headers (New-HyperWatchReadinessHeaders $proxySecret $identity) -TimeoutSec 5
            $system=Invoke-RestMethod -Uri "http://127.0.0.1:$port/api/system" -Headers (New-HyperWatchReadinessHeaders $proxySecret $identity) -TimeoutSec 15
            $identityStatus=Invoke-RestMethod -Uri "http://127.0.0.1:$port/api/settings/collection-identity" -Headers (New-HyperWatchReadinessHeaders $proxySecret $identity) -TimeoutSec 15
            $ready=$health.ok -and $health.collectionIdentityReady -and $system.services.collector.state -eq 'ready' -and
                $system.services.helper.state -eq 'ready' -and -not $identityStatus.restartRequired
            if($ready){break}
        }catch{$lastError=$_.Exception.Message}
        Start-Sleep -Milliseconds 250
    }while($watch.Elapsed.TotalSeconds -lt 75)
    Remove-Variable proxySecret -ErrorAction SilentlyContinue
    if(-not $ready){throw "Authenticated native IPC/collection readiness was not proven: $lastError"}
}

if($VerifyManagedGateway){
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Publication.psm1') -ErrorAction Stop
    if(-not $SetupStateRoot){$SetupStateRoot=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-Setup'}
    $ledgerPath=Join-Path $SetupStateRoot 'setup-state.json'
    Assert-HyperWatchStateObject $ledgerPath
    $ledger=Get-Content -LiteralPath $ledgerPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $origin=ConvertTo-HyperWatchPublicationOrigin ([string]$env:HYPERWATCH_PUBLIC_ORIGIN)
    $manifest=Get-Content -LiteralPath (Join-Path $InstallPath 'PACKAGE-MANIFEST.json') -Raw | ConvertFrom-Json
    Assert-HyperWatchManagedPublication $ledger $manifest $InstallPath $status.dataDir $origin $env:HYPERWATCH_GATEWAY_BUNDLE_SHA256
    $auth=@{UseDefaultCredentials=$true;MaximumRedirection=0;TimeoutSec=15}
    $site=Invoke-WebRequest -UseBasicParsing -Uri ($origin+'/app/') @auth
    $identity=Invoke-RestMethod -Uri ($origin+'/app/api/auth/me') @auth
    $settings=Invoke-RestMethod -Uri ($origin+'/app/api/settings/remote-access') @auth
    if([int]$site.StatusCode -ne 200 -or $identity.role -cne 'Admin' -or
       $settings.gateway.mode -cne 'local-wsl' -or $settings.gateway.installedRuntimeAvailable -ne $true){
        throw 'Authenticated HTTPS and Managed gateway readiness were not verified.'
    }
    [pscustomobject]@{managedGatewayOnlineReady=$true;httpStatus=200;browserConnectEnabled=($settings.gateway.available -eq $true);guestSessionAcceptance='required'}
}

$runtimeState=if($RuntimeStopped){'Stopped'}else{'Running'}
$helperState=if($HelperStopped){'Stopped'}else{'Running'}
$owner=if($ServiceRuntime){'Windows services'}else{'legacy scheduled tasks'}
Write-Host ("HyperWatch installation self-test passed. Version={0}, schema=9, listener={1}:{2}, runtime={3}, helper={4}, owner={5}." -f $package.version,$bind,$port,$runtimeState,$helperState,$owner)
