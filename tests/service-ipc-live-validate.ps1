# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest

$RepoRoot=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
    throw 'Service IPC validation requires an elevated Windows runner.'
}
$serviceNames=@('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')
foreach($name in $serviceNames){
    if(Get-Service -Name $name -ErrorAction SilentlyContinue){
        throw "Service IPC validation host is occupied by $name; refusing to mutate it."
    }
}

$fixture=Join-Path $env:RUNNER_TEMP ('hyperwatch-service-ipc-'+[guid]::NewGuid().ToString('N'))
$root=Join-Path $fixture 'app'
$data=Join-Path $fixture 'data'
$log=Join-Path $data 'logs'
$PowerShellExe=Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
$IcaclsExe=Join-Path ([Environment]::GetFolderPath('System')) 'icacls.exe'
$servicesInstalled=$false
$vaultCreated=$false
$vault=Join-Path $env:ProgramData 'HyperWatch-CollectorVault'
$slowJob=$null

function Invoke-Checked([string]$File,[string[]]$Arguments,[string]$Failure){
    & $File @Arguments | Out-Host
    if($LASTEXITCODE -ne 0){throw "$Failure Exit=$LASTEXITCODE"}
}
function Get-FreePort {
    $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    try{$listener.Start();return [int]$listener.LocalEndpoint.Port}finally{$listener.Stop()}
}
function Wait-Service([string]$Name,[System.ServiceProcess.ServiceControllerStatus]$State,[int]$Seconds=20){
    $service=Get-Service -Name $Name -ErrorAction Stop
    $service.WaitForStatus($State,[TimeSpan]::FromSeconds($Seconds))
}
function Stop-OwnedServices {
    foreach($name in @('HyperWatchCore','HyperWatchHostHelper','HyperWatchCollector')){
        try{
            $service=Get-Service -Name $name -ErrorAction SilentlyContinue
            if($service -and $service.Status -ne 'Stopped'){
                Stop-Service -Name $name -Force -ErrorAction Stop
                $service=Get-Service -Name $name -ErrorAction Stop
                $service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(20))
            }
        }catch{}
    }
}
function ConvertTo-ServiceIpcAssertionField([string]$Value){
    return [Text.Encoding]::UTF8.GetByteCount($Value).ToString([Globalization.CultureInfo]::InvariantCulture)+':'+$Value
}
function New-ServiceIpcRequestHeaders($Headers){
    $requestHeaders=@{};foreach($key in $Headers.Keys){$requestHeaders[$key]=$Headers[$key]}
    $timestamp=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds().ToString([Globalization.CultureInfo]::InvariantCulture)
    $nonceBytes=New-Object byte[] 16;$random=[Security.Cryptography.RandomNumberGenerator]::Create()
    try{$random.GetBytes($nonceBytes)}finally{$random.Dispose()}
    $nonce=-join @($nonceBytes|ForEach-Object{$_.ToString('x2',[Globalization.CultureInfo]::InvariantCulture)})
    $payload='HW1'+(ConvertTo-ServiceIpcAssertionField $timestamp)+(ConvertTo-ServiceIpcAssertionField $nonce)+
        (ConvertTo-ServiceIpcAssertionField ([string]$Headers['x-hyperwatch-user']))+
        (ConvertTo-ServiceIpcAssertionField ([string]$Headers['x-hyperwatch-user-sid']))+
        (ConvertTo-ServiceIpcAssertionField ([string]$Headers['x-hyperwatch-role']))
    $hmac=[Security.Cryptography.HMACSHA256]::new([Text.Encoding]::UTF8.GetBytes([string]$Headers['x-hyperwatch-proxy-secret']))
    try{$signature=-join @($hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($payload))|ForEach-Object{$_.ToString('x2',[Globalization.CultureInfo]::InvariantCulture)})}
    finally{$hmac.Dispose()}
    $requestHeaders['x-hyperwatch-proxy-secret']='v1.'+$timestamp+'.'+$nonce+'.'+$signature
    return $requestHeaders
}

try{
    New-Item -ItemType Directory -Path $root,$data,$log -Force | Out-Null
    foreach($dir in @('collector','config','iis','public','scripts','services','src')){
        Copy-Item -LiteralPath (Join-Path $RepoRoot $dir) -Destination $root -Recurse -Force
    }
    Copy-Item -LiteralPath (Join-Path $RepoRoot 'package.json') -Destination $root -Force
    # Explicitly synthetic, disposable slow-work fixture. No real target is
    # contacted and no production delay/bypass switch is added to the package.
    $workerPath=Join-Path $root 'src\collector-service-worker.mjs'
    $workerText=[IO.File]::ReadAllText($workerPath)
    $entry="export async function executeCollectorWorkerRequest(operation,payload){"
    if(-not $workerText.Contains($entry)){throw 'Slow Collector fixture could not identify worker entry'}
    $slow=@'
    if(operation==='TestTarget' && payload.endpoint==='slow-collector.example.invalid'){
      await new Promise(resolve=>setTimeout(resolve,65000));
      return {ok:false,collectionError:'Synthetic slow-collector fixture; no live target acceptance'};
    }
'@
    [IO.File]::WriteAllText($workerPath,$workerText.Replace($entry,$entry+"`n"+$slow),[Text.UTF8Encoding]::new($false))

    $runtimeNode=Join-Path $root 'runtime\node\node.exe'
    New-Item -ItemType Directory -Path (Split-Path -Parent $runtimeNode) -Force | Out-Null
    $nodeSource=[IO.Path]::GetFullPath([string](Get-Command node.exe -ErrorAction Stop).Source)
    $nodeVersion=([string](& $nodeSource --version)).Trim()
    if($LASTEXITCODE -ne 0 -or $nodeVersion -ne 'v24.24.0'){throw "Service IPC validation requires Node v24.24.0. Found $nodeVersion"}
    Copy-Item -LiteralPath $nodeSource -Destination $runtimeNode -Force

    $serviceHost=Join-Path $root 'runtime\service\HyperWatch.ServiceHost.exe'
    New-Item -ItemType Directory -Path (Split-Path -Parent $serviceHost) -Force | Out-Null
    $csc=@(
        (Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'),
        (Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe')
    )|Where-Object{Test-Path $_ -PathType Leaf}|Select-Object -First 1
    if(-not $csc){throw '.NET Framework C# compiler is unavailable for the service IPC proof.'}
    & $csc /nologo /target:winexe /platform:x64 /optimize+ "/out:$serviceHost" /reference:System.dll /reference:System.Core.dll /reference:System.ServiceProcess.dll (Join-Path $root 'services\HyperWatch.ServiceHost.cs')
    if($LASTEXITCODE -ne 0 -or -not(Test-Path $serviceHost -PathType Leaf)){throw 'Service IPC fixture host compilation failed.'}

    $port=Get-FreePort
    $proxySecret='service-ipc-proof-0123456789abcdef0123456789abcdef'
    $configPath=Join-Path $root 'config\hyperwatch.env.ps1'
    @(
        '$env:HYPERWATCH_COLLECTOR_MODE = ''powershell''',
        '$env:HYPERWATCH_BIND = ''127.0.0.1''',
        ('$env:PORT = '''+$port+''''),
        '$env:HYPERWATCH_SEED_DEMO = ''false''',
        '$env:HYPERWATCH_AUTH_MODE = ''windows-proxy''',
        '$env:HYPERWATCH_GROUP_SOURCE = ''bridge-role''',
        ('$env:HYPERWATCH_PROXY_SECRET = '''+$proxySecret+''''),
        ('$env:HYPERWATCH_DATA_DIR = '''+($data.Replace("'","''"))+''''),
        ('$env:HYPERWATCH_LOG_DIR = '''+($log.Replace("'","''"))+''''),
        ('$env:HYPERWATCH_NODE_EXE = '''+($runtimeNode.Replace("'","''"))+''''),
        '$env:HYPERWATCH_MONITORING_CAPABILITIES = ''standalone'''
    ) | Set-Content -LiteralPath $configPath -Encoding UTF8

    $oldData=$env:HYPERWATCH_DATA_DIR
    $oldConfig=$env:HYPERWATCH_CONFIG_PATH
    try{
        $env:HYPERWATCH_DATA_DIR=$data
        $env:HYPERWATCH_CONFIG_PATH=$configPath
        $prepareRaw=& $runtimeNode (Join-Path $root 'scripts\hyperwatch-lifecycle.mjs') prepare
        if($LASTEXITCODE -ne 0){throw 'Service IPC lifecycle preparation failed.'}
        $prepare=$prepareRaw|Select-Object -Last 1|ConvertFrom-Json
        if($prepare.schema.current -ne 9 -or $prepare.schema.migrationRequired){throw 'Service IPC fixture did not prepare schema 9.'}
    }finally{
        $env:HYPERWATCH_DATA_DIR=$oldData
        $env:HYPERWATCH_CONFIG_PATH=$oldConfig
    }

    $manager=Join-Path $root 'scripts\Manage-HyperWatchServices.ps1'
    $installRaw=& $PowerShellExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $manager -Mode Install -InstallPath $root -StartupType Manual
    if($LASTEXITCODE -ne 0){throw 'Service IPC fixture registration failed.'}
    $install=$installRaw|Select-Object -Last 1|ConvertFrom-Json
    if(-not $install.ok -or @($install.services).Count -ne 3){throw 'Service IPC fixture did not register all three services.'}
    $servicesInstalled=$true

    $core=@($install.services|Where-Object{$_.Name -eq 'HyperWatchCore'})[0]
    $collector=@($install.services|Where-Object{$_.Name -eq 'HyperWatchCollector'})[0]
    if(-not $core.ServiceSid -or -not $collector.ServiceSid){throw 'Service IPC fixture did not return Core and Collector service SIDs.'}

    Invoke-Checked $IcaclsExe @($root,'/grant',("*$($core.ServiceSid):(OI)(CI)(RX)"),("*$($collector.ServiceSid):(OI)(CI)(RX)"),'*S-1-5-18:(OI)(CI)(RX)','/T','/C') 'Unable to grant service fixture package access.'
    Invoke-Checked $IcaclsExe @($data,'/grant',("*$($core.ServiceSid):(OI)(CI)(M)"),'*S-1-5-18:(OI)(CI)(F)','/T','/C') 'Unable to grant Core data access.'
    if(Test-Path -LiteralPath $vault){throw 'Occupied Collector vault; refusing test adoption'}
    $vaultCreated=$true
    Invoke-Checked $PowerShellExe @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $root 'scripts\Manage-HyperWatchCollectorVault.ps1'),'-Mode','Ensure') 'Unable to initialize disposable Collector vault.'

    Start-Service -Name 'HyperWatchCollector' -ErrorAction Stop
    Wait-Service 'HyperWatchCollector' ([System.ServiceProcess.ServiceControllerStatus]::Running)
    Start-Service -Name 'HyperWatchHostHelper' -ErrorAction Stop
    Wait-Service 'HyperWatchHostHelper' ([System.ServiceProcess.ServiceControllerStatus]::Running)
    Start-Service -Name 'HyperWatchCore' -ErrorAction Stop
    Wait-Service 'HyperWatchCore' ([System.ServiceProcess.ServiceControllerStatus]::Running)

    $headers=@{
        'x-hyperwatch-user'='HYPERWATCH-TEST\admin'
        'x-hyperwatch-user-sid'='S-1-5-21-100-200-300-1101'
        'x-hyperwatch-role'='Admin'
        'x-hyperwatch-proxy-secret'=$proxySecret
    }
    $status=$null;$last=''
    $watch=[Diagnostics.Stopwatch]::StartNew()
    do{
        try{
            $status=Invoke-RestMethod -Method Get -Uri ("http://127.0.0.1:$port/api/system") -Headers (New-ServiceIpcRequestHeaders $headers) -TimeoutSec 5
            if($status.services.mode -eq 'services' -and $status.services.collector.state -eq 'ready' -and $status.services.helper.state -eq 'ready'){break}
            $last='service status was not ready'
        }catch{$last=$_.Exception.Message}
        Start-Sleep -Milliseconds 250
    }while($watch.Elapsed.TotalSeconds -lt 25)
    if(-not $status){throw "HyperWatch Core did not expose service IPC status. Last=$last"}
    if($status.services.mode -ne 'services'){throw 'HyperWatch Core did not enter service-managed status mode.'}
    if($status.services.core.state -ne 'ready'){throw 'HyperWatch Core service status is not ready.'}
    if($status.services.collector.state -ne 'ready'){throw "Collector IPC status failed: $($status.services.collector.error)"}
    if($status.services.helper.state -ne 'ready'){throw "Host Helper IPC status failed: $($status.services.helper.error)"}
    if([string]::IsNullOrWhiteSpace([string]$status.services.collector.sid)){throw 'Collector IPC status omitted the runtime SID.'}
    if([string]::IsNullOrWhiteSpace([string]$status.services.helper.sid)){throw 'Host Helper IPC status omitted the runtime SID.'}
    if($status.vault.state -ne 'ready'){throw 'Actual Collector vault status is not ready before slow work'}
    $slowJob=Start-Job -ArgumentList $port,(New-ServiceIpcRequestHeaders $headers) -ScriptBlock {
      param($Port,$Headers)
      Invoke-RestMethod -Method Post -Uri ("http://127.0.0.1:$Port/api/targets/test") -Headers $Headers -ContentType 'application/json' -Body '{"targetType":"standalone","endpoint":"slow-collector.example.invalid","authenticationMode":"integrated"}' -TimeoutSec 100
    }
    $samples=@();$busy=$false
    $concurrentWatch=[Diagnostics.Stopwatch]::StartNew()
    while($concurrentWatch.Elapsed.TotalSeconds -lt 12){
      $sampleWatch=[Diagnostics.Stopwatch]::StartNew()
      $sample=Invoke-RestMethod -Method Get -Uri ("http://127.0.0.1:$port/api/system") -Headers (New-ServiceIpcRequestHeaders $headers) -TimeoutSec 7
      if($sample.services.collector.state -eq 'busy'){
        if($sample.vault.state -ne 'ready'){throw 'Slow collection starved authenticated health/vault operations'}
        $samples+=@{elapsedMs=$sampleWatch.ElapsedMilliseconds;collector=$sample.services.collector.state;vault=$sample.vault.state}
        $busy=$true
        if($samples.Count -ge 3){break}
      }
      Start-Sleep -Milliseconds 150
    }
    if(-not $busy -or $samples.Count -lt 3){throw 'Collector failed to report responsive Busy status during slow work'}
    $null=Wait-Job -Job $slowJob -Timeout 90
    if($slowJob.State -ne 'Completed'){throw 'Slow collection did not complete within its existing deadline'}
    $slowResult=Receive-Job -Job $slowJob -ErrorAction Stop
    if($slowResult.ok -ne $false -or $slowResult.collectionError -notlike 'Synthetic slow-collector fixture*'){throw 'Slow fixture result was lost or misrepresented'}
    Remove-Job -Job $slowJob;$slowJob=$null
    $after=Invoke-RestMethod -Method Get -Uri ("http://127.0.0.1:$port/api/system") -Headers (New-ServiceIpcRequestHeaders $headers) -TimeoutSec 7
    if($after.services.collector.state -ne 'ready' -or $after.vault.state -ne 'ready'){throw 'Collector failed to return to Ready after work'}
    Write-Host ('Slow-work concurrency proof: '+($samples|ConvertTo-Json -Compress))

    $probePath=Join-Path $root 'unmanaged-ipc-probe.mjs'
    @'
import {callHyperWatchService} from './src/service-ipc.mjs';
try {
  await callHyperWatchService('collector','Status',{}, {timeoutMs:1500});
  process.exit(9);
} catch {
  process.exit(0);
}
'@ | Set-Content -LiteralPath $probePath -Encoding UTF8
    Push-Location $root
    try{& $runtimeNode $probePath;$probeExit=[int]$LASTEXITCODE;$global:LASTEXITCODE=0}finally{Pop-Location}
    if($probeExit -ne 0){throw 'An unmanaged elevated Node process was accepted by the protected Collector pipe.'}

    Write-Host "HyperWatch service IPC live validation passed. Core=$($core.ServiceSid) Collector=$($status.services.collector.sid) Helper=$($status.services.helper.sid)"
}finally{
    if($slowJob){Stop-Job -Job $slowJob;Remove-Job -Job $slowJob -Force}
    Stop-OwnedServices
    if($vaultCreated -and (Test-Path -LiteralPath $vault)){
      & $PowerShellExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $root 'scripts\Manage-HyperWatchCollectorVault.ps1') -Mode Remove|Out-Host
      if($LASTEXITCODE -ne 0){throw 'Disposable Collector vault cleanup failed; preserving service ownership for recovery'}
    }
    if($servicesInstalled){
        try{
            & $PowerShellExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $root 'scripts\Manage-HyperWatchServices.ps1') -Mode Remove -InstallPath $root -StartupType Manual | Out-Null
        }catch{}
    }
    foreach($name in $serviceNames){
        try{
            $key="HKLM:\SYSTEM\CurrentControlSet\Services\$name"
            if(Test-Path -LiteralPath $key){
                $image=[string](Get-ItemProperty -LiteralPath $key -ErrorAction Stop).ImagePath
                if($image -like ('*'+$fixture+'*')){& (Join-Path ([Environment]::GetFolderPath('System')) 'sc.exe') delete $name | Out-Null}
            }
        }catch{}
    }
    Remove-Item -LiteralPath $fixture -Recurse -Force -ErrorAction SilentlyContinue
}
