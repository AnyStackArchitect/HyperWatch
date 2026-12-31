# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Runs the shipped Restore from its last check before a change to its end. The
# services, the gateway and the lifecycle command exist only in this process.
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\scripts\Restore-HyperWatchBackup.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Production restore did not parse.'}
foreach($function in @($ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -cin
    @('ConvertTo-HyperWatchPsLiteral','Set-HyperWatchEnvAssignment','Test-HyperWatchHostConfigName','Get-HyperWatchHostConfigNames','Set-HyperWatchCoreOnlyConfig','Write-HyperWatchRestoredGatewayOwnership')},$true))){
    . ([scriptblock]::Create($function.Extent.Text))
}
$main=@($ast.EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.TryStatementAst]})[-1].Body.Statements
$texts=@($main|ForEach-Object {$_.Extent.Text})
$first=@(0..($texts.Count-1)|Where-Object {$texts[$_] -clike '$readyRaw=*' -or $texts[$_] -clike '$replacesFailedRestore=*'})[0]
if($texts[-1] -cne '$result | ConvertTo-Json -Depth 8 -Compress' -or -not $first){throw 'The production restore transaction was not found.'}
$transaction=[scriptblock]::Create($texts[$first..($texts.Count-1)] -join "`n")

$folder=Join-Path ([IO.Path]::GetTempPath()) ('hw-restore-'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $folder
$ConfigPath=Join-Path $folder 'hyperwatch.env.ps1';$setupLedgerPath=Join-Path $folder 'setup-state.json'
$digest='c'*64
$gatewayLines="`$env:HYPERWATCH_GATEWAY_MODE = 'LocalManagedWsl'`r`n`$env:HYPERWATCH_GATEWAY_BUNDLE_SHA256 = '$digest'`r`n`$env:HYPERWATCH_GATEWAY_STARTUP = 'open'`r`n"
$hostLines="`$env:PORT = '8080'`r`n`$env:HYPERWATCH_SECRET_KEY = 'target'`r`n"
function Record([string]$Event){$script:events+=,$Event}
function Get-Config{[IO.File]::ReadAllText($ConfigPath)}
function Get-State([string]$Name){@($script:states|Where-Object Name -ceq $Name)[0]}

function Fixture-Node {
    $global:LASTEXITCODE=0;$command=[string]$args[1]
    if($command -ceq 'status'){
        $ok=$script:databaseOk
        return (@{database=@{ok=$ok;result=$(if($ok){'ready'}else{'fixture database is damaged'})};schema=@{current=12;migrationRequired=$false};lifecycle=@{lastRestore=$script:lastRestore}}|ConvertTo-Json -Depth 5 -Compress)
    }
    Record $command
    if($command -ceq 'restore'){
        $script:configDuringRestore=Get-Config
        if($script:restore -cne 'succeeded'){
            if($script:restore -cne 'unrecorded'){$script:lastRestore=@{status=$script:restore;at=[DateTimeOffset]::UtcNow.ToString('o');source='requested';snapshotSource='staged'}}
            if($script:damageConfig){[IO.File]::AppendAllText($ConfigPath,"# changed`r`n")}
            $global:LASTEXITCODE=1;return
        }
        [IO.File]::WriteAllText($ConfigPath,"`$env:PORT = '9090'`r`n`$env:HYPERWATCH_SECRET_KEY = 'source'`r`n`$env:HYPERWATCH_SOURCE_ONLY = 'yes'`r`n")
        return '{"restoreId":"fixture"}'
    }
    if($command -ceq 'mark-restore-validation-failed'){$script:marked=[string]$args[4];return '{"status":"failed-post-restore-validation"}'}
}
function Fixture-SelfTest {Record 'self-test';$global:LASTEXITCODE=$(if($script:selfTestFails){1}else{0})}
function Test-HyperWatchServicesDisabledByRestore {param($InstallPath,$DataPath) $false}
function Resolve-HyperWatchDisabledServices {param($InstallPath,$DataPath,$Action)}
# Only the copied package is there. It stays while a running service may use it.
function Get-HyperWatchStagedGatewayInbox {if($script:residue -and $script:copied){'inbox'}}
function Remove-HyperWatchStagedGatewayPackage {param($Lease,$InstallPath)
    if(-not (Get-HyperWatchStagedGatewayInbox) -or (@($script:states|Where-Object Running).Count -and (Get-Config) -match 'LocalManagedWsl')){return $false}
    Record 'remove-copy';$script:residue=$false;$true
}
function Test-HyperWatchGatewayResidue {$script:residue}
function Assert-HyperWatchNoGatewayResidue {if($script:residue){throw 'fixture residue'}}
function Get-HyperWatchOwnedServiceState {param($Definition,$InstallPath)[pscustomobject]@{Running=(Get-State $Definition.Name).Running}}
function Start-HyperWatchFailedHostHelper {param($InstallPath)$false}
function Invoke-HyperWatchGatewayRemoval {
    param($Lease,$InstallPath,$SetupStateRoot)
    if(-not $script:residue){return [pscustomobject]@{gatewayRemoved=$false;coreBefore=$null}}
    # The real removal starts Core once and leaves the gateway to be built again.
    $core=Get-State 'HyperWatchCore';$before=$core.Running
    Record 'remove-gateway';$script:residue=$false;$core.Running=$false
    [IO.File]::WriteAllText($ConfigPath,(Get-Config).Replace("'open'","'install'"))
    [pscustomobject]@{gatewayRemoved=$true;coreBefore=[pscustomobject]@{Name='HyperWatchCore';Running=$before}}
}
function Enter-HyperWatchOffline {
    param($InstallPath,$DataPath)
    Record 'offline'
    if($script:offlineFails){throw 'Runtime quiescence was not proven.'}
    [pscustomobject]@{Closed=$false;Mode='services';States=$script:states}
}
function Assert-HyperWatchOffline {param($Lease)}
function Exit-HyperWatchOffline {
    param($Lease,[switch]$KeepStopped)
    $Lease.Closed=$true
    if($KeepStopped){Record 'keep-stopped';return}
    $running=@($Lease.States|Where-Object {$_.Running}|ForEach-Object {$_.Name.Substring(10)})
    $script:ledgerAtStart=[IO.File]::ReadAllText($setupLedgerPath)
    if($script:startFails){throw 'Runtime state restoration failed; managed services were disabled and stopped.'}
    Record ('start '+($running -join '+'))
}
function Resume-HyperWatchCoreAfterLifecycle {param($Before,$InstallPath) if($Before.Name -cne 'HyperWatchCore'){throw 'wrong service'};Record 'start-core'}
function Suspend-HyperWatchCoreForLifecycle {param($Lease,$InstallPath,[switch]$Reacquire) Record 'stop-core'}
function Assert-HyperWatchSingleLinkRegularFile {param($Path,$Label)}
function Assert-HyperWatchConfigExecutionTrust {param($Path,$ServiceSid)}
function Set-HyperWatchExactRestoredConfigAcl {param($Path,$CoreServiceSid)}
function Test-HyperWatchBackupSource {param($RecordedPath,$RequestedPath) $RecordedPath -ceq $RequestedPath}
function Publish-HyperWatchGatewaySelection {
    param($Receipt,$Lease,$InstallPath,$SetupStateRoot,[switch]$FreshProvisioning)
    Record 'publish-gateway'
    [IO.File]::WriteAllText($ConfigPath,((Get-Config) -replace '(?m)^\$env:HYPERWATCH_GATEWAY_.*\r?\n','')+$gatewayLines.Replace("'open'","'install'"))
    [pscustomobject]@{journal=(Join-Path $folder 'journal.json')}
}
function Get-WinEvent {[CmdletBinding()]param($LogName,$MaxEvents) [pscustomobject]@{RecordId=1}}
function Write-Host {param($Object) $script:said+=,[string]$Object}
function Wait-HyperWatchGatewayActivation {param($InstallPath,$SelectionView,$AfterRecordId,$SetupStateRoot) Record 'gateway-started'}
function Get-HyperWatchManagedMaintenanceSelection {param($Lease,$PackageRoot,$InstallPath,$SetupStateRoot,[switch]$InstalledOnly) 'selection'}
function Get-HyperWatchGatewaySelectionView {param($Receipt) $freshGatewayView}
function Assert-HyperWatchStateObject {param($Path,$Readers)}
function Write-HyperWatchStateJson {param($Path,$Value) [IO.File]::WriteAllText($Path,($Value|ConvertTo-Json -Depth 6 -Compress))}

$InstallPath=Join-Path $PSScriptRoot '..';$DataPath='data';$SetupStateRoot='setup';$BackupPath='staged';$RequestedBackupPath='requested';$accessGroupRecoveryPath=$null
$node='Fixture-Node';$PowerShellExe='Fixture-SelfTest';$lifecycle='lifecycle';$selfTest='self-test';$serviceRuntime=$true;$installedServiceSid='S-1-5-80-1'
$definitions=@('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper'|ForEach-Object {[pscustomobject]@{Name=$_}})
function Invoke-Restore([string]$Config,[bool]$Residue,[string]$Restore='succeeded',[switch]$WithGateway,[switch]$DatabaseFails,[switch]$OfflineFails,[switch]$StartFails,[switch]$SelfTestFails,[switch]$DamageConfig,[switch]$Copied,[string[]]$Running=@('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')){
    [IO.File]::WriteAllText($ConfigPath,$Config);[IO.File]::WriteAllText($setupLedgerPath,'{"packageVersion":"1.3.9"}')
    $script:events=@();$script:said=@();$script:residue=$Residue;$script:restore=$Restore;$script:lastRestore=$null;$script:marked=$null;$script:ledgerAtStart=$null;$script:configDuringRestore=$null
    $script:databaseOk=-not $DatabaseFails;$script:offlineFails=$OfflineFails;$script:startFails=$StartFails;$script:selfTestFails=$SelfTestFails;$script:damageConfig=$DamageConfig
    $script:copied=$Copied;$script:states=@($definitions|ForEach-Object {[pscustomobject]@{Name=$_.Name;Running=($_.Name -cin $Running);StartMode='Auto';ServiceSid='S-1-5-80-1'}})
    $HyperWatchLifecycleLease=[pscustomobject]@{};$HyperWatchLifecycleLease|Add-Member ScriptMethod ReleaseForActivation {Record 'release'}
    $validation=[pscustomobject]@{gatewayRecovery=[bool]$WithGateway;winRmRecoveryTargets=@()}
    $freshGatewaySelection=$(if($WithGateway){'receipt'});$gatewayPublication=$null
    $freshGatewayView=[pscustomobject]@{sourceCommit=('a'*40);sourceTree=('b'*40);bundleManifestSha256=$digest}
    $setupLedger=[IO.File]::ReadAllText($setupLedgerPath)|ConvertFrom-Json;$setupLedgerHash=(Get-FileHash -LiteralPath $setupLedgerPath -Algorithm SHA256).Hash
    $preRestoreConfigHash=(Get-FileHash -LiteralPath $ConfigPath -Algorithm SHA256).Hash
    # The shipped script has loaded the configuration by now.
    $saved=@{};foreach($name in @('HYPERWATCH_GATEWAY_MODE','PORT')){$saved[$name]=[Environment]::GetEnvironmentVariable($name,'Process')}
    $hostBootstrap=@{}
    foreach($match in [regex]::Matches($Config,"(?m)^\`$env:([A-Z0-9_]+) = '([^']*)'")){
        if($match.Groups[1].Value -cne 'HYPERWATCH_SECRET_KEY'){$hostBootstrap[$match.Groups[1].Value]=[pscustomobject]@{Name=$match.Groups[1].Value;Present=$true;Value=$match.Groups[2].Value}}
    }
    $env:HYPERWATCH_GATEWAY_MODE=[string]$hostBootstrap['HYPERWATCH_GATEWAY_MODE'].Value
    $previousTests=$env:HYPERWATCH_TEST_FAIL_RESTORE_POST_START;$env:HYPERWATCH_TEST_FAIL_RESTORE_POST_START=$null
    try{$null=. $transaction;$failure=''}catch{$failure=$_.Exception.Message}finally{
        foreach($name in $saved.Keys){[Environment]::SetEnvironmentVariable($name,$saved[$name],'Process')};$env:HYPERWATCH_TEST_FAIL_RESTORE_POST_START=$previousTests
    }
    $script:failure=$failure;$script:sequence=$script:events -join ',';$script:config=Get-Config;$script:ledger=[IO.File]::ReadAllText($setupLedgerPath)|ConvertFrom-Json
}
$cases=0
function Check($Condition,[string]$Message){if(-not $Condition){throw ("$Message`nfailure=$failure`nevents=$sequence`nconfig=$config")};$script:cases++}
function Test-CoreOnly{$config -match "HYPERWATCH_GATEWAY_MODE = 'CoreOnly'" -and $config -notmatch 'GATEWAY_(BUNDLE|STARTUP)' -and $config -match "PORT = '8080'"}
$gatewayHost=$hostLines+$gatewayLines;$note='The local gateway had already been removed, so browser RDP is off'
try{
    Invoke-Restore $gatewayHost $true
    Check ($failure -ceq '' -and (Test-CoreOnly) -and $config -match "'source'" -and $config -notmatch 'SOURCE_ONLY' -and $sequence -ceq 'remove-gateway,offline,restore,release,start HyperWatchCore+HyperWatchCollector+HyperWatchHostHelper'.Replace('HyperWatch','')+',self-test') 'A backup without a gateway did not replace the application on a server with a gateway.'

    # HyperWatch has to run again after a failed restore, also without its gateway.
    foreach($status in 'failed-pre-apply','failed-rolled-back'){
        Invoke-Restore $gatewayHost $true $status
        Check ($failure -match 'prior runtime state will be restored' -and $failure.Contains($note) -and (Test-CoreOnly) -and $config -match "'target'" -and $sequence -ceq 'remove-gateway,offline,restore,release,start Core+Collector+HostHelper') "HyperWatch did not start again after $status."
        Check ($configDuringRestore -match "LocalManagedWsl" -and $configDuringRestore -match "'install'") 'The backup that Restore makes first would not contain the gateway.'
    }
    Invoke-Restore $gatewayHost $true 'unrecorded'
    Check ($failure -match 'without proven rollback' -and $config -match 'LocalManagedWsl' -and $sequence -clike '*,keep-stopped') 'HyperWatch started after a rollback that nobody confirmed.'
    Invoke-Restore $gatewayHost $true 'failed-rolled-back' -DamageConfig
    Check ($failure -match 'could not re-establish trusted config ACLs' -and $config -match 'LocalManagedWsl' -and $sequence -clike '*,keep-stopped') 'HyperWatch started with a configuration that changed.'
    Invoke-Restore $gatewayHost $true 'failed-pre-apply' -StartFails
    Check ($failure -match 'rejected before application' -and $failure -match 'managed services were disabled and stopped') 'The failure does not say that HyperWatch is not running.'

    # An earlier attempt can have removed the gateway already.
    Invoke-Restore $gatewayHost $false
    Check ($failure -ceq '' -and (Test-CoreOnly)) 'The restored application still looks for a gateway that is gone.'
    Invoke-Restore $gatewayHost $false 'failed-pre-apply'
    Check ($failure.Contains($note) -and (Test-CoreOnly) -and $sequence -ceq 'offline,restore,release,start Core+Collector+HostHelper') 'A failed restore left a gateway selected that is gone.'

    # A Setup that was cut off after the removal had stopped Core itself. Restore
    # then starts it, unless an administrator had stopped everything.
    foreach($copied in $false,$true){
        $helper='HyperWatchHostHelper';$removal=if($copied){'remove-gateway,'}else{''}
        Invoke-Restore $gatewayHost $copied -Copied:$copied -Running $helper
        Check ($failure -ceq '' -and (Test-CoreOnly) -and $sequence -ceq ($removal+'offline,restore,release,start Core+HostHelper,self-test')) 'Core stayed stopped after the restore.'
        Invoke-Restore $gatewayHost $copied 'failed-rolled-back' -Copied:$copied -Running $helper
        Check ($failure.Contains($note) -and (Test-CoreOnly) -and $sequence -ceq ($removal+'offline,restore,release,start Core+HostHelper')) 'Core stayed stopped after a failed restore.'
        Invoke-Restore $gatewayHost $copied -Copied:$copied -Running @()
        Check ($failure -ceq '' -and (Test-CoreOnly) -and $said.Count -eq 1 -and $said[0] -clike 'Restore preserved the intentionally stopped runtime*' -and $sequence -ceq ($removal.Replace('gateway','copy')+'offline,restore,release,start ,self-test')) 'Restore started a HyperWatch that an administrator stopped.'
    }
    Invoke-Restore $gatewayHost $true -Running 'HyperWatchHostHelper'
    Check ($failure -ceq '' -and $sequence -ceq 'remove-gateway,offline,restore,release,start HostHelper,self-test') 'An administrator had stopped Core, and its gateway was there.'
    # Setup was cut off while it copied the package of a first gateway.
    Invoke-Restore $hostLines $true -Copied
    Check ($failure -ceq '' -and $config -notmatch 'GATEWAY_MODE' -and $sequence -ceq 'remove-copy,offline,restore,release,start Core+Collector+HostHelper,self-test') 'HyperWatch did not run on after the copy was removed.'

    # A server without a local gateway keeps its configuration, byte for byte.
    $external=$hostLines+"`$env:HYPERWATCH_GATEWAY_MODE = 'External'`r`n"
    foreach($text in $hostLines,$external){
        Invoke-Restore $text $false 'failed-rolled-back'
        Check ($failure -ceq 'Restore failed; application rollback and original config ACLs were verified; prior runtime state will be restored.' -and $config -ceq $text) 'A server without a local gateway changed.'
    }
    Invoke-Restore $external $false
    Check ($failure -ceq '' -and $config -match "GATEWAY_MODE = 'External'") 'An external gateway was not kept.'

    # Repair needs the ledger entry when the restored application fails its checks.
    Invoke-Restore $hostLines $false -WithGateway
    $started=$ledgerAtStart|ConvertFrom-Json
    Check ($failure -ceq '' -and $started.gateway.phase -ceq 'native-starting' -and $ledger.gateway.phase -ceq 'runtime-started-acceptance-required' -and $ledger.gateway.bundleManifestSha256 -ceq $digest -and $sequence -ceq 'offline,restore,publish-gateway,release,start Core+Collector+HostHelper,gateway-started,self-test') 'The restored gateway is not in the Setup ledger.'
    Invoke-Restore $hostLines $false -WithGateway -SelfTestFails
    Check ($failure -match 'failed post-restore validation' -and $marked -and $ledger.gateway.mode -ceq 'LocalManagedWsl' -and $ledger.gateway.phase -ceq 'native-starting' -and $sequence -clike '*,stop-core,offline,mark-restore-validation-failed,keep-stopped') 'Repair could not recognize the gateway of a restore that failed its checks.'

    # Nothing may change when the restore cannot start.
    Invoke-Restore $gatewayHost $true -DatabaseFails
    Check ($failure -match 'fixture database is damaged' -and $failure -match 'Nothing was changed' -and $sequence -ceq '' -and $config -ceq $gatewayHost) 'A restore that cannot be undone removed the gateway.'
    Invoke-Restore $gatewayHost $true -OfflineFails
    Check ($failure -match 'nothing was restored' -and $failure -match 'quiescence was not proven' -and $failure.Contains($note) -and (Test-CoreOnly) -and $sequence -ceq 'remove-gateway,offline,release,start-core') 'Core stayed stopped although nothing was restored.'
    Invoke-Restore $hostLines $false -OfflineFails
    Check ($failure -ceq 'Runtime quiescence was not proven.' -and $config -ceq $hostLines -and $sequence -ceq 'offline,release') 'A server without a gateway changed.'
}finally{Remove-Item -LiteralPath $folder -Recurse -Force}
[ordered]@{verdict='PASS';cases=$cases}|ConvertTo-Json -Compress
