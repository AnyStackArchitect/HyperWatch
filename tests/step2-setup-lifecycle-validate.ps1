# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([switch]$KeepEvidence,[switch]$InspectInstalledCustody,[switch]$InspectNativeAdmissionRejection)
$ErrorActionPreference='Stop'
$RepoRoot=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
. (Join-Path $PSScriptRoot 'helpers\Assert-TestTaskOwnership.ps1')
. (Join-Path $PSScriptRoot 'helpers\Native-ServiceFixture.ps1')
Import-Module WebAdministration -ErrorAction Stop

$work=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) ('HyperWatchStep2Setup.'+[guid]::NewGuid().ToString('N'))
New-HyperWatchProtectedTestRoot -Path $work
$oldInstallMode=$env:HYPERWATCH_INSTALL_TEST_MODE
$oldNodeEnv=$env:NODE_ENV
$oldReboot=$env:HYPERWATCH_TEST_PREREQUISITE_REBOOT
$oldFailInstall=$env:HYPERWATCH_TEST_FAIL_INSTALL_AFTER_TASKS
$env:HYPERWATCH_INSTALL_TEST_MODE='true'
$env:NODE_ENV='test'

function Get-HyperWatchTestOwnedProcesses {
    $workRoot=[IO.Path]::GetFullPath($work)
    return @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        $_.ProcessId -ne $PID -and
        $_.Name -in @('node.exe','powershell.exe','pwsh.exe') -and
        -not [string]::IsNullOrWhiteSpace([string]$_.CommandLine) -and
        ([string]$_.CommandLine).IndexOf($workRoot,[StringComparison]::OrdinalIgnoreCase) -ge 0
    })
}
function Remove-HyperWatchTasks {
    foreach($install in @(Get-ChildItem -LiteralPath $work -Directory | Where-Object Name -Like '*-install')){
        $present=@(Get-Service -Name HyperWatchCore,HyperWatchCollector,HyperWatchHostHelper -ErrorAction SilentlyContinue)
        if($present.Count){Remove-TestRuntime -Root $work -InstallPath $install.FullName -CollectorVaultPath (Join-Path $env:ProgramData 'HyperWatch-CollectorVault');break}
    }
    Assert-HyperWatchTestTaskOwnership -WorkRoot $work
    foreach($ledger in @(Get-ChildItem -LiteralPath $work -Recurse -File -Filter access-groups.json)){
        if($packageRoot -and (Test-Path (Join-Path $packageRoot 'scripts/Manage-HyperWatchAccessGroups.ps1'))){
            Remove-NativeFixtureAccess $packageRoot $ledger.FullName
        }
    }
    foreach($taskName in @('HyperWatch','HyperWatch Identity Helper')){
        $task=Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        if(-not $task){continue}
        try{Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue}catch{}
        for($i=0;$i -lt 50;$i++){
            $state=(Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue).State
            if($null -eq $state -or $state -notin @('Running','Queued')){break}
            Start-Sleep -Milliseconds 100
        }
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    }

    for($i=0;$i -lt 30;$i++){
        if((Get-HyperWatchTestOwnedProcesses).Count -eq 0){return}
        Start-Sleep -Milliseconds 100
    }
    foreach($process in Get-HyperWatchTestOwnedProcesses){
        Stop-Process -Id ([int]$process.ProcessId) -Force -ErrorAction SilentlyContinue
    }
    for($i=0;$i -lt 50;$i++){
        $remaining=Get-HyperWatchTestOwnedProcesses
        if($remaining.Count -eq 0){return}
        Start-Sleep -Milliseconds 100
    }
    $details=(Get-HyperWatchTestOwnedProcesses | ForEach-Object { "$($_.Name):$($_.ProcessId)" }) -join ', '
    throw "Step 2 Setup test-owned processes did not exit after task removal: $details"
}
function New-IisFixture([string]$Name){
    $token=[guid]::NewGuid().ToString('N')
    $siteName="HW-S2-$Name-$token"
    $poolName=$siteName
    $sitePath=Join-Path $work ($Name+'-site-'+$token)
    New-Item -ItemType Directory -Path $sitePath -Force|Out-Null
    New-WebAppPool -Name $poolName|Out-Null
    Set-ItemProperty "IIS:\AppPools\$poolName" -Name managedRuntimeVersion -Value 'v4.0'
    Set-ItemProperty "IIS:\AppPools\$poolName" -Name managedPipelineMode -Value 'Integrated'
    $listener=New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback,0)
    $listener.Start();$port=([System.Net.IPEndPoint]$listener.LocalEndpoint).Port;$listener.Stop()
    New-Website -Name $siteName -PhysicalPath $sitePath -ApplicationPool $poolName -IPAddress '127.0.0.1' -Port $port -HostHeader '' -Force|Out-Null
    return [pscustomobject]@{SiteName=$siteName;PoolName=$poolName;SitePath=$sitePath;Port=$port}
}
function Remove-IisFixture($Fixture){
    if(-not $Fixture){return}
    if(Test-Path ("IIS:\Sites\"+$Fixture.SiteName)){Remove-Website -Name $Fixture.SiteName -ErrorAction SilentlyContinue}
    if(Test-Path ("IIS:\AppPools\"+$Fixture.PoolName)){Remove-WebAppPool -Name $Fixture.PoolName -ErrorAction SilentlyContinue}
    Remove-Item $Fixture.SitePath -Recurse -Force -ErrorAction SilentlyContinue
}
function Invoke-Setup {
    param(
        [string]$PackageRoot,[string]$Action,[string]$Profile,[string]$Install,[string]$Data,[string]$StateRoot,
        $Fixture,[switch]$RemoveData
    )
    $script:lastSetupRunId=[guid]::NewGuid().ToString('N')
    $args=@(
        '-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass',
        '-File',(Join-Path $PackageRoot 'scripts\Setup-HyperWatch.ps1'),
        '-Action',$Action,
        '-RunId',$script:lastSetupRunId,
        '-SourcePath',$PackageRoot,
        '-InstallPath',$Install,
        '-DataPath',$Data,
        '-SetupStateRoot',$StateRoot,
        '-MonitoringProfile',$Profile,
        '-ServiceUser','SYSTEM',
        '-IdentityType','service-account',
        '-AdminGroup','CONTOSO\HyperWatch Admins',
        '-OperatorGroup','CONTOSO\HyperWatch Operators',
        '-ReaderGroup','CONTOSO\HyperWatch Readers',
        '-SiteName',$Fixture.SiteName,
        '-IisAppPoolName',$Fixture.PoolName,
        '-IisSitePath',$Fixture.SitePath,
        '-ConfirmPrerequisiteChanges',
        '-TestLocalSystem','-TestNativeService',
        '-BootstrapAdministrator',([Security.Principal.WindowsIdentity]::GetCurrent().Name)
    )
    if($RemoveData){$args+='-RemoveData'}
    if($InspectInstalledCustody -or $InspectNativeAdmissionRejection){$args+=@('-HostName','custody.fixture.invalid')}
    & powershell.exe @args | Out-Host
    $exitCode=[int]$LASTEXITCODE
    $global:LASTEXITCODE=0
    return $exitCode
}
function Read-Capabilities([string]$Install){
    $config=Join-Path $Install 'config\hyperwatch.env.ps1'
    if(-not(Test-Path $config -PathType Leaf)){throw "Missing installed config: $config"}
    . $config
    return @(([string]$env:HYPERWATCH_MONITORING_CAPABILITIES -split ',')|ForEach-Object{$_.Trim().ToLowerInvariant()}|Where-Object{$_}|Sort-Object -Unique)
}
function Assert-Profile([string]$Profile,[string[]]$Actual){
    $expected=switch($Profile){
        'Standalone'{@('standalone')}
        'Cluster'{@('cluster')}
        'Both'{@('cluster','standalone')}
    }
    if(($Actual -join ',') -ne ($expected -join ',')){throw "Monitoring profile mismatch. Profile=$Profile Actual=$($Actual -join ',') Expected=$($expected -join ',')"}
}
function New-Paths([string]$Name){
    return [pscustomobject]@{
        Install=(Join-Path $work ($Name+'-install'))
        Data=(Join-Path $work ($Name+'-data'))
        State=(Join-Path $work ($Name+'-setup'))
    }
}

$fixtures=New-Object 'System.Collections.Generic.List[object]'
$paths=New-Paths 'preflight'
try{
    Remove-HyperWatchOrphanedTestProcesses
    Assert-HyperWatchTestHostIdle
    Repair-OwnedNativeFixtureRoles
    Remove-HyperWatchTasks

    $commit=(& git -c "safe.directory=$RepoRoot" -C $RepoRoot rev-parse HEAD).Trim().ToLowerInvariant()
    if($LASTEXITCODE -ne 0 -or $commit -notmatch '^[0-9a-f]{40}$'){throw 'Unable to resolve exact candidate SHA.'}
    $artifactDir=Join-Path $work 'artifacts'
    $raw=& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $RepoRoot 'scripts\Build-HyperWatchPackage.ps1') -SourcePath $RepoRoot -OutputDirectory $artifactDir -SourceCommit $commit
    if($LASTEXITCODE -ne 0){throw 'Step 2 Setup lifecycle package build failed.'}
    $build=$raw|Select-Object -Last 1|ConvertFrom-Json
    $packageRoot=Join-Path $work 'package'
    New-Item -ItemType Directory -Path $packageRoot -Force|Out-Null
    Expand-Archive -Path ([string]$build.zipPath) -DestinationPath $packageRoot -Force
    & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $packageRoot 'scripts\Test-HyperWatchPackage.ps1') -PackagePath $packageRoot -ExpectedVersion '1.3.9' -ExpectedSourceCommit $commit | Out-Host
    if($LASTEXITCODE -ne 0){throw 'Step 2 Setup lifecycle package validation failed.'}

    # A second Setup instance for the same ownership root must fail before managed mutation.
    $lockPaths=New-Paths 'lock-contention'
    New-Item -ItemType Directory -Path $lockPaths.State -Force|Out-Null
    $lockPath=Join-Path $lockPaths.State 'setup.lock'
    $lockHandle=[IO.File]::Open($lockPath,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    try{
        $lockFixture=[pscustomobject]@{SiteName='HW-S2-Lock';PoolName='HW-S2-Lock';SitePath=(Join-Path $work 'lock-site')}
        $exit=Invoke-Setup $packageRoot 'Install' 'Standalone' $lockPaths.Install $lockPaths.Data $lockPaths.State $lockFixture
        if($exit -eq 0){throw 'Concurrent Setup unexpectedly acquired an already-held ownership lock.'}
        if((Test-Path $lockPaths.Install) -or (Test-Path $lockPaths.Data) -or (Test-Path $lockFixture.SitePath)){
            throw 'Concurrent Setup contention mutated application, data, or IIS content.'
        }
    }finally{
        $lockHandle.Dispose()
        Remove-Item $lockPaths.State -Recurse -Force -ErrorAction SilentlyContinue
    }

    # Standalone clean install -> Both via Modify -> Repair -> uninstall preserving data.
    $paths=New-Paths 'standalone'
    $fixture=New-IisFixture 'standalone';$fixtures.Add($fixture)
    if((Invoke-Setup $packageRoot 'Install' 'Standalone' $paths.Install $paths.Data $paths.State $fixture)-ne0){throw 'Standalone-only Setup install failed.'}
    $standaloneSetupState=Get-Content (Join-Path $paths.State 'setup-state.json') -Raw | ConvertFrom-Json
    if(-not($standaloneSetupState.PSObject.Properties.Name -contains 'collectorVault')){throw 'Native Setup did not record the actual Collector vault.'}
    foreach($name in @('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')){
        if((Get-Service -Name $name -ErrorAction Stop).Status -ne 'Running'){throw "Native Setup service is not running: $name"}
    }
    if($InspectInstalledCustody){
        $log=Join-Path $paths.Data 'logs/hyperwatch.log'
        $observations=@(Get-Content -LiteralPath $log -ErrorAction Stop | Where-Object {$_ -match 'Managed gateway installed-package custody: '})
        if(-not $observations.Count){throw 'Actual Core installed-package inspection log missing'}
        $inspection=($observations[-1] -replace '^.*Managed gateway installed-package custody: ','') | ConvertFrom-Json
        $inspection | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $work 'INSTALLED-CUSTODY.json') -Encoding UTF8
        if($inspection.admitted -ne $false -or $inspection.windowsPathCustodyVerified -ne $true -or $inspection.nativeQualified -ne $false -or
           $inspection.publisherAuthenticated -ne $false -or $inspection.approvedOrigin -cne 'https://custody.fixture.invalid' -or
           $inspection.source.sourceCommit -cne $commit){throw 'Actual authenticated Core/helper package custody was not proven'}
    }
    Assert-Profile 'Standalone' (Read-Capabilities $paths.Install)
    if(-not(Test-Path (Join-Path $paths.Data 'hyperwatch.db') -PathType Leaf)){throw 'Standalone Setup install did not create the shared HyperWatch database.'}
    # Attempting a second clean Install on a healthy native-service deployment
    # must fail before the automatic rollback helper can remove the first one.
    $installedAppHash=(Get-FileHash -LiteralPath (Join-Path $paths.Install 'package.json') -Algorithm SHA256).Hash
    $installedStateHash=(Get-FileHash -LiteralPath (Join-Path $paths.State 'setup-state.json') -Algorithm SHA256).Hash
    if($InspectNativeAdmissionRejection){
        & (Join-Path $RepoRoot 'tests/Invoke-HyperWatchInstalledAdmissionNative.ps1') -InstallPath $paths.Install -DataPath $paths.Data -EvidenceRoot (Join-Path $work 'installed-admission-rejection') -ExpectedCommit $commit -ExpectedTree ((& git -C $RepoRoot rev-parse 'HEAD^{tree}').Trim())
    }
    $duplicateExit=Invoke-Setup $packageRoot 'Install' 'Standalone' $paths.Install $paths.Data $paths.State $fixture
    if($duplicateExit -eq 0){throw 'Duplicate same-version clean Install unexpectedly succeeded.'}
    if(-not(Test-Path (Join-Path $paths.Data 'hyperwatch.db') -PathType Leaf) -or
       (Get-FileHash -LiteralPath (Join-Path $paths.Install 'package.json') -Algorithm SHA256).Hash -ne $installedAppHash -or
       (Get-FileHash -LiteralPath (Join-Path $paths.State 'setup-state.json') -Algorithm SHA256).Hash -ne $installedStateHash){
        throw 'Refused duplicate Install altered or removed the proven existing application/data/ownership ledger.'
    }
    if(-not(Get-Website -Name $fixture.SiteName -ErrorAction Stop)){
        throw 'Refused duplicate Install removed its existing IIS site.'
    }
    foreach($serviceName in @('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')){
        $service=Get-Service -Name $serviceName -ErrorAction Stop
        if($service.Status -ne 'Running'){throw ('Refused duplicate Install stopped service '+$serviceName)}
    }
    $refusalProgress=@(Get-ChildItem (Join-Path $paths.State 'progress') -Filter '*.jsonl' -File -ErrorAction Stop |
        Where-Object {Select-String -LiteralPath $_.FullName -Pattern 'CLEAN_INSTALL_REFUSED' -Quiet})
    if($refusalProgress.Count -lt 1){throw 'Duplicate clean Install did not record an explicit refusal.'}
    Write-Host 'DUPLICATE_CLEAN_INSTALL_PRESERVATION=PASS'
    if((Invoke-Setup $packageRoot 'Modify' 'Both' $paths.Install $paths.Data $paths.State $fixture)-ne0){throw 'Modify Standalone -> Both failed.'}
    Assert-Profile 'Both' (Read-Capabilities $paths.Install)
    if((Invoke-Setup $packageRoot 'Repair' 'Standalone' $paths.Install $paths.Data $paths.State $fixture)-ne0){throw 'Repair after capability expansion failed.'}
    Assert-Profile 'Both' (Read-Capabilities $paths.Install)
    if((Invoke-Setup $packageRoot 'Uninstall' 'Both' $paths.Install $paths.Data $paths.State $fixture)-ne0){throw 'Uninstall after Standalone/Both lifecycle failed.'}
    if(Test-Path $paths.Install){throw 'Uninstall left the application directory behind.'}
    if(-not(Test-Path $paths.Data -PathType Container)){throw 'Default uninstall did not preserve application data.'}
    if(Test-Path (Join-Path $paths.State 'setup-state.json') -PathType Leaf){throw 'Uninstall left active Setup ownership state behind.'}
    Remove-Item $paths.Data -Recurse -Force

    # Cluster-only clean install.
    Remove-HyperWatchTasks
    $paths=New-Paths 'cluster'
    $fixture=New-IisFixture 'cluster';$fixtures.Add($fixture)
    if((Invoke-Setup $packageRoot 'Install' 'Cluster' $paths.Install $paths.Data $paths.State $fixture)-ne0){throw 'Cluster-only Setup install failed.'}
    Assert-Profile 'Cluster' (Read-Capabilities $paths.Install)
    if((Invoke-Setup $packageRoot 'Modify' 'Both' $paths.Install $paths.Data $paths.State $fixture)-ne0){throw 'Modify Cluster -> Both failed.'}
    Assert-Profile 'Both' (Read-Capabilities $paths.Install)
    if((Invoke-Setup $packageRoot 'Uninstall' 'Both' $paths.Install $paths.Data $paths.State $fixture -RemoveData)-ne0){throw 'Cluster/Both uninstall with RemoveData failed.'}
    if(Test-Path $paths.Data){throw 'RemoveData uninstall left the application data directory behind.'}
    if(Test-Path $paths.State){throw 'Full uninstall left ProgramData Setup storage behind.'}
    $evidenceBase=Join-Path ([IO.Path]::GetPathRoot($env:ProgramData)) 'HyperWatch-Uninstall-Evidence'
    $terminalPath=Join-Path $evidenceBase ($script:lastSetupRunId+'\'+$script:lastSetupRunId+'.jsonl')
    $terminal=Get-Content -LiteralPath $terminalPath -Tail 1|ConvertFrom-Json
    if($terminal.state -ne 'success' -or -not(Test-Path -LiteralPath $terminal.logPath)){throw 'Full uninstall lost its terminal result or preserved log.'}
    if(Test-Path (Join-Path $env:ProgramData 'HyperWatch-CollectorVault')){throw 'RemoveData uninstall left the Collector vault behind.'}

    # Both clean install.
    Remove-HyperWatchTasks
    $paths=New-Paths 'both'
    $fixture=New-IisFixture 'both';$fixtures.Add($fixture)
    if((Invoke-Setup $packageRoot 'Install' 'Both' $paths.Install $paths.Data $paths.State $fixture)-ne0){throw 'Both-profile Setup install failed.'}
    Assert-Profile 'Both' (Read-Capabilities $paths.Install)
    if((Invoke-Setup $packageRoot 'Uninstall' 'Both' $paths.Install $paths.Data $paths.State $fixture -RemoveData)-ne0){throw 'Both-profile uninstall failed.'}
    if(Test-Path (Join-Path $env:ProgramData 'HyperWatch-CollectorVault')){throw 'Both-profile RemoveData uninstall left the Collector vault behind.'}

    # Failed clean install must leave neither tasks nor app/data/state.
    Remove-HyperWatchTasks
    $paths=New-Paths 'failed'
    $fixture=New-IisFixture 'failed';$fixtures.Add($fixture)
    $env:HYPERWATCH_TEST_FAIL_INSTALL_AFTER_TASKS='true'
    $exit=Invoke-Setup $packageRoot 'Install' 'Standalone' $paths.Install $paths.Data $paths.State $fixture
    $env:HYPERWATCH_TEST_FAIL_INSTALL_AFTER_TASKS=$null
    if($exit -eq 0){throw 'Injected failed clean install unexpectedly succeeded.'}
    if((Test-Path $paths.Install) -or (Test-Path $paths.Data) -or (Test-Path (Join-Path $paths.State 'setup-state.json'))){throw 'Failed clean install did not remove application/data/ownership state.'}
    if(Test-Path $paths.State){throw 'Proven failed-install rollback left ProgramData Setup storage behind.'}
    $terminalPath=Join-Path $evidenceBase ($script:lastSetupRunId+'\previous-setup\progress\'+$script:lastSetupRunId+'.jsonl')
    $terminal=Get-Content -LiteralPath $terminalPath -Tail 1|ConvertFrom-Json
    if($terminal.state -ne 'failure' -or $terminal.rollbackState -ne 'proven' -or -not(Test-Path -LiteralPath $terminal.logPath)){throw 'Rollback lost its failure evidence or preserved log.'}
    foreach($taskName in @('HyperWatch','HyperWatch Identity Helper')){if(Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue){throw "Failed clean install left task $taskName behind."}}
    foreach($name in @('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')){if(Get-Service -Name $name -ErrorAction SilentlyContinue){throw "Failed clean install left service $name behind."}}

    # Destructive uninstall must refuse unmanaged paths when ownership proof is absent.
    $unmanaged=New-Paths 'unmanaged'
    New-Item -ItemType Directory -Path $unmanaged.Install,$unmanaged.Data -Force|Out-Null
    'keep-app'|Set-Content (Join-Path $unmanaged.Install 'unmanaged-app.txt') -Encoding utf8
    'keep-data'|Set-Content (Join-Path $unmanaged.Data 'unmanaged-data.txt') -Encoding utf8
    $previousErrorActionPreference=$ErrorActionPreference
    try{
        $ErrorActionPreference='Continue'
        & powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $packageRoot 'scripts\Uninstall-HyperWatch.ps1') -InstallPath $unmanaged.Install -DataPath $unmanaged.Data -SetupStateRoot $unmanaged.State *> $null
        $unmanagedUninstallExit=$LASTEXITCODE
        $global:LASTEXITCODE=0
    }finally{
        $ErrorActionPreference=$previousErrorActionPreference
    }
    if($unmanagedUninstallExit -eq 0){throw 'Uninstall without a Setup ownership ledger unexpectedly succeeded.'}
    if(-not(Test-Path (Join-Path $unmanaged.Install 'unmanaged-app.txt') -PathType Leaf) -or
       -not(Test-Path (Join-Path $unmanaged.Data 'unmanaged-data.txt') -PathType Leaf)){
        throw 'Uninstall without ownership proof deleted unmanaged application or data content.'
    }
    Remove-Item $unmanaged.Install,$unmanaged.Data -Recurse -Force

    # A previous uninstall may have preserved real data even though Setup's
    # active ownership ledger is absent. A new Install must fail without
    # removing that retained data or assigning its ownership to this run.
    $oldData=New-Paths 'retained-data'
    New-Item -ItemType Directory -Path $oldData.Data -Force | Out-Null
    $retainedFile=Join-Path $oldData.Data 'original-data.txt'
    'existing customer state - keep' | Set-Content -LiteralPath $retainedFile -Encoding UTF8
    $retainedHash=(Get-FileHash -LiteralPath $retainedFile -Algorithm SHA256).Hash
    $retainedFixture=[pscustomobject]@{
        SiteName='HW-S2-Preserve-Data'
        PoolName='HW-S2-Preserve-Data'
        SitePath=(Join-Path $work 'retained-data-site')
    }
    $retainedExit=Invoke-Setup $packageRoot 'Install' 'Standalone' $oldData.Install $oldData.Data $oldData.State $retainedFixture
    if($retainedExit -eq 0){throw 'Clean Install accepted pre-existing unowned data.'}
    if(-not(Test-Path -LiteralPath $retainedFile -PathType Leaf) -or
       (Get-FileHash -LiteralPath $retainedFile -Algorithm SHA256).Hash -ne $retainedHash -or
       (Test-Path (Join-Path $oldData.State 'setup-state.json') -PathType Leaf) -or
       (Test-Path $oldData.Install -PathType Container)){
        throw 'Refused clean Install changed prior data or created application ownership.'
    }
    Write-Host 'RETAINED_DATA_CLEAN_INSTALL_REFUSAL=PASS'
    Remove-Item -LiteralPath $oldData.Data -Recurse -Force -ErrorAction Stop

    # Reboot-required prerequisite gate must stop before application/IIS mutation.
    Remove-HyperWatchTasks
    $paths=New-Paths 'reboot'
    $rebootFixtureName='HW-S2-Reboot-'+[guid]::NewGuid().ToString('N')
    $fixture=[pscustomobject]@{SiteName=$rebootFixtureName;PoolName=$rebootFixtureName;SitePath=(Join-Path $work 'reboot-site')}
    $env:HYPERWATCH_TEST_PREREQUISITE_REBOOT='true'
    $exit=Invoke-Setup $packageRoot 'Install' 'Cluster' $paths.Install $paths.Data $paths.State $fixture
    $env:HYPERWATCH_TEST_PREREQUISITE_REBOOT=$null
    if($exit -eq 0){throw 'Injected reboot-required prerequisite unexpectedly continued installation.'}
    if((Test-Path $paths.Install) -or (Test-Path $paths.Data) -or (Test-Path $fixture.SitePath)){throw 'Reboot-required prerequisite handling mutated application, data, or IIS content.'}
    $stateFile=Join-Path $paths.State 'setup-state.json'
    if(-not(Test-Path $stateFile -PathType Leaf)){throw 'Reboot-required prerequisite handling did not persist resumable Setup state.'}
    $state=Get-Content $stateFile -Raw|ConvertFrom-Json
    if($state.pendingAction-ne'Install' -or $state.prerequisites.rebootRequired-ne$true){throw 'Reboot-required Setup state is incomplete.'}

    # A retained-data file arriving after a prerequisite restart must not be
    # acquired/deleted as fresh Setup data on Resume failure.
    New-Item -ItemType Directory -Path $paths.Data -Force | Out-Null
    $rebootRetained=Join-Path $paths.Data 'pre-existing-data.txt'
    'preserve before resume' | Set-Content -LiteralPath $rebootRetained -Encoding UTF8
    $priorHash=(Get-FileHash -LiteralPath $rebootRetained -Algorithm SHA256).Hash
    $ledgerBefore=(Get-FileHash -LiteralPath $stateFile -Algorithm SHA256).Hash
    $rejectResume=Invoke-Setup $packageRoot 'Install' 'Cluster' $paths.Install $paths.Data $paths.State $fixture
    if($rejectResume -eq 0 -or
       -not(Test-Path $rebootRetained -PathType Leaf) -or
       (Get-FileHash -LiteralPath $rebootRetained -Algorithm SHA256).Hash -ne $priorHash -or
       (Get-FileHash -LiteralPath $stateFile -Algorithm SHA256).Hash -ne $ledgerBefore -or
       (Test-Path $paths.Install -PathType Container)){
        throw 'Refused prerequisite Resume modified retained user data or ownership.'
    }
    Remove-Item -LiteralPath $paths.Data -Recurse -Force -ErrorAction Stop
    Write-Host 'REBOOT_RESUME_WITH_RETAINED_DATA_REFUSED=PASS'

    # TestLocalSystem deliberately leaves IIS infrastructure to the fixture.
    # Create it only after proving the prerequisite gate left IIS untouched;
    # the resumed application publication must use this exact site path.
    New-Item -ItemType Directory -Path $fixture.SitePath -Force | Out-Null
    New-WebAppPool -Name $fixture.PoolName | Out-Null
    $fixtures.Add($fixture)
    Set-ItemProperty ("IIS:\AppPools\"+$fixture.PoolName) -Name managedRuntimeVersion -Value 'v4.0'
    Set-ItemProperty ("IIS:\AppPools\"+$fixture.PoolName) -Name managedPipelineMode -Value 'Integrated'
    $resumeListener=New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback,0)
    $resumeListener.Start();$resumePort=([System.Net.IPEndPoint]$resumeListener.LocalEndpoint).Port;$resumeListener.Stop()
    New-Website -Name $fixture.SiteName -PhysicalPath $fixture.SitePath -ApplicationPool $fixture.PoolName -IPAddress '127.0.0.1' -Port $resumePort -HostHeader '' -Force | Out-Null

    # The new duplicate-install guard must not prohibit the one legitimate
    # replay: a prereq-only pending Install after a Windows restart.
    $resumeCode=Invoke-Setup $packageRoot 'Install' 'Cluster' $paths.Install $paths.Data $paths.State $fixture
    if($resumeCode -ne 0){throw 'Prerequisite-only pending Install could not resume.'}
    $resumed=Get-Content (Join-Path $paths.State 'setup-state.json') -Raw | ConvertFrom-Json
    if([string]$resumed.pendingAction -ne '' -or
       -not(Test-Path (Join-Path $paths.Install 'package.json') -PathType Leaf) -or
       -not(Test-Path (Join-Path $paths.Data 'hyperwatch.db') -PathType Leaf)){
        throw 'Restarted Setup failed to finish or clear the pending Install ownership state.'
    }
    foreach($serviceName in @('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')){
        if((Get-Service -Name $serviceName -ErrorAction Stop).Status -ne 'Running'){
            throw ('Resumed pending Install failed to start '+$serviceName)
        }
    }
    Write-Host 'PREREQUISITE_RESTART_RESUME=PASS'
    if((Invoke-Setup $packageRoot 'Uninstall' 'Cluster' $paths.Install $paths.Data $paths.State $fixture -RemoveData) -ne 0){
        throw 'Resumed prerequisite-only Install failed safe Uninstall cleanup.'
    }

    Write-Host "Step 2 Setup lifecycle validation passed for exact candidate $commit."
}
catch{
    if($paths){Save-NativeFixtureFailure $work $paths.Install (Join-Path $paths.Data 'logs') $_.Exception.Message}
    throw
}
finally{
    $env:HYPERWATCH_INSTALL_TEST_MODE=$oldInstallMode
    $env:NODE_ENV=$oldNodeEnv
    $env:HYPERWATCH_TEST_PREREQUISITE_REBOOT=$oldReboot
    $env:HYPERWATCH_TEST_FAIL_INSTALL_AFTER_TASKS=$oldFailInstall
    try{Remove-HyperWatchTasks}catch{
        if($paths){Save-NativeFixtureFailure $work $paths.Install (Join-Path $paths.Data 'logs') ('Cleanup: '+$_.Exception.Message)}
        throw
    }
    foreach($fixture in $fixtures){try{Remove-IisFixture $fixture}catch{}}
    $resolved=[IO.Path]::GetFullPath($work)
    if($resolved -notmatch '\\HyperWatchStep2Setup\.[0-9a-f]{32}$'){throw 'Unsafe Setup lifecycle cleanup root.'}
    if($KeepEvidence){Write-Host ('RETAINED_NATIVE_ROOT='+$resolved)}
    else{Remove-Item -LiteralPath $resolved -Recurse -Force -ErrorAction Stop}
}

# Successful assertions own the process result; expected negative child exits must not leak.
exit 0
