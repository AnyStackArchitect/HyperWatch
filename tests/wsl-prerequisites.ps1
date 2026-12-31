# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$module=Import-Module (Join-Path $PSScriptRoot '..\scripts\HyperWatch.WslPrerequisites.psm1') -Force -PassThru
try{
    $result=& $module {
        $script:checks=0
        function Check([bool]$value){if(-not $value){throw 'WSL_PREREQUISITE_REGRESSION'};$script:checks++}
        function Reset([string]$feature='Disabled',[bool]$runtime=$false){
            $script:feature=$feature;$script:runtime=$runtime;$script:other=$false
            $script:enableCalls=0;$script:msiCalls=0;$script:restart=$false;$script:featureDenied=$false;$script:afterReadFailure=$false
            $script:trace=[Collections.Generic.List[string]]::new()
        }
        function Get-HyperWatchWslPrerequisiteState([string]$SourcePath){
            if($script:afterReadFailure -and $script:enableCalls){throw 'TEST_POST_FEATURE_READ_FAILED'}
            [pscustomobject]@{featureState=$script:feature;runtimeInstalled=$script:runtime;otherProviderPresent=$script:other;ready=($script:feature-ceq'Enabled'-and$script:runtime)}
        }
        function Start-Process { $script:msiCalls++;throw 'SETUP_MUST_NOT_INSTALL_MICROSOFT_RUNTIME' }
        function Enable-WindowsOptionalFeature($FeatureName,[switch]$Online,[switch]$All,[switch]$NoRestart){
            Check ($FeatureName-ceq'VirtualMachinePlatform'-and$Online-and$All-and$NoRestart)
            $script:enableCalls++;if($script:featureDenied){throw 'TEST_FEATURE_DENIED'}
            $script:feature=if($script:restart){'EnablePending'}else{'Enabled'}
            [pscustomobject]@{RestartNeeded=$script:restart}
        }
        $persist={param($state)$script:trace.Add('save:'+ $state.prerequisites.wslPlatform.phase)}
        foreach($action in @('Install','Modify','Repair')){
            foreach($dictionary in @($true,$false)){
                Reset 'Enabled' $true
                $state=if($dictionary){@{prerequisites=@{addedFeatures=@();addedPackages=@()}}}else{[pscustomobject]@{prerequisites=[pscustomobject]@{addedFeatures=@();addedPackages=@()}}}
                $before=$state|ConvertTo-Json -Depth 8 -Compress
                $actual=Install-HyperWatchWslPrerequisites -SourcePath 'C:\fixture' -Action $action -State $state -Persist $persist
                Check (-not$actual.changed-and-not$actual.restartRequired-and$script:enableCalls-eq0-and$script:msiCalls-eq0)
                Check (($state|ConvertTo-Json -Depth 8 -Compress)-ceq$before-and$script:trace.Count-eq0)
                foreach($confirm in @($true,$false)){
                    Reset;$state=@{prerequisites=@{addedFeatures=@();addedPackages=@()}};$failure=$null
                    try{Install-HyperWatchWslPrerequisites -SourcePath 'C:\fixture' -Action $action -State $state -Persist $persist -ConfirmPrerequisiteChanges:$confirm|Out-Null}catch{$failure=$_}
                    $expected=if($action -ceq 'Repair'){'WSL_REPAIR_PREREQUISITES_REQUIRED:*'}else{'WSL_ADMINISTRATOR_PREREQUISITE_REQUIRED:*'}
                    Check ($null-ne$failure-and$failure.Exception.Message-like$expected)
                    Check ($script:enableCalls-eq0-and$script:msiCalls-eq0-and$script:trace.Count-eq0-and-not$state.prerequisites.ContainsKey('wslPlatform'))
                }
                Reset 'Disabled' $true;$state=@{prerequisites=@{addedFeatures=@();addedPackages=@()}};$failure=$null
                try{Install-HyperWatchWslPrerequisites -SourcePath 'C:\fixture' -Action $action -State $state -Persist $persist|Out-Null}catch{$failure=$_}
                if($action -ceq 'Repair'){
                    Check ($failure.Exception.Message -like 'WSL_REPAIR_PREREQUISITES_REQUIRED:*')
                    foreach($feature in @('Disabled','EnablePending')){
                        Reset $feature $true
                        $failure=$null;try{Install-HyperWatchWslPrerequisites -SourcePath 'C:\fixture' -Action Repair -State $state -Persist $persist -ConfirmPrerequisiteChanges|Out-Null}catch{$failure=$_}
                        Check ($failure.Exception.Message -like 'WSL_REPAIR_PREREQUISITES_REQUIRED:*' -and $script:enableCalls -eq 0 -and $script:trace.Count -eq 0)
                    }
                    continue
                }
                Check ($failure.Exception.Message-ceq'WSL_PREREQUISITES_CONFIRMATION_REQUIRED'-and$script:enableCalls-eq0-and$script:trace.Count-eq0)
                foreach($restart in @($true,$false)){
                    Reset 'Disabled' $true;$script:restart=$restart;$state=@{prerequisites=@{addedFeatures=@();addedPackages=@()}}
                    $actual=Install-HyperWatchWslPrerequisites -SourcePath 'C:\fixture' -Action $action -State $state -Persist $persist -ConfirmPrerequisiteChanges
                    $record=$state.prerequisites.wslPlatform
                    Check ($actual.changed-and$actual.restartRequired-eq$restart-and$script:enableCalls-eq1-and$script:msiCalls-eq0)
                    Check ($record.runtimePreexisting-and-not$record.runtimeInstalledBySetup-and$record.featureEnabledBySetup-and$record.sharedPlatformRetained)
                    Check ($state.prerequisites.addedPackages.Count-eq0-and$state.prerequisites.addedFeatures.Count-eq0)
                    $script:feature='Enabled'
                    $again=Install-HyperWatchWslPrerequisites -SourcePath 'C:\fixture' -Action $action -State $state -Persist $persist
                    Check (-not$again.changed-and$again.restartRequired-eq$restart-and$script:enableCalls-eq1)
                    if($restart){
                        $record.featureRestartSatisfied=$true
                        $again=Install-HyperWatchWslPrerequisites -SourcePath 'C:\fixture' -Action $action -State $state -Persist $persist
                        Check (-not$again.restartRequired-and$record.phase-ceq'ready')
                    }
                }
            }
        }
        foreach($fault in @('other-provider','unsupported-feature','runtime-uncertain','feature-uncertain','foreign-record','feature-denied','post-feature-read')){
            Reset 'Enabled' $true;$state=@{prerequisites=@{addedFeatures=@();addedPackages=@()}};$spec=Get-HyperWatchWslMsiSpec
            $expected=''
            switch($fault){
                'other-provider'{$script:other=$true;$expected='WSL_PROVIDER_NOT_SELECTED'}
                'unsupported-feature'{$script:feature='Unknown';$expected='WSL_PLATFORM_STATE_UNSUPPORTED'}
                'runtime-uncertain'{$expected='WSL_MSI_OUTCOME_UNCERTAIN'}
                'feature-uncertain'{$expected='WSL_PLATFORM_OUTCOME_UNCERTAIN'}
                'foreign-record'{$expected='WSL_PREREQUISITE_OWNERSHIP_MISMATCH'}
                'feature-denied'{$script:feature='Disabled';$script:featureDenied=$true;$expected='TEST_FEATURE_DENIED'}
                'post-feature-read'{$script:feature='Disabled';$script:restart=$true;$script:afterReadFailure=$true;$expected='TEST_POST_FEATURE_READ_FAILED'}
            }
            if($fault-in@('runtime-uncertain','feature-uncertain','foreign-record')){
                $phase=if($fault-ceq'runtime-uncertain'){'runtime-install-uncertain'}elseif($fault-ceq'feature-uncertain'){'platform-enable-uncertain'}else{'ready'}
                $state.prerequisites.wslPlatform=[pscustomobject]@{phase=$phase;version=$(if($fault-ceq'foreign-record'){'foreign'}else{$spec.version});productCode=$spec.productCode;featureName=$spec.featureName;msiExitCode=0;msiRestartSatisfied=$true;featureRestartRequired=$false;featureRestartSatisfied=$true}
            }
            $failure=$null;try{Install-HyperWatchWslPrerequisites -SourcePath 'C:\fixture' -Action Modify -State $state -Persist $persist -ConfirmPrerequisiteChanges|Out-Null}catch{$failure=$_}
            Check ($null-ne$failure-and$failure.Exception.Message-like($expected+'*')-and$script:msiCalls-eq0)
            if($fault-ceq'feature-denied'){
                Check ($state.prerequisites.wslPlatform.phase-ceq'platform-enable-uncertain'-and-not$state.prerequisites.wslPlatform.runtimeInstalledBySetup)
                $failure=$null;try{Install-HyperWatchWslPrerequisites -SourcePath 'C:\fixture' -Action Repair -State $state -Persist $persist -ConfirmPrerequisiteChanges|Out-Null}catch{$failure=$_}
                Check ($failure.Exception.Message-like'WSL_PLATFORM_OUTCOME_UNCERTAIN*'-and$script:enableCalls-eq1)
            }elseif($fault-ceq'post-feature-read'){
                Check ($state.prerequisites.wslPlatform.featureRestartRequired-and-not$state.prerequisites.wslPlatform.featureRestartSatisfied)
            }else{Check ($script:enableCalls-eq0-and$script:trace.Count-eq0)}
        }
        foreach($unsupportedAction in @('Upgrade','Uninstall')){
            Reset;$state=@{prerequisites=@{}};$failure=$null
            try{Install-HyperWatchWslPrerequisites -SourcePath 'C:\fixture' -Action $unsupportedAction -State $state -Persist $persist|Out-Null}catch{$failure=$_}
            Check ($failure.FullyQualifiedErrorId-like'ParameterArgumentValidationError*'-and$script:enableCalls-eq0-and$script:msiCalls-eq0)
        }
        [pscustomobject]@{verdict='PASS_WSL_PREREQUISITE_UNIT_CONTROLS';checks=$script:checks;windowsProvidersMocked=$true;wslInvoked=$false;nativeOwnerOpened=$false}
    }
    $setupModule=Import-Module (Join-Path $PSScriptRoot '..\scripts\HyperWatch.SetupPrerequisites.psm1') -Force -PassThru
    try{
        $resumeChecks=& $setupModule {
            $checks=0;$hash='a'*64;$boot=[datetime]::Parse('2026-11-07T00:00:00.0000000Z').ToUniversalTime()
            $state=[pscustomobject]@{pendingAction='Install';pendingRunId=('1'*32);prerequisites=[pscustomobject]@{restartIisSitePath='C:\web';restartHttpsThumbprint=('F'*40);restartBootstrapAdministrator='S-1-5-18';restartExternalGatewayUrl='';rebootRequired=$true;restartBootUtc=$boot.ToString('o');restartBootRecordId=41L;restartPackageManifestSha256=$hash;restartGatewayMode='LocalManagedWsl';restartMonitoringProfile='Both';wslPlatform=[pscustomobject]@{msiExitCode=3010;msiRestartSatisfied=$false;featureRestartRequired=$true;featureRestartSatisfied=$false}}}
            foreach($case in @('unchanged-boot','same-boot-clock-drift','earlier-record','missing-record','invalid-record','earlier-boot','wrong-action','changed-package','invalid-clock','gateway-dropped','profile-changed','after-reboot')){
                $observed=$boot.AddMinutes(1);$recordId=42L;$action='Install';$package=$hash;$mode='LocalManagedWsl';$profile='Both'
                $state.prerequisites|Add-Member -NotePropertyName restartBootRecordId -NotePropertyValue ([long]41) -Force
                $state.prerequisites.restartBootUtc=$boot.ToString('o')
                $state.prerequisites.wslPlatform.msiRestartSatisfied=$false
                $state.prerequisites.wslPlatform.featureRestartSatisfied=$false
                switch($case){
                    'unchanged-boot'{$observed=$boot;$recordId=41L}
                    'same-boot-clock-drift'{$observed=$boot.AddTicks(290);$recordId=41L}
                    'earlier-record'{$recordId=40L}
                    'missing-record'{$state.prerequisites.PSObject.Properties.Remove('restartBootRecordId')}
                    'invalid-record'{$state.prerequisites.restartBootRecordId=0}
                    'earlier-boot'{$observed=$boot.AddTicks(-1)}
                    'wrong-action'{$action='Modify'}
                    'changed-package'{$package='b'*64}
                    'invalid-clock'{$state.prerequisites.restartBootUtc='yesterday'}
                    'gateway-dropped'{$mode='CoreOnly'}
                    'profile-changed'{$profile='Cluster'}
                }
                $failure=$null;try{Assert-HyperWatchPrerequisiteResume $state $action $package $observed $mode $profile -BootRecordId $recordId -IisSitePath 'C:\web' -CertificateThumbprint ('F'*40) -BootstrapAdministrator 'S-1-5-18'}catch{$failure=$_}
                if(($case-eq'after-reboot')-ne($null-eq$failure)){throw ('PREREQUISITE_REBOOT_BOUNDARY_REGRESSION: '+$case+' '+$failure)};$checks++
                if(($case-eq'after-reboot')-ne$state.prerequisites.wslPlatform.msiRestartSatisfied){throw 'MSI_RESTART_SATISFIED_WITHOUT_BOOT_PROOF'};$checks++
                if(($case-eq'after-reboot')-ne$state.prerequisites.wslPlatform.featureRestartSatisfied){throw 'FEATURE_RESTART_SATISFIED_WITHOUT_BOOT_PROOF'};$checks++
            }
            # Execute the production resume-certificate reader with only its IO
            # leaves modeled. No certificate store or protected file is changed.
            function Import-Module {}
            function Assert-HyperWatchStateObject([string]$Path){$script:protectedReads++}
            $script:protectedReads=0;$script:certBytes=[byte[]](1,2,3)
            $sha=[Security.Cryptography.SHA256]::Create();try{$script:rawHash=[BitConverter]::ToString($sha.ComputeHash($script:certBytes)).Replace('-','')}finally{$sha.Dispose()}
            $script:thumb='A'*40
            $script:state=[pscustomobject]@{pendingAction='Install';prerequisites=[pscustomobject]@{rebootRequired=$true};iis=[pscustomobject]@{allowUntrustedSelfSignedCertificate=$true;localSelfSignedThumbprint=$script:thumb;certificateThumbprint=$script:thumb;hostName='fixture'}}
            $script:receipt=[pscustomobject]@{createdBySetup=$true;thumbprint=$script:thumb;hostname='fixture';rawSha256=$script:rawHash}
            function Get-Content([string]$LiteralPath,[switch]$Raw,[string]$Encoding){if($LiteralPath.EndsWith('setup-state.json')){$script:state|ConvertTo-Json -Depth 5}else{$script:receipt|ConvertTo-Json}}
            function Get-Item([string]$LiteralPath){[pscustomobject]@{RawData=$script:certBytes;HasPrivateKey=$true}}
            if((Get-HyperWatchSetupResumeCertificate 'C:\fixture' 'fixture')-cne$script:thumb-or$script:protectedReads-ne2){throw 'RESUME_CERTIFICATE_NOT_REUSED'};$checks++
            foreach($case in @('changed-bytes','foreign-receipt','other-host','other-action')){
                $script:receipt.rawSha256=$script:rawHash;$script:receipt.createdBySetup=$true;$script:state.pendingAction='Install';$hostName='fixture'
                switch($case){'changed-bytes'{$script:receipt.rawSha256='0'*64};'foreign-receipt'{$script:receipt.createdBySetup=$false};'other-host'{$hostName='other'};'other-action'{$script:state.pendingAction='Modify'}}
                $failure=$null;try{Get-HyperWatchSetupResumeCertificate 'C:\fixture' $hostName|Out-Null}catch{$failure=$_}
                if($null-eq$failure){throw 'RESUME_CERTIFICATE_ADOPTED_UNOWNED_INPUT'};$checks++
            }
            return $checks
        }
        $result|Add-Member -NotePropertyName resumeChecks -NotePropertyValue $resumeChecks
    }finally{Remove-Module $setupModule}
    $tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\scripts\Uninstall-HyperWatch.ps1'),[ref]$tokens,[ref]$errors)
    if($errors.Count){throw 'UNINSTALL_PARSE_FAILED'}
    $retention=$ast.Find({param($n)$n-is[Management.Automation.Language.IfStatementAst]-and$n.Extent.Text.Contains('shared Windows prerequisites')},$true)
    if(-not$retention){throw 'SHARED_WSL_RETENTION_MISSING'}
    foreach($state in @($null,[pscustomobject]@{installPath='C:\owned'},[pscustomobject]@{prerequisites=$null},[pscustomobject]@{prerequisites=[pscustomobject]@{addedPackages=@();addedFeatures=@()}})){
        . ([scriptblock]::Create($retention.Extent.Text))
    }
    $result|Add-Member -NotePropertyName optionalUninstallFieldChecks -NotePropertyValue 4
    $packageAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\scripts\Build-HyperWatchPackage.ps1'),[ref]$tokens,[ref]$errors)
    if($errors.Count){throw 'PACKAGER_PARSE_FAILED'}
    $list=$packageAst.Find({param($n)$n-is[Management.Automation.Language.AssignmentStatementAst]-and$n.Left.Extent.Text-ceq'$allowedFiles'},$true)
    . ([scriptblock]::Create($list.Extent.Text))
    $allowed=@($allowedFiles)
    foreach($name in @('scripts/HyperWatch.WslPrerequisites.psm1','docs/third-party/WSL/LICENSE','docs/third-party/WSL/NOTICE.txt')){
        if($name-cnotin$allowed){throw ('OFFLINE_WSL_DEPLOYMENT_PAYLOAD_MISSING: '+$name)}
    }
    $result|Add-Member -NotePropertyName packagePayloadChecks -NotePropertyValue 3
    # Execute the real local wrapper with only its package/verification/retention
    # delegates inert. This exercises parameter binding and argument forwarding,
    # without constructing a package or invoking an installer/provider.
    $localFixture=Join-Path ([IO.Path]::GetTempPath()) ('hw-wsl-local-'+[guid]::NewGuid().ToString('N').Substring(0,12))
    if(Test-Path -LiteralPath $localFixture){throw 'LOCAL_WRAPPER_FIXTURE_COLLISION'}
    $null=[IO.Directory]::CreateDirectory((Join-Path $localFixture 'scripts'))
    try{
        $localWrapper=Join-Path $localFixture 'scripts\Build-HyperWatchLocal.ps1'
        [IO.File]::WriteAllBytes($localWrapper,[IO.File]::ReadAllBytes((Join-Path $PSScriptRoot '..\scripts\Build-HyperWatchLocal.ps1')))
        $fixtureBuilder=@'
param([string]$SourcePath,[string]$SourceCommit,[string]$OutputDirectory,[string]$GatewayBundleDirectory,[string]$PrerequisiteDirectory)
$null=[IO.Directory]::CreateDirectory($OutputDirectory)
@{sourcePath=$SourcePath;sourceCommit=$SourceCommit;gatewayBundleDirectory=$GatewayBundleDirectory;prerequisiteDirectory=$PrerequisiteDirectory;prerequisiteParameterBound=$PSBoundParameters.ContainsKey('PrerequisiteDirectory')}|ConvertTo-Json|Set-Content -LiteralPath (Join-Path $OutputDirectory 'arguments.json') -Encoding UTF8
@{zipPath=(Join-Path $OutputDirectory 'fixture.zip');releaseManifestPath=(Join-Path $OutputDirectory 'fixture.release.json')}|ConvertTo-Json -Compress
'@
        [IO.File]::WriteAllText((Join-Path $localFixture 'scripts\Build-HyperWatchPackage.ps1'),$fixtureBuilder)
        [IO.File]::WriteAllText((Join-Path $localFixture 'scripts\Test-HyperWatchRelease.ps1'),'param($PackagePath,$ReleaseManifestPath,$ExpectedSourceCommit,$ExpectedSourceTree) $global:LASTEXITCODE=0; ''FIXTURE_RELEASE_VERIFIED''')
        [IO.File]::WriteAllText((Join-Path $localFixture 'scripts\Save-HyperWatchLocalEvidence.ps1'),'param($InputDirectory,$SourceCommit,$SourceTree,$RunIdentity,$Kind,$StoreDirectory,$ReceiptPath) ''FIXTURE_RETAINED''|Set-Content -LiteralPath $ReceiptPath')
        $sourceRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
        $git=Join-Path $env:ProgramFiles 'Git\cmd\git.exe'
        $commit=(& $git --no-replace-objects -c "safe.directory=$sourceRoot" -C $sourceRoot rev-parse HEAD).Trim()
        if($LASTEXITCODE-ne0-or$commit-cnotmatch'^[0-9a-f]{40}$'){throw 'LOCAL_WRAPPER_SOURCE_READ_FAILED'}
        $prerequisite=Join-Path $localFixture 'offline prerequisites';$bundle=Join-Path $localFixture 'gateway bundle'
        foreach($directory in @($prerequisite,$bundle)){$null=[IO.Directory]::CreateDirectory($directory)}
        foreach($case in @('provided','default')){
            $caseRoot=Join-Path $localFixture $case;$output=Join-Path $caseRoot 'output'
            $arguments=@{SourcePath=$sourceRoot;SourceCommit=$commit;OutputDirectory=$output;StoreDirectory=(Join-Path $caseRoot 'store');RunIdentity=('wsl-local-'+$case);GatewayBundleDirectory=$bundle}
            if($case-ceq'provided'){$arguments.PrerequisiteDirectory=$prerequisite}
            & $localWrapper @arguments
            $received=Get-Content -LiteralPath (Join-Path $output 'package\arguments.json') -Raw|ConvertFrom-Json
            $expected=if($case-ceq'provided'){$prerequisite}else{''}
            if(-not$received.prerequisiteParameterBound-or$received.prerequisiteDirectory-cne$expected-or$received.gatewayBundleDirectory-cne$bundle-or$received.sourcePath-cne$sourceRoot-or$received.sourceCommit-cne$commit){throw 'LOCAL_WRAPPER_PREREQUISITES_NOT_FORWARDED'}
            $localResult=Get-Content -LiteralPath (Join-Path $output 'LOCAL-BUILD.json') -Raw|ConvertFrom-Json
            if($localResult.status-cne'PACKAGE_VERIFIED_NATIVE_QUALIFICATION_NOT_RUN'-or$localResult.setupExecutableInvoked-or$localResult.nativeQualificationRun-or-not(Test-Path -LiteralPath (Join-Path $output 'LOCAL-RETENTION.json'))){throw 'LOCAL_WRAPPER_FIXTURE_DELEGATION_FAILED'}
        }
    }finally{
        $expectedPrefix=Join-Path ([IO.Path]::GetTempPath()) 'hw-wsl-local-'
        if(-not[IO.Path]::GetFullPath($localFixture).StartsWith($expectedPrefix,[StringComparison]::OrdinalIgnoreCase)){throw 'LOCAL_WRAPPER_FIXTURE_CLEANUP_TARGET_CHANGED'}
        Remove-Item -LiteralPath $localFixture -Recurse -Force -ErrorAction Stop
    }
    $result|Add-Member -NotePropertyName localWrapperForwardingChecks -NotePropertyValue 2
    $setupAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\scripts\Setup-HyperWatch.ps1'),[ref]$tokens,[ref]$errors)
    $guard=$setupAst.Find({param($n)$n-is[Management.Automation.Language.IfStatementAst]-and$n.Clauses[0].Item1.Extent.Text-ceq'$script:WslPrerequisiteHelperActive'},$true)
    if(-not$guard){throw 'PREREQUISITE_FAILURE_LEDGER_GUARD_MISSING'}
    foreach($active in @($true,$false)){
        $script:WslPrerequisiteHelperActive=$active;$script:CleanInstallRollbackEligible=$true
        . ([scriptblock]::Create($guard.Extent.Text))
        if($script:CleanInstallRollbackEligible-eq$active){throw 'SHARED_PREREQUISITE_LEDGER_ROLLED_BACK'}
    }
    $result|Add-Member -NotePropertyName prerequisiteRollbackGuardChecks -NotePropertyValue 2
    $result|ConvertTo-Json -Compress
}finally{Remove-Module $module}
