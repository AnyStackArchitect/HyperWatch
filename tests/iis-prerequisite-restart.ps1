# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\scripts\Setup-HyperWatch.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Production Setup parse failed.'}
$definition=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Ensure-IisProxyModules'},$true)
if(-not $definition){throw 'Production prerequisite function missing.'}
. ([scriptblock]::Create($definition.Extent.Text))
$TestLocalSystem=$false;$Action='Install';$ConfirmPrerequisiteChanges=$true
function Import-Module {[CmdletBinding()]param([string]$Name,[switch]$Force) $script:imports++}
function Test-HyperWatchIisRewritePresent {$script:rewriteChecks++;return $script:rewritePresent}
function Test-HyperWatchIisArrPresent {$script:arrChecks++;return $script:arrPresent}
function Start-Process {throw 'ENSURE_MUST_NOT_INSTALL_MSIS'}
function Reset-Fixture {
    $script:PrerequisiteRestartRequired=$false;$script:imports=0;$script:arrChecks=0;$script:rewriteChecks=0
    $script:rewritePresent=$true;$script:arrPresent=$true
}
$packages=New-Object 'System.Collections.Generic.List[object]';$state=@{};$cases=0
Reset-Fixture;$script:PrerequisiteRestartRequired=$true
Ensure-IisProxyModules $packages $state
if($script:imports-or$script:rewriteChecks-or$script:arrChecks-or$packages.Count){throw 'Pending restart touched IIS.'};$cases++
foreach($action in @('Install','Modify','Repair')){
    $Action=$action
    Reset-Fixture;Ensure-IisProxyModules $packages $state
    if($packages.Count-or$script:rewriteChecks-ne1-or$script:arrChecks-ne1){throw 'Preinstalled modules changed ownership.'};$cases++
    foreach($missing in @('rewrite','arr')){
        Reset-Fixture;if($missing-ceq'rewrite'){$script:rewritePresent=$false}else{$script:arrPresent=$false}
        $failure=$null;try{Ensure-IisProxyModules $packages $state}catch{$failure=$_}
        if($null-eq$failure-or$failure.Exception.Message-notlike'IIS_ADMINISTRATOR_PREREQUISITES_REQUIRED:*'-or$packages.Count){throw 'Missing administrator prerequisites did not stop safely.'};$cases++
    }
}
& {
    # Execute the shipped checkpoint and provider callers with controlled
    # provider results; no Windows feature, MSI or disk state is changed.
    foreach($name in @('Set-StateProperty','Save-HyperWatchPrerequisiteRestart','Stop-HyperWatchForPrerequisiteRestart','Ensure-WindowsFeatures','Invoke-AdministratorPrerequisiteStep')){
        $node=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true)
        if(-not $node){throw ('Missing production function: '+$name)}
        . ([scriptblock]::Create($node.Extent.Text))
    }
    $Action='Install';$RunId='1234567890abcdef1234567890abcdef';$GatewayMode='CoreOnly';$MonitoringProfile='Standalone';$ExternalGatewayUrl=''
    $IisSitePath='C:\dedicated-web';$CertificateThumbprint='F'*40;$bootstrapSid='S-1-5-21-11-22-33-1001';$managedMaintenance=$false
    $PackageManifestPath='fixture-manifest';$SourcePath='C:\owned-fixture';$MsiExecExe='C:\Windows\System32\msiexec.exe'
    $boot=[datetime]::SpecifyKind([datetime]'2026-11-08T00:00:00',[DateTimeKind]::Utc)
    function Check($Condition,[string]$Message){if(-not $Condition){throw $Message}}
    function Get-HyperWatchSetupBootRecord {
        [pscustomobject]@{Utc=$boot;RecordId=41L}
    }
    function Get-FileHash {[pscustomobject]@{Hash=('A'*64)}}
    function Save-State($State){
        $script:saves++
        if($script:failSave){throw 'CHECKPOINT_WRITE_FAILED'}
        $script:saved=$State|ConvertTo-Json -Depth 8|ConvertFrom-Json
    }
    function Write-SetupProgress($Stage,$Status,$Message){$script:progress+=,$Status}
    function Get-WindowsFeature {[CmdletBinding()]param([string]$Name) [pscustomobject]@{Installed=$false}}
    function Install-WindowsFeature {
        [CmdletBinding()]param([string]$Name)
        $script:featureCalls+=,$Name
        [pscustomobject]@{Success=$true;RestartNeeded=$script:featureRestart}
    }
    function Get-HyperWatchIisDefaultContent {$script:contentReads++;if($script:contentReads -eq 1){return ,@()};return ,@([pscustomobject]@{path='iisstart.htm';sha256='B'*64})}
    function Test-Path {[CmdletBinding()]param([string]$LiteralPath,[string]$PathType) $true}
    function Test-HyperWatchIisMsiExact {return $true}
    function Get-HyperWatchIisMsiSpec {[pscustomobject]@{productCode='{00000000-0000-0000-0000-000000000001}'}}
    function Get-MsiProductCode {return '{00000000-0000-0000-0000-000000000001}'}
    function Test-MsiProductInstalled {return $script:preexistingMsi}
    function Start-Process {
        [CmdletBinding()]param($FilePath,$ArgumentList,[switch]$PassThru,[switch]$Wait)
        Check ($FilePath-ceq$MsiExecExe-and$PassThru-and$Wait-and'/qn'-in$ArgumentList-and'/norestart'-in$ArgumentList) 'MSI provider command changed.'
        $script:msiCalls++
        [pscustomobject]@{ExitCode=$script:msiExit}
    }
    function Reset-Checkpoint {
        $script:contentReads=0;$script:saves=0;$script:saved=$null;$script:failSave=$false;$script:progress=@();$script:featureCalls=@()
        $script:featureRestart='No';$script:PrerequisiteRestartRequired=$false;$script:CleanInstallRollbackEligible=$true
        $script:msiCalls=0;$script:msiExit=0;$script:preexistingMsi=$false
        $script:checkpoint=[pscustomobject]@{pendingAction='';pendingRunId='';prerequisites=[pscustomobject]@{addedFeatures=@();addedPackages=@();rebootRequired=$false}}
    }
    foreach($mode in @('feature-restart','feature-no-restart','feature-checkpoint-failure')){
        Reset-Checkpoint
        $failure=$null;$laterActions=0
        if($mode-like'feature-*'){
            $script:featureRestart=if($mode-eq'feature-no-restart'){'No'}else{'Yes'}
            $script:failSave=$mode-eq'feature-checkpoint-failure'
            $owned=[Collections.Generic.List[string]]::new()
            try{
                Ensure-WindowsFeatures @('Web-Server','Web-Windows-Auth') $owned $script:checkpoint
                $laterActions++
                if($script:PrerequisiteRestartRequired){Stop-HyperWatchForPrerequisiteRestart $script:checkpoint}
            }catch{$failure=$_.Exception.Message}
        }
        if($mode-like'*-no-restart'){
            Check ($null-eq$failure-and$laterActions-eq1-and-not$script:PrerequisiteRestartRequired-and$script:saved.pendingAction-ceq'') 'A no-restart provider did not continue normally.'
            if($mode-like'feature-*'){Check (@($script:saved.prerequisites.iisDefaultContent).Count-eq1-and$script:saved.prerequisites.iisDefaultContent[0].path-ceq'iisstart.htm') 'The IIS start page was not recorded.'}
            if($mode-like'feature-*'){Check ($script:featureCalls.Count-eq2-and$script:saves-eq2) 'No-restart feature ownership was not saved.'}
        }elseif($mode-like'*-checkpoint-failure'){
            Check ($failure-ceq'CHECKPOINT_WRITE_FAILED'-and$laterActions-eq0-and$null-eq$script:saved-and-not$script:CleanInstallRollbackEligible-and'restart-required'-notin$script:progress) ("Failed checkpoint evidence: mode=$mode; failure=$failure; later=$laterActions; saves=$script:saves; savedNull=$($null-eq$script:saved); rollback=$script:CleanInstallRollbackEligible; progress=$($script:progress -join ',')")
        }else{
            Check ($failure-like'REBOOT_REQUIRED:*'-and$laterActions-eq1-and$script:saves-eq3-and@($script:progress | Where-Object {$_ -cne 'running'}).Count-eq1-and$script:progress[-1]-ceq'restart-required') 'Feature changes did not share one restart prompt.'
            # HW-46: each Windows feature installation reports its own running step.
            if($mode-like'feature-*'){Check (@($script:progress | Where-Object {$_ -ceq 'running'}).Count-eq2) 'Windows feature installation did not report progress.'}
            $s=$script:saved
            Check ($s.pendingAction-ceq'Install'-and$s.pendingRunId-ceq$RunId-and$s.prerequisites.rebootRequired-and$s.prerequisites.restartBootUtc-ceq$boot.ToString('o')-and$s.prerequisites.restartBootRecordId-eq41-and$s.prerequisites.restartPackageManifestSha256-ceq('a'*64)-and$s.prerequisites.restartGatewayMode-ceq'CoreOnly'-and$s.prerequisites.restartMonitoringProfile-ceq'Standalone') 'Incomplete prerequisite resume proof.'
            if($mode-like'feature-*'){Check ($script:featureCalls.Count-eq2-and($s.prerequisites.addedFeatures -join ',')-ceq'Web-Server,Web-Windows-Auth') 'Batched feature ownership was lost.'}
        }
        $script:cases++
    }
    $AllowMicrosoftPrerequisiteUi=$true
    $AdministratorPrerequisiteDirectory=''
    $script:PrerequisiteDownloadDirectory='C:\verified-inputs'
    function Assert-HyperWatchInteractivePrerequisiteSession {}
    function Join-Path([AllowEmptyString()][string]$Path,[string]$ChildPath){
        if($Path -eq ''){$Path='C:\modeled'}
        Microsoft.PowerShell.Management\Join-Path -Path $Path -ChildPath $ChildPath
    }
    $PowerShellExe={
        $reply=$script:vendorReplies.Dequeue()
        $global:LASTEXITCODE=$reply.code
        $reply.body|ConvertTo-Json -Depth 5 -Compress
    }
    # Windows itself can request the restart, before or between two components.
    foreach($mode in 'before-iis','before-wsl','role-missing'){
        Reset-Checkpoint
        $script:vendorReplies=[Collections.Generic.Queue[object]]::new()
        $block=@{code=2;body=@{status='SAFE_PREREQUISITE_STOP';restartRequired=$false;failure='WINDOWS_RESTART_REQUIRED_BEFORE_MICROSOFT_INSTALLATION'}}
        if($mode -ceq 'before-wsl'){$script:vendorReplies.Enqueue(@{code=0;body=@{status='ADMINISTRATOR_PREREQUISITES_DETECTED';restartRequired=$false;failure=$null}})}
        elseif($mode -ceq 'before-iis'){$script:vendorReplies.Enqueue($block)}
        else{$script:vendorReplies.Enqueue(@{code=2;body=@{status='SAFE_PREREQUISITE_STOP';restartRequired=$false;failure='IIS_ROLE_REQUIRED: modeled'}})}
        $script:vendorReplies.Enqueue($block)
        $failure=$null
        try{
            Invoke-AdministratorPrerequisiteStep 'Install' 'IIS' $script:checkpoint
            Invoke-AdministratorPrerequisiteStep 'Install' 'WSL' $script:checkpoint
            Stop-HyperWatchForPrerequisiteRestart $script:checkpoint
        }catch{$failure=$_.Exception.Message}
        if($mode -ceq 'role-missing'){
            Check ($failure -like 'MICROSOFT_PREREQUISITE_FAILED: IIS_ROLE_REQUIRED:*' -and $script:CleanInstallRollbackEligible -and $null -eq $script:saved) 'A missing IIS role was treated as a restart request.'
        }else{
            Check ($failure -like 'REBOOT_REQUIRED:*' -and @($script:progress | Where-Object {$_ -ceq 'restart-required'}).Count -eq 1) "A restart requested by Windows did not lead to one restart prompt for $mode. $failure"
            Check ($script:saved.pendingAction -ceq 'Install' -and $script:saved.prerequisites.rebootRequired -and -not $script:CleanInstallRollbackEligible -and $script:vendorReplies.Count -eq 0) "The restart requested by Windows was not saved for $mode."
        }
        $script:cases++
    }
    foreach($mode in 'two-msis','windows-block','later-error','restart-initiated'){
        Reset-Checkpoint
        $script:vendorReplies=[Collections.Generic.Queue[object]]::new()
        $firstCode=if($mode -ceq 'restart-initiated'){1641}else{3010}
        $restart=@{status='MICROSOFT_PREREQUISITE_RESTART_REQUIRED';restartRequired=$true;failure=$null;components=@(@{vendorExitCode=$firstCode})}
        $script:vendorReplies.Enqueue(@{code=3010;body=$restart})
        $failure=$null
        if($mode -ceq 'windows-block'){
            $script:vendorReplies.Enqueue(@{code=2;body=@{status='SAFE_PREREQUISITE_STOP';restartRequired=$false;failure='WINDOWS_RESTART_REQUIRED_BEFORE_MICROSOFT_INSTALLATION'}})
        }elseif($mode -ceq 'later-error'){
            $script:vendorReplies.Enqueue(@{code=2;body=@{status='SAFE_PREREQUISITE_STOP';restartRequired=$false;failure='MICROSOFT_INSTALLER_FAILED'}})
        }else{
            $script:vendorReplies.Enqueue(@{code=3010;body=$restart})
        }
        try{
            Invoke-AdministratorPrerequisiteStep 'Install' 'IIS' $script:checkpoint
            Check ($script:saved.prerequisites.rebootRequired -and 'restart-required' -notin $script:progress) 'The first request was not checkpointed before continuing.'
            Invoke-AdministratorPrerequisiteStep 'Install' 'WSL' $script:checkpoint
            Stop-HyperWatchForPrerequisiteRestart $script:checkpoint
        }catch{$failure=$_.Exception.Message}
        Check ($null -ne $script:saved -and $script:saved.pendingAction -ceq 'Install' -and $script:saved.prerequisites.rebootRequired -and -not $script:CleanInstallRollbackEligible) "A confirmed restart obligation was lost for $mode. $failure"
        if($mode -ceq 'later-error'){
            Check ($failure -like 'MICROSOFT_PREREQUISITE_FAILED:*' -and 'restart-required' -notin $script:progress) 'An installer failure was hidden by a pending restart.'
        }else{
            Check ($failure -like 'REBOOT_REQUIRED:*' -and @($script:progress | Where-Object {$_ -ceq 'restart-required'}).Count -eq 1) 'Expected a single restart prompt.'
        }
        $left=if($mode -ceq 'restart-initiated'){1}else{0}
        Check ($script:vendorReplies.Count -eq $left) 'Incorrect handling of a prerequisite after a restart request.'
        $script:cases++
    }

    $phase=$ast.Find({
        param($n)
        $n -is [Management.Automation.Language.TryStatementAst] -and $n.Finally -and
            $n.Finally.Extent.Text -match '^\{\s*Remove-HyperWatchPrerequisiteDownloadStaging\s*\}$'
    },$true)
    Check ($null -ne $phase) 'The production prerequisite phase is missing.'
    $runPhase=[scriptblock]::Create($phase.Extent.Text)
    function Invoke-AdministratorPrerequisiteStep($mode,$component,$State){
        $script:prerequisiteSteps+=,"$mode $component"
        if($mode -ceq 'Install'){Save-HyperWatchPrerequisiteRestart $State}
    }
    function Ensure-ManagementPrerequisites($profile,$owned,$State){
        $script:prerequisiteSteps+=,'windows-features'
    }
    function Get-HyperWatchWslPrerequisiteState($SourcePath){
        [pscustomobject]@{otherProviderPresent=$false;runtimeInstalled=$script:registeredWsl -and 'Install WSL' -in $script:prerequisiteSteps}
    }
    function Install-HyperWatchWslPrerequisites {
        param($SourcePath,$Action,$State,$Persist,[switch]$ConfirmPrerequisiteChanges)
        $script:prerequisiteSteps+=,'virtual-machine-platform'
        [pscustomobject]@{restartRequired=$true}
    }
    function Remove-HyperWatchPrerequisiteDownloadStaging {$script:prerequisiteSteps+=,'cleanup'}
    $effectiveMonitoringProfile='Both';$GatewaySelection=[pscustomobject]@{}
    foreach($registered in $true,$false){
        Reset-Checkpoint
        $script:registeredWsl=$registered
        $script:prerequisiteSteps=@()
        $script:rewritePresent=$false
        $state=$script:checkpoint
        $owned=[Collections.Generic.List[string]]::new()
        $ownedPackages=[Collections.Generic.List[object]]::new()
        . $runPhase
        $expected=@('Acquire IIS','Acquire WSL','windows-features','Install IIS','Install WSL')
        if($registered){$expected+=,'virtual-machine-platform'}
        $expected+=,'cleanup'
        Check (($script:prerequisiteSteps -join ',') -ceq ($expected -join ',')) "Incorrect prerequisite order for WSL registration state $registered."
        Check ($script:PrerequisiteRestartRequired -and $script:saved.prerequisites.rebootRequired -and 'restart-required' -notin $script:progress) 'Setup did not retain one pending restart across the prerequisite phase.'
        $script:cases++
    }

    # The actual checkpoint writer and actual resume guard bind external intent
    # across a core prerequisite restart; no MSI/feature provider is invoked.
    Reset-Checkpoint
    $GatewayMode='External';$ExternalGatewayUrl='https://selected.invalid/guacamole'
    try{Stop-HyperWatchForPrerequisiteRestart $script:checkpoint}catch{if($_.Exception.Message -notlike 'REBOOT_REQUIRED:*'){throw}}
    Check ($script:saved.prerequisites.restartExternalGatewayUrl -ceq $ExternalGatewayUrl) 'External endpoint missing from actual restart checkpoint.'
    $resumeAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\scripts\HyperWatch.SetupPrerequisites.psm1'),[ref]$tokens,[ref]$errors)
    $projection=$resumeAst.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Get-HyperWatchPrerequisiteResumePlan'},$true)
    . ([scriptblock]::Create($projection.Extent.Text))
    $resume=$resumeAst.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Assert-HyperWatchPrerequisiteResume'},$true)
    . ([scriptblock]::Create($resume.Extent.Text))
    $gatewayAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\scripts\HyperWatch.GatewaySetup.psm1'),[ref]$tokens,[ref]$errors)
    $canonical=$gatewayAst.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'ConvertTo-HyperWatchExternalGatewayUrl'},$true)
    . ([scriptblock]::Create($canonical.Extent.Text))
    Check ($script:saved.prerequisites.restartIisSitePath -ceq $IisSitePath -and
        $script:saved.prerequisites.restartHttpsThumbprint -ceq $CertificateThumbprint -and
        $script:saved.prerequisites.restartBootstrapAdministrator -ceq $bootstrapSid) 'Original reviewed choices missing from prerequisite checkpoint.'
    foreach($change in @('same','changed','missing','original-boot','site','certificate','bootstrap','profile','mode','legacy','partial')){
        $resumeState=$script:saved|ConvertTo-Json -Depth 8|ConvertFrom-Json
        $url=$ExternalGatewayUrl;$observed=$boot.AddMinutes(1);$observedRecord=42L
        if($change -eq 'changed'){$url='https://other.invalid/guacamole'}
        if($change -eq 'missing'){$resumeState.prerequisites.PSObject.Properties.Remove('restartExternalGatewayUrl')}
        if($change -eq 'original-boot'){$observed=$boot;$observedRecord=41L}
        $effective=@{IisSitePath=$IisSitePath;CertificateThumbprint=$CertificateThumbprint;BootstrapAdministrator=$bootstrapSid}
        $mode='External';$profile='Standalone'
        switch($change){
            'site'{$effective.IisSitePath='C:\default-web'}
            'certificate'{$effective.CertificateThumbprint='B'*40}
            'bootstrap'{$effective.BootstrapAdministrator='S-1-5-21-11-22-33-1002'}
            'profile'{$profile='Both'}
            'mode'{$mode='CoreOnly'}
            'legacy'{foreach($key in @('restartIisSitePath','restartHttpsThumbprint','restartBootstrapAdministrator')){$resumeState.prerequisites.PSObject.Properties.Remove($key)}}
            'partial'{$resumeState.prerequisites.PSObject.Properties.Remove('restartIisSitePath')}
        }
        $caught=$null
        try{Assert-HyperWatchPrerequisiteResume $resumeState 'Install' ('a'*64) $observed $mode $profile $url -BootRecordId $observedRecord @effective}catch{$caught=$_}
        Check (($change -eq 'same') -eq ($null -eq $caught)) 'External endpoint/boot resume proof was not enforced.'
        $script:cases++
    }
    $bootReader=$resumeAst.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Get-HyperWatchSetupBootRecord'},$true)
    . ([scriptblock]::Create($bootReader.Extent.Text))
    function Get-WinEvent {
        [CmdletBinding()]param([hashtable]$FilterHashtable,[int]$MaxEvents)
        Check ($FilterHashtable.LogName-ceq'System'-and$FilterHashtable.ProviderName-ceq'Microsoft-Windows-Kernel-General'-and$FilterHashtable.Id-eq12-and$MaxEvents-eq1) 'Setup queried a different boot event.'
        if($readCase -eq 'provider-error'){throw 'MODELED_EVENT_LOG_READ_FAILURE'}
        if($readCase -eq 'missing'){return}
        $record=[pscustomobject]@{TimeCreated=$boot;RecordId=41L}
        if($readCase -eq 'missing-time'){$record.TimeCreated=$null}
        if($readCase -eq 'zero-record'){$record.RecordId=0}
        $record|Add-Member -MemberType ScriptMethod -Name Dispose -Value {$script:disposed++} -PassThru
    }
    foreach($readCase in 'valid','provider-error','missing','missing-time','zero-record'){
        $script:disposed=0;$caught=$null;$actual=$null
        try{$actual=Get-HyperWatchSetupBootRecord}catch{$caught=$_}
        if($readCase -eq 'valid'){
            Check ($null-eq$caught-and$actual.Utc-eq$boot-and$actual.RecordId-eq41) 'Kernel boot record was not returned.'
        }else{
            Check ($null-ne$caught-and$caught.Exception.Message-ceq'PREREQUISITE_RESUME_BOOT_UNPROVEN') 'Invalid boot evidence did not fail closed.'
        }
        Check ($script:disposed-eq[int]($readCase-in@('valid','missing-time','zero-record'))) 'Kernel boot record was not disposed.'
        $script:cases++
    }
}
& {
    function Read-Ast([string]$Path){
        $t=$null;$e=$null
        $parsed=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $Path),[ref]$t,[ref]$e)
        if($e.Count){throw ('Parse failure: '+$Path)}
        $parsed
    }
    function One-Node($Tree,[scriptblock]$Predicate){
        $nodes=@($Tree.FindAll($Predicate,$true))
        if($nodes.Count -ne 1){throw ('Expected one production block, found '+$nodes.Count)}
        $t=$null;$e=$null
        [Management.Automation.Language.Parser]::ParseInput($nodes[0].Extent.Text,$nodes[0].Extent.File,[ref]$t,[ref]$e).GetScriptBlock()
    }
    function Check-Case([string]$Case,[bool]$Pass,[scriptblock]$Body){
        $failure=$null
        try{& $Body|Out-Null}catch{$failure=$_}
        if($Pass -ne ($null -eq $failure)){throw ("Unexpected outcome for $Case. $failure")}
        $script:cases++
    }
    function Import-Module {}
    $assessment=Read-Ast '..\scripts\HyperWatch.SetupPrerequisites.psm1'
    $selection=Read-Ast '..\scripts\HyperWatch.GatewaySelection.psm1'
    $wsl=Read-Ast '..\scripts\HyperWatch.WslPrerequisites.psm1'
    foreach($function in @('Assert-HyperWatchCleanInstallRoots','Get-HyperWatchPrerequisiteResumePlan','Get-HyperWatchSetupActionState','Assert-HyperWatchPrerequisiteResume')){
        . (One-Node $assessment {param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $function})
    }
    foreach($function in @('Get-HyperWatchManagedMaintenanceSelection','Get-HyperWatchManagedMaintenanceRuntime','Assert-GatewayMaintenanceRuntimeStates')){
        . (One-Node $selection {param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $function})
    }
    foreach($function in @('Get-HyperWatchCheckpointManagedRuntime','Profile-Capabilities','Set-Capabilities')){
        . (One-Node $ast {param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $function})
    }
    . (One-Node $wsl {param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Get-HyperWatchWslMsiSpec'})
    $cleanGate=One-Node $ast {param($n)$n -is [Management.Automation.Language.IfStatementAst] -and
        $n.Clauses[0].Item1.Extent.Text -ceq '$Action -eq ''Install''' -and $n.Extent.Text.Contains('$start=Get-HyperWatchSetupActionState')}
    $applyModify=One-Node $ast {param($n)$n -is [Management.Automation.Language.IfStatementAst] -and
        $n.Clauses[0].Item1.Extent.Text -ceq '$Action -eq ''Modify''' -and $n.Extent.Text.Contains('Set-Capabilities $requested')}
    $restore=One-Node $ast {param($n)$n -is [Management.Automation.Language.AssignmentStatementAst] -and
        $n.Left.Extent.Text -ceq '$restored' -and $n.Right.Extent.Text.Contains('Complete-HyperWatchManagedMaintenanceRuntime')}

    $fixture=Join-Path ([IO.Path]::GetTempPath()) ('hw-prereq-resume-'+[guid]::NewGuid().ToString('N'))
    $InstallPath=Join-Path $fixture 'app';$DataPath=Join-Path $fixture 'data';$SetupStateRoot=Join-Path $fixture 'setup'
    $AccessGroupStatePath=Join-Path $SetupStateRoot 'access-groups.json';$StatePath=Join-Path $SetupStateRoot 'setup-state.json'
    $SourcePackageVersion='1.3.9';$boot=[datetime]::SpecifyKind([datetime]'2026-11-01',[DateTimeKind]::Utc)
    $spec=Get-HyperWatchWslMsiSpec
    $state=[pscustomobject]@{packageVersion='1.3.9';pendingAction='Install';pendingRunId=('a'*32);installPath=$InstallPath;dataPath=$DataPath;monitoringProfile='Standalone';
        iis=[pscustomobject]@{siteName='owned';sitePath=(Join-Path $fixture 'web');certificateThumbprint=('A'*40);siteCreated=$false;appPoolCreated=$false;sitePathCreated=$false;sniReservationCreated=$false;proxyEnabledBySetup=$false;allowedServerVariablesAdded=@()};
        prerequisites=[pscustomobject]@{rebootRequired=$true;restartGatewayMode='CoreOnly';restartExternalGatewayUrl='';restartMonitoringProfile='Standalone';restartPackageManifestSha256=('b'*64);restartBootRecordId=5;restartBootUtc=$boot.ToString('o');
        restartIisSitePath=(Join-Path $fixture 'web');restartHttpsThumbprint=('F'*40);restartBootstrapAdministrator='S-1-5-21-11-22-33-1001'}}
    function Save-Fixture {$state|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $StatePath -Encoding UTF8}
    function Load-State {Get-Content -LiteralPath $StatePath -Raw -Encoding UTF8|ConvertFrom-Json}
    function Assert-HyperWatchStateObject {}
    $destinations=Read-Ast '..\scripts\HyperWatch.ProtectedState.psm1'
    . (One-Node $destinations {param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Get-HyperWatchInitiallyAbsentDirectories'})
    . (One-Node $destinations {param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Test-HyperWatchFreshCustodyCheckpoint'})
    # This unprivileged fixture exercises routing and protected checkpoint
    # comparisons. Native lifecycle coverage exercises the NTFS provider.
    function Get-HyperWatchFreshRootCustody([string]$Path,[switch]$Application){
        if(($Path -ieq $InstallPath) -ne [bool]$Application){throw 'Incorrect access policy selected for destination'}
        if($case -ceq 'unsafe-empty'){throw 'Fixture denied the empty destination access policy'}
        if(Test-Path -LiteralPath $Path){[pscustomobject]@{path=$Path;identity='fixture-id';security='fixture-acl'}}
    }
    $script:services=@()
    function Get-Service($Name){if($Name -cin $script:services){$Name}}
    try{
        $null=New-Item -ItemType Directory -Path $SetupStateRoot -Force
        Save-Fixture
        $Action='Install'
        foreach($case in @('absent','empty','unsafe-empty','nonempty','plain-file','owned-site','access-record','service','partial-plan')){
            $script:services=@()
            $state.iis.siteCreated=($case -ceq 'owned-site')
            if($case -cin @('empty','unsafe-empty','nonempty')){$null=New-Item -ItemType Directory -Path $InstallPath}
            if($case -ceq 'nonempty'){'existing'|Set-Content -LiteralPath (Join-Path $InstallPath 'keep')}
            if($case -ceq 'plain-file'){'existing'|Set-Content -LiteralPath $InstallPath}
            if($case -ceq 'access-record'){'existing'|Set-Content -LiteralPath $AccessGroupStatePath}
            if($case -ceq 'service'){$script:services=@('HyperWatchCore')}
            if($case -ceq 'partial-plan'){$state.prerequisites.PSObject.Properties.Remove('restartIisSitePath')}
            Save-Fixture
            $script:CleanInstallRollbackEligible=$false
            Check-Case $case ($case -cin @('absent','empty')) $cleanGate
            if($script:CleanInstallRollbackEligible){throw 'Admission armed rollback before exact plan and reboot proof.'}
            foreach($file in @((Join-Path $InstallPath 'keep'),$AccessGroupStatePath)){
                if(Test-Path -LiteralPath $file -PathType Leaf){Remove-Item -LiteralPath $file}
            }
            if(Test-Path -LiteralPath $InstallPath){Remove-Item -LiteralPath $InstallPath}
        }

        $custodyGate=One-Node $ast {param($n)$n -is [Management.Automation.Language.IfStatementAst] -and
            $n.Clauses[0].Item1.Extent.Text -ceq '$Action -ceq ''Install''' -and $n.Extent.Text.Contains('Original fresh destination custody is missing.')}
        function Test-StateProperty($Object,$Name){$null -ne $Object.PSObject.Properties[$Name]}
        $resume=$true
        foreach($change in @('unchanged','replaced','permissions','appeared','parent')){
            $baseline=[pscustomobject]@{path=$InstallPath;identity='original-id';security='original-acl'}
            $state|Add-Member freshRootCustody ([pscustomobject]@{application=$baseline;data=$null;initiallyAbsent=@($DataPath)}) -Force
            $freshRoots=@{application=$baseline.PSObject.Copy();data=$null;initiallyAbsent=@($DataPath)}
            if($change -ceq 'replaced'){$freshRoots.application.identity='other-id'}
            if($change -ceq 'permissions'){$freshRoots.application.security='other-acl'}
            if($change -ceq 'appeared'){$freshRoots.data=$baseline}
            if($change -ceq 'parent'){$freshRoots.initiallyAbsent=@()}
            Check-Case $change ($change -ceq 'unchanged') $custodyGate
        }

        # Exercise the same invocation, durable writer, and JSON reader used across
        # a reboot. The present-directory cases supply an already observed ACL. The
        # absent-directory cases call the production custody function.
        $script:wireCases=0
        & {
            foreach($name in @('Save-State','Set-StateProperty')){
                . (One-Node $ast {param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name})
            }
            . (One-Node $destinations {param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Get-HyperWatchFreshRootCustody'})
            function Assert-HyperWatchStatePath([string]$Path){
                if($Path -notin @($InstallPath,$DataPath)){throw 'Unexpected fixture path'}
            }
            foreach($name in @('both-absent','existing-application','existing-data','legacy-object','missing-role',
                                'false-role','zero-role','text-role','array-role','missing-security','list-id',
                                'null-ancestry','scalar-ancestry','nontext-ancestor','different-ancestor','empty-ancestry')){
                $freshRoots=@{
                    application=Get-HyperWatchFreshRootCustody $InstallPath -Application
                    data=Get-HyperWatchFreshRootCustody $DataPath
                    initiallyAbsent=@($InstallPath,$DataPath)
                }
                if($name -notin @('both-absent','existing-data')){
                    $freshRoots.application=[pscustomobject]@{path=$InstallPath;identity='observed-id';security='observed-security'}
                    $freshRoots.initiallyAbsent=@($DataPath)
                }
                if($name -ceq 'existing-data'){
                    $freshRoots.data=[pscustomobject]@{path=$DataPath;identity='data-id';security='data-security'}
                    $freshRoots.initiallyAbsent=@($InstallPath)
                }
                if($name -ceq 'empty-ancestry'){
                    $freshRoots.data=[pscustomobject]@{path=$DataPath;identity='data-id';security='data-security'}
                    $freshRoots.initiallyAbsent=@()
                }
                $state=[pscustomobject]@{freshRootCustody=$freshRoots}
                Save-State $state
                $state=Load-State
                switch($name){
                    'legacy-object'     {$state.freshRootCustody.data=[pscustomobject]@{}}
                    'missing-role'      {$state.freshRootCustody.PSObject.Properties.Remove('data')}
                    'false-role'        {$state.freshRootCustody.application=$false}
                    'zero-role'         {$state.freshRootCustody.application=0}
                    'text-role'         {$state.freshRootCustody.application=''}
                    'array-role'        {$state.freshRootCustody.application=@()}
                    'missing-security'  {$state.freshRootCustody.application.PSObject.Properties.Remove('security')}
                    'list-id'           {$state.freshRootCustody.application.identity=@('observed-id')}
                    'null-ancestry'     {$state.freshRootCustody.initiallyAbsent=$null}
                    'scalar-ancestry'   {$state.freshRootCustody.initiallyAbsent=$DataPath}
                    'nontext-ancestor'  {$state.freshRootCustody.initiallyAbsent=@(0)}
                    'different-ancestor'{$state.freshRootCustody.initiallyAbsent=@($InstallPath)}
                }
                $accepted=$true
                try{& $custodyGate}catch{
                    if($_.Exception.Message -notlike 'PREREQUISITE_RESUME_CONTEXT_CHANGED:*'){throw}
                    $accepted=$false
                }
                if($accepted -ne ($name -in @('both-absent','existing-application','existing-data','empty-ancestry'))){
                    throw "Unexpected persisted destination decision for $name"
                }
                $script:wireCases++
            }
        }

        $state.pendingAction='Modify'
        $state.prerequisites|Add-Member restartIisSitePath (Join-Path $fixture 'web')
        $state.prerequisites.restartMonitoringProfile='Both';$state.prerequisites.restartGatewayMode='Preserve'
        $state.prerequisites.restartBootstrapAdministrator=''
        $state|Add-Member gateway ([pscustomobject]@{mode='LocalManagedWsl';phase='runtime-started-acceptance-required';sourceCommit=('1'*40);sourceTree=('2'*40);bundleManifestSha256=('3'*64)})
        $script:services=@('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')
        $null=New-Item -ItemType Directory -Path (Join-Path $InstallPath 'config')
        '{"name":"hyperwatch","version":"1.3.9"}' | Set-Content -LiteralPath (Join-Path $InstallPath 'package.json')
        $owned=@(foreach($name in $script:services){[pscustomobject]@{Name=$name;Role=$name;State='Running';Running=$true;StartMode='Auto';ServiceSid=('owned-'+$name);StartName='LocalSystem';ImagePath=(Join-Path $InstallPath $name)}})
        $preboot=@($owned|ForEach-Object {$_.PSObject.Copy()})
        $preboot[0].State='Stopped';$preboot[0].Running=$false
        $state.prerequisites|Add-Member restartManagedServices $preboot
        Save-Fixture
        $discovery=Get-HyperWatchSetupActionState $SetupStateRoot $InstallPath '1.3.9'
        if($discovery.state -cne 'resume' -or $discovery.resumePlan.monitoringProfile -cne 'Both' -or
           $discovery.resumePlan.certificateThumbprint -cne ('F'*40)){throw 'Installed settings replaced the intended additive Modify or certificate renewal.'}
        $script:cases++
        Add-Type -TypeDefinition 'namespace HyperWatch.Lifecycle {public class NativeLease {public bool Fixture { get { return true; } } public sealed class SetupLease {public bool Fixture { get { return true; } }}}}'
        $lease=[HyperWatch.Lifecycle.NativeLease+SetupLease]::new()
        function Assert-HyperWatchInstalledExecutionTrust {}
        function Get-HyperWatchSetupBootRecord {[pscustomobject]@{Utc=$boot.AddHours(1);RecordId=$observedRecord}}
        function Get-FileHash {[pscustomobject]@{Hash=$packageHash}}
        function Get-HyperWatchServiceDefinitions {$owned}
        function Get-HyperWatchOwnedServiceState($Definition){
            # Windows is starting a crashed Core again.
            if($Definition.Name -ceq 'HyperWatchCore' -and $script:startingReads -gt 0){
                $script:startingReads--;$starting=$Definition.PSObject.Copy();$starting.State='Start Pending';$starting.Running=$false
                return $starting
            }
            $Definition
        }
        function Resolve-HyperWatchCrashedCoreState($State){$State}
        function Start-HyperWatchFailedHostHelper($InstallPath){$false}
        function Read-GatewaySelectionBytes {,[byte[]]@(1)}
        function Read-GatewayMaintenanceConfig {[pscustomobject]@{origin='https://app.invalid';digest=('3'*64)}}
        function Get-HyperWatchPackagedGatewaySelection($PackageRoot){if($PackageRoot -ceq $InstallPath){'installed'}else{'incoming'}}
        $script:Selections=[Collections.Generic.Dictionary[object,object]]::new()
        $script:Selections.Add('installed',[pscustomobject]@{commit=('1'*40);tree=('2'*40);digest=('3'*64)})
        $origin='https://app.invalid'
        function ConvertTo-HyperWatchPublicationOrigin($Value){$Value}
        $ctx=@{Action='Modify';GatewayMode='Preserve';MonitoringProfile='Both';ExternalGatewayUrl='';IisSitePath=(Join-Path $fixture 'web');CertificateThumbprint=('F'*40);BootstrapAdministrator=''}
        function Select-Fixture([switch]$Installed){
            Get-HyperWatchManagedMaintenanceSelection -Lease $lease -PackageRoot $fixture -InstallPath $InstallPath -SetupStateRoot $SetupStateRoot -PublicOrigin $origin -ResumeContext $ctx -ResumeDataPath $DataPath -InstalledOnly:$Installed
        }
        foreach($case in @('additive','core-starting','other-action','same-boot','package','partial-owner','bundle','cert','no-boot','owner-path','partial-plan')){
            $observedRecord=6;$packageHash='B'*64;$state.gateway.phase='runtime-started-acceptance-required'
            $state.gateway.bundleManifestSha256='3'*64;$state.prerequisites.rebootRequired=$true;$state.dataPath=$DataPath
            $ctx.Action='Modify';$ctx.CertificateThumbprint='F'*40;$script:startingReads=0
            switch($case){
                'core-starting'{$script:startingReads=2}
                'other-action'{$ctx.Action='Repair'}
                'same-boot'{$observedRecord=5}
                'package'{$packageHash='C'*64}
                'partial-owner'{$state.gateway.phase='preparing-selection'}
                'bundle'{$state.gateway.bundleManifestSha256='4'*64}
                'cert'{$ctx.CertificateThumbprint='A'*40}
                'no-boot'{$state.prerequisites.rebootRequired=$false}
                'owner-path'{$state.dataPath=Join-Path $fixture 'another'}
                'partial-plan'{$state.prerequisites.PSObject.Properties.Remove('restartHttpsThumbprint')}
            }
            Save-Fixture
            Check-Case $case ($case -cin @('additive','core-starting')) {
                if((Select-Fixture -Installed) -cne 'installed' -or (Select-Fixture) -cne 'incoming'){throw 'Selection receipts missing.'}
            }
            if($case -ceq 'additive'){
                $effectiveMonitoringProfile=$discovery.resumePlan.monitoringProfile
                $requested=Profile-Capabilities $effectiveMonitoringProfile;$current=@('standalone');$Action='Modify'
                $config=Join-Path $InstallPath 'config\hyperwatch.env.ps1'
                '$env:HYPERWATCH_MONITORING_CAPABILITIES = ''standalone'''|Set-Content -LiteralPath $config -Encoding UTF8
                . $applyModify
                if((Get-Content -LiteralPath $config -Raw) -notmatch "=\s*'cluster,standalone'"){throw 'Resumed Modify did not apply Both.'}
                $managedRestoreRuntime=@(Get-HyperWatchCheckpointManagedRuntime (Load-State).prerequisites.restartManagedServices $owned)
                $managedActivationReleased=$true;$HyperWatchLifecycleLease=$lease
                function Complete-HyperWatchManagedMaintenanceRuntime($Lease,$Before,$InstallPath,$ActivationReleased){
                    if($Before.Count -ne 3 -or $Before[0].Running -or -not $Before[1].Running -or -not $Before[2].Running){throw 'Pre-reboot service disposition lost.'}
                    'restored'
                }
                . $restore
                if($restored -cne 'restored'){throw 'Resumed Modify did not delegate original service restoration.'}
                $script:cases++
            }
        }
        Check-Case 'changed service mode' $false {$other=@($owned|ForEach-Object {$_.PSObject.Copy()});$other[1].StartMode='Manual';Get-HyperWatchCheckpointManagedRuntime $preboot $other}
        Check-Case 'duplicate service' $false {Get-HyperWatchCheckpointManagedRuntime @($preboot[1],$preboot[1],$preboot[2]) $owned}
        foreach($field in 'restartIisSitePath','restartHttpsThumbprint','restartBootstrapAdministrator','restartManagedServices'){
            $state.prerequisites.PSObject.Properties.Remove($field)
        }
        $state.prerequisites|Add-Member wslPlatform ([pscustomobject]@{phase='restart-required';version=$spec.version;productCode=$spec.productCode;featureName=$spec.featureName;featureRestartRequired=$true;featureRestartSatisfied=$false;msiExitCode=0})
        $historicalManaged='13dc35750e937dedab04c3fa8d06c7b3c599c8e22e4a246145a3af5690ec6345'
        foreach($case in 'earlier-repair','matching-digest-repair','missing-service','old-modify','old-install'){
            $script:services=@('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')
            $state.pendingAction='Repair'
            $state.prerequisites.restartPackageManifestSha256=$historicalManaged
            switch($case){
                'matching-digest-repair'{$state.prerequisites.restartPackageManifestSha256=$packageHash.ToLowerInvariant()}
                'missing-service'{$script:services=@('HyperWatchCore')}
                'old-modify'{$state.pendingAction='Modify'}
                'old-install'{$state.pendingAction='Install'}
            }
            Save-Fixture
            $beforeLedger=[IO.File]::ReadAllBytes((Join-Path $SetupStateRoot 'setup-state.json'))
            $d=Get-HyperWatchSetupActionState $SetupStateRoot $InstallPath '1.3.9'
            if($d.state -cne 'blocked' -or @($d.validActions).Count){throw "Unexpected resume action for $case"}
            if($case -in @('earlier-repair','matching-digest-repair')){
                if($d.message -notmatch 'pre-maintenance host backup' -or $d.message -notmatch 'separately prepared clean host'){
                    throw 'Legacy Repair needs actionable recovery guidance.'
                }
                $ctx.Action='Repair';$ctx.MonitoringProfile='Standalone'
                $refused=$false
                try{Select-Fixture|Out-Null}catch{$refused=$_.Exception.Message -match 'pre-maintenance host backup'}
                if(-not $refused){throw 'Installed selection accepted an old Repair checkpoint.'}
            }
            if([Convert]::ToBase64String($beforeLedger) -cne [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $SetupStateRoot 'setup-state.json')))){
                throw 'Refusal modified the protected checkpoint.'
            }
            $script:cases++
        }
    }finally{
        $target=[IO.Path]::GetFullPath($fixture)
        $temp=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
        if([IO.Path]::GetDirectoryName($target) -cne $temp -or [IO.Path]::GetFileName($target) -cnotmatch '^hw-prereq-resume-[a-f0-9]{32}$'){throw 'Unexpected fixture cleanup path.'}
        if(Test-Path -LiteralPath $target){Remove-Item -LiteralPath $target -Recurse -Force}
    }
}
@{verdict='PASS';cases=$cases;checkpointRoundTrips=$script:wireCases;productionFunctionExecuted=$true;systemResourcesMutated=$false}|ConvertTo-Json -Compress
