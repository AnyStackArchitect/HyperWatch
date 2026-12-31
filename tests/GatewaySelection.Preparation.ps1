# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([Parameter(Mandatory)][string]$PackageRoot,[Parameter(Mandatory)][string]$Module,[Parameter(Mandatory)][string]$NativeSource,[ValidateSet('','assessment','preview')][string]$AssessmentMode='', [ValidateSet('Install','Modify')][string]$AssessmentAction='Install',[string]$PublicationHost='portal.invalid',[string]$SnapshotGatewayBundleSha256='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
# Exercise the actual fresh caller scopes before importing selection/publication
# globally. Only the assessment's packaging admission prefix is executed here;
# its Windows/prerequisite leaves and native installation are outside this test.
if($AssessmentMode){
    $sourceRoot=Split-Path -Parent (Split-Path -Parent $Module)
    if($AssessmentMode-ceq'preview'){
        & (Join-Path $sourceRoot 'scripts/Test-HyperWatchSetupPrerequisites.ps1') -SourcePath $PackageRoot -GatewayPlanOnly -GatewayMode LocalManagedWsl -Action $AssessmentAction -HostName $PublicationHost
        return
    }
    $assessmentModule=Import-Module (Join-Path $sourceRoot 'scripts/HyperWatch.SetupPrerequisites.psm1') -Force -PassThru
    $report=& $assessmentModule {
        param($PackageRoot,$AssessmentAction,$PublicationHost,$DefinitionPath,$SnapshotGatewayBundleSha256)
        $SourcePath=$PackageRoot;$Action=$AssessmentAction;$HostName=$PublicationHost;$GatewayMode='LocalManagedWsl';$ExternalGatewayUrl=''
        $definition=Get-Command Get-HyperWatchSetupPrerequisiteAssessment
        $body=$definition.ScriptBlock.Ast;if($body -is [Management.Automation.Language.FunctionDefinitionAst]){$body=$body.Body};$statements=@($body.EndBlock.Statements)
        # Extract only package selection and its admission report. Stop before
        # the protected ownership lookup, regardless of later prerequisite checks.
        if ($statements.Count -lt 5 -or
            $statements[0].Left.Extent.Text -cne '$checks' -or
            $statements[1].Left.Extent.Text -cne '$gatewayPlan' -or
            $statements[2].Clauses[0].Item1.Extent.Text -cnotlike '*$GatewayMode*LocalManagedWsl*Install*Modify*' -or
            $statements[3].Clauses[0].Item1.Extent.Text -cne '-not $gatewayPlan.installationAllowed' -or
            $statements[4].Left.Extent.Text -cne '$ownedState') {
            throw 'Assessment packaging-admission boundary changed; review this fixture'
        }
        $prefix=($statements[0..3]|ForEach-Object {$_.Extent.Text}) -join "`n"
        # Preserve the defining file context, including its genuine PSScriptRoot.
        $tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseInput($prefix,$DefinitionPath,[ref]$tokens,[ref]$errors)
        if($errors.Count){throw 'Actual assessment prefix did not parse'}
        . $ast.GetScriptBlock()
        if($SnapshotGatewayBundleSha256 -and
            (@([AppDomain]::CurrentDomain.GetAssemblies()|Where-Object {$_.GetName().Name -ceq 'HyperWatch.GatewayOwner'}).Count -ne 0 -or
             (Get-Module HyperWatch.GatewaySelection))){
            throw 'Protected snapshot assessment loaded the native gateway selection code'
        }
        $expected=if($gatewayPlan.installationAllowed){'ready'}else{'blocking'}
        if($checks.Count -ne 1 -or $checks[0].id -cne 'gateway-admission' -or $checks[0].state -cne $expected){
            throw 'The packaged selection and its reported admission disagree'
        }
        [ordered]@{ok=$gatewayPlan.installationAllowed;gatewayPlan=$gatewayPlan;scope='Actual module packaging-admission prefix only; no Windows/native leaves'}
    } $PackageRoot $AssessmentAction $PublicationHost $assessmentModule.Path $SnapshotGatewayBundleSha256
    $report|ConvertTo-Json -Depth 10 -Compress
    return
}
Add-Type -Path $NativeSource -ErrorAction Stop
Import-Module $Module -ErrorAction Stop
function Reject([scriptblock]$Work){$rejected=$false;try{& $Work}catch{$rejected=$true};if(-not $rejected){throw 'Selection preparation rejection was bypassed'}}
$receipt=Get-HyperWatchPackagedGatewaySelection -PackageRoot $PackageRoot -PublicOrigin 'https://portal.invalid'
if(@([AppDomain]::CurrentDomain.GetAssemblies()|Where-Object {$_.GetName().Name -ceq 'HyperWatch.GatewayOwner'}).Count){
    throw 'Package selection loaded the runtime owner DLL instead of inspecting the bundle.'
}
$view=Get-HyperWatchGatewaySelectionView $receipt
if($view.mode -cne 'LocalManagedWsl' -or $view.sourceCommit -cne ('a'*40) -or $view.sourceTree -cne ('b'*40) -or $view.nativeQualified -ne $false -or $view.installed -ne $false){throw 'Unexpected selection preparation view'}
$plan=Get-HyperWatchVerifiedGatewaySetupPlan -Receipt $receipt -Action Install
if(-not $plan.installationAllowed -or $plan.status -cne 'Prepared' -or $plan.execution -cne 'NativeManaged' -or $plan.gatewayReady -ne $false -or $plan.diagnostic.gatewayReady -ne $false){throw 'Prepared bytes were mistaken for native gateway readiness'}
Reject {Get-HyperWatchVerifiedGatewaySetupPlan -Receipt ($view|ConvertTo-Json|ConvertFrom-Json) -Action Install}
Reject {Get-HyperWatchGatewaySelectionView ([object]::new())}
Reject {Get-HyperWatchGatewaySelectionView ($view|ConvertTo-Json|ConvertFrom-Json)}
Reject {Publish-HyperWatchGatewaySelection -Receipt $receipt -Lease @{} -InstallPath $PackageRoot -SetupStateRoot $PackageRoot}
$again=Get-HyperWatchGatewaySelectionView $receipt
if($again.bundleManifestSha256 -cne $view.bundleManifestSha256){throw 'Invalid lease consumed the prepared selection'}
Reject {Get-HyperWatchPackagedGatewaySelection -PackageRoot $PackageRoot -PublicOrigin 'https://localhost'}
$selectionModule=Get-Module HyperWatch.GatewaySelection
$literal="`$env:HYPERWATCH_PUBLIC_ORIGIN='https://portal.invalid'`r`n`$env:HYPERWATCH_GATEWAY_MODE='LocalManagedWsl'`r`n`$env:HYPERWATCH_GATEWAY_BUNDLE_SHA256='"+('c'*64)+"'`r`n`$env:hyperwatch_gateway_startup='open'`r`n"
$prepared=& $selectionModule {param($Text)Read-GatewayMaintenanceConfig ([Text.UTF8Encoding]::new($false).GetBytes($Text))} $literal
if($prepared.origin -cne 'https://portal.invalid' -or $prepared.digest -cne ('c'*64)){throw 'Maintenance selection binding was lost'}
$selectedText=[Text.UTF8Encoding]::new($false,$true).GetString($prepared.selected)
if([regex]::Matches($selectedText,'(?im)^\s*\$env:HYPERWATCH_GATEWAY_STARTUP\s*=').Count -ne 1 -or $selectedText -cnotmatch "HYPERWATCH_GATEWAY_STARTUP='remove'"){throw 'Maintenance selected more than one startup operation'}
if($prepared.continued -or [Text.UTF8Encoding]::new($false,$true).GetString($prepared.kept) -cne $literal){throw 'Maintenance does not keep the original selection'}
$cutOff=& $selectionModule {param($Text)Read-GatewayMaintenanceConfig ([Text.UTF8Encoding]::new($false).GetBytes($Text))} $literal.Replace("='open'","='remove'")
$keptText=[Text.UTF8Encoding]::new($false,$true).GetString($cutOff.kept)
if(-not $cutOff.continued -or [regex]::Matches($keptText,'(?im)^\s*\$env:HYPERWATCH_GATEWAY_STARTUP\s*=').Count -ne 1 -or $keptText -cnotmatch "HYPERWATCH_GATEWAY_STARTUP='install'"){throw 'A removal request that was cut off would be written back'}
foreach($bad in @(
    $literal+"`$env:HYPERWATCH_GATEWAY_STARTUP='install'`r`n",
    $literal.Replace("='open'","='auto'"),
    $literal.Replace('https://portal.invalid','https://localhost'),
    $literal.Replace('https://portal.invalid','http://portal.invalid'),
    $literal.Replace('https://portal.invalid','https://user:password@portal.invalid'),
    $literal.Replace(('c'*64),('C'*64)),
    $literal.Replace('LocalManagedWsl','CoreOnly'),
    $literal+"Write-Output 'effect'`r`n",
    $literal+"`$env:PATH='untrusted'`r`n"
)){
    Reject {& $selectionModule {param($Text)Read-GatewayMaintenanceConfig ([Text.UTF8Encoding]::new($false).GetBytes($Text))} $bad}
}
Reject {Invoke-HyperWatchGatewayRemoval -Lease @{nativeQualified=$true} -InstallPath $PackageRoot -SetupStateRoot $PackageRoot}
$root=Split-Path -Parent (Split-Path -Parent $Module)
$leaseMethods=@([HyperWatch.Lifecycle.NativeLease+SetupLease].GetMethods()|Select-Object -ExpandProperty Name)
foreach($file in @('scripts/HyperWatch.Lifecycle.psm1','scripts/HyperWatch.GatewaySelection.psm1','scripts/Backup-HyperWatch.ps1','scripts/Restore-HyperWatchBackup.ps1','scripts/Setup-HyperWatch.ps1')){
    $tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $root $file),[ref]$tokens,[ref]$errors)
    if($errors.Count){throw 'Lifecycle entry point did not parse'}
    foreach($call in @($ast.FindAll({param($Node)$Node -is [Management.Automation.Language.InvokeMemberExpressionAst] -and $Node.Expression.Extent.Text -in @('$Lease','$HyperWatchLifecycleLease')},$true))){
        if($call.Member.Value -cnotin $leaseMethods){throw ('Lifecycle entry point invokes an unavailable Setup lease method: '+$call.Member.Value)}
    }
}
[ordered]@{verdict='PASS_SELECTION_PREPARATION_BYTES_ONLY';sourceCommit=$view.sourceCommit;sourceTree=$view.sourceTree;bundleManifestSha256=$view.bundleManifestSha256;
    copyRejected=$true;invalidLeaseRejected=$true;nativeQualified=$false;installed=$false;servicesChanged=$false;accountsChanged=$false;wslInvoked=$false}|ConvertTo-Json -Compress
