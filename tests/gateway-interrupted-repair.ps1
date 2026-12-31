# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([Parameter(Mandatory)][string]$Repository,[Parameter(Mandatory)][string]$Fixture)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
function ReadFunction([string]$Path,[string]$Name){
 $tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile($Path,[ref]$tokens,[ref]$errors)
 if($errors.Count){throw 'Production parser failure'}
 $found=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $Name},$true))
 if($found.Count -ne 1){throw 'Production function boundary changed'}
 $found[0].Extent.Text
}
$selection=Join-Path $Repository 'scripts\HyperWatch.GatewaySelection.psm1'
Import-Module (Join-Path $Repository 'scripts\HyperWatch.Publication.psm1')
foreach($name in @('Read-GatewayMaintenanceConfig','Test-GatewayConfigLine','Test-HyperWatchLocalGatewaySelected')){. ([scriptblock]::Create((ReadFunction $selection $name)))}
$recovery=ReadFunction $selection 'Get-HyperWatchInterruptedManagedRepairSelection'
# AST extraction has no module-relative script root. Substitute only the
# dependency lookup; execute production admission and selection unchanged.
$recovery=$recovery.Replace('Import-Module (Join-Path $PSScriptRoot ''HyperWatch.Offline.psm1'') -ErrorAction Stop','Import-Module ''HyperWatch.Offline.psm1'' -ErrorAction Stop')
. ([scriptblock]::Create($recovery))
$install=Join-Path $Fixture 'installed';$state=Join-Path $Fixture 'state';$package=Join-Path $Fixture 'incoming'
[void][IO.Directory]::CreateDirectory($state)
$script:events=[Collections.Generic.List[string]]::new()
$script:badTrust=$false;$script:badState=$false;$script:residue=$false
$script:receipt=[pscustomobject]@{CurrentVerifiedSource=$true}
$script:config=@(
 '$env:HYPERWATCH_GATEWAY_MODE=''LocalManagedWsl'''
 '$env:HYPERWATCH_GATEWAY_STARTUP=''install'''
 ('$env:HYPERWATCH_GATEWAY_BUNDLE_SHA256='''+('a'*64)+'''')
 '$env:HYPERWATCH_PUBLIC_ORIGIN=''https://hyperwatch.example.test'''
) -join [Environment]::NewLine
function Assert-HyperWatchInstalledExecutionTrust($Path){$script:events.Add('trust');if($script:badTrust){throw 'TEST_UNTRUSTED_INSTALL'}}
function Assert-HyperWatchStateObject($Path,$Readers){
 $script:events.Add('protected-state')
 if($script:badState){throw 'TEST_UNTRUSTED_STATE'}
 if($Path.EndsWith('hyperwatch.env.ps1') -and @($Readers|Where-Object {$_ -eq 'S-1-5-18'}).Count -ne 1){throw 'Real Core account must retain config read access'}
}
function Assert-HyperWatchNoGatewayResidue {$script:events.Add('absent');if($script:residue){throw 'TEST_RETAINED_NATIVE'}}
function Import-Module($Name,$ErrorAction){if($Name -notlike '*HyperWatch.Offline.psm1'){throw 'Unexpected dependency'}}
function Get-HyperWatchServiceDefinitions($Path){[pscustomobject]@{Name='HyperWatchCore'}}
function Get-HyperWatchOwnedServiceState($Definition,$Path){[pscustomobject]@{StartName='LocalSystem';ServiceSid='S-1-5-80-123'}}
function Read-GatewaySelectionBytes($Path,$Maximum){[Text.UTF8Encoding]::new($false).GetBytes($script:config)}
function Get-HyperWatchPackagedGatewaySelection($PackageRoot,$PublicOrigin){
 if($PackageRoot -cne $package -or $PublicOrigin -cne 'https://hyperwatch.example.test'){throw 'Current package/origin binding lost'}
 $script:events.Add('verify-current-package');return $script:receipt
}
function Ledger {
 [ordered]@{packageVersion='1.3.9';installPath=$install;pendingAction='';gateway=@{mode='LocalManagedWsl';phase='preparing-selection'}}
}
function WriteLedger($Value){[IO.File]::WriteAllText((Join-Path $state 'setup-state.json'),($Value|ConvertTo-Json -Depth 5))}
$common=@{PackageRoot=$package;InstallPath=$install;SetupStateRoot=$state;PublicOrigin='https://hyperwatch.example.test'}
WriteLedger (Ledger)
$selected=Get-HyperWatchInterruptedManagedRepairSelection @common
if(-not [object]::ReferenceEquals($selected,$script:receipt)){throw 'Recovery reused old config digest instead of the verified current receipt'}
if(($script:events -join ',') -cne 'trust,protected-state,absent,protected-state,verify-current-package'){throw 'Native absence and both trust checks must precede package selection'}
$originalConfig=$script:config
foreach($case in @('version','pending','path','installed-trust','state-trust','native-residue','config-code','config-duplicate','origin')){
 $script:events.Clear();$ledger=Ledger
 $script:badTrust=$false;$script:badState=$false;$script:residue=$false;$script:config=$originalConfig
 switch($case){
  version {$ledger.packageVersion='1.3.5'}
  pending {$ledger.pendingAction='Install'}
  path {$ledger.installPath=Join-Path $Fixture 'unrelated'}
  installed-trust {$script:badTrust=$true}
  state-trust {$script:badState=$true}
  native-residue {$script:residue=$true}
  config-code {$script:config+=[Environment]::NewLine+'Get-Process'}
  config-duplicate {$script:config+=[Environment]::NewLine+'$env:HYPERWATCH_GATEWAY_STARTUP=''open'''}
  origin {$script:config=$originalConfig.Replace('https://hyperwatch.example.test','https://other.example.test')}
 }
 WriteLedger $ledger;$rejected=$false
 try{$null=Get-HyperWatchInterruptedManagedRepairSelection @common}catch{$rejected=$true}
 if(-not $rejected -or $script:events.Contains('verify-current-package')){throw ('Unsafe recovery reached current selection: '+$case)}
}
$script:badTrust=$false;$script:badState=$false;$script:residue=$false;$script:config=$originalConfig
# Setup or a restore can stop at any point after the old gateway was removed, and
# Core can finish that removal by itself. The configuration decides, because Core
# follows it. Every trust check above still applies.
foreach($phase in @('selection-published','native-starting','runtime-started-acceptance-required','runtime-stopped-preserved-acceptance-required')){
 $ledger=Ledger;$ledger.gateway.phase=$phase;WriteLedger $ledger;$script:events.Clear()
 if(-not [object]::ReferenceEquals((Get-HyperWatchInterruptedManagedRepairSelection @common),$script:receipt)){throw ('A missing gateway is not built again after the phase '+$phase)}
}
$ledger=Ledger;$ledger.Remove('gateway');WriteLedger $ledger
if(-not [object]::ReferenceEquals((Get-HyperWatchInterruptedManagedRepairSelection @common),$script:receipt)){throw 'A missing gateway is not built again without a ledger entry'}
WriteLedger (Ledger);$script:config=$originalConfig.Replace('=''install''','=''remove''')
if(-not [object]::ReferenceEquals((Get-HyperWatchInterruptedManagedRepairSelection @common),$script:receipt)){throw 'A finished removal is not followed by a new gateway'}
# A host whose configuration selects no local gateway gets none, whatever the
# ledger says. Other gateway modes in the ledger are never taken over.
foreach($config in @($originalConfig.Replace('LocalManagedWsl','CoreOnly'),'$env:HYPERWATCH_PUBLIC_ORIGIN=''https://hyperwatch.example.test''')){
 $script:config=$config;$script:events.Clear()
 if($null -ne (Get-HyperWatchInterruptedManagedRepairSelection @common) -or $script:events.Contains('verify-current-package')){throw 'A host without a local gateway got one'}
}
$script:config=$originalConfig
foreach($mode in @('External','CoreOnly')){
 $ledger=Ledger;$ledger.gateway.mode=$mode;WriteLedger $ledger;$script:events.Clear()
 if($null -ne (Get-HyperWatchInterruptedManagedRepairSelection @common) -or $script:events.Contains('verify-current-package')){throw 'Unrelated ledger adopted as interrupted provisioning'}
}
WriteLedger (Ledger)
# Execute the production dispatch and pre-activation validation branches, with
# only operator/native dependencies replaced inside this disposable process.
$setup=Join-Path $Repository 'scripts\Setup-HyperWatch.ps1'
$tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile($setup,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Setup parser failure'}
$branches=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.IfStatementAst]},$true))
$dispatch=@($branches|Where-Object {$_.Extent.Text.StartsWith('if(-not $managedMaintenance -and $Action -ceq ''Repair''')})
$prevalidation=@($branches|Where-Object {$_.Extent.Text.Contains('elseif(-not $managedFreshProvisioning)')})
if($dispatch.Count -ne 1 -or $prevalidation.Count -ne 1){throw 'Production recovery/validation boundary changed'}
. ([scriptblock]::Create((ReadFunction $setup 'Get-HyperWatchRuntimeToRestore')))
function Import-Module($Name,$ErrorAction){}
function New-HyperWatchPublicationOrigin($HostName){'https://hyperwatch.example.test'}
$script:running=@()
function Get-HyperWatchManagedMaintenanceRuntime($InstallPath){
 @('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')|ForEach-Object {[pscustomobject]@{Name=$_;State=$(if($_ -cin $script:running){'Running'}else{'Stopped'});Running=($_ -cin $script:running);StartMode='Auto'}}
}
function Assert-HyperWatchPostActionState($State){throw 'Core validation ran before the missing native gateway could be provisioned'}
$SourcePath=$package;$InstallPath=$install;$SetupStateRoot=$state;$HostName='hyperwatch.example.test'
$managedMaintenance=$false;$Action='Repair';$GatewayMode='Preserve';$failedRestoreServices=$null
$GatewaySelection=$null;$managedFreshProvisioning=$false;$managedInterruptedRepair=$false;$preservedGateway=$null
$dispatchText=$dispatch[0].Extent.Text.Replace('Import-Module (Join-Path $PSScriptRoot ''HyperWatch.GatewaySelection.psm1'') -ErrorAction Stop','Import-Module ''HyperWatch.GatewaySelection.psm1'' -ErrorAction Stop')
$dispatchText=$dispatchText.Replace('Import-Module (Join-Path $PSScriptRoot ''HyperWatch.Offline.psm1'') -ErrorAction Stop','Import-Module ''HyperWatch.Offline.psm1'' -ErrorAction Stop')
. ([scriptblock]::Create($dispatchText))
if(-not $managedFreshProvisioning -or -not $managedInterruptedRepair -or $managedRuntimeBefore.Count -ne 3 -or
   -not [object]::ReferenceEquals($GatewaySelection,$script:receipt)){throw 'Actual Preserve Repair did not select current recovery and retain original service states'}
if(@($managedRuntimeBefore|Where-Object Running).Count){throw 'Repair starts a HyperWatch that an administrator stopped'}
# HyperWatch stopped these services itself, so Repair leaves them running.
foreach($case in @(
  @{running=@('HyperWatchCollector','HyperWatchHostHelper');restore=$null;expected='HyperWatchCore,HyperWatchCollector,HyperWatchHostHelper'},
  @{running=@('HyperWatchHostHelper');restore=$null;expected='HyperWatchCore,HyperWatchHostHelper'},
  @{running=@('HyperWatchCollector');restore=$null;expected='HyperWatchCollector'},
  @{running=@();restore=@('fixture');expected='HyperWatchCore,HyperWatchCollector,HyperWatchHostHelper'})){
 $script:running=$case.running;$failedRestoreServices=$case.restore
 . ([scriptblock]::Create($dispatchText))
 $actual=@($managedRuntimeBefore|Where-Object {$_.Running -and $_.State -ceq 'Running'}|ForEach-Object {$_.Name}) -join ','
 if($actual -cne $case.expected){throw ('Wrong services after Repair: '+$actual)}
}
. ([scriptblock]::Create($prevalidation[0].Extent.Text))
'PASS_INTERRUPTED_MANAGED_REPAIR_ADMISSION_AND_ORDERING_ONLY'

