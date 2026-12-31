# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Offline behavioral fixture. Execute shipped pure policy and extracted actual
# admission statements; mutation sentinels never perform host operations.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root=Split-Path $PSScriptRoot -Parent
Import-Module (Join-Path $root 'scripts\HyperWatch.GatewaySetup.psm1') -Force -ErrorAction Stop
$script:cases=0
$script:mutations=0
function Assert($Value,$Message){$script:cases++;if(-not $Value){throw $Message}}
function Reject($Body,$Expected){
    $caught=$null
    try{& $Body}catch{$caught=$_.Exception.Message}
    Assert ($null -ne $caught -and $caught -like ('*'+$Expected+'*')) ('Expected rejection: '+$Expected+'. Observed: '+$caught)
}
function Parse($Name){
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $root $Name),[ref]$tokens,[ref]$errors)
    Assert ($errors.Count -eq 0) ('Parse failure: '+$Name)
    return $ast
}
$policy=Parse 'scripts\HyperWatch.GatewaySetup.psm1'
foreach($command in @($policy.FindAll({param($n)$n -is [Management.Automation.Language.CommandAst]},$true))){
    Assert ($command.GetCommandName() -cin @('Set-StrictMode','Export-ModuleMember','Get-HyperWatchGatewaySetupPlan','New-HyperWatchGatewayDiagnostic','ConvertTo-HyperWatchExternalGatewayUrl')) 'Pure admission acquired an executor or dynamic command'
}
foreach($method in @($policy.FindAll({param($n)$n -is [Management.Automation.Language.InvokeMemberExpressionAst]},$true))){
    Assert ($method.Member.Extent.Text -cin @('TryCreate','Contains','new','ToLowerInvariant','GetString','Match','Substring','Matches','Replace','EndsWith','GetBytes')) 'Pure admission acquired a host-mutating method'
}
foreach($action in @('Install','Modify','Repair','Uninstall')){
    $plan=Assert-HyperWatchGatewaySetupAdmission -Action $action
    Assert ($plan.installationAllowed -and -not $plan.gatewayReady -and -not $plan.requiresLocalWsl -and -not $plan.changesRuntimePolicy) 'Default must preserve runtime and not require WSL'
    Assert (@($plan.stages).Count -eq 0 -and @($plan.dependencies).Count -eq 0) 'Default introduced gateway work'
    $roundTrip=$plan|ConvertTo-Json -Depth 8 -Compress|ConvertFrom-Json
    Assert ($roundTrip.gatewayReady -eq $false -and $roundTrip.execution -eq 'AdmissionOnly') 'Serialization fabricated readiness'
}
foreach($action in @('Install','Modify')){
    $plan=Assert-HyperWatchGatewaySetupAdmission -Action $action -GatewayMode CoreOnly
    Assert ($plan.effectiveMode -eq 'CoreOnly' -and $plan.installationAllowed -and @($plan.stages).Count -eq 0) 'Core-only admission changed'
}
$external=Get-HyperWatchGatewaySetupPlan -GatewayMode External -ExternalGatewayUrl 'https://guac.example.invalid:8443/guacamole/'
Assert ($external.installationAllowed -and $external.status -ceq 'AwaitingAdminPairing' -and -not $external.gatewayReady -and -not $external.requiresLocalWsl) 'External must admit core installation without pretending pairing or WSL'
Assert ($external.externalGatewayUrl -ceq 'https://guac.example.invalid:8443/guacamole') 'External endpoint was not canonicalized and retained'
Assert (@($external.stages|Where-Object {$_.state -ne 'NotExecuted'}).Count -eq 0) 'External plan pretended to execute'
$local=Get-HyperWatchGatewaySetupPlan -GatewayMode LocalManagedWsl
Assert (-not $local.installationAllowed -and $local.requiresLocalWsl -and -not $local.gatewayReady) 'Local mode must fail closed'
Assert (($local.blockers -join '') -like '*WSL_E_LOCAL_SYSTEM_NOT_SUPPORTED*') 'Actual owner blocker disappeared'
Assert (@($local.dependencies).Count -eq 9 -and @($local.dependencies|Where-Object {$null -ne $_.version -or $null -ne $_.origin -or $null -ne $_.sha256 -or $_.state -ne 'Unselected'}).Count -eq 0) 'Invented dependency support or identity'
Assert ((@($local.stages).id -join ',') -eq 'platform-owner-and-capacity,verified-dependency-acquisition,windows-features-and-wsl,protected-reboot-resume,owned-distro-import,java-and-tomcat,matching-webapp-and-json-auth,guacd-and-native-dependencies,protected-pairing-and-private-proxy,owned-runtime-lifecycle,real-guest-and-disconnect-validation') 'Automatic prerequisite orchestration is incomplete or reordered'
Assert (@($local.stages|Where-Object {$_.state -ne 'NotExecuted' -or -not $_.automatic}).Count -eq 0) 'Unexecuted orchestration was relabeled'
foreach($action in @('Repair','Uninstall')){
    foreach($mode in @('CoreOnly','External','LocalManagedWsl')){Reject {Get-HyperWatchGatewaySetupPlan -Action $action -GatewayMode $mode} 'GATEWAY_ACTION_REFUSED'}
}
foreach($mode in @('external','Local','WSL','',@('CoreOnly','External'),$true,42,$null)){
    Reject {Get-HyperWatchGatewaySetupPlan -GatewayMode $mode} 'GATEWAY_INVALID'
}
foreach($url in @('', 'http://guac.invalid/', 'https://user:secret@guac.invalid/', 'https://guac.invalid/?secret=LEAK_ME', 'https://guac.invalid/#LEAK_ME','https://guac.invalid/?','https://guac.invalid/#',"https://guac.invalid/`nLEAK_ME",'https:\guac.invalid\','https://guac.invalid/%0aLEAK_ME',@('https://a.invalid','https://b.invalid'))){
    Reject {Get-HyperWatchGatewaySetupPlan -GatewayMode External -ExternalGatewayUrl $url} 'GATEWAY_INVALID'
    try{$null=Get-HyperWatchGatewaySetupPlan -GatewayMode External -ExternalGatewayUrl $url}catch{Assert ($_.Exception.Message -notlike '*LEAK_ME*' -and $_.Exception.Message -notlike '*user:secret*') 'Endpoint leaked into diagnostics'}
}
Reject {Get-HyperWatchGatewaySetupPlan -GatewayMode CoreOnly -ExternalGatewayUrl 'https://stale.invalid'} 'GATEWAY_INVALID_ENDPOINT'
Reject {Assert-HyperWatchGatewaySetupAdmission -GatewayMode LocalManagedWsl} 'LOCAL_GATEWAY_UNQUALIFIED'
Assert ((Assert-HyperWatchGatewaySetupAdmission -GatewayMode External -ExternalGatewayUrl 'https://guac.invalid').installationAllowed) 'Valid external intent was lost'
foreach($tag in @('CoreOnly','External','Unknown',@('External'),$true)){
    $errorValue=[InvalidOperationException]::new('LEAK_ME');$errorValue.Data['HyperWatchGatewayMode']=$tag
    Assert ($null -eq (Get-HyperWatchGatewayBlockedResult $errorValue)) 'Malformed exception data was trusted'
}
$errorValue=[InvalidOperationException]::new('LEAK_ME');$errorValue.Data['HyperWatchGatewayMode']='LocalManagedWsl';$errorValue.Data['message']='LEAK_ME'
$blocked=Get-HyperWatchGatewayBlockedResult $errorValue
Assert (-not $blocked.ok -and -not $blocked.gatewayReady -and $blocked.coreStatus -eq 'NotStarted' -and ($blocked|ConvertTo-Json -Depth 8 -Compress) -notlike '*LEAK_ME*') 'Exception data escaped safe source-owned diagnostics'

# Actual direct lifecycle admission statement, followed by its actual first
# state-mutating statement, with that operation replaced by a sentinel.
$setup=Parse 'scripts\Setup-HyperWatch.ps1'
$statements=@($setup.EndBlock.Statements)
$admission=@($setup.FindAll({param($n)$n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Extent.Text -like '$GatewayPlan=Assert-HyperWatchGatewaySetupAdmission*'},$true))
$mutation=@($setup.FindAll({param($n)$n -is [Management.Automation.Language.PipelineAst] -and $n.Extent.Text -eq 'Initialize-HyperWatchStateDirectory $SetupStateRoot'},$true))
Assert ($admission.Count -eq 1 -and $mutation.Count -eq 1 -and $admission[0].Extent.EndOffset -lt $mutation[0].Extent.StartOffset) 'Direct admission must precede state mutation'
function Initialize-HyperWatchStateDirectory($Path){$script:mutations++}
$SetupStateRoot='OFFLINE_SENTINEL';$Action='Install';$ExternalGatewayUrl=''
$direct=[scriptblock]::Create($admission[0].Extent.Text+"`n"+$mutation[0].Extent.Text)
foreach($GatewayMode in @('LocalManagedWsl')){
    $ExternalGatewayUrl=''
    Reject {& $direct} '_GATEWAY_UNQUALIFIED'
    Assert ($script:mutations -eq 0) 'Blocked direct admission reached mutation'
}
$GatewayMode='CoreOnly';$ExternalGatewayUrl='';$null=& $direct
Assert ($script:mutations -eq 1) 'Core admission did not reach sentinel'
$GatewayMode='External';$ExternalGatewayUrl='https://guac.invalid';$null=& $direct
Assert ($script:mutations -eq 2) 'Valid external core admission did not reach sentinel'
$ExternalGatewayUrl='https://user:secret@guac.invalid'
Reject {& $direct} 'GATEWAY_INVALID_ENDPOINT'
Assert ($script:mutations -eq 2) 'Invalid external intent reached mutation'

# Execute the actual unattended converter and its actual validation assignment.
# A following sentinel represents certificate/lifecycle work, not real execution.
$unattended=Parse 'scripts\Invoke-HyperWatchUnattended.ps1'
$converter=$unattended.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'ConvertTo-HyperWatchUnattendedParameters'},$true)
. ([scriptblock]::Create($converter.Extent.Text))
$validated=@($unattended.FindAll({param($n)$n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Extent.Text -eq '$validated=ConvertTo-HyperWatchUnattendedParameters $plan'},$true))
$certificate=@($unattended.FindAll({param($n)$n -is [Management.Automation.Language.IfStatementAst] -and $n.Extent.Text -like 'if($validated.CreateLocalCertificate)*'},$true))
Assert ($validated.Count -eq 1 -and $certificate.Count -eq 1 -and $validated[0].Extent.EndOffset -lt $certificate[0].Extent.StartOffset) 'Unattended admission moved after certificate creation'
$entry=[scriptblock]::Create($validated[0].Extent.Text+'; $script:mutations++')
foreach($mode in @('LocalManagedWsl')){
    $plan=[pscustomobject]@{Action='Install';MonitoringProfile='Standalone';BootstrapAdministrator='FIXTURE\admin';HostName='fixture.invalid';CreateLocalCertificate=$true;AllowUntrustedSelfSignedCertificate=$true;GatewayMode=$mode}
    if($mode -eq 'External'){$plan|Add-Member ExternalGatewayUrl 'https://guac.invalid'}
    Reject {& $entry} '_GATEWAY_UNQUALIFIED'
    Assert ($script:mutations -eq 2) 'Blocked unattended plan reached certificate/lifecycle sentinel'
}
$plan=[pscustomobject]@{Action='Install';MonitoringProfile='Standalone';BootstrapAdministrator='FIXTURE\admin';HostName='fixture.invalid';GatewayMode='External';ExternalGatewayUrl='https://guac.invalid/'}
$converted=ConvertTo-HyperWatchUnattendedParameters $plan
Assert ($converted.GatewayPlan.installationAllowed -and $converted.GatewayPlan.externalGatewayUrl -ceq 'https://guac.invalid' -and $converted.Parameters.ExternalGatewayUrl -ceq 'https://guac.invalid/') 'Unattended lost selected external intent'
$plan.ExternalGatewayUrl='https://guac.invalid/?secret=LEAK_ME'
Reject {& $entry} 'GATEWAY_INVALID_ENDPOINT'
Assert ($script:mutations -eq 2) 'Invalid unattended external intent reached certificate/lifecycle sentinel'
foreach($mode in @('external',@('CoreOnly','External'),$true)){
    $plan=[pscustomobject]@{Action='Modify';GatewayMode=$mode}
    Reject {& $entry} 'Invalid'
}
$plan=[pscustomobject]@{Action='Install';MonitoringProfile='Standalone';BootstrapAdministrator='FIXTURE\admin';GatewayMode='CoreOnly'}
$converted=ConvertTo-HyperWatchUnattendedParameters $plan
Assert ($converted.Parameters.GatewayMode -eq 'CoreOnly' -and $converted.GatewayPlan.installationAllowed) 'Unattended mode was not preserved'
$plan=[pscustomobject]@{Action='Repair'};$converted=ConvertTo-HyperWatchUnattendedParameters $plan
Assert ($converted.GatewayPlan.effectiveMode -eq 'Preserve' -and -not $converted.Parameters.ContainsKey('GatewayMode')) 'Old unattended plan stopped preserving settings'

# An earlier core-ready result never authorizes a changed selection.
$prior=Assert-HyperWatchGatewaySetupAdmission -GatewayMode CoreOnly
Reject {Assert-HyperWatchGatewaySetupAdmission -GatewayMode LocalManagedWsl} 'LOCAL_GATEWAY_UNQUALIFIED'
Assert ($prior.installationAllowed -and $script:mutations -eq 2) 'Stale selection reached mutation'

# Real pure config transformer: preserve UTF8/BOM/unrelated secret literals and
# line endings; quote endpoint apostrophes rather than creating executable code.
$utf8=[Text.UTF8Encoding]::new($false,$true)
$source=([string][char]0xFEFF)+"# untouched`n"+'$env:HYPERWATCH_GUACAMOLE_JSON_SECRET = ''fixture-only-preserved''' + "`r`n"
$encoded=Set-HyperWatchExternalGatewaySelectionBytes -Bytes $utf8.GetBytes($source) -Endpoint "https://GUAC.invalid:443/path'quote/" -Selection ('a'*32)
$written=$utf8.GetString($encoded)
Assert ($written.StartsWith($source) -and $written.Contains('HYPERWATCH_EXTERNAL_GATEWAY_URL')) 'Config bytes or safe literal quoting lost'
$tokens=$null;$errors=$null
$literalAst=[Management.Automation.Language.Parser]::ParseInput($written,[ref]$tokens,[ref]$errors)
$urlAssignment=$literalAst.Find({param($n)$n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -ceq '$env:HYPERWATCH_EXTERNAL_GATEWAY_URL'},$true)
Assert ($errors.Count -eq 0 -and $urlAssignment.Right -is [Management.Automation.Language.CommandExpressionAst] -and $urlAssignment.Right.Expression -is [Management.Automation.Language.StringConstantExpressionAst] -and $urlAssignment.Right.Expression.StringConstantType -eq [Management.Automation.Language.StringConstantType]::SingleQuoted -and $urlAssignment.Right.Expression.Value -ceq (ConvertTo-HyperWatchExternalGatewayUrl "https://GUAC.invalid:443/path'quote/")) 'External endpoint did not remain a single literal'
$updated=Set-HyperWatchExternalGatewaySelectionBytes -Bytes $encoded -Endpoint 'https://new.invalid/guacamole' -Selection ('b'*32)
$updatedText=$utf8.GetString($updated)
Assert ($updatedText.StartsWith($source) -and $updatedText -notlike '*path*quote*' -and ([regex]::Matches($updatedText,'HYPERWATCH_EXTERNAL_GATEWAY_URL')).Count -eq 1 -and $updatedText.Contains(('b'*32))) 'Modify failed to replace only the selected literals'
$duplicate=$utf8.GetBytes('$env:HYPERWATCH_EXTERNAL_GATEWAY_URL = ''https://a.invalid''' + "`n" + '$env:hyperwatch_external_gateway_url = ''https://b.invalid''')
Reject {Set-HyperWatchExternalGatewaySelectionBytes -Bytes $duplicate -Endpoint 'https://new.invalid' -Selection ('a'*32)} 'GATEWAY_DUPLICATE_SELECTION_LITERAL'
Reject {Set-HyperWatchExternalGatewaySelectionBytes -Bytes $encoded -Endpoint 'https://new.invalid' -Selection 'not-a-revision'} 'GATEWAY_INVALID_SELECTION'
# BEGIN_FIXED_CAPTURED_REMOVAL_UNIT
# This exact concrete type is a managed-only fixture in this disposable test
# process. It is never loaded into a product process or accepted as native proof.
& {
 if('HyperWatch.Lifecycle.NativeLease'-as[type]){throw 'FIXTURE_REFUSES_PRELOADED_NATIVE_TYPE'}
 Add-Type -TypeDefinition @'
using System;
namespace HyperWatch.Lifecycle {
 public sealed class NativeLease {
  public static bool FixtureOnly { get { return true; } }
  public sealed class SetupLease {
   public int EnterCalls, ProofDisposals, CaptureCalls, ReacquireCalls;
   public bool RefuseEnter;
   public Action OnReacquired;
   public Exception DisposeFailure, LeaseDisposeFailure, FirstReacquireFailure;
   public IDisposable EnterMutation() { EnterCalls++; if(RefuseEnter)throw new InvalidOperationException("FIXTURE_ENTER_REFUSED"); return new Proof(this); }
   public void CaptureRuntime() { CaptureCalls++; throw new InvalidOperationException("FIXTURE_SECOND_CAPTURE_FORBIDDEN"); }
   public void ReleaseForActivation() { throw new InvalidOperationException("FIXTURE_EFFECT_BOUNDARY_FORBIDDEN"); }
   public void ReacquireAfterMaintenance() {
    ReacquireCalls++;
    if(FirstReacquireFailure != null) {
      Exception failure = FirstReacquireFailure;
      FirstReacquireFailure = null;
      throw failure;
    }
    if(OnReacquired != null) OnReacquired();
   }
   public void Dispose() { if(LeaseDisposeFailure!=null)throw LeaseDisposeFailure; }
   sealed class Proof : IDisposable {
    SetupLease owner;
    public Proof(SetupLease value) { owner=value; }
    public void Dispose() { owner.ProofDisposals++; if(owner.DisposeFailure!=null)throw owner.DisposeFailure; }
   }
  }
 }
}
'@ -ErrorAction Stop
 $tokens=$null;$errors=$null;$selectionAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts/HyperWatch.GatewaySelection.psm1'),[ref]$tokens,[ref]$errors)
 $actual=@($selectionAst.FindAll({param($n)$n-is[Management.Automation.Language.FunctionDefinitionAst]-and$n.Name-ceq'Invoke-HyperWatchGatewayRemoval'},$true));if($errors.Count-or$actual.Count-ne1){throw 'ACTUAL_REMOVAL_FUNCTION_MISSING'}
 Set-Item -LiteralPath Function:\Invoke-HyperWatchGatewayRemoval -Value $actual[0].Body.GetScriptBlock()
 function Import-Module {[CmdletBinding()]param([Parameter(Position=0)]$Name)}
 function Test-HyperWatchGatewayResidue {return $true}
 function Get-HyperWatchStagedGatewayInbox {}
 function Start-HyperWatchFailedHostHelper {param($InstallPath)$false}
 function Assert-HyperWatchInstalledExecutionTrust {param($Path)}
 function Assert-HyperWatchStateObject {param($Path,$Readers)}
 function Get-Content {param($LiteralPath,[switch]$Raw,$Encoding)return (@{installPath=$script:fixtureInstall;packageVersion='1.3.9'}|ConvertTo-Json -Compress)}
 function Get-HyperWatchServiceDefinitions {param($InstallPath)foreach($n in @('HyperWatchCore','HyperWatchHostHelper')){[pscustomobject]@{Name=$n}}}
 function Get-HyperWatchOwnedServiceState {param($Definition,$InstallPath)if($Definition.Name-ceq'HyperWatchCore'-and$scenario-ceq'legacy-omitted-captured-before'){return $script:fixtureBefore};return [pscustomobject]@{Name=$Definition.Name;StartName='LocalSystem';ServiceSid='S-1-5-80-123';StartMode='Auto';Running=($Definition.Name-ceq'HyperWatchHostHelper');State=$(if($Definition.Name-ceq'HyperWatchCore'){'Stopped'}else{'Running'})}}
 function Read-GatewaySelectionBytes {param($Path,$Maximum)return ,[byte[]]@(1,2,3)}
 function Read-GatewayMaintenanceConfig {param($Bytes)return [pscustomobject]@{origin='https://fixture.invalid';digest=('c'*64);selected=[byte[]]@(4,5,6)}}
 function Get-HyperWatchPackagedGatewaySelection {param($PackageRoot,$PublicOrigin)return $script:fixtureReceipt}
 function Suspend-HyperWatchCoreForLifecycle {param($Lease,$InstallPath,[ref]$BeforeState)if($scenario-ceq'legacy-omitted-captured-before'){$script:legacySuspends++;$BeforeState.Value=$script:fixtureBefore;return $script:fixtureBefore};$script:unexpectedCapture++;throw 'FIXTURE_SECOND_CAPTURE_FORBIDDEN'}
 function Assert-HyperWatchServiceLeaseIdentity {param($Before,$InstallPath)
  if(-not[object]::ReferenceEquals($Before,$script:fixtureBefore)){throw 'FIXTURE_BEFORE_REFERENCE_LOST'}
  if($scenario-in@('identity-refusal','primary-and-dispose-failure')){throw $script:identityFailure}
  return [pscustomobject]@{State=$(if($scenario-ceq'not-stopped'){'Running'}else{'Stopped'})}
 }
 function Read-GatewayMaintenanceInspection {param($InstallPath)
  $script:afterProof++
  if($scenario-ceq'source-refusal'){return [pscustomobject]@{SourceCommit=('d'*40);SourceTree=('b'*40);PendingOperation='';State='stopped'}}
  if($scenario-clike'unfinished-build-*'){return [pscustomobject]@{SourceCommit=('a'*40);SourceTree=$(if($scenario-ceq'unfinished-build-foreign'){'d'*40}else{'b'*40});PendingOperation='import';State='reconciliation-required';RemovableUnfinishedBuild=($scenario-cne'unfinished-build-unreadable')}}
  throw 'FIXTURE_AFTER_CAPTURED_BRANCH_NO_EFFECTS'
 }
 function Assert-GatewaySelectionPins {param($InstallPath,$Data)throw 'FIXTURE_REMOVAL_ADMITTED'}
 function Initialize-HyperWatchStateDirectory {param($Path)$script:forbiddenEffects++;throw 'FIXTURE_EFFECT_FORBIDDEN'}
 function Write-HyperWatchStateJson {param($Path,$Value)$script:forbiddenEffects++;throw 'FIXTURE_EFFECT_FORBIDDEN'}
 function Start-Service {param($Name)$script:forbiddenEffects++;throw 'FIXTURE_EFFECT_FORBIDDEN'}
 function Stop-Service {param($Name)$script:forbiddenEffects++;throw 'FIXTURE_EFFECT_FORBIDDEN'}
 function Contains-FixtureCause($Error,$Expected){
  if($null-eq$Error){return $false};if([object]::ReferenceEquals($Error,$Expected)){return $true}
  if($Error-is[AggregateException]){foreach($inner in $Error.InnerExceptions){if(Contains-FixtureCause $inner $Expected){return $true}}}
  return Contains-FixtureCause $Error.InnerException $Expected
 }
 $script:fixtureInstall='C:\SyntheticNoEffect-'+[guid]::NewGuid().ToString('N');$fixtureState=Join-Path $script:fixtureInstall 'State'
 $script:fixtureReceipt=[object]::new();$script:Selections=[Runtime.CompilerServices.ConditionalWeakTable[object,object]]::new();$script:Selections.Add($script:fixtureReceipt,[pscustomobject]@{digest=('c'*64);commit=('a'*40);tree=('b'*40)})
 $results=@()
 foreach($scenario in @('wrong-type','enter-refusal','identity-refusal','not-stopped','proof-success-barrier','source-refusal','unfinished-build-unreadable','unfinished-build-foreign','unfinished-build-admitted','primary-and-dispose-failure','legacy-omitted-captured-before')){
  $lease=[HyperWatch.Lifecycle.NativeLease+SetupLease]::new();$lease.RefuseEnter=($scenario-ceq'enter-refusal');$script:fixtureBefore=[pscustomobject]@{Name='HyperWatchCore';Running=$true;State='Running';StartName='LocalSystem';ServiceSid='S-1-5-80-123';StartMode='Auto';fixtureOnly=$true}
  $script:identityFailure=[InvalidOperationException]::new('FIXTURE_IDENTITY_FAILURE');$disposeFailure=[IO.IOException]::new('FIXTURE_PROOF_DISPOSE_FAILURE');if($scenario-ceq'primary-and-dispose-failure'){$lease.DisposeFailure=$disposeFailure}
  $script:unexpectedCapture=0;$script:legacySuspends=0;$script:afterProof=0;$script:forbiddenEffects=0;$retained=$null;$caught=$null;$argument=if($scenario-ceq'wrong-type'){@{captured=$true}}else{$lease}
  try{if($scenario-ceq'legacy-omitted-captured-before'){Invoke-HyperWatchGatewayRemoval -Lease $argument -InstallPath $script:fixtureInstall -SetupStateRoot $fixtureState -BeforeState ([ref]$retained)}else{Invoke-HyperWatchGatewayRemoval -Lease $argument -InstallPath $script:fixtureInstall -SetupStateRoot $fixtureState -BeforeState ([ref]$retained) -CapturedCoreBefore $script:fixtureBefore}}catch{$caught=$_.Exception}
  if(-not$caught-or$script:unexpectedCapture-or$lease.CaptureCalls-or$script:forbiddenEffects){throw ('FIXTURE_UNEXPECTED_EFFECT_OR_SECOND_CAPTURE_'+$scenario)}
  if($scenario-ceq'wrong-type'){if($lease.EnterCalls-or$lease.ProofDisposals-or$script:afterProof-or$null-ne$retained){throw 'WRONG_TYPE_REACHED_CAPTURED_BRANCH'}}
  elseif($scenario-ceq'legacy-omitted-captured-before'){
   if(-not[object]::ReferenceEquals($retained,$script:fixtureBefore)-or$lease.EnterCalls-or$lease.ProofDisposals-or$script:legacySuspends-ne1-or$script:afterProof-ne1){throw 'LEGACY_OMITTED_PARAMETER_PATH_CHANGED'}
  }else{
   # Only a build with a readable history goes on to its removal.
   $admitted=$scenario-ceq'unfinished-build-admitted'
   if($scenario-clike'unfinished-build-*'-and$caught.Message-cne$(if($admitted){'FIXTURE_REMOVAL_ADMITTED'}else{'GW_MAINTENANCE_RECONCILIATION_REQUIRED'})){throw ('UNFINISHED_BUILD_ADMISSION_'+$scenario+': '+$caught.Message)}
   if($admitted){if($lease.EnterCalls-ne2-or$lease.ProofDisposals-ne2){throw 'UNFINISHED_BUILD_PROOF_NOT_DISPOSED'};$script:cases++;continue}
   if(-not[object]::ReferenceEquals($retained,$script:fixtureBefore)-or$lease.EnterCalls-ne1){throw ('REAL_BEFORE_REFERENCE_OR_PROOF_CALL_LOST_'+$scenario)}
   if($scenario-ceq'enter-refusal'){if($lease.ProofDisposals-or$script:afterProof){throw 'REFUSED_PROOF_REACHED_REMOVAL'}}
   elseif($lease.ProofDisposals-ne1){throw ('EXACT_PROOF_NOT_DISPOSED_'+$scenario)}
   if($scenario-in@('identity-refusal','not-stopped','primary-and-dispose-failure')-and$script:afterProof){throw 'INVALID_IDENTITY_REACHED_POSTPROOF_REMOVAL'}
   if($scenario-in@('proof-success-barrier','source-refusal','unfinished-build-unreadable','unfinished-build-foreign')-and$script:afterProof-ne1){throw 'VALID_PROOF_DID_NOT_REACH_EXACT_POSTPROOF_BOUNDARY'}
  }
  $primaryRetained=Contains-FixtureCause $caught $script:identityFailure;$secondaryRetained=Contains-FixtureCause $caught $disposeFailure
  $results+=,[ordered]@{scenario=$scenario;enterCalls=$lease.EnterCalls;proofDisposals=$lease.ProofDisposals;secondCaptureCalls=$script:unexpectedCapture+$lease.CaptureCalls;effectCalls=$script:forbiddenEffects;afterProof=$script:afterProof;primaryRetained=$primaryRetained;secondaryRetained=$secondaryRetained}
  if($scenario-ceq'primary-and-dispose-failure'-and(-not$primaryRetained-or-not$secondaryRetained)){
   $results|ConvertTo-Json -Depth 5 -Compress|Write-Output
   throw 'FIXTURE_CAPTURED_BRANCH_PRIMARY_OR_SECONDARY_CAUSE_LOST'
  }
  $script:cases++
 }
 # Execute the actual outer caller catch/finally, preserving early admission
 # failure through exact setup-lease disposal. All methods remain managed fake.
 $setupAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts/Setup-HyperWatch.ps1'),[ref]$tokens,[ref]$errors)
 $outer=@($setupAst.FindAll({param($n)$n-is[Management.Automation.Language.TryStatementAst]-and$null-ne$n.Finally-and$n.Finally.Extent.Text.Contains('$HyperWatchLifecycleLease.Dispose()')},$true))
 if($errors.Count-or$outer.Count-ne1-or$outer[0].CatchClauses.Count-ne1){throw 'ACTUAL_OUTER_CALLER_CLEANUP_BOUNDARY_MISSING'}
 foreach($hasPrimary in @($true,$false)){
  $managedMaintenance=$true;$managedFailure=$null;$HyperWatchLifecycleLease=[HyperWatch.Lifecycle.NativeLease+SetupLease]::new();$primary=[InvalidOperationException]::new('FIXTURE_CALLER_PRIMARY');$secondary=[IO.IOException]::new('FIXTURE_SETUP_DISPOSE_SECONDARY');$HyperWatchLifecycleLease.LeaseDisposeFailure=$secondary;$caught=$null
  $caller=[scriptblock]::Create('try { if($hasPrimary){throw $primary} } '+$outer[0].CatchClauses[0].Extent.Text+' finally '+$outer[0].Finally.Extent.Text)
  try{. $caller}catch{$caught=$_.Exception}
  if(-not(Contains-FixtureCause $caught $secondary)-or($hasPrimary-and-not(Contains-FixtureCause $caught $primary))){throw 'ACTUAL_CALLER_PRIMARY_OR_DISPOSE_CAUSE_LOST'}
  $script:cases++
 }
 # Run the shipped removal entry point through its stopped-runtime admission
 # with no native or filesystem effects. The sentinel follows the real capture.
 $script:uninstallServiceFixture=[ordered]@{}
 function Get-HyperWatchOwnedServiceState {param($Definition,$InstallPath) $script:uninstallServiceFixture[$Definition.Name]}
 function Get-HyperWatchManagedMaintenanceRuntime {param($InstallPath) @($script:uninstallServiceFixture.Values)}
 $runtimeGuard=@($selectionAst.FindAll({param($n)$n-is[Management.Automation.Language.FunctionDefinitionAst]-and$n.Name-ceq'Assert-GatewayMaintenanceRuntimeStates'},$true))
 if($runtimeGuard.Count -ne 1){throw 'ACTUAL_RUNTIME_GUARD_MISSING'}
 . ([scriptblock]::Create($runtimeGuard[0].Extent.Text))
 function Assert-HyperWatchServiceLeaseIdentity {param($Before,$InstallPath) $script:uninstallServiceFixture[$Before.Name]}
 function Suspend-HyperWatchCoreForLifecycle {
  param($Lease,$InstallPath,[ref]$BeforeState,[switch]$Reacquire)
  if($Reacquire){throw 'GENERAL_SUSPENDER_MUST_NOT_BE_USED_FOR_HELPER_COMPENSATION'}
  $script:observedStoppedUninstallCapture++
  $BeforeState.Value=$script:uninstallServiceFixture['HyperWatchCore']
  return $BeforeState.Value
 }
 $scenario='stopped-uninstall'
 $script:uninstallServiceFixture.Clear()
 foreach($name in @('HyperWatchCore','HyperWatchHostHelper','HyperWatchCollector')){
  $script:uninstallServiceFixture[$name]=[pscustomobject]@{Name=$name;State='Stopped';Running=$false;StartMode='Auto';StartName='LocalSystem';ServiceSid='S-1-5-80-123'}
 }
 $common=@{Lease=[HyperWatch.Lifecycle.NativeLease+SetupLease]::new();InstallPath=$script:fixtureInstall;SetupStateRoot=$fixtureState}
 $script:observedStoppedUninstallCapture=0;$script:afterProof=0;$script:forbiddenEffects=0
 Reject {Invoke-HyperWatchGatewayRemoval @common} 'GW_MAINTENANCE_SERVICES'
 Reject {Invoke-HyperWatchGatewayRemoval @common -ForUninstall} 'FIXTURE_AFTER_CAPTURED_BRANCH_NO_EFFECTS'
 $script:uninstallServiceFixture['HyperWatchHostHelper'].StartMode='Disabled'
 Reject {Invoke-HyperWatchGatewayRemoval @common -ForUninstall} 'GW_MAINTENANCE_SERVICE_DISABLED'
 $script:uninstallServiceFixture['HyperWatchHostHelper'].StartMode='Auto'
 $script:uninstallServiceFixture['HyperWatchCore'].State='Running';$script:uninstallServiceFixture['HyperWatchCore'].Running=$true
 Reject {Invoke-HyperWatchGatewayRemoval @common -ForUninstall} 'GW_MAINTENANCE_UNINSTALL_CORE_NOT_STOPPED'
 if($script:observedStoppedUninstallCapture-ne1-or$script:afterProof-ne1-or$script:forbiddenEffects){throw 'STOPPED_UNINSTALL_CAPTURE_OR_REFUSAL_NOT_SCOPED'}

 # Exercise the real helper compensation with an owned service, a different
 # start mode, a still-running core and a failed SCM stop. All SCM effects are
 # represented by this fixture process's in-memory records.
 $restoration=@($selectionAst.FindAll({param($n)$n-is[Management.Automation.Language.FunctionDefinitionAst]-and$n.Name-ceq'Restore-GatewayUninstallHelper'},$true))
 if($restoration.Count-ne1){throw 'ACTUAL_STOPPED_UNINSTALL_RESTORATION_MISSING'}
 . ([scriptblock]::Create($restoration[0].Extent.Text))
 $core=$script:uninstallServiceFixture['HyperWatchCore'];$core.State='Stopped';$core.Running=$false
 $helper=$script:uninstallServiceFixture['HyperWatchHostHelper'].psobject.Copy()
 function Stop-Service {
  [CmdletBinding()]param($Name)
  if($Name-cne'HyperWatchHostHelper'){throw 'UNRELATED_SERVICE_STOP'}
  $script:helperStops++
  if($script:failHelperStop){throw 'FIXTURE_SCM_STOP_FAILED'}
  $script:uninstallServiceFixture[$Name].State='Stopped';$script:uninstallServiceFixture[$Name].Running=$false
 }
 function Get-Service {
  [CmdletBinding()]param($Name)
  if($Name-cne'HyperWatchHostHelper'){throw 'UNRELATED_SERVICE_WAIT'}
  $controller=[pscustomobject]@{}
  $controller|Add-Member ScriptMethod WaitForStatus {
   param($expected,$timeout)
   if($expected.ToString()-cne'Stopped'-or$timeout.TotalSeconds-ne30){throw 'INCORRECT_STOP_WAIT'}
  }
  return $controller
 }
 Add-Type -AssemblyName System.ServiceProcess -ErrorAction Stop
 $script:helperStops=0;$script:failHelperStop=$false
 $lease=[HyperWatch.Lifecycle.NativeLease+SetupLease]::new()
 Restore-GatewayUninstallHelper $lease $core $helper $script:fixtureInstall $false
 if($script:helperStops-or$lease.ProofDisposals-ne1){throw 'STOPPED_HELPER_RESTORATION_HAD_EFFECTS'}
 $script:uninstallServiceFixture[$helper.Name].State='Running';$script:uninstallServiceFixture[$helper.Name].Running=$true
 Restore-GatewayUninstallHelper $lease $core $helper $script:fixtureInstall $true
 if($lease.ReacquireCalls-ne1-or$script:helperStops-ne1-or$script:uninstallServiceFixture[$helper.Name].State-cne'Stopped'-or$lease.ProofDisposals-ne2){throw 'TEMPORARY_HELPER_WAS_NOT_RESTORED_UNDER_CAPTURE'}
 $core.State='Running';$core.Running=$true
 Reject {Restore-GatewayUninstallHelper $lease $core $helper $script:fixtureInstall $true} 'GW_MAINTENANCE_UNINSTALL_CORE_NOT_STOPPED'
 $core.State='Stopped';$core.Running=$false
 $script:uninstallServiceFixture[$helper.Name].StartMode='Manual'
 Reject {Restore-GatewayUninstallHelper $lease $core $helper $script:fixtureInstall $false} 'GW_MAINTENANCE_HELPER_CHANGED'
 $script:uninstallServiceFixture[$helper.Name].StartMode='Auto';$script:uninstallServiceFixture[$helper.Name].State='Running';$script:uninstallServiceFixture[$helper.Name].Running=$true;$script:failHelperStop=$true
 Reject {Restore-GatewayUninstallHelper $lease $core $helper $script:fixtureInstall $false} 'FIXTURE_SCM_STOP_FAILED'
 if($script:helperStops-ne2-or$lease.ProofDisposals-ne4){throw 'FAIL_CLOSED_RESTORATION_TOUCHED_UNPROVEN_STATE'}

 # A new Core start during reacquisition must be observed under mutation.
 # The helper-only cleanup must not send either service a stop.
 $script:failHelperStop=$false
 $lease.OnReacquired=[Action]{
  $script:uninstallServiceFixture['HyperWatchCore'].State='Running'
  $script:uninstallServiceFixture['HyperWatchCore'].Running=$true
 }
 Reject {Restore-GatewayUninstallHelper $lease $core $helper $script:fixtureInstall $true} 'GW_MAINTENANCE_UNINSTALL_CORE_NOT_STOPPED'
 if($script:helperStops-ne2-or$lease.ReacquireCalls-ne2-or$lease.ProofDisposals-ne5){throw 'CORE_TRANSITION_DURING_REACQUISITION_CHANGED_SERVICES'}
 $core.State='Stopped';$core.Running=$false

 # Run the actual removal reacquire statements and enclosing failure/finally
 # handlers. The fake mutex permits a second acquire, so even a successful
 # erroneous retry would be visible.
 $transaction=@($actual[0].Body.FindAll({param($n)$n-is[Management.Automation.Language.TryStatementAst]-and
  $null-ne$n.Finally-and$n.Finally.Extent.Text.Contains('Restore-GatewayUninstallHelper')},$true))
 if($transaction.Count-ne1-or$transaction[0].CatchClauses.Count-ne1){throw 'ACTUAL_REMOVAL_CLEANUP_BOUNDARY_MISSING'}
 $statements=@($transaction[0].Body.Statements|ForEach-Object {$_.Extent.Text})
 $start=[array]::IndexOf($statements,'$runtimeReacquireAttempted=$true')
 if($start-lt0-or$statements[$start+1]-cne'$Lease.ReacquireAfterMaintenance()'-or$statements[$start+2]-cne'$runtimeReleased=$false'){throw 'REACQUIRE_ATTEMPT_IS_NOT_TRACKED'}
 $lease=[HyperWatch.Lifecycle.NativeLease+SetupLease]::new()
 $abandoned=[InvalidOperationException]::new('HW_LIFECYCLE_ABANDONED')
 $lease.FirstReacquireFailure=$abandoned
 $uninstallHelperStartAttempted=$true;$runtimeReleased=$true;$runtimeReacquireAttempted=$false;$removalFailure=$null;$requested=$false;$startCoreAgain=$false;$install=$script:fixtureInstall
 $partial=[scriptblock]::Create('try { '+($statements[$start..($start+2)]-join [Environment]::NewLine)+' } '+
  $transaction[0].CatchClauses[0].Extent.Text+' finally '+$transaction[0].Finally.Extent.Text)
 $caught=$null
 try{. $partial}catch{$caught=$_.Exception}
 if(-not(Contains-FixtureCause $caught $abandoned)-or$lease.ReacquireCalls-ne1-or$lease.EnterCalls-or$script:helperStops-ne2){
  throw 'ABANDONED_CUSTODY_WAS_RETRIED_OR_A_SERVICE_WAS_CHANGED'
 }
 $script:cases+=3
}
# END_FIXED_CAPTURED_REMOVAL_UNIT
@{verdict='PASS_OFFLINE_GATEWAY_ADMISSION';cases=$script:cases;actualHostMutations=0;sentinelMutations=$script:mutations;realGatewayQualified=$false}|ConvertTo-Json -Compress
