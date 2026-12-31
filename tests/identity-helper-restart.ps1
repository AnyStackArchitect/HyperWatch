# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$source=Join-Path $PSScriptRoot '..\scripts\HyperWatch.CollectorIdentity.psm1'
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Native identity module could not be parsed.'}
$function=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Restart-HyperWatchCollectorService'},$true)
if(-not $function){throw 'Collector restart function is missing.'}
. ([scriptblock]::Create($function.Extent.Text))
function Get-HyperWatchCollectorIdentityStatus {
 param($InstallPath)
 $script:statusReads++
 $running=if($script:statusReads -eq 1){$script:initialRunning}else{$script:running -and -not $script:flap}
 return [pscustomobject]@{startMode=$script:startMode;running=$running}
}
function Stop-Service {param($Name,[switch]$Force,$ErrorAction) $script:running=$false;$script:stops++}
function Start-Service {param($Name,$ErrorAction) if(-not $script:stoppedProven -and $script:initialRunning){throw 'Start raced with shutdown proof.'};$script:starts++;$script:running=$true}
function Wait-HyperWatchServiceState {param($Name,$State,$TimeoutSeconds) if($State -eq 'Stopped'){if($script:stuck){throw 'stuck shutdown'};$script:stoppedProven=$true}}
function Start-Sleep {param($Milliseconds) $script:settled=($Milliseconds -ge 750)}
function Reset-Fixture {
 $script:statusReads=0;$script:startMode='Auto';$script:initialRunning=$true;$script:running=$true
 $script:stoppedProven=$false;$script:starts=0;$script:stops=0;$script:stuck=$false;$script:flap=$false;$script:settled=$false
}
Reset-Fixture
$result=Restart-HyperWatchCollectorService 'fixture'
if($starts -ne 1 -or -not $settled -or -not $result.status.running){throw 'Replacement Collector was not stably proven.'}
Reset-Fixture;$script:stuck=$true
try{Restart-HyperWatchCollectorService 'fixture';throw 'stuck shutdown accepted'}catch{if($_.Exception.Message -ne 'stuck shutdown'){throw}}
if($starts -ne 0){throw 'Restart raced with a stuck service.'}
Reset-Fixture;$script:flap=$true
try{Restart-HyperWatchCollectorService 'fixture';throw 'flapping restart accepted'}catch{if($_.Exception.Message -notmatch 'did not remain running'){throw}}
Reset-Fixture;$script:initialRunning=$false;$script:running=$false
$result=Restart-HyperWatchCollectorService 'fixture'
if($result.status.running -or $stops -ne 1){throw 'Stopped Collector state was not preserved.'}
# A restart that finishes an interrupted identity change must leave collection running.
Reset-Fixture;$script:initialRunning=$false;$script:running=$false
$result=Restart-HyperWatchCollectorService 'fixture' -KeepRunning
if(-not $result.status.running -or $starts -ne 1 -or $stops -ne 0){throw 'Interrupted identity change left the Collector stopped.'}
Reset-Fixture;$script:startMode='Disabled'
try{Restart-HyperWatchCollectorService 'fixture';throw 'disabled restart accepted'}catch{if($_.Exception.Message -ne 'Collector service is disabled.'){throw}}
if($starts -ne 0){throw 'Disabled Collector was started.'}

# A failed identity change restores the original account and running state,
# including when it fails before the new account is accepted.
$function=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Set-HyperWatchCollectorIdentity'},$true)
if(-not $function){throw 'Collector identity change function is missing.'}
. ([scriptblock]::Create($function.Extent.Text))
function Resolve-HyperWatchIdentityAccount {param($Account) [pscustomobject]@{sid='sid:'+$Account;qualifiedName=$Account}}
function Test-HyperWatchCollectorLogon {}
function Get-HyperWatchCollectorIdentityStatus {
 param($InstallPath)
 [pscustomobject]@{startMode='Auto';running=$script:running;configuredKind='local-service';configuredAccount=$script:account;configuredSid='sid:'+$script:account}
}
function Invoke-HyperWatchServiceAccountChange {
 param($ServiceName,$Account,$Password)
 if($script:failAt -eq 'account' -and $Account -eq 'new$'){throw 'account change refused'}
 $script:account=$Account
}
function Get-Service {param($Name,$ErrorAction) [pscustomobject]@{Status=$(if($script:running){'Running'}else{'Stopped'})}}
function Stop-Service {param($Name,[switch]$Force,$ErrorAction) $script:running=$false}
function Start-Service {param($Name,$ErrorAction) if($script:failAt -eq 'start' -and $script:account -eq 'new$'){throw 'start refused'};$script:running=$true}
function Wait-HyperWatchServiceState {
 param($Name,$State,$TimeoutSeconds)
 if($script:failAt -eq 'stop' -and $State -eq 'Stopped' -and -not $script:stopFailed){$script:stopFailed=$true;throw 'slow shutdown'}
}
foreach($case in @(@('stop','slow shutdown'),@('account','account change refused'),@('start','start refused'))){
 foreach($wasRunning in @($true,$false)){
  if($case[0] -eq 'stop' -and -not $wasRunning){continue}
  $script:failAt=$case[0];$script:stopFailed=$false;$script:account='old';$script:running=$wasRunning
  $message='';$outcome='';try{$null=Set-HyperWatchCollectorIdentity -InstallPath 'C:\fixture' -Kind gmsa -Account 'new$'}catch{$message=$_.Exception.Message;$outcome=[string]$_.Exception.Data['HyperWatch.CollectorOutcome']}
  if($message -ne $case[1]){throw "Identity change failure at $($case[0]) was not reported: $message"}
  if($script:account -ne 'old' -or $script:running -ne $wasRunning){throw "Failed identity change at $($case[0]) did not restore the Collector."}
  # Only a Collector that ran again proves its original credential.
  if($outcome -cne $(if($wasRunning){'restored'}else{''})){throw "Failed identity change at $($case[0]) reported outcome '$outcome'."}
 }
}
$script:failAt='';$script:account='old';$script:running=$true
# A credential refused by the logon check never touched the Collector.
function Test-HyperWatchCollectorLogon {throw 'logon refused'}
$message='';$outcome='';try{$null=Set-HyperWatchCollectorIdentity -InstallPath 'C:\fixture' -Kind gmsa -Account 'new$'}catch{$message=$_.Exception.Message;$outcome=[string]$_.Exception.Data['HyperWatch.CollectorOutcome']}
if($message -cne 'logon refused' -or $outcome -cne 'unchanged' -or $script:account -ne 'old' -or -not $script:running){throw "A refused logon was not reported as unchanged: $message / $outcome"}
function Test-HyperWatchCollectorLogon {}
$result=Set-HyperWatchCollectorIdentity -InstallPath 'C:\fixture' -Kind gmsa -Account 'new$'
if(-not $result.ok -or $script:account -ne 'new$' -or -not $script:running){throw 'Successful identity change was not kept.'}
Write-Host 'Identity helper restart transition fixtures passed.'
