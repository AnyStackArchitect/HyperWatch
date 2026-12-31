# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([Parameter(Mandatory)][string]$EvidenceRoot)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if(-not ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Native lifecycle fixture requires elevation.'}
$root=Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'scripts/HyperWatch.ProtectedState.psm1') -ErrorAction Stop
Import-Module (Join-Path $root 'scripts/HyperWatch.Lifecycle.psm1') -ErrorAction Stop
$evidence=[IO.Path]::GetFullPath($EvidenceRoot)
$parent=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatchQualification'
if(-not $evidence.StartsWith($parent+'\',[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $evidence)){throw 'Use a fresh, dedicated qualification directory.'}
Initialize-HyperWatchStateDirectory $evidence
$script:checks=0
function Check([bool]$value){if(-not $value){throw "Native lifecycle check failed: $script:checks"};$script:checks++}
function Reject([scriptblock]$work){$failed=$false;try{& $work}catch{$failed=$true};Check $failed}
$child=Join-Path $evidence 'Install-HyperWatch.ps1'
$module=Join-Path $root 'scripts/HyperWatch.Lifecycle.psm1'
$literal=$module.Replace("'","''")
@"
param([switch]`$Fail,[switch]`$RejectClaim,[switch]`$RemoveSource)
`$ErrorActionPreference='Stop'
Import-Module '$literal'
`$borrow=Enter-HyperWatchLifecycle -ScriptPath `$PSCommandPath -Action `$(if(`$RejectClaim){'Uninstall'}else{'Install'})
if(`$RejectClaim){Set-Content -LiteralPath (Join-Path `$PSScriptRoot 'UNAUTHORIZED-MUTATION') -Value 'bad'}
try {
  if(`$Fail){throw 'EXPECTED_CHILD_FAILURE'}
  if(`$RemoveSource){Remove-Item -LiteralPath `$PSCommandPath -ErrorAction Stop}
  'CHILD_CLAIMED'
} finally { `$borrow.Dispose() }
"@ | Set-Content -LiteralPath $child -Encoding UTF8
$lease=Enter-HyperWatchLifecycle -ScriptPath $PSCommandPath
try{
    Reject { [HyperWatch.Lifecycle.NativeLease]::Acquire() }
    $other=[Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace();$other.Open()
    try{
        $token=$lease.Delegate($child,$other.InstanceId,'Install')
        $null=$token.ReadScript()
        Reject { [HyperWatch.Lifecycle.NativeLease]::Claim(@{},$child,$other.InstanceId,'Install') }
        Reject { [HyperWatch.Lifecycle.NativeLease]::Claim($token,$child,[Guid]::NewGuid(),'Install') }
        Reject { [HyperWatch.Lifecycle.NativeLease]::Claim($token,$child,$other.InstanceId,'Uninstall') }
        Reject { $lease.Dispose() }
        Reject { $lease.ReleaseForActivation() }
        Reject { $lease.EnterMutation() }
        $borrow=[HyperWatch.Lifecycle.NativeLease]::Claim($token,$child,$other.InstanceId,'Install')
        Reject { [HyperWatch.Lifecycle.NativeLease]::Claim($token,$child,$other.InstanceId,'Install') }
        $borrow.Dispose();$borrow.Dispose()
        $token=$lease.Delegate($child,$other.InstanceId,'Install')
        Reject { Add-Content -LiteralPath $child -Value '# changed source' -ErrorAction Stop }
        Reject { Remove-Item -LiteralPath $child -ErrorAction Stop }
        Reject { [HyperWatch.Lifecycle.NativeLease]::Claim($token,(Join-Path $evidence 'another.ps1'),$other.InstanceId,'Install') }
        $lease.CancelUnused($token)
    }finally{$other.Dispose()}
    $arguments=@('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$child)
    $result=@(Invoke-HyperWatchLifecycleChild -Lease $lease -Arguments $arguments)
    Check ($result.Count -eq 1 -and [string]$result[0] -eq 'CHILD_CLAIMED')
    Reject { Invoke-HyperWatchLifecycleChild -Lease $lease -Arguments ($arguments+@('-Fail')) }
    Reject { Invoke-HyperWatchLifecycleChild -Lease $lease -Arguments ($arguments+@('-RejectClaim')) }
    Check (-not(Test-Path -LiteralPath (Join-Path $evidence 'UNAUTHORIZED-MUTATION')))
    $result=@(Invoke-HyperWatchLifecycleChild -Lease $lease -Arguments $arguments)
    Check ($result.Count -eq 1 -and [string]$result[0] -eq 'CHILD_CLAIMED')
    $result=@(Invoke-HyperWatchLifecycleChild -Lease $lease -Arguments ($arguments+@('-RemoveSource')))
    Check ($result.Count -eq 1 -and [string]$result[0] -eq 'CHILD_CLAIMED' -and -not(Test-Path -LiteralPath $child))
    # A separate process cannot borrow this process's in-memory capability.
    $probe=Join-Path $evidence 'contender.ps1'
    @"
`$ErrorActionPreference='Stop'
Import-Module '$literal'
try { `$x=Enter-HyperWatchLifecycle -ScriptPath `$PSCommandPath -Action Install; `$x.Dispose(); exit 7 }
catch { 'CONTENTION_REJECTED'; exit 0 }
"@ | Set-Content -LiteralPath $probe -Encoding UTF8
    $powershell=Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell/v1.0/powershell.exe'
    $output=& $powershell -NoProfile -NonInteractive -File $probe
    Check ($LASTEXITCODE -eq 0 -and $output -eq 'CONTENTION_REJECTED')
}finally{$lease.Dispose()}
$again=Enter-HyperWatchLifecycle -ScriptPath $PSCommandPath;$again.Dispose();Check $true
# Runtime activation releases only runtime exclusion. Setup intent remains
# exclusive across the handoff; ordinary capture/delegation cannot reopen it.
$activation=[HyperWatch.Lifecycle.NativeLease+SetupLease]::Acquire()
$runtime=$null
try{
    Reject { [HyperWatch.Lifecycle.NativeLease+SetupLease]::AcquireIntent() }
    $mutation=$activation.EnterMutation()
    try{
        Reject { $activation.Dispose() }
        Reject { $activation.ReleaseForActivation() }
        Reject { $activation.Delegate($child,[guid]::NewGuid(),'Install') }
        Reject { $activation.EnterMutation() }
        Reject { [HyperWatch.Lifecycle.NativeLease]::Acquire() }
    }finally{$mutation.Dispose();$mutation.Dispose()}
    $activation.ReleaseForActivation()
    Reject { $activation.ReleaseForActivation() }
    Reject { $activation.CaptureRuntime() }
    Reject { $activation.Delegate($child,[guid]::NewGuid(),'Install') }
    Reject { $activation.EnterMutation() }
    $runtime=[HyperWatch.Lifecycle.NativeLease]::Acquire();Check $true
    Reject { $runtime.Delegate($child,[guid]::NewGuid(),'Install') }
    Reject { [HyperWatch.Lifecycle.NativeLease+SetupLease]::Acquire() }
    $activation.Dispose()
    Reject { [HyperWatch.Lifecycle.NativeLease]::Acquire() }
}finally{if($runtime){$runtime.Dispose()};$activation.Dispose()}
$intent=[HyperWatch.Lifecycle.NativeLease+SetupLease]::AcquireIntent()
try{
    Reject { $intent.Delegate($child,[guid]::NewGuid(),'Install') }
    Reject { $intent.EnterMutation() }
    $runtime=[HyperWatch.Lifecycle.NativeLease]::Acquire()
    try{Reject { $intent.CaptureRuntime() }}finally{$runtime.Dispose()}
    # A busy acquisition retained the exact Setup intent, with no child rights.
    Reject { [HyperWatch.Lifecycle.NativeLease+SetupLease]::AcquireIntent() }
    $intent.CaptureRuntime();Check $true
    Reject { [HyperWatch.Lifecycle.NativeLease]::Acquire() }
}finally{$intent.Dispose()}
$maintenance=[HyperWatch.Lifecycle.NativeLease+SetupLease]::Acquire()
try{
    Reject { $maintenance.ReacquireAfterMaintenance() }
    $maintenance.ReleaseForActivation()
    $nativeOwner=[HyperWatch.Lifecycle.NativeLease]::Acquire()
    try{Reject { $maintenance.ReacquireAfterMaintenance() }}finally{$nativeOwner.Dispose()}
    Reject { [HyperWatch.Lifecycle.NativeLease+SetupLease]::AcquireIntent() }
    $maintenance.ReacquireAfterMaintenance();Check $true
    Reject { [HyperWatch.Lifecycle.NativeLease]::Acquire() }
    $held=$maintenance.EnterMutation();$held.Dispose();Check $true
}finally{$maintenance.Dispose()}
# The Host Helper removes a gateway only while a running Setup allows it.
function Allowed{[HyperWatch.Lifecycle.NativeLease]::GatewayRemovalAuthorized()}
Check (-not (Allowed))
$removing=[HyperWatch.Lifecycle.NativeLease+SetupLease]::Acquire()
try{
    Reject { $removing.BeginGatewayRemoval() }
    Check (-not (Allowed))
    $removing.ReleaseForActivation()
    Check (-not (Allowed))
    $removing.BeginGatewayRemoval()
    Check (Allowed);Check (Allowed)
    Reject { $removing.BeginGatewayRemoval() }
    $removing.EndGatewayRemoval();$removing.EndGatewayRemoval()
    Check (-not (Allowed))
    $removing.BeginGatewayRemoval();Check (Allowed)
}finally{$removing.Dispose()}
Check (-not (Allowed))
# A Setup that is cut off takes the permission with it, whatever it left behind.
$setup=Join-Path $evidence 'cut-off-setup.ps1';$ready=Join-Path $evidence 'cut-off-setup.ready'
@"
`$ErrorActionPreference='Stop'
`$module=Import-Module '$literal' -PassThru
& `$module {Initialize-HyperWatchLifecycleType}
`$lease=[HyperWatch.Lifecycle.NativeLease+SetupLease]::Acquire()
`$lease.ReleaseForActivation();`$lease.BeginGatewayRemoval()
Set-Content -LiteralPath '$($ready.Replace("'","''"))' -Value ready
Start-Sleep -Seconds 120
"@ | Set-Content -LiteralPath $setup -Encoding UTF8
$cutOff=Start-Process -FilePath (Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell/v1.0/powershell.exe') -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',('"'+$setup+'"')) -WindowStyle Hidden -PassThru
try{
    for($wait=0;$wait -lt 300 -and -not $cutOff.HasExited -and -not (Test-Path -LiteralPath $ready);$wait++){Start-Sleep -Milliseconds 100}
    Check (Test-Path -LiteralPath $ready)
    Check (Allowed)
}finally{if(-not $cutOff.HasExited){$cutOff.Kill()};$cutOff.WaitForExit()}
Check (-not (Allowed))
# An object that Setup did not make is no permission, although it is held.
$foreign=[Threading.Mutex]::new($true,'Global\HyperWatch.GatewayRemoval.v1')
try{
    $asked=[PowerShell]::Create().AddScript('[HyperWatch.Lifecycle.NativeLease]::GatewayRemovalAuthorized()')
    try{Check (-not @($asked.Invoke())[0])}finally{$asked.Dispose()}
}finally{$foreign.ReleaseMutex();$foreign.Dispose()}
$again=Enter-HyperWatchLifecycle -ScriptPath $PSCommandPath;$again.Dispose();Check $true
[ordered]@{formatVersion=1;verdict='PASS_NATIVE_LIFECYCLE_PRIMITIVES';checks=$script:checks;
    processId=$PID;sessionId=[Diagnostics.Process]::GetCurrentProcess().SessionId;
    identity=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;
    gatewayInstalled=$false;wslInvoked=$false;accountsChanged=$false;servicesChanged=$false;
    evidenceRoot=$evidence;sourceCommit=(& git -C $root rev-parse HEAD)} | ConvertTo-Json -Depth 4 |
    Set-Content -LiteralPath (Join-Path $evidence 'RESULT.json') -Encoding UTF8
Get-Content -LiteralPath (Join-Path $evidence 'RESULT.json') -Raw
