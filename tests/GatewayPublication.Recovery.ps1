# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([Parameter(Mandatory)][string]$ModulePath,[Parameter(Mandatory)][string]$Temporary)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
trap {[Console]::Error.WriteLine($_.Exception.Message);[Console]::Error.WriteLine($_.ScriptStackTrace);exit 1}
$Temporary=[IO.Path]::GetFullPath($Temporary)
if(-not[IO.Directory]::Exists($Temporary)-or[IO.Path]::GetFileName($Temporary)-cnotmatch '^hw-publication-recovery-[A-Za-z0-9]+$'){throw 'TEST_OWNED_ROOT_REQUIRED'}
# The folder gets its own permissions, as in Setup, so that those of the drive do not matter.
$access=[Security.AccessControl.DirectorySecurity]::new();$access.SetAccessRuleProtection($true,$false)
foreach($sid in @([Security.Principal.WindowsIdentity]::GetCurrent().User.Value,'S-1-5-18','S-1-5-32-544')|Select-Object -Unique){
    $access.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))}
[IO.Directory]::SetAccessControl($Temporary,$access)
Add-Type -TypeDefinition @'
using System;
namespace HyperWatch.Lifecycle { public sealed class NativeLease {
 public static bool IsInertTestType(){return true;}
 public sealed class SetupLease {public int Captures,Mutations,Disposals;public string Failure;
  public void CaptureRuntime(){Captures++;if(Failure!=null)throw new InvalidOperationException(Failure);}
  public IDisposable EnterMutation(){if(Captures!=1)throw new InvalidOperationException("INERT_CAPTURE_REQUIRED");Mutations++;return new Mutation(this);}
  sealed class Mutation:IDisposable {SetupLease p;public Mutation(SetupLease x){p=x;}public void Dispose(){if(p!=null){p.Disposals++;p=null;}}}
 }} }
public sealed class PublicationRecoveryInertLease:System.IDisposable {public bool Fail;public int Disposals;public void Dispose(){Disposals++;if(Fail)throw new System.IO.IOException("INERT_DISPOSAL");}}
'@
$module=Import-Module $ModulePath -PassThru -Force
$safety=@(Get-Module -All HyperWatch.GatewaySetupSafety)[0]
$script:checks=0;$script:interruptions=0
function Check($Condition,$Name){if(-not$Condition){throw ('RECOVERY_TEST_'+$Name)};$script:checks++}
function Reject([scriptblock]$Work,[string]$Code){$caught=$false;try{& $Work|Out-Null}catch{$caught=$_.Exception.ToString().Contains($Code)};Check $caught $Code}
function Raw([string]$Path,[byte[]]$Bytes){[void][IO.Directory]::CreateDirectory((Split-Path -Parent $Path));[IO.File]::WriteAllBytes($Path,$Bytes)}
function JsonBytes($Value){return ,([Text.UTF8Encoding]::new($false).GetBytes(($Value|ConvertTo-Json -Depth 100 -Compress)))}
function Hash([byte[]]$Bytes){$h=[Security.Cryptography.SHA256]::Create();try{[BitConverter]::ToString($h.ComputeHash($Bytes)).Replace('-','').ToLowerInvariant()}finally{$h.Dispose()}}

# Use the actual protected-state writer body with mocked DACL admission in an
# owned temporary tree. No product mutex, SCM, account, profile or VM is opened.
$t=$null;$e=$null;$root=Split-Path -Parent (Split-Path -Parent $ModulePath)
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts/HyperWatch.ProtectedState.psm1'),[ref]$t,[ref]$e)
$writer=@($ast.FindAll({param($n)$n-is[Management.Automation.Language.FunctionDefinitionAst]-and$n.Name-ceq'Write-HyperWatchStateJson'},$true))[0].Extent.Text.Replace('function Write-HyperWatchStateJson','function script:Invoke-ActualRecoveryStateWriter')
$ast=[Management.Automation.Language.Parser]::ParseFile($ModulePath,[ref]$t,[ref]$e)
$facts=@($ast.FindAll({param($n)$n-is[Management.Automation.Language.FunctionDefinitionAst]-and$n.Name-ceq'Get-PublicationRecoveryFacts'},$true))[0].Extent.Text.Replace('function Get-PublicationRecoveryFacts','function script:Invoke-ActualRecoveryFacts')
$pathsCode=@($ast.FindAll({param($n)$n-is[Management.Automation.Language.FunctionDefinitionAst]-and$n.Name-ceq'Get-PublicationRecoveryPaths'},$true))[0].Extent.Text.Replace('function Get-PublicationRecoveryPaths','function script:Get-ActualRecoveryPaths')
$fenceCode=@($ast.FindAll({param($n)$n-is[Management.Automation.Language.FunctionDefinitionAst]-and$n.Name-ceq'Assert-PublicationRecoveryRuntimeFence'},$true))[0].Extent.Text.Replace('function Assert-PublicationRecoveryRuntimeFence','function script:Assert-ActualRecoveryRuntimeFence')
& $module {param($Owner,$Writer,$Facts,$PathsCode,$FenceCode)
    $script:Owner=$Owner;$script:FaultPhase=$null;$script:FaultComplete=$null;$script:FaultFacts=$false;$script:CoreRunning=$true;$script:RestoreFailure=$false;$script:RuntimeSupported=$true
    function script:Assert-HyperWatchStatePath([string]$Path){if(-not[IO.Path]::GetFullPath($Path).StartsWith($script:Owner+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'INERT_PATH_ESCAPE'}}
    function script:Assert-HyperWatchStateObject([string]$Path,[string[]]$Readers=@(),[IO.FileStream]$OpenStream=$null){
        Assert-HyperWatchStatePath $Path;$attributes=[IO.File]::GetAttributes($Path)
        if($attributes-band[IO.FileAttributes]::ReparsePoint){throw 'INERT_REPARSE'}
        if(-not($attributes-band[IO.FileAttributes]::Directory)){
            Initialize-HyperWatchStateFileLinks;$file=$OpenStream
            if($null-eq$file){$file=[IO.File]::Open($Path,'Open','Read','Read')}
            try{if([HyperWatch.StateFileLinks]::Count($file.SafeFileHandle)-ne1){throw 'INERT_HARDLINK'}}finally{if($null-eq$OpenStream){$file.Dispose()}}
        }
    }
    function script:Initialize-HyperWatchStateDirectory([string]$Path){Assert-HyperWatchStatePath $Path;[void][IO.Directory]::CreateDirectory($Path)}
    function script:Protect-HyperWatchStateObject([string]$Path,[string[]]$Readers=@()){Assert-HyperWatchStateObject $Path $Readers}
    function script:Assert-HyperWatchInstalledExecutionTrust([string]$Path){Assert-HyperWatchStatePath $Path}
    function script:Get-PublicationRecoveryPaths {param($InstallPath,$DataPath,$SetupStateRoot)return $script:Paths}
    function script:Assert-PublicationRecoveryRuntimeFence {param($InstallPath)if(-not$script:RuntimeSupported){throw 'GW_PUBLICATION_RECOVERY_RUNTIME_FENCE_UNSUPPORTED'}}
    function script:Get-PublicationRecoveryCoreBefore {param($Paths)return [pscustomobject]@{Name='HyperWatchCore';Running=$script:CoreRunning;State=$(if($script:CoreRunning){'Running'}else{'Stopped'});StartName='LocalSystem';ServiceSid='S-1-5-80-123-456-789-101-112'}}
    function script:Stop-PublicationRecoveryCore {param($Before,$InstallPath)$script:CoreRunning=$false}
    function script:Assert-HyperWatchServiceLeaseIdentity {param($Before,$InstallPath)return @{State=$(if($script:CoreRunning){'Running'}else{'Stopped'})}}
    function script:Resume-HyperWatchCoreAfterLifecycle {param($Before,$InstallPath)if($script:RestoreFailure){throw 'INERT_SERVICE_RESTORE_FAILURE'};$script:CoreRunning=[bool]$Before.Running}
    function script:Get-HyperWatchPackagedGatewaySelection {param($PackageRoot,$PublicOrigin)if($PublicOrigin-cne$script:View.publicOrigin){throw 'INERT_ORIGIN'};return [object]::new()}
    function script:Get-HyperWatchGatewaySelectionView {param($Receipt)return $script:View}
    . ([scriptblock]::Create($Writer))
    function script:Write-HyperWatchStateJson {param($Path,$Value)
        if([IO.Path]::GetFileName($Path)-ceq'pending.json'-and$Value.phase-ceq$script:FaultPhase){throw 'INERT_BOUNDARY_FAILURE'}
        if([IO.Path]::GetFileName($Path)-ceq'complete.json'-and$script:FaultComplete-ceq'before'){throw 'INERT_COMPLETION_FAILURE'}
        Invoke-ActualRecoveryStateWriter $Path $Value
        if([IO.Path]::GetFileName($Path)-ceq'complete.json'-and$script:FaultComplete-ceq'after'){throw 'INERT_COMPLETION_FAILURE'}
    }
    . ([scriptblock]::Create($Facts))
    . ([scriptblock]::Create($PathsCode))
    . ([scriptblock]::Create($FenceCode))
    function script:Get-PublicationRecoveryFacts {param($Paths,$Archive,$Preimages,$Admission,$Readers)
        if($script:FaultFacts){throw 'INERT_FACTS_FAILURE'}
        Invoke-ActualRecoveryFacts $Paths $Archive $Preimages $Admission $Readers
    }
} $Temporary $writer $facts $pathsCode $fenceCode

function Fixture([string]$Name){
    $case=Join-Path $Temporary $Name;[void][IO.Directory]::CreateDirectory($case)
    $paths=[pscustomobject]@{install=Join-Path $case 'install';data=Join-Path $case 'data';setup=Join-Path $case 'setup';helper=Join-Path $case 'helper'}
    foreach($dir in @($paths.install,$paths.data,$paths.setup,$paths.helper)){[void][IO.Directory]::CreateDirectory($dir)}
    foreach($spec in @(@('inbox',$paths.helper,'gateway-inbox'),@('pending',$paths.helper,'gateway-publication-recovery'),@('history',$paths.setup,'gateway-publication-history'),@('config',$paths.install,'config/hyperwatch.env.ps1'),@('selection',$paths.setup,'gateway-selection.json'),@('backup',$paths.setup,'gateway-original-config.bin'),@('ledger',$paths.setup,'setup-state.json'))){$paths|Add-Member -NotePropertyName $spec[0] -NotePropertyValue (Join-Path $spec[1] $spec[2])}
    $members=@();foreach($name in @('rootfs.tar','supervisor.py','notices.txt','inventory.json')){$bytes=[Text.Encoding]::UTF8.GetBytes('inert-'+$name);$members+=@{path=$name;bytes=$bytes.Length;sha256=(Hash $bytes)}}
    $manifest=JsonBytes @{files=$members};$digest=Hash $manifest
    Raw (Join-Path $paths.install 'gateway-bundle/MANAGED-GATEWAY-BUNDLE.json') $manifest
    Raw (Join-Path $paths.inbox ($digest+'/MANAGED-GATEWAY-BUNDLE.json')) $manifest
    foreach($member in $members){Raw (Join-Path $paths.inbox ($digest+'/'+$member.path)) ([Text.Encoding]::UTF8.GetBytes('inert-'+$member.path))}
    $original=[Text.Encoding]::UTF8.GetBytes("`$env:PORT='9321'`r`n`$env:HYPERWATCH_PUBLIC_ORIGIN='https://recovery.invalid'`r`n")
    $suffix="`r`n`$env:HYPERWATCH_GATEWAY_MODE='LocalManagedWsl'`r`n`$env:HYPERWATCH_GATEWAY_BUNDLE_SHA256='$digest'`r`n`$env:HYPERWATCH_GATEWAY_STARTUP='install'`r`n"
    [byte[]]$selected=$original+[Text.Encoding]::UTF8.GetBytes($suffix)
    Raw $paths.config $selected;Raw $paths.backup $original
    $journal=[ordered]@{formatVersion=1;sourceCommit=('a'*40);sourceTree=('b'*40);bundleManifestSha256=$digest;publicOrigin='https://recovery.invalid';phase='selection-published';nativeQualified=$false;gatewayReady=$false;inbox=Join-Path $paths.inbox $digest;originalConfigSha256=(Hash $original);selectedConfigSha256=(Hash $selected)}
    Raw $paths.selection (JsonBytes $journal)
    $ledger=[ordered]@{formatVersion=2;packageVersion='1.3.9';installPath=$paths.install;dataPath=$paths.data;unrelated=@{value='preserved';nested=@{number=123}};gateway=@{mode='LocalManagedWsl';phase='native-starting';sourceCommit=('a'*40);sourceTree=('b'*40);bundleManifestSha256=$digest;nativeQualified=$false;gatewayReady=$false}}
    $deep=@{value='deep-preserved'};for($i=0;$i-lt16;$i++){$deep=@{child=$deep}};$ledger.unrelated.deep=$deep
    Raw $paths.ledger (JsonBytes $ledger)
    $view=[pscustomobject]@{sourceCommit=('a'*40);sourceTree=('b'*40);publicOrigin='https://recovery.invalid';bundleManifestSha256=$digest}
    & $module {param($Paths,$View)$script:Paths=$Paths;$script:View=$View;$script:CoreRunning=$true;$script:FaultPhase=$null;$script:FaultComplete=$null;$script:FaultFacts=$false;$script:RestoreFailure=$false;$script:RuntimeSupported=$true} $paths $view
    $locations=@($paths.inbox,$paths.pending,(Join-Path $paths.helper 'gateway'),(Join-Path $paths.helper 'gateway-runtime-key'))
    & $safety {param($Locations)$script:Locations=$Locations;function script:Get-HyperWatchGatewayResidueLocations{return $script:Locations};function script:Assert-HyperWatchStatePath($Path){}} $locations
    return @{paths=$paths;original=$original;selected=$selected;journal=$journal;ledger=$ledger;digest=$digest;case=$case;expectedRunning=$true}
}
function Run($Fixture,[switch]$Resume){
    $lease=[HyperWatch.Lifecycle.NativeLease+SetupLease]::new()
    try{$result=Invoke-HyperWatchGatewayPublicationReconciliation -Lease $lease -InstallPath $Fixture.paths.install -DataPath $Fixture.paths.data -SetupStateRoot $Fixture.paths.setup -Resume:$Resume;return $result}
    finally{Check ($lease.Mutations-eq$lease.Disposals) 'MUTATIONS_CLOSED'}
}
function Post($Fixture,$Result){
    Check ($Result.status-ceq'PUBLICATION_RECONCILED_NO_GATEWAY_OWNER_EFFECTS'-and$Result.serviceRestored) 'RESULT'
    Check (-not(Test-Path -LiteralPath $Fixture.paths.inbox)-and-not(Test-Path -LiteralPath $Fixture.paths.pending)) 'ACTIVE_RESIDUE_GONE'
    Check ((Hash ([IO.File]::ReadAllBytes($Fixture.paths.config)))-ceq(Hash $Fixture.original)) 'ORIGINAL_CONFIG'
    $ledger=[IO.File]::ReadAllText($Fixture.paths.ledger)|ConvertFrom-Json
    Check (-not$ledger.PSObject.Properties['gateway']-and$ledger.unrelated.value-ceq'preserved'-and$ledger.unrelated.nested.number-eq123) 'LEDGER_ONLY_SELECTION_RECONCILED'
    $deep=$ledger.unrelated.deep;for($i=0;$i-lt16;$i++){$deep=$deep.child};Check ($deep.value-ceq'deep-preserved') 'DEEP_UNRELATED_LEDGER_PRESERVED'
    Check (Test-Path -LiteralPath (Join-Path $Result.archive 'inbox')) 'INBOX_EVIDENCE_RETAINED'
    Check (Test-Path -LiteralPath (Join-Path $Result.archive 'retired-selection.json')) 'JOURNAL_EVIDENCE_RETAINED'
    Check ((& $module {$script:CoreRunning})-eq$Fixture.expectedRunning-and$Result.coreWasRunning-eq$Fixture.expectedRunning) 'ORIGINAL_CORE_DISPOSITION_RESTORED'
    & $safety {Assert-HyperWatchNoGatewayResidue}
}
$f=Fixture 'positive';$result=Run $f;Post $f $result
Reject {Run $f} 'GW_PUBLICATION_RECOVERY_NO_PUBLICATION'
Reject {Run $f -Resume} 'GW_PUBLICATION_RECOVERY_EXPLICIT_NEW_OR_RESUME_REQUIRED'
$f=Fixture 'originally-stopped';$f.expectedRunning=$false;& $module {$script:CoreRunning=$false};$result=Run $f;Post $f $result
foreach($phase in @('prepared','inbox-archived','config-restored','journal-archived','records-archived','ledger-reconciled','complete')){
    $f=Fixture ('interrupt-'+$phase);& $module {param($Phase)$script:FaultPhase=$Phase} $phase
    Reject {Run $f} 'INERT_BOUNDARY_FAILURE';$script:interruptions++
    if($phase-ceq'prepared'){Check ((& $module {$script:CoreRunning})-eq$true) 'PREMARKER_FAILURE_NEVER_STOPS_ORIGINAL_CORE'}
    Reject {& $safety {Assert-HyperWatchNoGatewayResidue}} 'GW_SETUP_GATEWAY_RECONCILIATION_REQUIRED'
    & $module {$script:FaultPhase=$null}
    $pending=Test-Path -LiteralPath $f.paths.pending
    $result=Run $f -Resume:$pending;Post $f $result
}
# A Repair that removed the old gateway publishes from a private journal under
# gateway-provisioning\<id>; the top-level journal still names the old gateway.
function FreshFixture([string]$Name,[switch]$Ambiguous,[switch]$SamePackage){
    $f=Fixture $Name;$paths=$f.paths
    $before=if($SamePackage){@{commit='a'*40;tree='b'*40;digest=$f.digest}}else{@{commit='d'*40;tree='e'*40;digest='c'*64}}
    $old="`$env:HYPERWATCH_GATEWAY_MODE='LocalManagedWsl'`r`n`$env:HYPERWATCH_GATEWAY_BUNDLE_SHA256='$($before.digest)'`r`n`$env:HYPERWATCH_GATEWAY_STARTUP='install'`r`n"
    [byte[]]$original=[Text.Encoding]::UTF8.GetBytes("`$env:PORT='9321'`r`n`$env:HYPERWATCH_PUBLIC_ORIGIN='https://recovery.invalid'`r`n"+$old)
    [byte[]]$base=[Text.Encoding]::UTF8.GetBytes("`$env:PORT='9321'`r`n`$env:HYPERWATCH_PUBLIC_ORIGIN='https://recovery.invalid'`r`n`r`n")
    $suffix="`r`n`$env:HYPERWATCH_GATEWAY_MODE='LocalManagedWsl'`r`n`$env:HYPERWATCH_GATEWAY_BUNDLE_SHA256='$($f.digest)'`r`n`$env:HYPERWATCH_GATEWAY_STARTUP='install'`r`n"
    [byte[]]$selected=$base+[Text.Encoding]::UTF8.GetBytes($suffix)
    Raw $paths.config $selected
    # Stale top-level records from the removed gateway stay untouched.
    $stale=[ordered]@{formatVersion=1;sourceCommit=$before.commit;sourceTree=$before.tree;bundleManifestSha256=$before.digest;publicOrigin='https://recovery.invalid';phase='selection-published';nativeQualified=$false;gatewayReady=$false;inbox=Join-Path $paths.inbox $before.digest;originalConfigSha256=('0'*64);selectedConfigSha256=(Hash $original)}
    Raw $paths.selection (JsonBytes $stale);Raw $paths.backup ([Text.Encoding]::UTF8.GetBytes('older-original'))
    $id='0123456789abcdef0123456789abcdef';$directory=Join-Path $paths.setup ('gateway-provisioning\'+$id)
    $journal=[ordered]@{formatVersion=1;sourceCommit=('a'*40);sourceTree=('b'*40);bundleManifestSha256=$f.digest;publicOrigin='https://recovery.invalid';phase='selection-published';nativeQualified=$false;gatewayReady=$false;inbox=Join-Path $paths.inbox $f.digest;originalConfigSha256=(Hash $original);selectedConfigSha256=(Hash $selected)}
    Raw (Join-Path $directory 'gateway-selection.json') (JsonBytes $journal);Raw (Join-Path $directory 'gateway-original-config.bin') $original
    Raw (Join-Path $directory 'gateway-startup-events.json') (JsonBytes @{events=@()})
    # An earlier completed provisioning for another source is not a candidate.
    $done=Join-Path $paths.setup 'gateway-provisioning\fedcba9876543210fedcba9876543210'
    Raw (Join-Path $done 'gateway-selection.json') (JsonBytes $stale)
    if($Ambiguous){Raw (Join-Path $paths.setup 'gateway-provisioning\11111111111111111111111111111111\gateway-selection.json') (JsonBytes $journal)}
    $f.original=$original;$f.selected=$selected;$f.journal=$journal;$f.fresh=$id;$f.stale=Hash ([IO.File]::ReadAllBytes($paths.selection))
    return $f
}
function FreshPost($Fixture,$Result){
    Check ($Result.status-ceq'PUBLICATION_RECONCILED_NO_GATEWAY_OWNER_EFFECTS'-and$Result.serviceRestored-and$Result.provisioning-ceq$Fixture.fresh) 'FRESH_RESULT'
    Check (-not(Test-Path -LiteralPath $Fixture.paths.inbox)-and-not(Test-Path -LiteralPath $Fixture.paths.pending)) 'FRESH_ACTIVE_RESIDUE_GONE'
    Check ((Hash ([IO.File]::ReadAllBytes($Fixture.paths.config)))-ceq(Hash $Fixture.original)) 'FRESH_ORIGINAL_CONFIG'
    $directory=Join-Path $Fixture.paths.setup ('gateway-provisioning\'+$Fixture.fresh)
    Check (-not(Test-Path -LiteralPath (Join-Path $directory 'gateway-selection.json'))-and-not(Test-Path -LiteralPath (Join-Path $directory 'gateway-original-config.bin'))) 'FRESH_JOURNAL_RETIRED'
    Check ((Hash ([IO.File]::ReadAllBytes($Fixture.paths.selection)))-ceq$Fixture.stale) 'FRESH_TOP_LEVEL_UNTOUCHED'
    $ledger=[IO.File]::ReadAllText($Fixture.paths.ledger)|ConvertFrom-Json
    Check ($ledger.gateway.phase-ceq'preparing-selection'-and$ledger.gateway.mode-ceq'LocalManagedWsl'-and$ledger.gateway.bundleManifestSha256-ceq$Fixture.digest-and$ledger.unrelated.value-ceq'preserved') 'FRESH_LEDGER_RESUMABLE_BY_REPAIR'
    Check ((Hash ([IO.File]::ReadAllBytes((Join-Path $Result.archive 'retired-selection.json'))))-ceq(Hash (JsonBytes $Fixture.journal))) 'FRESH_JOURNAL_EVIDENCE_RETAINED'
    & $safety {Assert-HyperWatchNoGatewayResidue}
}
$f=FreshFixture 'fresh';$result=Run $f;FreshPost $f $result
foreach($phase in @('prepared','inbox-archived','config-restored','journal-archived','records-archived','ledger-reconciled','complete')){
    $f=FreshFixture ('fresh-interrupt-'+$phase);& $module {param($Phase)$script:FaultPhase=$Phase} $phase
    Reject {Run $f} 'INERT_BOUNDARY_FAILURE';$script:interruptions++
    & $module {$script:FaultPhase=$null}
    $result=Run $f -Resume:(Test-Path -LiteralPath $f.paths.pending);FreshPost $f $result
}
# Repair uses the installed package, so the records of the removed gateways name
# the same source. The current configuration shows which publication is open.
$f=FreshFixture 'fresh-same-package' -SamePackage;$result=Run $f;FreshPost $f $result
foreach($same in $false,$true){
    $f=FreshFixture ('fresh-ambiguous-'+$same) -Ambiguous -SamePackage:$same
    Reject {Run $f} 'GW_PUBLICATION_RECOVERY_AMBIGUOUS_JOURNAL';Check (Test-Path -LiteralPath $f.paths.inbox) 'AMBIGUOUS_NO_RETIREMENT'
}
$f=FreshFixture 'fresh-same-package-drift' -SamePackage;Raw $f.paths.config ([byte[]]($f.selected+[Text.Encoding]::UTF8.GetBytes("`$env:HYPERWATCH_EXTRA='x'`r`n")))
Reject {Run $f} 'GW_PUBLICATION_RECOVERY_AMBIGUOUS_JOURNAL';Check (Test-Path -LiteralPath $f.paths.inbox) 'UNKNOWN_CONFIG_NO_RETIREMENT'
# A journal that agrees with a changed config still has to be the exact
# fresh-provisioning delta of the saved original.
$f=FreshFixture 'fresh-delta';[byte[]]$drift=$f.selected+[Text.Encoding]::UTF8.GetBytes("`$env:HYPERWATCH_EXTRA='x'`r`n");Raw $f.paths.config $drift
$f.journal.selectedConfigSha256=Hash $drift;Raw (Join-Path $f.paths.setup ('gateway-provisioning\'+$f.fresh+'\gateway-selection.json')) (JsonBytes $f.journal)
Reject {Run $f} 'GW_PUBLICATION_RECOVERY_SELECTION_DELTA';Check (Test-Path -LiteralPath $f.paths.inbox) 'FRESH_DELTA_NO_RETIREMENT'
$f=Fixture 'service-failure';& $module {$script:RestoreFailure=$true}
Reject {Run $f} 'INERT_SERVICE_RESTORE_FAILURE';Check (Test-Path -LiteralPath $f.paths.pending) 'SERVICE_FAILURE_RETAINS_FENCE'
& $module {$script:RestoreFailure=$false};$result=Run $f -Resume;Post $f $result
# A folder that another program keeps in use stops the tool with its state
# kept. Once it is free, the tool resumes.
$f=Fixture 'busy-inbox';$held=[IO.File]::Open(@([IO.Directory]::GetFiles($f.paths.inbox,'*','AllDirectories'))[0],'Open','Read','Read')
try{$busy=$null;try{$null=Run $f}catch{$busy=$_.Exception.GetBaseException().HResult -band 0xffff};Check ($busy-in@(5,32,33)) 'BUSY_FOLDER_REPORTED'}finally{$held.Dispose()}
Check ((Test-Path -LiteralPath $f.paths.inbox)-and(Test-Path -LiteralPath $f.paths.pending)) 'BUSY_FOLDER_STATE_RETAINED'
$result=Run $f -Resume;Post $f $result
foreach($point in @('before','after')){
    $f=Fixture ('complete-'+$point);& $module {param($Point)$script:FaultComplete=$Point} $point
    Reject {Run $f} 'INERT_COMPLETION_FAILURE';$script:interruptions++
    Check ((& $module {$script:CoreRunning})-and(Test-Path -LiteralPath $f.paths.pending)) 'SERVICE_RESTORED_BEFORE_FINAL_FENCE_RETIREMENT'
    & $module {$script:FaultComplete=$null};$result=Run $f -Resume;Post $f $result
}
foreach($kind in @('native','extra','config-drift','unknown-phase','old-runtime')){
    $f=Fixture $kind
    switch($kind){
        native {[void][IO.Directory]::CreateDirectory((Join-Path $f.paths.helper 'gateway'))}
        extra {Raw (Join-Path $f.paths.inbox ($f.digest+'/unexpected')) ([byte[]]@(1))}
        config-drift {Raw $f.paths.config ([Text.Encoding]::UTF8.GetBytes('changed'))}
        unknown-phase {$f.journal.phase='publishing-selection';Raw $f.paths.selection (JsonBytes $f.journal)}
        old-runtime {& $module {$script:RuntimeSupported=$false}}
    }
    $before=Hash ([IO.File]::ReadAllBytes($f.paths.config));$caught=$false;try{Run $f|Out-Null}catch{$caught=$true}
    Check $caught ('REFUSED_'+$kind);Check (-not(Test-Path -LiteralPath $f.paths.pending)-and(Test-Path -LiteralPath $f.paths.inbox)) ('NO_RETIREMENT_'+$kind)
    Check ((Hash ([IO.File]::ReadAllBytes($f.paths.config)))-ceq$before) ('NO_CONFIG_WRITE_'+$kind)
}
foreach($code in @('HW_LIFECYCLE_BUSY','HW_LIFECYCLE_ABANDONED')){
    $f=Fixture $code;$lease=[HyperWatch.Lifecycle.NativeLease+SetupLease]::new();$lease.Failure=$code
    Reject {Invoke-HyperWatchGatewayPublicationReconciliation -Lease $lease -InstallPath $f.paths.install -DataPath $f.paths.data -SetupStateRoot $f.paths.setup} $code
    Check ($lease.Captures-eq1-and$lease.Mutations-eq0-and-not(Test-Path -LiteralPath $f.paths.pending)) 'NO_GREEN_RETRY'
}
$f=Fixture 'hardlink';$payload=Join-Path $f.paths.inbox ($f.digest+'/rootfs.tar');$null=New-Item -ItemType HardLink -Path (Join-Path $f.case 'retained-link') -Target $payload
Reject {Run $f} 'INERT_HARDLINK';Check (Test-Path -LiteralPath $f.paths.inbox) 'HARDLINK_NO_RETIREMENT'
$f=Fixture 'junction';$digestPath=Join-Path $f.paths.inbox $f.digest;$target=Join-Path $f.case 'junction-target';[IO.Directory]::Move($digestPath,$target);$null=New-Item -ItemType Junction -Path $digestPath -Target $target
Reject {Run $f} 'INERT_REPARSE';Check (Test-Path -LiteralPath $f.paths.inbox) 'REPARSE_NO_RETIREMENT'
Reject {& $module {Get-ActualRecoveryPaths 'Z:\inert-package' 'C:\inert-data' 'C:\inert-setup'}} 'GW_PUBLICATION_RECOVERY_SAME_VOLUME_REQUIRED'
Reject {& $module {Get-ActualRecoveryPaths '\\inert.invalid\share\package' 'C:\inert-data' 'C:\inert-setup'}} 'GW_PUBLICATION_RECOVERY_LOCAL_VOLUME_REQUIRED'
# Reflection-only capability inspection must not execute even a type initializer.
$metadataRoot=Join-Path $Temporary 'metadata';$dll=Join-Path $metadataRoot 'runtime/service/HyperWatch.GatewayOwner.dll';[void][IO.Directory]::CreateDirectory((Split-Path -Parent $dll))
Add-Type -TypeDefinition 'using System; namespace HyperWatch.GatewayOwner {public static class GatewayInspection {public const int PublicationRecoveryFenceVersion=1;static GatewayInspection(){throw new Exception("INERT_EXECUTION_FORBIDDEN");} public static void NeverExecute(){throw new Exception("INERT_EXECUTION_FORBIDDEN");}}}' -OutputAssembly $dll
& $module {param($Path)Assert-ActualRecoveryRuntimeFence $Path} $metadataRoot;Check $true 'ACTUAL_REFLECTION_ONLY_FENCE_LITERAL'
& $module {$script:PublicationRecoveryBudget=@{ElapsedMilliseconds=300000}}
Reject {& $module {Assert-PublicationRecoveryBudget}} 'GW_PUBLICATION_RECOVERY_DEADLINE'
& $module {$script:PublicationRecoveryBudget=$null}
# Execute the actual CLI terminal block. Neither imports, elevation, native
# lease acquisition nor real reconciliation is invoked by these fault cases.
$cli=[IO.File]::ReadAllText((Join-Path $root 'scripts/Repair-HyperWatchGatewayPublication.ps1'))
$terminal=[scriptblock]::Create($cli.Substring($cli.IndexOf('$result=$null;',[StringComparison]::Ordinal)))
function Invoke-HyperWatchGatewayPublicationReconciliation {param($Lease,$InstallPath,$DataPath,$SetupStateRoot,[switch]$Resume)
    if($primaryFails){throw 'INERT_PRIMARY'}
    return [pscustomobject]@{status='PUBLICATION_RECONCILED_NO_GATEWAY_OWNER_EFFECTS';archive='INERT';sourceCommit=('a'*40);sourceTree=('b'*40);serviceRestored=$true}
}
$InstallPath='INERT';$DataPath='INERT';$SetupStateRoot='INERT';$Resume=$false
foreach($primaryFails in @($false,$true)){foreach($disposeFails in @($false,$true)){
    $lease=[PublicationRecoveryInertLease]::new();$lease.Fail=$disposeFails;$output=@();$caught=$null
    $originalError=[Console]::Error;$errors=[IO.StringWriter]::new()
    try{[Console]::SetError($errors);try{$output=@(& $terminal)}catch{$caught=$_}}finally{[Console]::SetError($originalError)}
    Check ($lease.Disposals-eq1) 'CLI_DISPOSES_ONCE'
    if($primaryFails-or$disposeFails){Check ($output.Count-eq0-and$null-ne$caught) 'CLI_NO_SUCCESS_BEFORE_CONFIRMED_DISPOSAL'}else{Check ($output.Count-eq1-and($output[0]|ConvertFrom-Json).serviceRestored) 'CLI_SUCCESS_AFTER_DISPOSAL'}
    if($primaryFails){Check ($caught.ToString().Contains('INERT_PRIMARY')) 'CLI_ORIGINAL_FAILURE_PRESERVED'}
    if($primaryFails-and$disposeFails){Check ($errors.ToString().Contains('also failed lifecycle disposal')) 'CLI_SECONDARY_DISPOSAL_RECORDED'}
    $errors.Dispose()
}}
[ordered]@{verdict='PASS_OWNED_FILE_PUBLICATION_RECOVERY_NOT_NATIVE_QUALIFICATION';checks=$script:checks;interruptionCases=$script:interruptions;realAclValidation=$false;realServices=$false;realRuntimeLease=$false;nativeOwnerEffects=$false}|ConvertTo-Json -Compress
