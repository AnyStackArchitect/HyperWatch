# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root=Split-Path $PSScriptRoot -Parent
Import-Module (Join-Path $root 'scripts\HyperWatch.ProtectedState.psm1') -Force
Import-Module (Join-Path $root 'scripts\HyperWatch.GatewayPreparation.psm1') -Force
$script:cases=0
function Check($Value,$Message){$script:cases++;if(-not $Value){throw $Message}}
function Reject($Body){$caught=$false;try{$null=& $Body}catch{$caught=$true};Check $caught 'Unsafe preparation record accepted'}
function Hash($Text){$sha=[Security.Cryptography.SHA256]::Create();try{return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}}
function Fixture($Mode='LocalManagedWsl'){
    $owner=if($Mode -eq 'LocalManagedWsl'){[ordered]@{windowsSid='S-1-5-21-100-200-300-9999';distributionId='aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';distributionName='Fixture-Distro';basePath='C:\ProgramData\Fixture-Gateway\Distro'}}else{$null}
    $components=if($Mode -eq 'LocalManagedWsl'){@('WindowsFeatures','WSL','LinuxDistribution','Java','Tomcat','GuacamoleWebapp','GuacamoleJsonAuth','Guacd','NativeDependencies')}elseif($Mode -eq 'External'){@('Java','Tomcat','GuacamoleWebapp','GuacamoleJsonAuth','Guacd','NativeDependencies')}else{@()}
    $inventory=@(foreach($id in $components){[ordered]@{component=$id;version='1.2.3';origin=('https://fixture.invalid/'+$id);sha256=('d'*64)}})
    # Synthetic values chosen by this fixture, never real dependency selections.
    $record=[ordered]@{formatVersion=1;contract='UnqualifiedPreparation/v1';sourceCommit=('a'*40);sourceTree=('b'*40);packageSha256=('c'*64);version='1.3.9';schema=9;mode=$Mode;action='Install';externalUrl=$(if($Mode -eq 'External'){'https://gateway.fixture.invalid/'}else{''});externalOwnerRef=$(if($Mode -eq 'External'){'fixture-owner'}else{''});owner=$owner;components=$inventory}
    $json=$record|ConvertTo-Json -Depth 8 -Compress
    $ownerJson=if($null -eq $owner){'null'}else{$owner|ConvertTo-Json -Compress}
    # Independently supplied expected context represents the caller's trusted
    # selection. A production caller must not derive it from an untrusted file.
    $expected=[pscustomobject][ordered]@{sourceCommit=('a'*40);sourceTree=('b'*40);packageSha256=('c'*64);mode=$Mode;action='Install';ownerSha256=(Hash $ownerJson);manifestSha256=(Hash $json)}
    return @{json=$json;expected=$expected}
}
function InvalidManifest($Edit){
    $fixture=Fixture;$value=$fixture.json|ConvertFrom-Json
    & $Edit $value
    $json=$value|ConvertTo-Json -Depth 8 -Compress
    # Pin even the invalid bytes so semantic checks are exercised independently
    # of the earlier selected-digest check. This is not publisher approval.
    $fixture.expected.manifestSha256=Hash $json
    Reject {Read-HyperWatchGatewayDependencyManifest $json $fixture.expected}
}
foreach($mode in @('Preserve','CoreOnly','External','LocalManagedWsl')){
    $f=Fixture $mode;$validated=Read-HyperWatchGatewayDependencyManifest $f.json $f.expected
    Check (-not $validated.executionAllowed -and -not $validated.gatewayReady) 'Structural validation granted execution'
    Check ($validated.sha256 -ceq (Hash $f.json)) 'Deterministic manifest digest changed'
    $roundTrip=($validated.manifest|ConvertTo-Json -Depth 8 -Compress)
    Check ($roundTrip -ceq $f.json) 'Canonical roundtrip changed bytes'
}
foreach($edit in @(
    {param($m)$m.formatVersion='1'}, {param($m)$m.formatVersion=2}, {param($m)$m.schema='9'}, {param($m)$m.schema=10},
    {param($m)$m.contract='Qualified'}, {param($m)$m.contract=@('UnqualifiedPreparation/v1')}, {param($m)$m.version=@('1.3.9')},
    {param($m)$m.sourceCommit='0'*40}, {param($m)$m.sourceTree='bad'}, {param($m)$m.packageSha256='E'*64},
    {param($m)$m.mode='External'}, {param($m)$m.action='Repair'}, {param($m)$m.externalUrl='https://stale.invalid'},
    {param($m)$m|Add-Member Credential 'LEAK_ME'}, {param($m)$m.components=@($m.components|Select-Object -Skip 1)},
    {param($m)$m.components=@($m.components)+@($m.components[0])}, {param($m)$m.components[1].component='WindowsFeatures'},
    {param($m)$m.components[0].component=@('WindowsFeatures')}, {param($m)$m.components[0].sha256='0'*64},
    {param($m)$m.components[0].sha256=@('d'*64)}, {param($m)$m.components[0].version='latest'},
    {param($m)$m.components[0].origin='http://unsafe.invalid'}, {param($m)$m.components[0].origin='https://user:LEAK_ME@unsafe.invalid'},
    {param($m)$m.components[0].origin='https://unsafe.invalid/?LEAK_ME'}, {param($m)$m.components[6].version='1.2.4'},
    {param($m)$m.owner.windowsSid='S-1-5-18'}, {param($m)$m.owner.windowsSid='S-1-5-21-100-200-300-500'},
    {param($m)$m.owner.windowsSid='S-1-5-21-9999999999-200-300-9999'},
    {param($m)$m.owner.distributionId='00000000-0000-0000-0000-000000000000'}, {param($m)$m.owner.basePath='C:\Windows\Temp\Distro'},
    {param($m)$m.owner.basePath='C:\ProgramData\..\Windows\Distro'}, {param($m)$m.owner.basePath='\\host\share\Distro'}
)){InvalidManifest $edit}
foreach($field in @('sourceCommit','sourceTree','packageSha256','mode','action')){
    InvalidManifest {param($m)$m.$field+="`n"}
}
foreach($field in @('windowsSid','distributionId','distributionName','basePath')){
    InvalidManifest {param($m)$m.owner.$field+="`n"}
}
foreach($field in @('version','sha256','origin')){
    InvalidManifest {param($m)$m.components[0].$field+="`n"}
}
$f=Fixture
foreach($json in @($f.json+"`n",$f.json.Replace('"formatVersion":1','"formatVersion":1,"formatVersion":1'),$f.json.Replace('"sha256":"'+('d'*64)+'"','"sha256":"'+('e'*64)+'"'),('x'*65537),'{bad')){
    Reject {Read-HyperWatchGatewayDependencyManifest $json $f.expected}
}
foreach($mode in @('CoreOnly','External')){
    $f=Fixture $mode;$m=$f.json|ConvertFrom-Json
    $local=(Fixture).json|ConvertFrom-Json
    $m.components=@($local.components);$f.expected.manifestSha256=Hash ($m|ConvertTo-Json -Depth 8 -Compress)
    Reject {Read-HyperWatchGatewayDependencyManifest ($m|ConvertTo-Json -Depth 8 -Compress) $f.expected}
}

$f=Fixture;$run='1'*32;$boot='2'*32;$newBoot='3'*32
$journal=New-HyperWatchGatewayPreparationJournal $f.json $f.expected $run $boot
Reject {New-HyperWatchGatewayPreparationJournal $f.json $f.expected ($run+"`n") $boot}
Reject {New-HyperWatchGatewayPreparationJournal $f.json $f.expected $run ($boot+"`n")}
function ReadJournal($Json,$Sequence,$Digest){Read-HyperWatchGatewayPreparationJournal -Json $Json -ManifestJson $f.json -Expected $f.expected -ExpectedRunId $run -ExpectedSequence $Sequence -ExpectedSha256 $Digest}
function Advance($Json,$Sequence,$Digest,$Next,$Boot=''){Move-HyperWatchGatewayPreparationJournal -Json $Json -ManifestJson $f.json -Expected $f.expected -ExpectedRunId $run -ExpectedSequence $Sequence -ExpectedSha256 $Digest -NextState $Next -NewBootId $Boot}
$initialHash=Hash $journal
$initial=ReadJournal $journal 0 $initialHash
Check ($initial.state -eq 'Prepared' -and $initial.execution -eq 'Unavailable' -and -not $initial.gatewayReady) 'Initial journal claimed execution'
$pending=Advance $journal 0 $initialHash AwaitingReboot
$pendingHash=Hash $pending;$pendingValue=ReadJournal $pending 1 $pendingHash
Check ($pendingValue.previousSha256 -ceq $initialHash) 'Predecessor binding lost'
Reject {Advance $pending 1 $pendingHash ResumeValidated $boot}
Reject {Advance $pending 1 $pendingHash ResumeValidated ($newBoot+"`n")}
$resumed=Advance $pending 1 $pendingHash ResumeValidated $newBoot
$resumedValue=ReadJournal $resumed 2 (Hash $resumed)
Check ($resumedValue.bootId -ceq $newBoot -and $resumedValue.previousBootId -ceq $boot -and -not $resumedValue.gatewayReady) 'Resume identity changed or claimed real readiness'
foreach($transition in @('Completed','Installed','RollbackSucceeded','ResumeValidated',@('AwaitingReboot'),$true)){Reject {Advance $journal 0 $initialHash $transition}}
Reject {Advance $journal 0 $initialHash AwaitingReboot $newBoot}
Reject {Advance $pending 0 $initialHash ResumeValidated $newBoot}
Reject {Advance $journal 1 $initialHash AwaitingReboot}
Reject {ReadJournal $journal 0 ('f'*64)}
Reject {Read-HyperWatchGatewayPreparationJournal $journal $f.json $f.expected ('9'*32) 0 $initialHash}
Reject {Read-HyperWatchGatewayPreparationJournal $journal $f.json $f.expected ($run+"`n") 0 $initialHash}
foreach($source in @(@($journal,0),@($pending,1),@($resumed,2))){
    foreach($terminal in @('Blocked','Abandoned')){
        $ended=Advance $source[0] $source[1] (Hash $source[0]) $terminal
        $value=ReadJournal $ended ($source[1]+1) (Hash $ended)
        Check ($value.state -ceq $terminal -and $value.execution -eq 'Unavailable') 'Terminal state claimed runtime success'
        Reject {Advance $ended ($source[1]+1) (Hash $ended) AwaitingReboot}
    }
}
foreach($edit in @(
    {param($j)$j.gatewayReady=$true}, {param($j)$j.execution='Available'}, {param($j)$j.sequence='0'},
    {param($j)$j.kind=@('GatewayPreparation')}, {param($j)$j.runId=@('1'*32)}, {param($j)$j.state='Completed'},
    {param($j)$j.state='AwaitingReboot'}, {param($j)$j.previousSha256='bad'}, {param($j)$j.previousBootId='4'*32}
)){
    $j=$journal|ConvertFrom-Json;& $edit $j;$json=$j|ConvertTo-Json -Depth 8 -Compress
    Reject {ReadJournal $json $j.sequence (Hash $json)}
}
foreach($field in @('runId','state','bootId','previousSha256','manifestSha256')){
    $j=$journal|ConvertFrom-Json;$j.$field+="`n";$json=$j|ConvertTo-Json -Depth 8 -Compress
    Reject {ReadJournal $json 0 (Hash $json)}
}
$j=$resumed|ConvertFrom-Json;$j.previousBootId+="`n";$json=$j|ConvertTo-Json -Depth 8 -Compress
Reject {ReadJournal $json 2 (Hash $json)}
$different=Fixture;$m=$different.json|ConvertFrom-Json;$m.components[0].sha256='e'*64;$different.json=$m|ConvertTo-Json -Depth 8 -Compress;$different.expected.manifestSha256=Hash $different.json
Reject {Read-HyperWatchGatewayPreparationJournal $journal $different.json $different.expected $run 0 $initialHash}
$badExpected=$f.expected|ConvertTo-Json|ConvertFrom-Json;$badExpected.sourceTree='e'*40
Reject {Read-HyperWatchGatewayDependencyManifest $f.json $badExpected}
foreach($name in @('sourceCommit','packageSha256','ownerSha256','mode','action')){
    $badExpected=$f.expected|ConvertTo-Json|ConvertFrom-Json
    $badExpected.$name=switch($name){'sourceCommit' {'e'*40};'mode' {'CoreOnly'};'action' {'Modify'};default {'e'*64}}
    Reject {Read-HyperWatchGatewayDependencyManifest $f.json $badExpected}
}
foreach($name in @('sourceCommit','sourceTree','packageSha256','mode','action','ownerSha256','manifestSha256')){
    $badExpected=$f.expected|ConvertTo-Json|ConvertFrom-Json;$badExpected.$name+="`n"
    Reject {Read-HyperWatchGatewayDependencyManifest $f.json $badExpected}
}
$future=$pending|ConvertFrom-Json;$future.sequence=99;$futureJson=$future|ConvertTo-Json -Depth 8 -Compress
Reject {ReadJournal $futureJson 99 (Hash $futureJson)}
foreach($mode in @('CoreOnly','External')){
    $other=Fixture $mode;$j=New-HyperWatchGatewayPreparationJournal $other.json $other.expected $run $boot
    Reject {Move-HyperWatchGatewayPreparationJournal $j $other.json $other.expected $run 0 (Hash $j) AwaitingReboot}
}

# Retain the actual guard/native link-count path for the exclusively held lock.
# Only filesystem ACL/path metadata is replaced with an in-memory SYSTEM ACL.
# No real ACL initialization/protection/writer is called.
$protected=Get-Module HyperWatch.ProtectedState
& $protected {
    $script:fixtureAcl=[Security.AccessControl.FileSecurity]::new()
    $script:fixtureAcl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-18'))
    Set-Item Function:script:Assert-HyperWatchStatePath {param($Path)}
    Set-Item Function:script:Get-Acl {param($LiteralPath,$ErrorAction) $script:fixtureAcl}
}
$module=Get-Module HyperWatch.GatewayPreparation
& $module {
    $script:guardCalls=@();$script:rejectGuard=$false
    Set-Item Function:script:Assert-HyperWatchStateObject {
        param($Path,$OpenStream=$null)
        $script:guardCalls+=,$Path
        if($script:rejectGuard){throw 'OFFLINE_FOREIGN_STATE'}
        if($null -ne $OpenStream){HyperWatch.ProtectedState\Assert-HyperWatchStateObject -Path $Path -OpenStream $OpenStream}
    }
}
$directory=Join-Path ([IO.Path]::GetTempPath()) ('hw-gateway-state-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($directory)
$path=Join-Path $directory 'gateway-preparation.json';$lockPath=Join-Path $directory 'setup.lock'
$lock=[IO.File]::Open($lockPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
try{
    [IO.File]::WriteAllText($path,$journal,[Text.UTF8Encoding]::new($false))
    $read=Read-HyperWatchGatewayPreparationState $directory $lock $f.json $f.expected $run 0 $initialHash
    Check ($read.state -eq 'Prepared') 'Protected read did not validate journal'
    Check ($lock.CanRead -and -not $lock.SafeFileHandle.IsClosed) 'Protected guard disposed caller-owned lock'
    # Exercise unchanged owner and ACL denial checks on the retained-handle path,
    # using only in-memory ACL objects, never Set-Acl or filesystem ACL mutation.
    & $protected {$script:fixtureAcl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-21-100-200-300-9999'))}
    Reject {HyperWatch.ProtectedState\Assert-HyperWatchStateObject -Path $lockPath -OpenStream $lock}
    & $protected {
        $script:fixtureAcl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-18'))
        $rule=[Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'),[Security.AccessControl.FileSystemRights]::ReadData,[Security.AccessControl.AccessControlType]::Allow)
        $script:fixtureAcl.AddAccessRule($rule)
    }
    Reject {HyperWatch.ProtectedState\Assert-HyperWatchStateObject -Path $lockPath -OpenStream $lock}
    & $protected {
        $script:fixtureAcl=[Security.AccessControl.FileSecurity]::new()
        $script:fixtureAcl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-18'))
        $rule=[Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[Security.AccessControl.FileSystemRights]::ReadData,[Security.AccessControl.AccessControlType]::Deny)
        $script:fixtureAcl.AddAccessRule($rule)
    }
    Reject {HyperWatch.ProtectedState\Assert-HyperWatchStateObject -Path $lockPath -OpenStream $lock}
    & $protected {
        $script:fixtureAcl=[Security.AccessControl.FileSecurity]::new()
        $script:fixtureAcl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-18'))
    }
    # The ordinary no-handle guard also still executes its native link check.
    HyperWatch.ProtectedState\Assert-HyperWatchStateObject $path
    $guards=& $module {$script:guardCalls}
    Check (($guards -join '|') -ceq (@($directory,$lockPath,$path)-join '|')) 'Protected root/lock/leaf assertions missing'
    Reject {Read-HyperWatchGatewayPreparationState $directory ([pscustomobject]@{Name=$lockPath}) $f.json $f.expected $run 0 $initialHash}
    $lock.Dispose()
    $shared=[IO.File]::Open($lockPath,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::ReadWrite)
    try{Reject {Read-HyperWatchGatewayPreparationState $directory $shared $f.json $f.expected $run 0 $initialHash}}finally{$shared.Dispose()}
    $lock=[IO.File]::Open($lockPath,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $foreignPath=Join-Path $directory 'foreign.lock'
    $foreign=[IO.File]::Open($foreignPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    try{
        Reject {Read-HyperWatchGatewayPreparationState $directory $foreign $f.json $f.expected $run 0 $initialHash}
        Reject {HyperWatch.ProtectedState\Assert-HyperWatchStateObject -Path $lockPath -OpenStream $foreign}
        Check $foreign.CanRead 'Guard disposed rejected foreign handle'
    }finally{$foreign.Dispose();[IO.File]::Delete($foreignPath)}
    $busy=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    try{Reject {Read-HyperWatchGatewayPreparationState $directory $lock $f.json $f.expected $run 0 $initialHash}}finally{$busy.Dispose()}
    & $module {$script:rejectGuard=$true}
    Reject {Read-HyperWatchGatewayPreparationState $directory $lock $f.json $f.expected $run 0 $initialHash}
    & $module {$script:rejectGuard=$false}
    Reject {Read-HyperWatchGatewayPreparationState $directory $lock $f.json $f.expected $run 1 $initialHash}
    [IO.File]::WriteAllBytes($path,[byte[]]@(255,255))
    Reject {Read-HyperWatchGatewayPreparationState $directory $lock $f.json $f.expected $run 0 $initialHash}
    [IO.File]::WriteAllText($path,('x'*65537))
    Reject {Read-HyperWatchGatewayPreparationState $directory $lock $f.json $f.expected $run 0 $initialHash}
    [IO.File]::Delete($path)
    Reject {Read-HyperWatchGatewayPreparationState $directory $lock $f.json $f.expected $run 0 $initialHash}
    $lock.Dispose()
    Reject {Read-HyperWatchGatewayPreparationState $directory $lock $f.json $f.expected $run 0 $initialHash}
    Reject {HyperWatch.ProtectedState\Assert-HyperWatchStateObject -Path $lockPath -OpenStream $lock}
}finally{
    $lock.Dispose()
    if([IO.File]::Exists($path)){[IO.File]::Delete($path)}
    [IO.File]::Delete($lockPath);[IO.Directory]::Delete($directory,$false)
}
@{verdict='PASS_OFFLINE_GATEWAY_PREPARATION';cases=$script:cases;provisioningExecuted=$false;hostRebootObserved=$false;protectedAclWriterCalled=$false;realGatewayQualified=$false}|ConvertTo-Json -Compress
