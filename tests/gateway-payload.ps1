# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path (Split-Path $PSScriptRoot -Parent) 'scripts/HyperWatch.ProtectedState.psm1') -Force
Import-Module (Join-Path (Split-Path $PSScriptRoot -Parent) 'scripts/HyperWatch.GatewayPreparation.psm1') -Force
$script:cases=0
function Check($Value,$Message){$script:cases++;if(-not $Value){throw $Message}}
function Reject($Body){$caught=$false;try{$null=& $Body}catch{$caught=$true};Check $caught 'Unsafe staged payload accepted'}
function HashBytes($Bytes){$sha=[Security.Cryptography.SHA256]::Create();try{([BitConverter]::ToString($sha.ComputeHash([byte[]]$Bytes))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}}
function HashText($Text){HashBytes ([Text.Encoding]::UTF8.GetBytes($Text))}
$root=Join-Path ([IO.Path]::GetTempPath()) ('hw-payload-'+[guid]::NewGuid().ToString('N'))
$outside=$root+'-outside'
$components=@('WindowsFeatures','WSL','LinuxDistribution','Java','Tomcat','GuacamoleWebapp','GuacamoleJsonAuth','Guacd','NativeDependencies')
$owner=[ordered]@{windowsSid='S-1-5-21-100-200-300-9999';distributionId='aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';distributionName='Fixture-Distro';basePath='C:\ProgramData\Fixture-Gateway\Distro'}
# Synthetic source-owned bytes and context; no production versions or publisher
# trust. Expected values never come from the staged files being inspected.
$payloads=@{};$inventory=@(foreach($id in $components){
    $bytes=[Text.Encoding]::UTF8.GetBytes('offline-fixture-'+$id);$payloads[$id]=$bytes
    [ordered]@{component=$id;version='1.2.3';origin=('https://fixture.invalid/'+$id);sha256=(HashBytes $bytes)}
})
$manifest=[ordered]@{formatVersion=1;contract='UnqualifiedPreparation/v1';sourceCommit=('a'*40);sourceTree=('b'*40);packageSha256=('c'*64);version='1.3.9';schema=9;mode='LocalManagedWsl';action='Install';externalUrl='';externalOwnerRef='';owner=$owner;components=$inventory}
$json=$manifest|ConvertTo-Json -Depth 8 -Compress
$expected=[pscustomobject][ordered]@{sourceCommit=('a'*40);sourceTree=('b'*40);packageSha256=('c'*64);mode='LocalManagedWsl';action='Install';ownerSha256=(HashText ($owner|ConvertTo-Json -Compress));manifestSha256=(HashText $json)}
# Only ACL metadata is mocked in memory. Real path/reparse checks, file reads,
# sharing modes and native retained-handle hardlink checks stay active.
$protected=Get-Module HyperWatch.ProtectedState
& $protected {
    $script:fixtureAcl=[Security.AccessControl.FileSecurity]::new()
    $script:fixtureAcl.SetOwner([Security.Principal.SecurityIdentifier]'S-1-5-18')
    Set-Item Function:script:Get-Acl {param($LiteralPath,$ErrorAction) $script:fixtureAcl}
}
function Verify {Test-HyperWatchGatewayStagedPayload $root $json $expected}
try{
    $null=[IO.Directory]::CreateDirectory($root)
    foreach($id in $components){[IO.File]::WriteAllBytes((Join-Path $root ($id+'.payload')),$payloads[$id])}
    $report=Verify
    Check ($report.components.Count -eq 9 -and $report.byteIntegrity -ceq 'MatchesExpectedManifest') 'Actual payload bytes did not validate'
    Check ($report.publisherProvenance -ceq 'NotEstablished' -and $report.compatibility -ceq 'NotQualified' -and $report.support -ceq 'Unqualified') 'Byte integrity granted trust/support'
    Check (-not $report.executionAllowed -and -not $report.gatewayReady) 'Byte integrity enabled execution'
    Check ($report.sourceCommit -ceq $expected.sourceCommit -and $report.sourceTree -ceq $expected.sourceTree -and $report.ownerSha256 -ceq $expected.ownerSha256 -and $report.manifestSha256 -ceq $expected.manifestSha256) 'Result lost context'
    $roundtrip=$report|ConvertTo-Json -Depth 8 -Compress|ConvertFrom-Json
    foreach($item in $roundtrip.components){Check ($item.sha256 -ceq (HashBytes $payloads[$item.component]) -and $item.bytes -eq $payloads[$item.component].Length) 'Serialized observation mismatch'}
    $path=Join-Path $root 'Java.payload'
    foreach($bad in @([byte[]]@(),[byte[]]@(1),[Text.Encoding]::UTF8.GetBytes('offline-fixture-JavX'),$payloads.Tomcat)){
        [IO.File]::WriteAllBytes($path,$bad);Reject {Verify}
    }
    [IO.File]::Delete($path);Reject {Verify}
    [IO.File]::WriteAllBytes($path,$payloads.Java)
    $extra=Join-Path $root 'extra.payload';[IO.File]::WriteAllText($extra,'extra');Reject {Verify};[IO.File]::Delete($extra)
    $extra=Join-Path $root 'extra';$null=[IO.Directory]::CreateDirectory($extra);Reject {Verify};[IO.Directory]::Delete($extra)
    foreach($field in @('sourceCommit','sourceTree','packageSha256','ownerSha256','manifestSha256','mode','action')){
        $saved=$expected.$field;$expected.$field='mismatch';Reject {Verify};$expected.$field=$saved
    }
    Reject {Test-HyperWatchGatewayStagedPayload ($root+'\..\'+[IO.Path]::GetFileName($root)) $json $expected}
    Reject {Test-HyperWatchGatewayStagedPayload ($root+':stream') $json $expected}
    $receipt=$report|ConvertTo-Json -Depth 8 -Compress
    Reject {Test-HyperWatchGatewayStagedPayload $root $receipt $expected}
    foreach($mode in @('External','CoreOnly','Preserve')){
        $other=$json|ConvertFrom-Json;$other.mode=$mode;$other.owner=$null
        $other.components=@(if($mode -eq 'External'){$other.components|Select-Object -Skip 3})
        $other.externalUrl=if($mode -eq 'External'){'https://gateway.fixture.invalid/'}else{''}
        $other.externalOwnerRef=if($mode -eq 'External'){'fixture-owner'}else{''}
        $otherJson=$other|ConvertTo-Json -Depth 8 -Compress
        $otherExpected=$expected|ConvertTo-Json -Compress|ConvertFrom-Json
        $otherExpected.mode=$mode;$otherExpected.ownerSha256=HashText 'null';$otherExpected.manifestSha256=HashText $otherJson
        # First prove this is a valid manifest, so refusal exercises local-only admission.
        $null=Read-HyperWatchGatewayDependencyManifest $otherJson $otherExpected
        Reject {Test-HyperWatchGatewayStagedPayload $root $otherJson $otherExpected}
    }
    [IO.File]::Delete($path);$null=[IO.Directory]::CreateDirectory($path)
    Reject {Verify};[IO.Directory]::Delete($path);[IO.File]::WriteAllBytes($path,$payloads.Java)
    # Real hardlink replacement, with expected content unchanged.
    [IO.File]::WriteAllBytes($outside,$payloads.Java);[IO.File]::Delete($path)
    $null=New-Item -ItemType HardLink -Path $path -Target $outside
    Reject {Verify};[IO.File]::Delete($path);[IO.File]::Delete($outside)
    [IO.File]::WriteAllBytes($path,$payloads.Java)
    # A real junction must be refused even with mocked trusted ACL metadata.
    $null=[IO.Directory]::CreateDirectory($outside)
    $junction=Join-Path $root 'linked';$null=New-Item -ItemType Junction -Path $junction -Target $outside
    Reject {Verify};[IO.Directory]::Delete($junction)
    $null=New-Item -ItemType Junction -Path $junction -Target $outside
    Reject {Test-HyperWatchGatewayStagedPayload $junction $json $expected};[IO.Directory]::Delete($junction)
    [IO.Directory]::Delete($outside)
    $held=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::ReadWrite)
    try{Reject {Verify}}finally{$held.Dispose()}
    # Fail a real existing ACL guard, without writing any host ACL.
    & $protected {$script:fixtureAcl.SetOwner([Security.Principal.SecurityIdentifier]'S-1-5-21-100-200-300-9999')}
    Reject {Verify}
    & $protected {$script:fixtureAcl.SetOwner([Security.Principal.SecurityIdentifier]'S-1-5-18')}
    Check ((Verify).components.Count -eq 9) 'Failure leaked a retained handle'
    [pscustomobject]@{verdict='PASS_OFFLINE_GATEWAY_PAYLOAD';cases=$script:cases;publisherProvenanceEstablished=$false;provisioningExecuted=$false;protectedAclWriterCalled=$false;realGatewayQualified=$false}|ConvertTo-Json -Compress
}finally{
    # Exact test-owned leaves only; never recurse or follow a link.
    foreach($id in $components){$path=Join-Path $root ($id+'.payload');if([IO.File]::Exists($path)){[IO.File]::Delete($path)}}
    foreach($leaf in @('extra.payload')){$path=Join-Path $root $leaf;if([IO.File]::Exists($path)){[IO.File]::Delete($path)}}
    foreach($leaf in @('extra','linked')){$path=Join-Path $root $leaf;if([IO.Directory]::Exists($path)){[IO.Directory]::Delete($path)}}
    if([IO.File]::Exists($outside)){[IO.File]::Delete($outside)}
    if([IO.Directory]::Exists($outside)){[IO.Directory]::Delete($outside)}
    if([IO.Directory]::Exists($root)){[IO.Directory]::Delete($root)}
}
