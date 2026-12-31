# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Deterministic preparation records and a read-only existing-state adapter.
# No acquisition, protected-state writes, platform probes or executors.
# Existing Setup lock/ProtectedState facilities remain the sole persistence boundary.
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySetup.psm1') -Force -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop

function Get-GatewayPreparationHash($Text){
    $sha=[Security.Cryptography.SHA256]::Create()
    try{return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)))).Replace('-','').ToLowerInvariant()}
    finally{$sha.Dispose()}
}
function Assert-GatewayFields($Value,[string[]]$Names){
    if($Value -isnot [pscustomobject] -or (@($Value.PSObject.Properties.Name) -join ',') -cne ($Names -join ',')){
        throw 'GATEWAY_RECORD_INVALID: Object fields/order do not match the canonical contract.'
    }
}
function Assert-GatewayString($Value,$Pattern){
    if($Value -isnot [string] -or $Value.Length -gt 2048 -or $Value -cnotmatch ('\A(?:'+$Pattern+')\z')){throw 'GATEWAY_RECORD_INVALID: Malformed scalar identity.'}
}
function Assert-GatewayInteger($Value,$Minimum,$Maximum){
    if(($Value -isnot [int] -and $Value -isnot [long]) -or $Value -lt $Minimum -or $Value -gt $Maximum){throw 'GATEWAY_RECORD_INVALID: Invalid integer field.'}
}
function ConvertFrom-GatewayCanonicalJson($Json){
    if($Json -isnot [string] -or $Json.Length -eq 0 -or $Json.Length -gt 65536){throw 'GATEWAY_RECORD_INVALID: Record must be bounded canonical JSON.'}
    try{$value=ConvertFrom-Json -InputObject $Json -ErrorAction Stop}catch{throw 'GATEWAY_RECORD_INVALID: JSON cannot be parsed.'}
    # This also rejects duplicate keys, whitespace, alternative numeric/string
    # encodings and parser-normalized inputs. Records are generated, not scripts.
    if(($value|ConvertTo-Json -Depth 8 -Compress) -cne $Json){throw 'GATEWAY_RECORD_INVALID: Noncanonical or duplicate JSON representation.'}
    return $value
}

function Read-HyperWatchGatewayDependencyManifest {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)]$Json,[Parameter(Mandatory=$true)]$Expected)
    Assert-GatewayFields $Expected @('sourceCommit','sourceTree','packageSha256','mode','action','ownerSha256','manifestSha256')
    foreach($name in @('sourceCommit','sourceTree')){Assert-GatewayString $Expected.$name '^(?!0{40}$)[0-9a-f]{40}$'}
    foreach($name in @('packageSha256','ownerSha256','manifestSha256')){Assert-GatewayString $Expected.$name '^(?!0{64}$)[0-9a-f]{64}$'}
    Assert-GatewayString $Expected.mode '^(Preserve|CoreOnly|External|LocalManagedWsl)$'
    Assert-GatewayString $Expected.action '^(Install|Modify)$'
    $manifest=ConvertFrom-GatewayCanonicalJson $Json
    if((Get-GatewayPreparationHash $Json) -cne $Expected.manifestSha256){throw 'GATEWAY_CONTEXT_MISMATCH: Manifest bytes differ from the independently selected digest.'}
    Assert-GatewayFields $manifest @('formatVersion','contract','sourceCommit','sourceTree','packageSha256','version','schema','mode','action','externalUrl','externalOwnerRef','owner','components')
    Assert-GatewayInteger $manifest.formatVersion 1 1
    Assert-GatewayInteger $manifest.schema 9 9
    if($manifest.contract -isnot [string] -or $manifest.version -isnot [string] -or $manifest.contract -cne 'UnqualifiedPreparation/v1' -or $manifest.version -cne '1.3.9'){
        throw 'GATEWAY_CONTRACT_UNSUPPORTED: No qualified provisioning contract is available.'
    }
    foreach($name in @('sourceCommit','sourceTree')){Assert-GatewayString $manifest.$name '^(?!0{40}$)[0-9a-f]{40}$'}
    Assert-GatewayString $manifest.packageSha256 '^(?!0{64}$)[0-9a-f]{64}$'
    Assert-GatewayString $manifest.mode '^(Preserve|CoreOnly|External|LocalManagedWsl)$'
    Assert-GatewayString $manifest.action '^(Install|Modify)$'
    foreach($name in @('sourceCommit','sourceTree','packageSha256','mode','action')){
        if($manifest.$name -cne $Expected.$name){throw 'GATEWAY_CONTEXT_MISMATCH: Record differs from independently supplied expected source or intent.'}
    }
    $null=Get-HyperWatchGatewaySetupPlan -Action $manifest.action -GatewayMode $manifest.mode -ExternalGatewayUrl $manifest.externalUrl
    if($manifest.mode -eq 'External'){
        Assert-GatewayString $manifest.externalOwnerRef '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$'
    }elseif($manifest.externalOwnerRef -isnot [string] -or $manifest.externalOwnerRef -cne ''){throw 'GATEWAY_RECORD_INVALID: Unexpected external ownership reference.'}
    if($manifest.mode -eq 'LocalManagedWsl'){
        Assert-GatewayFields $manifest.owner @('windowsSid','distributionId','distributionName','basePath')
        Assert-GatewayString $manifest.owner.windowsSid '^S-1-5-21-[1-9][0-9]{0,9}-[1-9][0-9]{0,9}-[1-9][0-9]{0,9}-[1-9][0-9]{3,9}$'
        try{$sid=[Security.Principal.SecurityIdentifier]::new($manifest.owner.windowsSid)}catch{throw 'GATEWAY_RECORD_INVALID: Invalid SID encoding.'}
        if($sid.Value -cne $manifest.owner.windowsSid){throw 'GATEWAY_RECORD_INVALID: Noncanonical SID encoding.'}
        Assert-GatewayString $manifest.owner.distributionId '^(?!00000000-0000-0000-0000-000000000000$)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        Assert-GatewayString $manifest.owner.distributionName '^[A-Za-z][A-Za-z0-9-]{0,63}$'
        Assert-GatewayString $manifest.owner.basePath '^[A-Z]:\\[A-Za-z0-9_-]+(?:\\[A-Za-z0-9_-]+)+$'
        if($manifest.owner.basePath -match '^[A-Z]:\\(?:Windows|Users|ProgramFiles)(?:\\|$)'){
            throw 'GATEWAY_RECORD_INVALID: Distribution base path must be a dedicated non-system path.'
        }
    }elseif($null -ne $manifest.owner){throw 'GATEWAY_RECORD_INVALID: Core/external modes cannot own a local distribution.'}
    $ownerJson=if($null -eq $manifest.owner){'null'}else{$manifest.owner|ConvertTo-Json -Depth 8 -Compress}
    if((Get-GatewayPreparationHash $ownerJson) -cne $Expected.ownerSha256){throw 'GATEWAY_CONTEXT_MISMATCH: Requested owner differs from expected ownership identity.'}
    $required=@(if($manifest.mode -eq 'LocalManagedWsl'){@('WindowsFeatures','WSL','LinuxDistribution','Java','Tomcat','GuacamoleWebapp','GuacamoleJsonAuth','Guacd','NativeDependencies')}elseif($manifest.mode -eq 'External'){@('Java','Tomcat','GuacamoleWebapp','GuacamoleJsonAuth','Guacd','NativeDependencies')})
    if($manifest.components -isnot [array] -or $manifest.components.Count -ne $required.Count){throw 'GATEWAY_DEPENDENCIES_INVALID: Missing or unexpected dependency inventory.'}
    for($index=0;$index -lt $required.Count;$index++){
        $component=$manifest.components[$index]
        Assert-GatewayFields $component @('component','version','origin','sha256')
        if($component.component -isnot [string] -or $component.component -cne $required[$index]){throw 'GATEWAY_DEPENDENCIES_INVALID: Unknown, duplicate, reordered or forbidden component.'}
        Assert-GatewayString $component.version '^[0-9]{1,5}(?:\.[0-9]{1,5}){1,3}(?:[-.][A-Za-z0-9.-]{1,40})?$'
        Assert-GatewayString $component.sha256 '^(?!0{64}$)[0-9a-f]{64}$'
        $null=Get-HyperWatchGatewaySetupPlan -GatewayMode External -ExternalGatewayUrl $component.origin
    }
    if($required.Count){
        $guacamole=@($manifest.components|Where-Object {$_.component -in @('GuacamoleWebapp','GuacamoleJsonAuth','Guacd')})
        if($guacamole[0].version -cne $guacamole[1].version -or $guacamole[0].version -cne $guacamole[2].version){throw 'GATEWAY_DEPENDENCIES_INVALID: Guacamole components must match.'}
    }
    [pscustomobject]@{manifest=$manifest;json=$Json;sha256=(Get-GatewayPreparationHash $Json);validation='CanonicalStructureAndExpectedIdentityOnly';executionAllowed=$false;gatewayReady=$false}
}

function New-HyperWatchGatewayPreparationJournal {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)]$ManifestJson,[Parameter(Mandatory=$true)]$Expected,[Parameter(Mandatory=$true)]$RunId,[Parameter(Mandatory=$true)]$BootId)
    $validated=Read-HyperWatchGatewayDependencyManifest $ManifestJson $Expected
    Assert-GatewayString $RunId '^(?!0{32}$)[0-9a-f]{32}$'
    Assert-GatewayString $BootId '^(?!0{32}$)[0-9a-f]{32}$'
    # Preparation only. BootId is caller context, not observed reboot evidence.
    $journal=[ordered]@{formatVersion=1;kind='GatewayPreparation';manifestSha256=$validated.sha256;runId=$RunId;sequence=0;state='Prepared';bootId=$BootId;previousBootId='';previousSha256=('0'*64);execution='Unavailable';gatewayReady=$false}
    return ($journal|ConvertTo-Json -Depth 8 -Compress)
}

function Read-HyperWatchGatewayPreparationJournal {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)]$Json,[Parameter(Mandatory=$true)]$ManifestJson,[Parameter(Mandatory=$true)]$Expected,[Parameter(Mandatory=$true)]$ExpectedRunId,[Parameter(Mandatory=$true)]$ExpectedSequence,[Parameter(Mandatory=$true)]$ExpectedSha256)
    $validated=Read-HyperWatchGatewayDependencyManifest $ManifestJson $Expected
    Assert-GatewayString $ExpectedRunId '^(?!0{32}$)[0-9a-f]{32}$'
    Assert-GatewayInteger $ExpectedSequence 0 1000
    Assert-GatewayString $ExpectedSha256 '^(?!0{64}$)[0-9a-f]{64}$'
    $journal=ConvertFrom-GatewayCanonicalJson $Json
    Assert-GatewayFields $journal @('formatVersion','kind','manifestSha256','runId','sequence','state','bootId','previousBootId','previousSha256','execution','gatewayReady')
    Assert-GatewayInteger $journal.formatVersion 1 1
    Assert-GatewayInteger $journal.sequence 0 1000
    foreach($name in @('kind','manifestSha256','runId','state','bootId','previousBootId','previousSha256','execution')){
        if($journal.$name -isnot [string]){throw 'GATEWAY_JOURNAL_INVALID: Journal identities must be scalar strings.'}
    }
    if($journal.kind -cne 'GatewayPreparation' -or $journal.execution -cne 'Unavailable' -or $journal.gatewayReady -isnot [bool] -or $journal.gatewayReady){throw 'GATEWAY_JOURNAL_INVALID: Preparation cannot authorize execution or readiness.'}
    if($journal.manifestSha256 -cne $validated.sha256 -or $journal.runId -cne $ExpectedRunId -or $journal.sequence -ne $ExpectedSequence -or (Get-GatewayPreparationHash $Json) -cne $ExpectedSha256){throw 'GATEWAY_JOURNAL_STALE: Journal identity or trusted predecessor differs.'}
    Assert-GatewayString $journal.state '^(Prepared|AwaitingReboot|ResumeValidated|Blocked|Abandoned)$'
    Assert-GatewayString $journal.bootId '^(?!0{32}$)[0-9a-f]{32}$'
    Assert-GatewayString $journal.previousSha256 '^[0-9a-f]{64}$'
    if($journal.sequence -eq 0){
        if($journal.state -cne 'Prepared' -or $journal.previousSha256 -cne ('0'*64) -or $journal.previousBootId -cne ''){throw 'GATEWAY_JOURNAL_INVALID: Invalid initial state.'}
    }else{
        if($journal.state -eq 'Prepared' -or $journal.previousSha256 -ceq ('0'*64)){throw 'GATEWAY_JOURNAL_INVALID: Invalid successor state.'}
        if($journal.state -eq 'ResumeValidated'){
            Assert-GatewayString $journal.previousBootId '^(?!0{32}$)[0-9a-f]{32}$'
            if($journal.bootId -ceq $journal.previousBootId){throw 'GATEWAY_JOURNAL_INVALID: Same-boot resume is not a reboot.'}
        }elseif($journal.previousBootId -cne ''){throw 'GATEWAY_JOURNAL_INVALID: Unexpected reboot identity.'}
    }
    if($journal.state -in @('AwaitingReboot','ResumeValidated') -and $validated.manifest.mode -ne 'LocalManagedWsl'){throw 'GATEWAY_JOURNAL_INVALID: Core/external modes cannot enter local prerequisite stages.'}
    if($validated.manifest.mode -ne 'LocalManagedWsl' -and $journal.sequence -gt 1){throw 'GATEWAY_JOURNAL_INVALID: Core/external preparation has no local stages.'}
    if(($journal.state -eq 'AwaitingReboot' -and $journal.sequence -ne 1) -or
       ($journal.state -eq 'ResumeValidated' -and $journal.sequence -ne 2) -or $journal.sequence -gt 3){throw 'GATEWAY_JOURNAL_INVALID: Impossible preparation sequence.'}
    return $journal
}

function Move-HyperWatchGatewayPreparationJournal {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)]$Json,[Parameter(Mandatory=$true)]$ManifestJson,[Parameter(Mandatory=$true)]$Expected,[Parameter(Mandatory=$true)]$ExpectedRunId,[Parameter(Mandatory=$true)]$ExpectedSequence,[Parameter(Mandatory=$true)]$ExpectedSha256,[Parameter(Mandatory=$true)]$NextState,$NewBootId='')
    $journal=Read-HyperWatchGatewayPreparationJournal -Json $Json -ManifestJson $ManifestJson -Expected $Expected -ExpectedRunId $ExpectedRunId -ExpectedSequence $ExpectedSequence -ExpectedSha256 $ExpectedSha256
    $manifest=Read-HyperWatchGatewayDependencyManifest $ManifestJson $Expected
    $allowed=switch($journal.state){
        'Prepared' {if($manifest.manifest.mode -eq 'LocalManagedWsl'){@('AwaitingReboot','Blocked','Abandoned')}else{@('Blocked','Abandoned')}}
        'AwaitingReboot' {@('ResumeValidated','Blocked','Abandoned')}
        'ResumeValidated' {@('Blocked','Abandoned')}
        default {@()}
    }
    if($NextState -isnot [string] -or $NextState -cnotin @($allowed) -or $journal.sequence -ge 1000){throw 'GATEWAY_TRANSITION_REFUSED: Impossible or terminal preparation transition.'}
    if($NextState -eq 'ResumeValidated'){
        Assert-GatewayString $NewBootId '^(?!0{32}$)[0-9a-f]{32}$'
        if($NewBootId -ceq $journal.bootId){throw 'GATEWAY_TRANSITION_REFUSED: Resume requires a different caller boot identity.'}
        $journal.previousBootId=$journal.bootId;$journal.bootId=$NewBootId
    }else{
        if($NewBootId -isnot [string] -or $NewBootId -cne ''){throw 'GATEWAY_TRANSITION_REFUSED: Boot identity may change only on resume.'}
        $journal.previousBootId=''
    }
    $journal.sequence++;$journal.state=$NextState;$journal.previousSha256=$ExpectedSha256
    return ($journal|ConvertTo-Json -Depth 8 -Compress)
}

function Read-HyperWatchGatewayPreparationState {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$SetupStateRoot,[Parameter(Mandatory=$true)]$SetupLock,[Parameter(Mandatory=$true)]$ManifestJson,[Parameter(Mandatory=$true)]$Expected,[Parameter(Mandatory=$true)]$ExpectedRunId,[Parameter(Mandatory=$true)]$ExpectedSequence,[Parameter(Mandatory=$true)]$ExpectedSha256)
    # Caller must already hold the existing lifecycle lock in an owned root.
    # Never initialize/harden a directory or infer ownership from this manifest.
    $root=[IO.Path]::GetFullPath($SetupStateRoot)
    if($SetupStateRoot -cne $root -or $SetupLock -isnot [IO.FileStream] -or
       -not $SetupLock.CanRead -or -not $SetupLock.CanWrite -or $SetupLock.SafeFileHandle.IsClosed -or
       -not $SetupLock.Name.Equals((Join-Path $root 'setup.lock'),[StringComparison]::OrdinalIgnoreCase)){
        throw 'GATEWAY_STATE_REFUSED: Existing matching lifecycle lock is required.'
    }
    Assert-HyperWatchStateObject $root
    Assert-HyperWatchStateObject -Path $SetupLock.Name -OpenStream $SetupLock
    # FileStream does not expose its share mode. Read/write reopen probes must
    # fail specifically with a Windows sharing violation, not access denial.
    foreach($access in @([IO.FileAccess]::Read,[IO.FileAccess]::Write)){
        $probe=$null;$exclusive=$false
        try{$probe=[IO.File]::Open($SetupLock.Name,[IO.FileMode]::Open,$access,[IO.FileShare]::ReadWrite)}
        catch [IO.IOException]{$exclusive=(($_.Exception.HResult -band 65535) -eq 32)}
        finally{if($null -ne $probe){$probe.Dispose()}}
        if(-not $exclusive){throw 'GATEWAY_STATE_REFUSED: Lifecycle lock exclusivity cannot be established.'}
    }
    $path=Join-Path $root 'gateway-preparation.json'
    Assert-HyperWatchStateObject $path
    $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)
    try{
        if($stream.Length -eq 0 -or $stream.Length -gt 65536){throw 'GATEWAY_RECORD_INVALID: Protected journal exceeds bounds.'}
        $reader=[IO.StreamReader]::new($stream,[Text.UTF8Encoding]::new($false,$true),$false,4096,$true)
        try{$json=$reader.ReadToEnd()}finally{$reader.Dispose()}
    }finally{$stream.Dispose()}
    Read-HyperWatchGatewayPreparationJournal -Json $json -ManifestJson $ManifestJson -Expected $Expected -ExpectedRunId $ExpectedRunId -ExpectedSequence $ExpectedSequence -ExpectedSha256 $ExpectedSha256
}

function Test-HyperWatchGatewayStagedPayload {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$StagingRoot,[Parameter(Mandatory=$true)]$ManifestJson,[Parameter(Mandatory=$true)]$Expected)
    # Expected must come from an independent trusted selection, not this staging
    # directory or a receipt. Matching bytes alone establish no publisher trust.
    $validated=Read-HyperWatchGatewayDependencyManifest $ManifestJson $Expected
    $manifest=$validated.manifest
    if($manifest.mode -cne 'LocalManagedWsl'){throw 'GATEWAY_PAYLOAD_REFUSED: Local staging is not external or core qualification.'}
    $root=[IO.Path]::GetFullPath($StagingRoot)
    if($root -cne $StagingRoot -or $root -notmatch '\A[A-Z]:\\' -or $root.IndexOf(':',2) -ge 0){
        throw 'GATEWAY_PAYLOAD_REFUSED: Canonical local staging directory required.'
    }
    Assert-HyperWatchStateObject $root
    if(-not (Get-Item -LiteralPath $root -Force -ErrorAction Stop).PSIsContainer){throw 'GATEWAY_PAYLOAD_REFUSED: Staging root must be a directory.'}
    # Fixed opaque leaves only; no archive contents, executable metadata or
    # Windows feature state are inferred from these bytes. No extraction occurs.
    $names=@($manifest.components|ForEach-Object {$_.component+'.payload'})
    function Assert-StagedInventory {
        $items=@(Get-ChildItem -LiteralPath $root -Force -ErrorAction Stop)
        if($items.Count -ne $names.Count){throw 'GATEWAY_PAYLOAD_REFUSED: Staged inventory count mismatch.'}
        foreach($item in $items){
            if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Name -cnotin $names){
                throw 'GATEWAY_PAYLOAD_REFUSED: Unexpected or unsafe staged entry.'
            }
        }
    }
    $streams=New-Object 'System.Collections.Generic.List[System.IO.FileStream]'
    $observed=New-Object 'System.Collections.Generic.List[object]'
    try{
        Assert-StagedInventory
        foreach($component in $manifest.components){
            $path=Join-Path $root ($component.component+'.payload')
            Assert-HyperWatchStateObject $path
            $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
            $streams.Add($stream)
            Assert-HyperWatchStateObject -Path $path -OpenStream $stream
            if($stream.Length -le 0){throw 'GATEWAY_PAYLOAD_REFUSED: Empty staged payload.'}
        }
        for($index=0;$index -lt $streams.Count;$index++){
            $stream=$streams[$index];$component=$manifest.components[$index]
            $hash=[Security.Cryptography.SHA256]::Create()
            try{$digest=([BitConverter]::ToString($hash.ComputeHash($stream))).Replace('-','').ToLowerInvariant()}finally{$hash.Dispose()}
            if($digest -cne $component.sha256){throw 'GATEWAY_PAYLOAD_REFUSED: Staged payload digest mismatch.'}
            $observed.Add([pscustomobject][ordered]@{component=$component.component;fileName=$names[$index];version=$component.version;origin=$component.origin;bytes=$stream.Length;sha256=$digest})
        }
        Assert-HyperWatchStateObject $root
        Assert-StagedInventory
        return [pscustomobject][ordered]@{
            sourceCommit=$manifest.sourceCommit;sourceTree=$manifest.sourceTree;packageSha256=$manifest.packageSha256
            mode=$manifest.mode;action=$manifest.action;ownerSha256=$Expected.ownerSha256;manifestSha256=$validated.sha256
            components=@($observed.ToArray());byteIntegrity='MatchesExpectedManifest'
            publisherProvenance='NotEstablished';compatibility='NotQualified';support='Unqualified'
            executionAllowed=$false;gatewayReady=$false
        }
    }finally{foreach($stream in $streams){$stream.Dispose()}}
    # Observations are point-in-time only; no returned record authorizes a later
    # consumer to reopen files without revalidating them at its use boundary.
}

Export-ModuleMember -Function Read-HyperWatchGatewayDependencyManifest,New-HyperWatchGatewayPreparationJournal,Read-HyperWatchGatewayPreparationJournal,Move-HyperWatchGatewayPreparationJournal,Read-HyperWatchGatewayPreparationState,Test-HyperWatchGatewayStagedPayload
