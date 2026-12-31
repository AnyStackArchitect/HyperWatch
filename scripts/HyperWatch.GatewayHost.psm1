# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

Set-StrictMode -Version Latest
$script:GatewayRoot=Split-Path -Parent $PSScriptRoot
# Exact request custody, including metadata-only replies whose pipe closure is
# not yet proven. This list is not an owner selector or native authority.
$script:GatewayRequests=[Collections.Generic.List[object]]::new()
$script:GatewayResponseResources=[Collections.Generic.Dictionary[object,object]]::new()
function Get-HyperWatchGatewayManagedType([string]$Name) {
    $path=Join-Path $script:GatewayRoot 'runtime\service\HyperWatch.GatewayOwner.dll'
    if(-not ($Name -as [type])){Add-Type -Path $path -ErrorAction Stop}
    $type=$Name -as [type]
    if(-not $type -or -not [string]::Equals($type.Assembly.Location,$path,[StringComparison]::OrdinalIgnoreCase) -or
       $type.Assembly.GetName().Version.ToString() -ne '1.3.9.0'){throw 'GW_HOST_IPC_ASSEMBLY'}
    return $type
}
function Get-HyperWatchGatewayHostType {return Get-HyperWatchGatewayManagedType 'HyperWatch.GatewayOwner.GatewayHostRequest'}
function Get-HyperWatchGatewayDeadlineType {return Get-HyperWatchGatewayManagedType 'HyperWatch.GatewayOwner.GatewayHostRequestDeadline'}
function Get-HyperWatchGatewayInstalledPackageView($Payload,[string]$Deadline) {
    $ErrorActionPreference='Stop'
    $deadlineType=Get-HyperWatchGatewayDeadlineType
    $original=$deadlineType::Begin('GatewayInstalledAdmission',$Deadline)
    Assert-HyperWatchGatewayFields $Payload @('sourceCommit','sourceTree','manifestSha256')
    foreach($field in @('sourceCommit','sourceTree')){
        if($Payload.$field -isnot [string] -or $Payload.$field -cnotmatch '\A[0-9a-f]{40}\z'){throw 'GW_HOST_IPC_SOURCE'}
    }
    if($Payload.manifestSha256 -isnot [string] -or $Payload.manifestSha256 -cnotmatch '\A[0-9a-f]{64}\z'){throw 'GW_HOST_IPC_MANIFEST'}
    $type=Get-HyperWatchGatewayManagedType 'HyperWatch.GatewayOwner.GatewayInstalledPackageInspection'
    $view=$type::Read($Payload.sourceCommit,$Payload.sourceTree,$Payload.manifestSha256,$original)
    return [ordered]@{sourceCommit=$view.SourceCommit;sourceTree=$view.SourceTree;manifestSha256=$view.ManifestSha256;
        approvedOrigin=$view.ApprovedOrigin;filesChecked=$view.FilesChecked;windowsPathCustodyVerified=$view.WindowsPathCustodyVerified;
        nativeQualified=$view.NativeQualified;publisherAuthenticated=$view.PublisherAuthenticated;
        gatewayMode=$view.GatewayMode;bundleManifestSha256=$view.BundleManifestSha256;startupOperation=$view.StartupOperation}
}
function Initialize-HyperWatchGatewayRequests {
    $null=Get-HyperWatchGatewayHostType
    $null=Get-HyperWatchGatewayDeadlineType
}
function Complete-HyperWatchGatewayHostRequest($Context,$Writer=$null,$Reader=$null,$Pipe=$null) {
    if($null -eq $Context){return}
    if(-not $script:GatewayResponseResources.ContainsKey($Context)){
        # Hold handshake buffers and the accepted pipe before trying closure.
        $script:GatewayResponseResources.Add($Context,@{writer=$Writer;reader=$Reader;pipe=$Pipe})
    }
    $resources=$script:GatewayResponseResources[$Context]
    # Never flush/dispose a buffered outer writer while pipe closure or pending
    # response IO remains unknown. Retain the entire exact bundle on failure.
    $Context.Dispose()
    foreach($name in @('pipe','writer','reader')){if($null -ne $resources[$name]){$resources[$name].Dispose();$resources[$name]=$null}}
    $null=$script:GatewayResponseResources.Remove($Context)
    $null=$script:GatewayRequests.Remove($Context)
}
function Resume-HyperWatchGatewayRequestCleanup {
    foreach($context in @($script:GatewayRequests.ToArray())){
        try{Complete-HyperWatchGatewayHostRequest $context}catch{} # retained for an exact subsequent retry
    }
    $type=Get-HyperWatchGatewayHostType
    $type::ObserveCompletedCleanup()
}
function ConvertTo-HyperWatchGatewayIdentity($Owner) {
    if($null -eq $Owner){return $null}
    return [ordered]@{coreNonce=$Owner.CoreNonce;helperEpoch=$Owner.HelperEpoch;sourceCommit=$Owner.SourceCommit;sourceTree=$Owner.SourceTree}
}
function Assert-HyperWatchGatewayIdentity($Owner) {
    Assert-HyperWatchGatewayFields $Owner @('coreNonce','helperEpoch','sourceCommit','sourceTree')
    foreach($field in @('coreNonce','helperEpoch')){if($Owner.$field -isnot [string] -or $Owner.$field -cnotmatch '\A[0-9a-f]{64}\z'){throw 'GW_HOST_IPC_OWNER'}}
    foreach($field in @('sourceCommit','sourceTree')){if($Owner.$field -isnot [string] -or $Owner.$field -cnotmatch '\A[0-9a-f]{40}\z'){throw 'GW_HOST_IPC_SOURCE'}}
}
function Assert-HyperWatchGatewayFields($Payload,[string[]]$Fields) {
    if($null -eq $Payload -or $Payload -isnot [pscustomobject]){throw 'GW_HOST_IPC_PAYLOAD'}
    $names=@($Payload.PSObject.Properties | ForEach-Object {$_.Name})
    if($names.Count -ne $Fields.Count){throw 'GW_HOST_IPC_PAYLOAD'}
    foreach($name in $names){if($name -cnotin $Fields){throw 'GW_HOST_IPC_PAYLOAD'}}
}
function Assert-HyperWatchGatewayText($Value,[int]$Maximum,[bool]$Empty=$false) {
    if($Value -isnot [string] -or $Value.Length -gt $Maximum -or $Value -cne $Value.Trim() -or
       (-not $Empty -and $Value.Length -eq 0)){throw 'GW_HOST_IPC_TEXT'}
    foreach($character in $Value.ToCharArray()){if([char]::IsControl($character)){throw 'GW_HOST_IPC_TEXT'}}
    $null=([Text.UTF8Encoding]::new($false,$true)).GetByteCount($Value)
}
function Invoke-HyperWatchGatewayHostRequest {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Operation,[Parameter(Mandatory)]$Payload,[Parameter(Mandatory)][string]$Deadline,
        [Parameter(Mandatory)][ref]$Context,[AllowNull()]$Pipe)
    $Context.Value=$null
    # This is the first dispatch action. Types were preloaded before the helper
    # loop. Validation, cleanup retries and source lookup spend this same clock.
    $deadlineType=Get-HyperWatchGatewayDeadlineType
    $original=$deadlineType::Begin($Operation,$Deadline)
    $transport=$Operation -cin @('GatewayTransportIssue','GatewayTransportValidate')
    $opening=$Operation -cin @('GatewayRuntimeOpen','GatewayRuntimeInstall','GatewayRuntimeRemovalOpen')
    $cleanup=$Operation -cin @('GatewayRuntimeClose','GatewayRuntimeRecover','GatewayRuntimeReconcile')
    $describe=$Operation -ceq 'GatewayRuntimeDescribe'
    $forward=$Operation -cin @('GatewayRuntimeStart','GatewayRuntimeStop','GatewayRuntimeRemove','GatewayRuntimeInspect')
    if(-not ($transport -or $opening -or $cleanup -or $describe -or $forward)){throw 'GW_HOST_IPC_OPERATION'}
    $fields=@()
    if($opening){$fields=@('sourceCommit','sourceTree','coreNonce');if($Operation -ceq 'GatewayRuntimeInstall'){$fields+=@('manifestSha256')}}
    elseif($describe){$fields=@('sourceCommit','sourceTree','coreNonce')}
    elseif($cleanup){$fields=@('sourceCommit','sourceTree','owner')}
    elseif($Operation -ceq 'GatewayTransportIssue'){$fields=@('owner','user','cluster','vm','target','certificate','ttl','copy','paste','print','drive','audio','microphone')}
    elseif($Operation -ceq 'GatewayTransportValidate'){$fields=@('owner','grantId')}
    else{$fields=@('owner')}
    Assert-HyperWatchGatewayFields $Payload $fields
    $owner=$null
    if(-not $opening -and -not $describe){
        $owner=$Payload.owner
        if($null -eq $owner){if($Operation -cne 'GatewayRuntimeReconcile'){throw 'GW_HOST_IPC_OWNER'}}
        else{Assert-HyperWatchGatewayIdentity $owner}
    }
    if($opening -or $cleanup -or $describe){
        foreach($field in @('sourceCommit','sourceTree')){if($Payload.$field -isnot [string] -or $Payload.$field -cnotmatch '\A[0-9a-f]{40}\z'){throw 'GW_HOST_IPC_SOURCE'}}
        if($null -ne $owner -and ($owner.sourceCommit -cne $Payload.sourceCommit -or $owner.sourceTree -cne $Payload.sourceTree)){throw 'GW_HOST_IPC_SOURCE'}
    }
    if($opening -or $describe){
        if(-not ($describe -and $null -eq $Payload.coreNonce) -and ($Payload.coreNonce -isnot [string] -or $Payload.coreNonce -cnotmatch '\A[0-9a-f]{64}\z')){throw 'GW_HOST_IPC_OWNER'}
    }
    if($Operation -ceq 'GatewayRuntimeInstall' -and ($Payload.manifestSha256 -isnot [string] -or $Payload.manifestSha256 -cnotmatch '\A[0-9a-f]{64}\z')){throw 'GW_HOST_IPC_MANIFEST'}
    if($Operation -ceq 'GatewayTransportIssue'){
        Assert-HyperWatchGatewayText $Payload.user 256
        Assert-HyperWatchGatewayText $Payload.cluster 256 $true
        Assert-HyperWatchGatewayText $Payload.vm 256
        Assert-HyperWatchGatewayText $Payload.target 255
        if($Payload.certificate -isnot [string] -or $Payload.certificate -cnotmatch '\Asha256:(?:[0-9a-f]{2}:){31}[0-9a-f]{2}\z'){throw 'GW_HOST_IPC_CERTIFICATE'}
        if(($Payload.ttl -isnot [int] -and $Payload.ttl -isnot [long]) -or $Payload.ttl -lt 10 -or $Payload.ttl -gt 120){throw 'GW_HOST_IPC_TTL'}
        foreach($field in @('copy','paste','print','drive','audio','microphone')){if($Payload.$field -isnot [bool]){throw 'GW_HOST_IPC_BOOLEAN'}}
    }
    if($Operation -ceq 'GatewayTransportValidate' -and ($Payload.grantId -isnot [string] -or $Payload.grantId -cnotmatch '\A[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z')){throw 'GW_HOST_IPC_GRANT'}
    Resume-HyperWatchGatewayRequestCleanup
    if($script:GatewayRequests.Count -ge 64){throw 'GW_HOST_IPC_CAPACITY'}
    $type=Get-HyperWatchGatewayHostType
    try{
        if($Operation -ceq 'GatewayRuntimeOpen'){$call=$type::PrepareOpen($Payload.coreNonce,$Payload.sourceCommit,$Payload.sourceTree,$original,$Pipe)}
        elseif($Operation -ceq 'GatewayRuntimeRemovalOpen'){$call=$type::PrepareRemovalOpen($Payload.coreNonce,$Payload.sourceCommit,$Payload.sourceTree,$original,$Pipe)}
        elseif($Operation -ceq 'GatewayRuntimeInstall'){$call=$type::PrepareInstall($Payload.coreNonce,$Payload.sourceCommit,$Payload.sourceTree,$Payload.manifestSha256,$original,$Pipe)}
        elseif($describe){
            if($null -eq $Payload.coreNonce){
                # PowerShell's string binder converts $null to "". Preserve
                # the validated explicit-null selector at the actual .NET
                # boundary; an empty string remains invalid input above.
                $arguments=[object[]]@($null,$Payload.sourceCommit,$Payload.sourceTree,$original,$Pipe)
                $call=$type.GetMethod('PrepareDescribe').Invoke($null,$arguments)
            }else{$call=$type::PrepareDescribe($Payload.coreNonce,$Payload.sourceCommit,$Payload.sourceTree,$original,$Pipe)}
        }
        elseif($null -eq $owner){$call=$type::PrepareAbsentReconcile($Payload.sourceCommit,$Payload.sourceTree,$original,$Pipe)}
        elseif($Operation -ceq 'GatewayTransportIssue'){
            $call=$type::PrepareIssue($owner.coreNonce,$owner.helperEpoch,$owner.sourceCommit,$owner.sourceTree,$original,$Pipe,
                $Payload.user,$Payload.cluster,$Payload.vm,$Payload.target,$Payload.certificate,[int]$Payload.ttl,$Payload.copy,$Payload.paste,$Payload.print,$Payload.drive,$Payload.audio,$Payload.microphone)
        }elseif($Operation -ceq 'GatewayTransportValidate'){$call=$type::PrepareValidation($owner.coreNonce,$owner.helperEpoch,$owner.sourceCommit,$owner.sourceTree,$Payload.grantId,$original,$Pipe)}
        else{$call=$type::PrepareExisting($Operation,$owner.coreNonce,$owner.helperEpoch,$owner.sourceCommit,$owner.sourceTree,$original,$Pipe)}
        # Retain exact context before Execute or any result/response preparation.
        $Context.Value=$call
        $script:GatewayRequests.Add($call)
        $call.Execute()
        $view=$call.ProjectResult()
        switch -CaseSensitive ($Operation){
            'GatewayRuntimeInspect' {$result=[ordered]@{state=$view.State;installationId=$view.InstallationId;sourceCommit=$view.SourceCommit;sourceTree=$view.SourceTree;
                pendingOperation=$view.PendingOperation;possiblyRunning=$view.PossiblyRunning;nativeQualified=$false;lifecycleIntegrated=$false}}
            'GatewayTransportIssue' {$result=[ordered]@{grantId=$view.GrantId;installationId=$view.InstallationId;sourceCommit=$view.SourceCommit;sourceTree=$view.SourceTree;
                bundleSha256=$view.BundleSha256;workerSession=$view.WorkerSession;keyGeneration=$view.KeyGeneration;webCertificateSha256=$view.WebCertificateSha256;webAdmission=$view.WebAdmission;encryptedToken=$view.EncryptedToken}}
            'GatewayTransportValidate' {$result=[ordered]@{validated=$true}}
            'GatewayRuntimeStop' {$result=[ordered]@{stopped=$true}}
            'GatewayRuntimeRemove' {$result=[ordered]@{removed=$true}}
            default {if($cleanup){$result=[ordered]@{closed=$true}}else{$result=[ordered]@{retained=$true}}}
        }
        $identity=ConvertTo-HyperWatchGatewayIdentity $call.Owner
        if($describe){return [ordered]@{owner=$identity}}
        return [ordered]@{owner=$identity;result=$result}
    }catch{
        if($null -ne $Context.Value){try{$Context.Value.FailResponse()}catch{}}
        throw [InvalidOperationException]::new('GW_HOST_IPC_REQUEST_FAILED',$_.Exception)
    }
}
Export-ModuleMember -Function Get-HyperWatchGatewayInstalledPackageView,Invoke-HyperWatchGatewayHostRequest,Initialize-HyperWatchGatewayRequests,Complete-HyperWatchGatewayHostRequest,Resume-HyperWatchGatewayRequestCleanup
