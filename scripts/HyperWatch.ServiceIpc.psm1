# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop

function Get-HyperWatchIpcTrustRoot {
    return Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-ServiceIpc'
}
function Get-HyperWatchServicePipeEndpointDefinitions {
    return @(
        [pscustomobject]@{Name='HyperWatchCollector';PublisherServiceName='HyperWatchCollector'},
        [pscustomobject]@{Name='HyperWatchCollectorControl';PublisherServiceName='HyperWatchCollector'},
        [pscustomobject]@{Name='HyperWatchHostHelper';PublisherServiceName='HyperWatchHostHelper'}
    )
}
function Get-HyperWatchServicePipeEndpointState {
    param([string]$Name,[string]$CoreServiceName='HyperWatchCore')
    $definition=@(Get-HyperWatchServicePipeEndpointDefinitions|Where-Object {$_.Name -ceq $Name})
    if($definition.Count -ne 1){throw 'HyperWatch service pipe endpoint is not recognized.'}
    $core=(Get-HyperWatchServiceSid $CoreServiceName).Value
    $publisher=(Get-HyperWatchServiceSid ([string]$definition[0].PublisherServiceName)).Value
    return [pscustomobject]@{
        Path=Join-Path (Get-HyperWatchIpcTrustRoot) ($Name+'.endpoint')
        Readers=@($core)
        Writers=@($publisher)
    }
}
function Initialize-HyperWatchIpcTrust {
    $root=Get-HyperWatchIpcTrustRoot
    $core=(Get-HyperWatchServiceSid HyperWatchCore).Value
    $collector=(Get-HyperWatchServiceSid HyperWatchCollector).Value
    Initialize-HyperWatchStateDirectory $root @($core,$collector)
    foreach($service in @('collector','helper')){
        $readers=if($service -eq 'collector'){@($core,$collector)}else{@($core)}
        $file=Join-Path $root ($service+'.key')
        if(Test-Path -LiteralPath $file){Assert-HyperWatchStateObject $file $readers}
        else{
            $key=New-Object byte[] 32;$rng=[Security.Cryptography.RandomNumberGenerator]::Create()
            try{$rng.GetBytes($key)}finally{$rng.Dispose()}
            $stream=[IO.File]::Open($file,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try{$stream.Write($key,0,32);$stream.Flush($true)}finally{$stream.Dispose();[Array]::Clear($key,0,$key.Length)}
        }
        Protect-HyperWatchStateObject $file $readers
        if((Get-Item -LiteralPath $file).Length -ne 32){throw 'IPC trust key length is invalid.'}
    }
    foreach($definition in @(Get-HyperWatchServicePipeEndpointDefinitions)){
        $state=Get-HyperWatchServicePipeEndpointState -Name ([string]$definition.Name)
        # Setup creates the fixed publication files before services start. Each
        # publisher can rewrite only its own file, not replace it or its DACL.
        if(Test-Path -LiteralPath $state.Path){Assert-HyperWatchStateObject -Path $state.Path -Readers $state.Readers -Writers $state.Writers}
        else{
            $stream=[IO.File]::Open($state.Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            $stream.Dispose()
        }
        Protect-HyperWatchStateObject -Path $state.Path -Readers $state.Readers -Writers $state.Writers
        Assert-HyperWatchStateObject -Path $state.Path -Readers $state.Readers -Writers $state.Writers
    }
}
function Confirm-HyperWatchIpcHandshake {
    param($Reader,$Writer,$Pipe,[string]$Service,[string]$Version)
    $line=Read-HyperWatchServicePipeLine -Reader $Reader -Pipe $Pipe -MaxChars 4096 -TimeoutMs 5000
    $hello=$line|ConvertFrom-Json -ErrorAction Stop
    if($hello.kind -ne 'server-auth' -or $hello.service -ne $Service -or $hello.packageVersion -ne $Version -or $hello.nonce -notmatch '^[0-9a-f]{64}$'){
        throw 'IPC authentication challenge is invalid.'
    }
    $key=[IO.File]::ReadAllBytes((Join-Path (Get-HyperWatchIpcTrustRoot) ($Service+'.key')))
    if($key.Length -ne 32){throw 'IPC trust key is invalid.'}
    $mac=[Security.Cryptography.HMACSHA256]::new($key)
    try{$proof=[Convert]::ToBase64String($mac.ComputeHash([Text.Encoding]::UTF8.GetBytes("HyperWatch-ServiceIpc-auth-v1|$Service|$Version|$($hello.nonce)")))}
    finally{$mac.Dispose();[Array]::Clear($key,0,$key.Length)}
    $Writer.WriteLine((@{kind='server-auth';nonce=[string]$hello.nonce;proof=$proof}|ConvertTo-Json -Compress))
}
function Remove-HyperWatchIpcTrust {
    $root=Get-HyperWatchIpcTrustRoot
    if(-not(Test-Path -LiteralPath $root)){return}
    $core=(Get-HyperWatchServiceSid HyperWatchCore).Value;$collector=(Get-HyperWatchServiceSid HyperWatchCollector).Value
    Assert-HyperWatchStateObject $root @($core,$collector)
    $endpointDefinitions=@(Get-HyperWatchServicePipeEndpointDefinitions)
    foreach($item in @(Get-ChildItem -LiteralPath $root -Force)){
        if($item.Name -in @('collector.key','helper.key')){
            $readers=if($item.Name -eq 'collector.key'){@($core,$collector)}else{@($core)}
            Assert-HyperWatchStateObject $item.FullName $readers
            continue
        }
        $endpoint=@($endpointDefinitions|Where-Object {($_.Name+'.endpoint') -ceq $item.Name})
        if($endpoint.Count -ne 1){throw 'IPC trust root contains unrecognized content; refusing removal.'}
        $state=Get-HyperWatchServicePipeEndpointState -Name ([string]$endpoint[0].Name)
        Assert-HyperWatchStateObject -Path $item.FullName -Readers $state.Readers -Writers $state.Writers
    }
    foreach($item in @(Get-ChildItem -LiteralPath $root -Force)){Remove-Item -LiteralPath $item.FullName -Force -ErrorAction Stop}
    Remove-Item -LiteralPath $root -Force -ErrorAction Stop
}

function Add-HyperWatchServicePipeAllow {
    param([System.IO.Pipes.PipeSecurity]$Security,[System.Security.Principal.SecurityIdentifier]$Sid,[System.IO.Pipes.PipeAccessRights]$Rights)
    [void]$Security.AddAccessRule([System.IO.Pipes.PipeAccessRule]::new($Sid,$Rights,[System.Security.AccessControl.AccessControlType]::Allow))
}
function Add-HyperWatchServicePipeDeny {
    param([System.IO.Pipes.PipeSecurity]$Security,[System.Security.Principal.SecurityIdentifier]$Sid,[System.IO.Pipes.PipeAccessRights]$Rights)
    [void]$Security.AddAccessRule([System.IO.Pipes.PipeAccessRule]::new($Sid,$Rights,[System.Security.AccessControl.AccessControlType]::Deny))
}
function Get-HyperWatchServiceSid([string]$ServiceName){
    try{return ([System.Security.Principal.NTAccount]::new("NT SERVICE\$ServiceName")).Translate([System.Security.Principal.SecurityIdentifier])}
    catch{throw "HyperWatch service SID could not be resolved for ${ServiceName}: $($_.Exception.Message)"}
}
function New-HyperWatchServicePipeSecurity {
    param([string]$CoreServiceName='HyperWatchCore')
    $security=[System.IO.Pipes.PipeSecurity]::new()
    $security.SetAccessRuleProtection($true,$false)
    Add-HyperWatchServicePipeDeny $security ([System.Security.Principal.SecurityIdentifier]'S-1-5-2') ([System.IO.Pipes.PipeAccessRights]::FullControl)
    Add-HyperWatchServicePipeAllow $security (Get-HyperWatchServiceSid $CoreServiceName) ([System.IO.Pipes.PipeAccessRights]::ReadWrite)
    return $security
}
function Publish-HyperWatchServicePipeEndpoint {
    param([Parameter(Mandatory=$true)]$State,[Parameter(Mandatory=$true)][string]$PipeName)
    $stream=[IO.File]::Open($State.Path,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    try{
        Assert-HyperWatchStateObject -Path $State.Path -Readers $State.Readers -OpenStream $stream -Writers $State.Writers
        $bytes=[Text.UTF8Encoding]::new($false).GetBytes($PipeName)
        if($bytes.Length -gt 220){throw 'HyperWatch service pipe endpoint publication is too large.'}
        $stream.SetLength(0);$stream.Write($bytes,0,$bytes.Length);$stream.Flush()
    }finally{$stream.Dispose()}
}
function New-HyperWatchServicePipe {
    param([Parameter(Mandatory=$true)][string]$Name,[string]$CoreServiceName='HyperWatchCore')
    if($Name -notmatch '^[A-Za-z0-9._-]{1,120}$'){throw 'HyperWatch service pipe name is invalid.'}
    $state=Get-HyperWatchServicePipeEndpointState -Name $Name -CoreServiceName $CoreServiceName
    $security=New-HyperWatchServicePipeSecurity -CoreServiceName $CoreServiceName
    $random=New-Object byte[] 32;$rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try{$rng.GetBytes($random);$suffix=[BitConverter]::ToString($random).Replace('-','').ToLowerInvariant()}
    finally{$rng.Dispose();[Array]::Clear($random,0,$random.Length)}
    $pipeName=$Name+'.'+$suffix
    Initialize-HyperWatchStateFileLinks
    $pipe=$null;$handle=$null
    try{
        # Claim the unpredictable name before publishing it, as the first and
        # only instance (FILE_FLAG_FIRST_PIPE_INSTANCE). A reader can see only an
        # endpoint already owned with the Core-service-SID pipe DACL.
        try{$handle=[HyperWatch.StateFileLinks]::CreateFirstPipeInstance($pipeName,$security.GetSecurityDescriptorBinaryForm(),65536,65536)}
        catch{throw [IO.IOException]::new('HyperWatch service pipe endpoint ownership collision was detected.',$_.Exception)}
        $pipe=[System.IO.Pipes.NamedPipeServerStream]::new([System.IO.Pipes.PipeDirection]::InOut,$true,$false,$handle)
        $handle=$null
        Publish-HyperWatchServicePipeEndpoint -State $state -PipeName $pipeName
        return $pipe
    }catch{if($pipe){$pipe.Dispose()};if($handle){$handle.Dispose()};throw}
}
function Read-HyperWatchServicePipeLine {
    param(
        [Parameter(Mandatory=$true)][System.IO.StreamReader]$Reader,
        [Parameter(Mandatory=$true)][System.IO.Pipes.NamedPipeServerStream]$Pipe,
        [ValidateRange(1,1048576)][int]$MaxChars=262144,
        [ValidateRange(100,60000)][int]$TimeoutMs=5000
    )
    $builder=[System.Text.StringBuilder]::new();$buffer=New-Object char[] 2048;$watch=[Diagnostics.Stopwatch]::StartNew()
    while($true){
        $remaining=$TimeoutMs-[int]$watch.ElapsedMilliseconds
        if($remaining -le 0){throw 'HyperWatch service pipe request timed out.'}
        $read=$Reader.ReadAsync($buffer,0,$buffer.Length)
        if(-not $read.Wait($remaining)){try{$Pipe.Dispose()}catch{};try{[void]$read.Wait(1000)}catch{};throw 'HyperWatch service pipe request timed out.'}
        $count=[int]$read.Result
        if($count -le 0){break}
        for($i=0;$i -lt $count;$i++){
            $ch=$buffer[$i]
            if($ch -eq [char]10){return $builder.ToString().TrimEnd([char]13)}
            if($builder.Length -ge $MaxChars){throw 'HyperWatch service pipe request is too large.'}
            [void]$builder.Append($ch)
        }
    }
    return $builder.ToString()
}
function Assert-HyperWatchManagedCorePipeClient {
    param(
        [Parameter(Mandatory=$true)][System.IO.Pipes.NamedPipeServerStream]$Pipe,
        [Parameter(Mandatory=$true)][string]$InstallPath
    )
    if(-not $Pipe.IsConnected){throw 'HyperWatch service pipe has no connected client.'}
    # Client authorization is enforced by the protected named-pipe DACL at connect time.
    # Only the HyperWatchCore service SID receives ReadWrite access; local Administrators,
    # LocalSystem, ordinary LocalService processes, and NETWORK are not admitted as clients.
    [void]$InstallPath
    return [pscustomobject]@{authorizedBy='HyperWatchCore service SID'}
}

function ConvertFrom-HyperWatchServiceRequest {
    param(
        [Parameter(Mandatory=$true)][string]$Line,
        [Parameter(Mandatory=$true)][string]$ExpectedPackageVersion,
        [Parameter(Mandatory=$true)][string[]]$AllowedOperations
    )
    if([string]::IsNullOrWhiteSpace($Line)){throw 'HyperWatch service pipe request is empty.'}
    try{$message=$Line | ConvertFrom-Json -ErrorAction Stop}catch{throw 'HyperWatch service pipe request is not valid JSON.'}
    if([int]$message.protocolVersion -ne 1){throw 'HyperWatch service pipe protocol version mismatch.'}
    if(-not ([string]$message.packageVersion).Equals($ExpectedPackageVersion,[StringComparison]::Ordinal)){throw 'HyperWatch service pipe package version mismatch.'}
    $requestId=[string]$message.requestId
    try{[void][guid]::ParseExact($requestId,'D')}catch{throw 'HyperWatch service pipe request ID is invalid.'}
    $operation=[string]$message.operation
    if($AllowedOperations -notcontains $operation){throw 'HyperWatch service pipe operation is not allowed.'}
    if($null -eq $message.payload -or $message.payload -isnot [pscustomobject]){throw 'HyperWatch service pipe payload must be an object.'}
    if($message.PSObject.Properties.Name -contains 'deadline'){
        $deadline=[DateTimeOffset]::MinValue
        if(-not [DateTimeOffset]::TryParse([string]$message.deadline,[ref]$deadline) -or $deadline -le [DateTimeOffset]::UtcNow){throw 'HyperWatch service request deadline expired.'}
    }
    return $message
}
function Write-HyperWatchServiceResponse {
    param(
        [Parameter(Mandatory=$true)][System.IO.StreamWriter]$Writer,
        [Parameter(Mandatory=$true)][string]$PackageVersion,
        [Parameter(Mandatory=$true)][string]$RequestId,
        [Parameter(Mandatory=$true)][bool]$Ok,
        [object]$Result=$null,
        [string]$Error='',
        [bool]$OutcomeIndeterminate=$false
    )
    $payload=[ordered]@{protocolVersion=1;packageVersion=$PackageVersion;requestId=$RequestId;ok=$Ok}
    if($Ok){
        $payload.result=$Result
    }else{
        $safeError=([string]$Error -replace '[\r\n\0]+',' ')
        if($safeError.Length -gt 1000){$safeError=$safeError.Substring(0,1000)}
        $payload.error=$safeError
        $payload.outcomeIndeterminate=$OutcomeIndeterminate
    }
    $Writer.WriteLine(($payload | ConvertTo-Json -Depth 20 -Compress))
}
Export-ModuleMember -Function New-HyperWatchServicePipe,Read-HyperWatchServicePipeLine,Assert-HyperWatchManagedCorePipeClient,ConvertFrom-HyperWatchServiceRequest,Write-HyperWatchServiceResponse,Get-HyperWatchServiceSid,Initialize-HyperWatchIpcTrust,Confirm-HyperWatchIpcHandshake,Get-HyperWatchIpcTrustRoot,Remove-HyperWatchIpcTrust
