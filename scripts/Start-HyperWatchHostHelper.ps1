# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)
$Root=Split-Path -Parent $PSScriptRoot
$Package=Get-Content -LiteralPath (Join-Path $Root 'package.json') -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
$Version=[string]$Package.version
if($Version -ne '1.3.9'){throw 'HyperWatch host-helper service package version is unsupported.'}
if([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'HyperWatch Host Helper must run as LocalSystem.'}
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ServiceIpc.psm1') -Force -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.HelperOperations.psm1') -Force -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewayHost.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ChildLaunch.psm1') -ErrorAction Stop
Initialize-HyperWatchStateFileLinks
Initialize-HyperWatchChildLaunch
Initialize-HyperWatchGatewayRequests
# Open remote desktops are checked through this service every second. On a busy server
# these checks go before ordinary programs. Backups run in their own program.
try{(Get-Process -Id $PID).PriorityClass='AboveNormal'}catch{}

function Get-HyperWatchHostHelperFailureDiagnostic {
    param(
        [ValidateSet('cleanup','pipe-open','client-authorization','handshake','request-read','request-validation','dispatch','response-write')][string]$Stage,
        [Management.Automation.ErrorRecord]$Failure,
        [string]$Operation=''
    )
    # An unauthenticated or malformed frame can fail before requestId exists.
    # Keep its local cause observable without logging any frame, key or message.
    $types=@();$exception=$Failure.Exception
    for($i=0;$null-ne$exception-and$i-lt3;$i++){
        $typeName=[string]$exception.GetType().FullName
        $types+=,[ordered]@{type=$typeName.Substring(0,[Math]::Min(160,$typeName.Length));hresult=[int]$exception.HResult}
        $exception=$exception.InnerException
    }
    # Retain only bounded metadata from the deepest observed original cause.
    # This never serializes Message, StackTrace, request/frame or credentials.
    $deep=$Failure.Exception;$depth=1
    while($null-ne$deep.InnerException-and$depth-lt16){$deep=$deep.InnerException;$depth++}
    $deepType=[string]$deep.GetType().FullName
    $deepest=[ordered]@{type=$deepType.Substring(0,[Math]::Min(160,$deepType.Length));hresult=[int]$deep.HResult;depth=$depth;chainTruncated=($null-ne$deep.InnerException)}
    # Gateway failures carry a fixed GW_* code (for example why a transport issue
    # was refused). Log only that code and the operation name, never free text.
    $code='';$scan=$Failure.Exception
    for($i=0;$null-ne$scan-and$i-lt16-and-not$code;$i++){
        if([string]$scan.Message -cmatch '^(GW_[A-Z0-9_]{1,80})(?![A-Za-z0-9_])'){$code=$Matches[1]}
        $scan=$scan.InnerException
    }
    if($Operation -cnotmatch '^[A-Za-z]{1,48}$'){$Operation=''}
    return ([ordered]@{component='HyperWatchHostHelper';stage=$Stage;operation=$Operation;code=$code;category=[string]$Failure.CategoryInfo.Category;
        line=$(if($null-ne$Failure.InvocationInfo){[int]$Failure.InvocationInfo.ScriptLineNumber}else{0});exceptions=$types;deepestException=$deepest}|ConvertTo-Json -Depth 5 -Compress)
}

function Get-HyperWatchGatewayOwnerStatus {
    $assemblyPath=Join-Path $Root 'runtime\service\HyperWatch.GatewayOwner.dll'
    if(-not ('HyperWatch.GatewayOwner.GatewayInspection' -as [type])){Add-Type -Path $assemblyPath -ErrorAction Stop}
    $type='HyperWatch.GatewayOwner.GatewayInspection' -as [type]
    if(-not $type -or -not [string]::Equals($type.Assembly.Location,$assemblyPath,[StringComparison]::OrdinalIgnoreCase) -or
       $type.Assembly.GetName().Version.ToString() -ne '1.3.9.0'){throw 'GW_STATE_INSPECTION_ASSEMBLY'}
    $view=[HyperWatch.GatewayOwner.GatewayInspection]::Read()
    return [ordered]@{state=$view.State;installationId=$view.InstallationId;sourceCommit=$view.SourceCommit;sourceTree=$view.SourceTree;
        pendingOperation=$view.PendingOperation;possiblyRunning=$view.PossiblyRunning;nativeQualified=$view.NativeQualified;
        lifecycleIntegrated=$view.LifecycleIntegrated;safeForOrdinarySetup=$view.SafeForOrdinarySetup}
}

# Local cause of a failed background operation, without its message or request.
function Update-HyperWatchHostHelperOperations {
    foreach($failed in @(Update-HyperWatchHelperOperations)){
        try{[Diagnostics.EventLog]::WriteEntry('Application',(Get-HyperWatchHostHelperFailureDiagnostic -Stage dispatch -Failure $failed.failure -Operation $failed.operation),[Diagnostics.EventLogEntryType]::Error,1370)}catch{}
    }
}

function Get-HyperWatchExactHostPayload($Payload){
    $names=@($Payload.PSObject.Properties | ForEach-Object {$_.Name})
    if($names.Count -ne 1 -or $names[0] -ne 'host'){throw 'TrustedHosts helper payload must contain only host.'}
    $hostName=[string]$Payload.host
    if([string]::IsNullOrWhiteSpace($hostName)){throw 'TrustedHosts helper host is required.'}
    return $hostName
}

function Assert-HyperWatchAccessPayload($Payload,[string[]]$Required,[string[]]$Allowed){
    if($null -eq $Payload){$Payload=[pscustomobject]@{}}
    $names=@($Payload.PSObject.Properties | ForEach-Object {$_.Name})
    foreach($name in $names){
        if($name -notin $Allowed){throw "Access helper payload contains unsupported property: $name"}
    }
    foreach($name in $Required){
        if($name -notin $names){throw "Access helper payload is missing required property: $name"}
    }
    return $Payload
}

while($true){
    $pipe=$null;$reader=$null;$writer=$null;$requestId='';$operation='';$gatewayContext=$null;$requestStage='cleanup'
    try{
        Resume-HyperWatchGatewayRequestCleanup
        Update-HyperWatchHostHelperOperations
        $requestStage='pipe-open'
        $pipe=New-HyperWatchServicePipe -Name 'HyperWatchHostHelper'
        $connection=$pipe.BeginWaitForConnection($null,$null)
        try{
            while(-not $connection.AsyncWaitHandle.WaitOne(250)){
                Resume-HyperWatchGatewayRequestCleanup
                Update-HyperWatchHostHelperOperations
            }
            $pipe.EndWaitForConnection($connection)
        }finally{$connection.AsyncWaitHandle.Dispose()}
        $utf8=[System.Text.UTF8Encoding]::new($false)
        $reader=[System.IO.StreamReader]::new($pipe,$utf8,$true,4096,$true)
        $writer=[System.IO.StreamWriter]::new($pipe,$utf8,4096,$true);$writer.AutoFlush=$true
        $requestStage='client-authorization'
        $null=Assert-HyperWatchManagedCorePipeClient -Pipe $pipe -InstallPath $Root
        $requestStage='handshake'
        Confirm-HyperWatchIpcHandshake -Reader $reader -Writer $writer -Pipe $pipe -Service helper -Version $Version
        $requestStage='request-read'
        $line=Read-HyperWatchServicePipeLine -Reader $reader -Pipe $pipe -MaxChars 262144 -TimeoutMs 5000
        $requestStage='request-validation'
        $message=ConvertFrom-HyperWatchServiceRequest -Line $line -ExpectedPackageVersion $Version -AllowedOperations @(
            'Status','GatewayStatus','GatewayInstalledAdmission',
            'GatewayRuntimeOpen','GatewayRuntimeInstall','GatewayRuntimeRemovalOpen','GatewayRuntimeRemove','GatewayRuntimeStart','GatewayRuntimeStop','GatewayRuntimeInspect','GatewayRuntimeClose','GatewayRuntimeRecover','GatewayRuntimeDescribe','GatewayRuntimeReconcile',
            'GatewayTransportIssue','GatewayTransportValidate',
            'CollectorIdentityStatus','ValidateCollectorIdentity','ApplyCollectorIdentity','RestartCollector',
            'TrustedHostStatus','AddTrustedHost','RemoveTrustedHost',
            'AccessGroupStatus','ResolveAccessPrincipal','AddAccessMember','RemoveAccessMember','CreateBackup','OperationStatus'
        )
        $requestId=[string]$message.requestId
        $operation=[string]$message.operation
        $requestStage='dispatch'

        if($operation -ceq 'GatewayInstalledAdmission'){
            $result=Get-HyperWatchGatewayInstalledPackageView -Payload $message.payload -Deadline $message.deadline
        }elseif($operation -cin @('GatewayRuntimeOpen','GatewayRuntimeInstall','GatewayRuntimeRemovalOpen','GatewayRuntimeRemove','GatewayRuntimeStart','GatewayRuntimeStop','GatewayRuntimeInspect','GatewayRuntimeClose','GatewayRuntimeRecover','GatewayRuntimeDescribe','GatewayRuntimeReconcile','GatewayTransportIssue','GatewayTransportValidate')){
            # Authentication and request reading are complete. These synchronous
            # leave-open buffers must close while their pipe is still live,
            # before native request ownership or any gateway effect. Disposing
            # the writer after native pipe closure attempts another Flush and
            # leaves every completed request retained until capacity is full.
            # A buffer-close failure prevents dispatch; the outer finally still
            # closes the pipe. No native response or authorization is bypassed.
            $writer.Dispose();$writer=$null
            $reader.Dispose();$reader=$null
            $result=Invoke-HyperWatchGatewayHostRequest -Operation $operation -Payload $message.payload -Deadline $message.deadline -Context ([ref]$gatewayContext) -Pipe $pipe
        }elseif($operation -eq 'GatewayStatus'){
            $null=Assert-HyperWatchAccessPayload $message.payload @() @()
            $result=Get-HyperWatchGatewayOwnerStatus
        }elseif($operation -eq 'OperationStatus'){
            $payload=Assert-HyperWatchAccessPayload $message.payload @('operationId') @('operationId')
            $result=Get-HyperWatchHelperOperationStatus ([string]$payload.operationId)
        }elseif($operation -eq 'Status'){
            $identity=[System.Security.Principal.WindowsIdentity]::GetCurrent()
            $result=[ordered]@{
                service='host-helper'
                state='ready'
                account=[string]$identity.Name
                sid=[string]$identity.User.Value
            }
        }else{
            # Everything below can take longer than a session check may wait. It is
            # only checked and started here, and runs beside this loop.
            $payload=switch($operation){
                'CreateBackup'{Assert-HyperWatchAccessPayload $message.payload @() @();break}
                'CollectorIdentityStatus'{$message.payload;break}
                'ValidateCollectorIdentity'{$message.payload;break}
                'ApplyCollectorIdentity'{$message.payload;break}
                'RestartCollector'{$message.payload;break}
                'TrustedHostStatus'{@{host=Get-HyperWatchExactHostPayload $message.payload};break}
                'AddTrustedHost'{@{host=Get-HyperWatchExactHostPayload $message.payload};break}
                'RemoveTrustedHost'{@{host=Get-HyperWatchExactHostPayload $message.payload};break}
                'AccessGroupStatus'{Assert-HyperWatchAccessPayload $message.payload @() @();break}
                'ResolveAccessPrincipal'{Assert-HyperWatchAccessPayload $message.payload @('principal') @('principal');break}
                'AddAccessMember'{Assert-HyperWatchAccessPayload $message.payload @('role','principal') @('role','principal');break}
                'RemoveAccessMember'{Assert-HyperWatchAccessPayload $message.payload @('role','memberSid','actorSid') @('role','memberSid','actorSid');break}
                default{throw 'Host Helper operation is not allowed.'}
            }
            $result=Start-HyperWatchHelperOperation -Operation $operation -Payload $payload -RequestId $requestId
        }

        $requestStage='response-write'
        if($null -ne $gatewayContext){
            $response=[ordered]@{protocolVersion=1;packageVersion=$Version;requestId=$requestId;ok=$true;result=$result}
            $bytes=([Text.UTF8Encoding]::new($false,$true)).GetBytes(($response | ConvertTo-Json -Depth 20 -Compress)+"`n")
            try{$gatewayContext.WriteResponse($bytes)}finally{[Array]::Clear($bytes,0,$bytes.Length)}
        }else{Write-HyperWatchServiceResponse -Writer $writer -PackageVersion $Version -RequestId $requestId -Ok $true -Result $result}
    }catch{
        $requestFailure=$_
        # Use the same local Application event source as ServiceHost. Logging
        # must never alter the original error response or cleanup authority.
        try{[Diagnostics.EventLog]::WriteEntry('Application',(Get-HyperWatchHostHelperFailureDiagnostic -Stage $requestStage -Failure $requestFailure -Operation $operation),[Diagnostics.EventLogEntryType]::Error,1370)}catch{}
        $failure=$requestFailure.Exception
        if($null -ne $gatewayContext){
            # Deny only the captured request/owner. No owner lookup and no
            # second frame on a possibly partially written gateway response.
            try{$gatewayContext.FailResponse()}catch{}
        }
        $indeterminate=[bool]($failure.Message -match 'indeterminate|rollback could not be proven|fail-closed')
        if($operation -cin @('GatewayRuntimeOpen','GatewayRuntimeInstall','GatewayRuntimeRemovalOpen','GatewayRuntimeRemove','GatewayRuntimeStart','GatewayRuntimeStop','GatewayRuntimeClose','GatewayRuntimeRecover','GatewayRuntimeDescribe','GatewayRuntimeReconcile','GatewayTransportIssue')){
            # Fixed gateway errors never disclose a private receipt. A failed
            # submitted request is conservatively indeterminate and not replayed.
            $indeterminate=$true
        }
        if($null -eq $gatewayContext -and $writer -and $requestId){
            try{Write-HyperWatchServiceResponse -Writer $writer -PackageVersion $Version -RequestId $requestId -Ok $false -Error $failure.Message -OutcomeIndeterminate $indeterminate}catch{}
        }
    }finally{
        if($null -ne $gatewayContext){
            try{Complete-HyperWatchGatewayHostRequest -Context $gatewayContext -Writer $writer -Reader $reader -Pipe $pipe}catch{}
        }else{
            # Pipe first: a writer left after an earlier error cannot deliver
            # buffered bytes to the peer during its final Dispose.
            if($pipe){try{$pipe.Dispose()}catch{}}
            if($writer){try{$writer.Dispose()}catch{}}
            if($reader){try{$reader.Dispose()}catch{}}
        }
    }
}
