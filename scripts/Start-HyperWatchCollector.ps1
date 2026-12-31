# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)
$Root=Split-Path -Parent $PSScriptRoot
$Package=Get-Content -LiteralPath (Join-Path $Root 'package.json') -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
$Version=[string]$Package.version
if($Version -ne '1.3.9'){throw 'HyperWatch collector service package version is unsupported.'}
[Environment]::SetEnvironmentVariable('NODE_ENV','production','Process')
[Environment]::SetEnvironmentVariable('HYPERWATCH_COLLECTOR_MODE','powershell','Process')

Import-Module (Join-Path $PSScriptRoot 'HyperWatch.CollectorWorker.psm1') -Force -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ServiceIpc.psm1') -Force -ErrorAction Stop
$activity=[Collections.Concurrent.ConcurrentDictionary[string,string]]::new()
$endpoint=Start-HyperWatchCollectorControl -Activity $activity
$control=$endpoint.shell;$controlTask=$endpoint.task
try {
while($true){
    if($controlTask.IsCompleted){throw 'Collector control endpoint stopped unexpectedly.'}
    $pipe=$null;$reader=$null;$writer=$null;$requestId=''
    try{
        $pipe=New-HyperWatchServicePipe -Name 'HyperWatchCollector'
        $pipe.WaitForConnection()
        $utf8=[System.Text.UTF8Encoding]::new($false)
        $reader=[System.IO.StreamReader]::new($pipe,$utf8,$true,4096,$true)
        $writer=[System.IO.StreamWriter]::new($pipe,$utf8,4096,$true);$writer.AutoFlush=$true
        $null=Assert-HyperWatchManagedCorePipeClient -Pipe $pipe -InstallPath $Root
        Confirm-HyperWatchIpcHandshake -Reader $reader -Writer $writer -Pipe $pipe -Service collector -Version $Version
        $line=Read-HyperWatchServicePipeLine -Reader $reader -Pipe $pipe -MaxChars 1048576 -TimeoutMs 5000
        $message=ConvertFrom-HyperWatchServiceRequest -Line $line -ExpectedPackageVersion $Version -AllowedOperations @('Status','CollectTarget','TestTarget','TestStoredTarget','TestConfiguredTarget','StoreCredential','DeleteCredential','VaultStatus')
        $requestId=[string]$message.requestId

        if([string]$message.operation -eq 'Status'){
            $identity=[System.Security.Principal.WindowsIdentity]::GetCurrent()
            $result=[ordered]@{
                service='collector'
                state='ready'
                account=[string]$identity.Name
                sid=[string]$identity.User.Value
            }
        }else{
            $activity['operation']=[string]$message.operation
            try{$result=Invoke-HyperWatchCollectorWorker -Operation ([string]$message.operation) -Payload $message.payload}
            finally{$removed='';[void]$activity.TryRemove('operation',[ref]$removed)}
        }
        Write-HyperWatchServiceResponse -Writer $writer -PackageVersion $Version -RequestId $requestId -Ok $true -Result $result
    }catch{
        if($writer -and $requestId){
            try{Write-HyperWatchServiceResponse -Writer $writer -PackageVersion $Version -RequestId $requestId -Ok $false -Error $_.Exception.Message}catch{}
        }
    }finally{
        if($writer){try{$writer.Dispose()}catch{}}
        if($reader){try{$reader.Dispose()}catch{}}
        if($pipe){try{$pipe.Dispose()}catch{}}
    }
}

} finally {
    try{$control.Stop()}finally{$control.Dispose()}
}
