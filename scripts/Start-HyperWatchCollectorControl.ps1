# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([Parameter(Mandatory=$true)][Collections.Concurrent.ConcurrentDictionary[string,string]]$Activity)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$Root=Split-Path -Parent $PSScriptRoot
$Version=[string]([IO.File]::ReadAllText((Join-Path $Root 'package.json'))|ConvertFrom-Json).version
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ServiceIpc.psm1') -Force -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.CollectorWorker.psm1') -Force -ErrorAction Stop
# Same process and Collector token; a separate read-only lane cannot mutate the
# vault or start collection. Long work and credential mutations stay serialized.
while($true){
    $pipe=$null;$reader=$null;$writer=$null;$requestId=''
    try{
        $pipe=New-HyperWatchServicePipe -Name 'HyperWatchCollectorControl'
        $pipe.WaitForConnection()
        $utf8=[Text.UTF8Encoding]::new($false)
        $reader=[IO.StreamReader]::new($pipe,$utf8,$true,4096,$true)
        $writer=[IO.StreamWriter]::new($pipe,$utf8,4096,$true);$writer.AutoFlush=$true
        $null=Assert-HyperWatchManagedCorePipeClient -Pipe $pipe -InstallPath $Root
        Confirm-HyperWatchIpcHandshake -Reader $reader -Writer $writer -Pipe $pipe -Service collector -Version $Version
        $line=Read-HyperWatchServicePipeLine -Reader $reader -Pipe $pipe -MaxChars 1048576 -TimeoutMs 5000
        $message=ConvertFrom-HyperWatchServiceRequest -Line $line -ExpectedPackageVersion $Version -AllowedOperations @('Status','VaultStatus')
        $requestId=[string]$message.requestId
        if([string]$message.operation -eq 'Status'){
            $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
            $result=[ordered]@{service='collector';state=$(if($Activity.ContainsKey('operation')){'busy'}else{'ready'});account=[string]$identity.Name;sid=[string]$identity.User.Value}
        }else{
            $result=Invoke-HyperWatchCollectorWorker -Operation VaultStatus -Payload @{}
        }
        Write-HyperWatchServiceResponse -Writer $writer -PackageVersion $Version -RequestId $requestId -Ok $true -Result $result
    }catch{
        if($writer -and $requestId){try{Write-HyperWatchServiceResponse -Writer $writer -PackageVersion $Version -RequestId $requestId -Ok $false -Error $_.Exception.Message}catch{}}
    }finally{
        if($writer){try{$writer.Dispose()}catch{}}
        if($reader){try{$reader.Dispose()}catch{}}
        if($pipe){try{$pipe.Dispose()}catch{}}
    }
}
