# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [Parameter(Mandatory=$true)]
    [string]$SitePath,
    [string]$IisAppPoolSid=''
)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
$Root=Split-Path -Parent $PSScriptRoot
$Prebuilt=Join-Path $Root 'iis\bin\HyperWatch.WindowsAuthBridge.dll'
if(-not (Test-Path $Prebuilt -PathType Leaf)){throw 'Validated package does not contain the prebuilt IIS authentication bridge.'}
if([System.Reflection.AssemblyName]::GetAssemblyName($Prebuilt).Name -ne 'HyperWatch.WindowsAuthBridge'){
    throw 'Prebuilt IIS authentication bridge assembly identity is invalid.'
}
if(-not (Test-Path $SitePath -PathType Container)){throw "IIS site path not found: $SitePath"}
$SitePath=(Resolve-Path $SitePath).Path
$BinPath=Join-Path $SitePath 'bin'
$readers=@('S-1-5-32-545','S-1-5-32-568','S-1-5-17')
if($IisAppPoolSid){$readers+= [string]([System.Security.Principal.SecurityIdentifier]::new($IisAppPoolSid)).Value}
Assert-HyperWatchStateObject $SitePath $readers
Initialize-HyperWatchStateDirectory $BinPath $readers
$Assembly=Join-Path $BinPath 'HyperWatch.WindowsAuthBridge.dll'
if(Test-Path -LiteralPath $Assembly){Assert-HyperWatchStateObject $Assembly $readers}
Copy-Item $Prebuilt $Assembly -Force
if((Get-FileHash $Prebuilt -Algorithm SHA256).Hash -ne (Get-FileHash $Assembly -Algorithm SHA256).Hash){
    throw 'Installed IIS authentication bridge does not match the verified package payload.'
}
Protect-HyperWatchStateObject $Assembly $readers
Write-Host "HyperWatch prebuilt IIS Windows Authentication bridge installed: $Assembly"
