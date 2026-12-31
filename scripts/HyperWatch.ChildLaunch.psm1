# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$script:ChildLaunchAssembly=Join-Path (Split-Path -Parent $PSScriptRoot) 'runtime\service\HyperWatch.GatewayOwner.dll'

function Get-HyperWatchChildLaunchType {
    $type='HyperWatch.GatewayOwner.GatewayChildLaunch' -as [type]
    if($null -ne $type -and (-not [string]::Equals($type.Assembly.Location,$script:ChildLaunchAssembly,[StringComparison]::OrdinalIgnoreCase) -or
        $type.Assembly.GetName().Version.ToString() -cne '1.3.9.0')){throw 'GW_RELATED_LAUNCH_ASSEMBLY'}
    return $type
}
function Initialize-HyperWatchChildLaunch {
    if($null -eq (Get-HyperWatchChildLaunchType)){Add-Type -Path $script:ChildLaunchAssembly -ErrorAction Stop}
    if($null -eq (Get-HyperWatchChildLaunchType)){throw 'GW_RELATED_LAUNCH_ASSEMBLY'}
}
function Enter-HyperWatchChildLaunch {
    # Ordinary installer/identity tools may run without loading a gateway owner.
    # HostHelper initializes this exact assembly before its first request. Once
    # loaded, all auxiliary and native launches share its actual fixed gate.
    $type=Get-HyperWatchChildLaunchType
    if($null -ne $type){return $type::Enter()}
    return $null
}
function ConvertTo-HyperWatchNativeArgument([AllowEmptyString()][string]$Value) {
    if($null -eq $Value){$Value=''}
    if($Value.Length -gt 32760 -or $Value -match '[\r\n\0]'){throw 'GW_RELATED_LAUNCH_ARGUMENT'}
    $text=[Text.StringBuilder]::new();[void]$text.Append('"');$slashes=0
    foreach($character in $Value.ToCharArray()){
        if($character -eq [char]92){$slashes++;continue}
        if($character -eq [char]34){[void]$text.Append(('\' * ($slashes*2+1)))}
        else{[void]$text.Append(('\' * $slashes))}
        [void]$text.Append($character);$slashes=0
    }
    [void]$text.Append(('\' * ($slashes*2)));[void]$text.Append('"');return $text.ToString()
}
Export-ModuleMember -Function Initialize-HyperWatchChildLaunch,Enter-HyperWatchChildLaunch,ConvertTo-HyperWatchNativeArgument
