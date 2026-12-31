# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Pure admission and orchestration contract. No host discovery, downloads or
# executors belong here. A plan is not an installation or gateway health proof.
Set-StrictMode -Version Latest

function New-HyperWatchGatewayDiagnostic([string]$Mode){
    $message='Existing browser RDP settings will be left unchanged. Gateway availability has not been checked.'
    $next='Continue with the existing monitoring setup. Manage browser RDP separately after installation.'
    $status='Preserved'
    if($Mode -eq 'CoreOnly'){$status='NotSelected';$message='Monitoring can be installed without a gateway or local WSL. Existing browser RDP settings will not be changed.'}
    elseif($Mode -eq 'External'){$status='AwaitingAdminPairing';$message='Setup records the selected existing external gateway and installs monitoring. Browser RDP remains disabled until an Admin reviews the endpoint, pairs its protected key, checks the gateway and explicitly enables it.';$next='After installation open Admin Remote Access settings, review and save the selected endpoint disabled, check saved gateway, then explicitly enable. The gateway owner manages its Linux host, TLS and key.'}
    elseif($Mode -eq 'LocalManagedWsl'){$status='Blocked';$message='Automatic local gateway setup is not available yet. Its Windows account and required software are not qualified.';$next='Choose Core only to install monitoring independently. Return to local gateway setup after its supported account and software have been qualified; manual prerequisite installation cannot complete this option.'}
    [pscustomobject]@{status=$status;message=$message;nextAction=$next;gatewayReady=$false;preparationStatus='NotExecuted';restartRequired=$false;resumeAvailable=$false}
}

function Get-HyperWatchGatewaySetupPlan {
    [CmdletBinding()]
    param($Action='Install', $GatewayMode='Preserve', $ExternalGatewayUrl='')

    foreach($inputValue in @($Action,$GatewayMode,$ExternalGatewayUrl)){
        if($inputValue -isnot [string] -or $inputValue.Length -gt 2048 -or $inputValue -match '[\x00-\x20\x7f]'){
            throw 'GATEWAY_INVALID_INPUT: Gateway plan requires bounded scalar strings without whitespace or control characters.'
        }
    }
    if($Action -cnotin @('Install','Modify','Repair','Uninstall')){throw 'GATEWAY_INVALID_ACTION: Unsupported lifecycle action.'}
    if($GatewayMode -cnotin @('Preserve','CoreOnly','External','LocalManagedWsl')){throw 'GATEWAY_INVALID_MODE: Select a recognized gateway mode.'}
    if($Action -in @('Repair','Uninstall') -and $GatewayMode -ne 'Preserve'){
        throw 'GATEWAY_ACTION_REFUSED: Repair and Uninstall preserve existing gateway settings; use a supported Modify transaction for capability changes.'
    }
    if($GatewayMode -ne 'External' -and $ExternalGatewayUrl.Length -ne 0){
        throw 'GATEWAY_INVALID_ENDPOINT: An external endpoint is permitted only with External mode.'
    }
    if($GatewayMode -eq 'External'){
        $uri=$null
        if(-not [Uri]::TryCreate($ExternalGatewayUrl,[UriKind]::Absolute,[ref]$uri) -or
           $uri.Scheme -cne 'https' -or -not $uri.Host -or $uri.UserInfo -or $uri.Query -or $uri.Fragment -or
           $ExternalGatewayUrl.Contains('\') -or $ExternalGatewayUrl -match '%(?:0[0-9a-f]|1[0-9a-f]|7f)' -or
           $ExternalGatewayUrl -match '[?#]'){
            throw 'GATEWAY_INVALID_ENDPOINT: Supply an absolute HTTPS endpoint without credentials, query, fragment, backslashes or encoded controls.'
        }
        # Never echo untrusted endpoint input in exceptions or blocked diagnostics.
    }

    $effectiveMode=if($GatewayMode -eq 'Preserve' -and $Action -eq 'Install'){'CoreOnly'}else{$GatewayMode}
    $stages=@()
    $blockers=@()
    $status=if($effectiveMode -eq 'Preserve'){'Preserved'}else{'NotSelected'}
    if($effectiveMode -eq 'External'){
        $status='AwaitingAdminPairing'
    }elseif($effectiveMode -eq 'LocalManagedWsl'){
        $status='Blocked'
        $blockers=@('LOCAL_GATEWAY_UNQUALIFIED: A supported Windows WSL owner/bootstrap and pinned compatible dependency manifest are unresolved. The measured SYSTEM owner returned WSL_E_LOCAL_SYSTEM_NOT_SUPPORTED. Automatic provisioning is unavailable; no prerequisites or core changes were started. Choose CoreOnly or return after owner/runtime qualification. Manual prerequisite installation does not complete this mode.')
        $stages=@('platform-owner-and-capacity','verified-dependency-acquisition','windows-features-and-wsl','protected-reboot-resume','owned-distro-import','java-and-tomcat','matching-webapp-and-json-auth','guacd-and-native-dependencies','protected-pairing-and-private-proxy','owned-runtime-lifecycle','real-guest-and-disconnect-validation')
    }
    $steps=@(foreach($stage in $stages){[pscustomobject]@{id=$stage;state='NotExecuted';automatic=$true}})
    # Null identities are deliberately unresolved, never valid acquisition input.
    $dependencies=@()
    if($effectiveMode -eq 'LocalManagedWsl'){
        $dependencies=@(foreach($component in @('WindowsFeatures','WSL','LinuxDistribution','Java','Tomcat','GuacamoleWebapp','GuacamoleJsonAuth','Guacd','NativeDependencies')){
            [pscustomobject]@{component=$component;version=$null;origin=$null;sha256=$null;state='Unselected'}
        })
    }
    [pscustomobject]@{
        formatVersion=1;action=$Action;requestedMode=$GatewayMode;effectiveMode=$effectiveMode
        status=$status;installationAllowed=($blockers.Count -eq 0);gatewayReady=$false
        externalGatewayUrl=$(if($effectiveMode -eq 'External'){ConvertTo-HyperWatchExternalGatewayUrl $ExternalGatewayUrl}else{''})
        changesRuntimePolicy=($effectiveMode -eq 'External');requiresLocalWsl=($effectiveMode -eq 'LocalManagedWsl')
        execution='AdmissionOnly';stages=$steps;dependencies=$dependencies;blockers=$blockers
        ownership='No gateway resources adopted, created or removed by admission.'
        resume=$(if($effectiveMode -eq 'External'){'A core prerequisite restart binds the exact selected external endpoint. No external-host transaction is created.'}else{'Admission creates no gateway journal or resume authorization.'})
        rollback='No gateway mutation started; no gateway rollback claimed.'
        diagnostic=(New-HyperWatchGatewayDiagnostic $effectiveMode)
    }
}

function Assert-HyperWatchGatewaySetupAdmission {
    [CmdletBinding()]
    param($Action='Install', $GatewayMode='Preserve', $ExternalGatewayUrl='')
    $plan=Get-HyperWatchGatewaySetupPlan -Action $Action -GatewayMode $GatewayMode -ExternalGatewayUrl $ExternalGatewayUrl
    if(-not $plan.installationAllowed){
        $failure=[InvalidOperationException]::new(($plan.blockers -join ' '))
        $failure.Data['HyperWatchGatewayMode']=$plan.effectiveMode
        throw $failure
    }
    return $plan
}

function Get-HyperWatchGatewayBlockedResult {
    param([Parameter(Mandatory=$true)]$Exception)
    # Reconstruct source-owned messages from an allowlisted tag. Never serialize
    # arbitrary exception Data/message, operator endpoints or supplied receipts.
    if($Exception -isnot [InvalidOperationException] -or -not $Exception.Data.Contains('HyperWatchGatewayMode')){return $null}
    $mode=$Exception.Data['HyperWatchGatewayMode']
    if($mode -isnot [string] -or $mode -cne 'LocalManagedWsl'){return $null}
    $diagnostic=New-HyperWatchGatewayDiagnostic $mode
    [pscustomobject]@{formatVersion=1;kind='SetupAdmissionDiagnostic';ok=$false;result='BLOCKED';phase='GatewayAdmission';gatewayMode=$mode;coreStatus='NotStarted';gatewayStatus='Blocked';gatewayReady=$false;installationChangesStarted=$false;preparationStatus='NotExecuted';restartRequired=$false;resumeAvailable=$false;message=$diagnostic.message;nextAction=$diagnostic.nextAction}
}

function ConvertTo-HyperWatchExternalGatewayUrl {
    param([Parameter(Mandatory=$true)][string]$Value)
    $uri=$null
    if($Value.Length -gt 2048 -or $Value -match '[\x00-\x20\x7f\\?#]' -or
       $Value -match '%(?:0[0-9a-f]|1[0-9a-f]|7f)' -or
       -not [Uri]::TryCreate($Value,[UriKind]::Absolute,[ref]$uri) -or
       $uri.Scheme -cne 'https' -or -not $uri.Host -or $uri.UserInfo -or $uri.Query -or $uri.Fragment){
        throw 'GATEWAY_INVALID_ENDPOINT: Supply a bounded credential-free HTTPS endpoint without query, fragment or encoded controls.'
    }
    # Match the runtime URL contract: canonical host/port and one trailing slash.
    $builder=[UriBuilder]::new($uri);$builder.Host=$uri.IdnHost.ToLowerInvariant()
    return ($builder.Uri.AbsoluteUri -replace '/$','')
}

function Set-HyperWatchExternalGatewaySelectionBytes {
    param([Parameter(Mandatory=$true)][AllowEmptyCollection()][byte[]]$Bytes,
          [Parameter(Mandatory=$true)][string]$Endpoint,[Parameter(Mandatory=$true)][string]$Selection)
    $canonical=ConvertTo-HyperWatchExternalGatewayUrl $Endpoint
    if($Selection -cnotmatch '^[0-9a-f]{32}$'){throw 'GATEWAY_INVALID_SELECTION'}
    $encoding=[Text.UTF8Encoding]::new($false,$true)
    $text=$encoding.GetString($Bytes)
    $bom=$text.Length -gt 0 -and $text[0] -eq [char]0xFEFF
    if($bom){$text=$text.Substring(1)}
    $newline=[regex]::Match($text,'\r\n|\n|\r').Value
    if(-not $newline){$newline="`r`n"}
    foreach($entry in @(@('HYPERWATCH_EXTERNAL_GATEWAY_URL',$canonical),@('HYPERWATCH_EXTERNAL_GATEWAY_SELECTION',$Selection))){
        $pattern='(?im)^[ \t]*\$env:'+ $entry[0] +'[ \t]*=[^\r\n]*'
        $activeMatches=[regex]::Matches($text,$pattern)
        if($activeMatches.Count -gt 1){throw 'GATEWAY_DUPLICATE_SELECTION_LITERAL'}
        $literal='$env:'+ $entry[0] +" = '"+ $entry[1].Replace("'","''") +"'"
        if($activeMatches.Count -eq 1){
            # Substring replacement preserves all unrelated bytes and avoids regex replacement interpolation.
            $m=$activeMatches[0];$text=$text.Substring(0,$m.Index)+$literal+$text.Substring($m.Index+$m.Length)
        }else{
            if($text.Length -gt 0 -and -not $text.EndsWith("`r") -and -not $text.EndsWith("`n")){$text+=$newline}
            $text+=$literal+$newline
        }
    }
    if($bom){$text=([string][char]0xFEFF)+$text}
    return ,$encoding.GetBytes($text)
}

Export-ModuleMember -Function Get-HyperWatchGatewaySetupPlan,Assert-HyperWatchGatewaySetupAdmission,Get-HyperWatchGatewayBlockedResult,ConvertTo-HyperWatchExternalGatewayUrl,Set-HyperWatchExternalGatewaySelectionBytes
