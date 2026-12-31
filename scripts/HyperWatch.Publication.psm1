# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Protected IIS metadata only. Managed Core independently validates supported
# origins and native qualification; recording localhost does not enable it.
Set-StrictMode -Version 2.0

function ConvertTo-HyperWatchPublicationOrigin {
    param([Parameter(Mandatory=$true)][string]$Origin)
    $uri=$null
    if(-not [Uri]::TryCreate($Origin,[UriKind]::Absolute,[ref]$uri) -or $uri.Scheme -cne 'https' -or
       -not $uri.IsDefaultPort -or $uri.Port -ne 443 -or $uri.UserInfo -or $uri.Query -or $uri.Fragment -or
       $uri.AbsolutePath -cne '/' -or $Origin.Length -gt 261){throw 'HyperWatch publication origin is invalid.'}
    $hostName=$uri.DnsSafeHost.ToLowerInvariant()
    if($hostName.Length -gt 253 -or $hostName.Contains('..') -or
       $hostName -cnotmatch '\A[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\z' -or
       [Uri]::CheckHostName($hostName) -eq [UriHostNameType]::Unknown){throw 'HyperWatch publication host is invalid.'}
    $canonical='https://'+$hostName
    if(-not [string]::Equals($Origin,$canonical,[StringComparison]::Ordinal)){throw 'HyperWatch publication origin must be canonical HTTPS on port 443.'}
    return $canonical
}

function New-HyperWatchPublicationOrigin {
    param([Parameter(Mandatory=$true)][string]$HostName)
    if(-not [string]::Equals($HostName,$HostName.Trim(),[StringComparison]::Ordinal)){throw 'HyperWatch publication host is invalid.'}
    return ConvertTo-HyperWatchPublicationOrigin ('https://'+$HostName.ToLowerInvariant())
}

function Set-HyperWatchPublicationOriginLines {
    param([Parameter(Mandatory=$true)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Lines,[Parameter(Mandatory=$true)][string]$Origin)
    $canonical=ConvertTo-HyperWatchPublicationOrigin $Origin
    $result=New-Object 'System.Collections.Generic.List[string]'
    $found=$false
    foreach($line in $Lines){
        if($line -match '^\s*\$env:HYPERWATCH_PUBLIC_ORIGIN\b'){
            $assignment=[regex]::Match($line,'^\s*\$env:HYPERWATCH_PUBLIC_ORIGIN\s*=\s*''(?:[^'']|'''')*''\s*(?<comment>#.*)?$',[Text.RegularExpressions.RegexOptions]::IgnoreCase)
            if($found -or -not $assignment.Success){
                throw 'HyperWatch publication config assignment is invalid or duplicated.'
            }
            $found=$true
            $suffix=if($assignment.Groups['comment'].Success){' '+$assignment.Groups['comment'].Value}else{''}
            $result.Add('$env:HYPERWATCH_PUBLIC_ORIGIN = '''+$canonical+''''+$suffix)
        }else{$result.Add($line)}
    }
    if(-not $found){$result.Add('$env:HYPERWATCH_PUBLIC_ORIGIN = '''+$canonical+'''')}
    return $result.ToArray()
}

function Test-HyperWatchPublicationBytesEqual {
    param([byte[]]$First,[byte[]]$Second)
    if($null -eq $First -or $null -eq $Second -or $First.Length -ne $Second.Length){return $false}
    for($i=0;$i -lt $First.Length;$i++){if($First[$i] -ne $Second[$i]){return $false}}
    return $true
}

function Set-HyperWatchPublicationOriginBytes {
    param([Parameter(Mandatory=$true)][AllowEmptyCollection()][byte[]]$Bytes,[Parameter(Mandatory=$true)][string]$Origin)
    $encoding=[Text.UTF8Encoding]::new($false,$true)
    $text=$encoding.GetString($Bytes)
    $bom=$text.Length -gt 0 -and $text[0] -eq [char]0xFEFF
    if($bom){$text=$text.Substring(1)}
    # Preserve every unrelated byte, BOM and line separator. PS5's default
    # Get-Content encoding is not suitable for a no-BOM UTF-8 config.
    $parts=[regex]::Split($text,'(\r\n|\n|\r)')
    $lines=New-Object 'System.Collections.Generic.List[string]'
    for($i=0;$i -lt $parts.Length;$i+=2){$lines.Add($parts[$i])}
    $updated=@(Set-HyperWatchPublicationOriginLines -Lines $lines.ToArray() -Origin $Origin)
    if($updated.Count -eq $lines.Count){
        for($i=0;$i -lt $parts.Length;$i+=2){$parts[$i]=$updated[$i/2]}
        $result=$parts -join ''
    }else{
        $newline=[regex]::Match($text,'\r\n|\n|\r').Value
        if(-not $newline){$newline="`r`n"}
        $separator=if($text.Length -gt 0 -and -not $text.EndsWith("`r") -and -not $text.EndsWith("`n")){$newline}else{''}
        $result=$text+$separator+$updated[-1]+$newline
    }
    if($bom){$result=([string][char]0xFEFF)+$result}
    return ,$encoding.GetBytes($result)
}

function Restore-HyperWatchPublicationConfigBytes {
    param([Parameter(Mandatory=$true)][string]$Path,[Parameter(Mandatory=$true)][AllowEmptyCollection()][byte[]]$Original,
          [Parameter(Mandatory=$true)][scriptblock]$ProveOffline,[Parameter(Mandatory=$true)][scriptblock]$ProveConfig)
    $null=& $ProveOffline
    $null=& $ProveConfig
    [IO.File]::WriteAllBytes($Path,$Original)
    $null=& $ProveOffline
    $null=& $ProveConfig
    if(-not (Test-HyperWatchPublicationBytesEqual ([IO.File]::ReadAllBytes($Path)) $Original)){
        throw 'HyperWatch publication config byte rollback could not be verified; runtime must remain stopped.'
    }
}

Export-ModuleMember -Function ConvertTo-HyperWatchPublicationOrigin,New-HyperWatchPublicationOrigin,Set-HyperWatchPublicationOriginLines,Set-HyperWatchPublicationOriginBytes,Test-HyperWatchPublicationBytesEqual,Restore-HyperWatchPublicationConfigBytes
