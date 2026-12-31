# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

Set-StrictMode -Version 2.0

function Test-HyperWatchProcessControlVariable {
    param([string]$Name)

    if($Name -in @(
        'NODE_ENV',
        'HYPERWATCH_CONFIG_PATH',
        'HYPERWATCH_MANAGED_RUNTIME',
        'HYPERWATCH_RUNTIME_ACCOUNT',
        'HYPERWATCH_RUNTIME_SID',
        'HYPERWATCH_INSTALL_TEST_MODE',
        'HYPERWATCH_ALLOW_OFFLINE_RESTORE',
        'HYPERWATCH_EXTERNAL_BOOTSTRAP_READY',
        'HYPERWATCH_SECRET_KEY',
        'HYPERWATCH_BREAKGLASS_ENABLED',
        'HYPERWATCH_BREAKGLASS_USER',
        'HYPERWATCH_BREAKGLASS_PASSWORD',
        'HYPERWATCH_GUACAMOLE_JSON_SECRET'
    )){ return $true }

    if($Name -match '^HYPERWATCH_TEST_' -or
       $Name -match '^HYPERWATCH_.*_TEST(?:_|$)' -or
       $Name -match '^HYPERWATCH_.*_INJECT(?:_|$)'){
        return $true
    }
    return $false
}

function Import-HyperWatchLiteralEnvConfig {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "HyperWatch configuration file not found: $Path"
    }

    # Parse and validate the entire file before mutating process state. A malformed
    # later line must not leave a partially applied environment behind.
    $parsed=[ordered]@{}
    $lineNumber=0
    # Setup also writes this file as UTF-8 without a mark, which Get-Content reads
    # in the ANSI code page. Core then looks for its own folder under another name.
    foreach($rawLine in @(Get-Content -LiteralPath $Path -Encoding UTF8 -ErrorAction Stop)) {
        $lineNumber++
        $line=[string]$rawLine
        if($lineNumber -eq 1){$line=$line.TrimStart([char]0xFEFF)}
        $trimmed=$line.Trim()
        if([string]::IsNullOrWhiteSpace($trimmed) -or $trimmed.StartsWith('#')){continue}

        $match=[regex]::Match(
            $line,
            '^\s*\$env:([A-Za-z_][A-Za-z0-9_]*)\s*=\s*''((?:''''|[^''])*)''\s*(?:#.*)?$'
        )
        if(-not $match.Success){
            throw "HyperWatch config line $lineNumber is not a safe literal environment assignment."
        }

        $name=[string]$match.Groups[1].Value
        $canonical=$name.ToUpperInvariant()
        if($canonical -ne 'PORT' -and $canonical -ne 'NODE_ENV' -and $canonical -notmatch '^HYPERWATCH_[A-Z0-9_]+$'){
            throw "HyperWatch config line $lineNumber uses unsupported environment variable $name."
        }
        if($parsed.Contains($canonical)){
            throw "HyperWatch config contains duplicate active assignment for $canonical."
        }

        $parsed[$canonical]=([string]$match.Groups[2].Value).Replace("''","'")
    }

    # Host config is authoritative for runtime settings. Remove inherited
    # HYPERWATCH_* and PORT values that are not explicit process-control/test
    # channels so machine/user environment cannot silently supply a missing
    # production setting (for example AUTH_MODE, DATA_DIR, NODE_EXE, or PORT).
    $clearNames=[System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($key in @([Environment]::GetEnvironmentVariables([EnvironmentVariableTarget]::Process).Keys)){
        $name=[string]$key
        if(($name -eq 'PORT' -or $name -match '^HYPERWATCH_') -and -not(Test-HyperWatchProcessControlVariable $name)){
            [void]$clearNames.Add($name)
        }
    }
    foreach($name in @($parsed.Keys)){
        if($name -ne 'NODE_ENV' -and -not(Test-HyperWatchProcessControlVariable $name)){
            [void]$clearNames.Add([string]$name)
        }
    }

    $touched=[System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($name in @($clearNames)){[void]$touched.Add([string]$name)}
    foreach($name in @($parsed.Keys)){[void]$touched.Add([string]$name)}

    $previous=@{}
    foreach($name in @($touched)){
        $previous[$name]=[Environment]::GetEnvironmentVariable($name,[EnvironmentVariableTarget]::Process)
    }

    try {
        foreach($name in @($clearNames)){
            [Environment]::SetEnvironmentVariable($name,$null,[EnvironmentVariableTarget]::Process)
        }
        foreach($entry in $parsed.GetEnumerator()){
            [Environment]::SetEnvironmentVariable([string]$entry.Key,[string]$entry.Value,[EnvironmentVariableTarget]::Process)
        }
    } catch {
        $failure=$_.Exception
        foreach($name in @($touched)){
            $prior=$previous[$name]
            [Environment]::SetEnvironmentVariable(
                $name,
                $(if($null -eq $prior){$null}else{[string]$prior}),
                [EnvironmentVariableTarget]::Process
            )
        }
        throw $failure
    }

    return @($parsed.Keys | Sort-Object)
}

Export-ModuleMember -Function Import-HyperWatchLiteralEnvConfig
