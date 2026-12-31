# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [Parameter(Mandatory)][string]$Node22Path,
    [Parameter(Mandatory)][string]$Node24Path,
    [Parameter(Mandatory)][string]$PythonPath,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidateRange(1,8)][int]$TestConcurrency=1,
    [ValidateRange(60,7200)][int]$NodeTimeoutSeconds=1800,
    [ValidateRange(60,7200)][int]$PythonTimeoutSeconds=900,
    [ValidateRange(10,1000)][double]$MinimumFreeGiB=10,
    [string]$PythonVersion='3.13.12',
    [switch]$Resume
)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Validation.psm1') -Force
$source=(Resolve-Path (Split-Path -Parent $PSScriptRoot)).Path
$output=[IO.Path]::GetFullPath($OutputDirectory)
if($output -eq $source -or $output.StartsWith($source.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)){
    throw 'Use an evidence directory outside source'
}
if((Test-Path -LiteralPath $output) -and -not $Resume){throw 'Existing evidence requires explicit Resume'}
if($Resume -and -not(Test-Path -LiteralPath $output -PathType Container)){throw 'No evidence to resume'}
foreach($runtime in @($Node22Path,$Node24Path,$PythonPath)){
    if(-not [IO.Path]::IsPathRooted($runtime) -or -not(Test-Path -LiteralPath $runtime -PathType Leaf)){throw 'Use explicit installed executable paths'}
}
if($PythonVersion -notmatch '\A3\.[0-9]+\.[0-9]+\z'){throw 'Specify the reviewed Python version'}
[IO.Directory]::CreateDirectory($output)|Out-Null
# Kept as a named adapter for existing native argument/exit regressions.
function Invoke-Check([string]$Name,[string]$Executable,[string[]]$Arguments){
    $entry=Invoke-HyperWatchValidationCheck -Name $Name -Executable $Executable -Arguments $Arguments -Source $source -Output $output
    $results.Add($entry)
}
$originalPolicyPython=$env:HYPERWATCH_PUBLIC_POLICY_PYTHON;$env:HYPERWATCH_PUBLIC_POLICY_PYTHON=$PythonPath
$originalTemp=$env:TEMP;$originalTmp=$env:TMP;$originalOptions=$env:NODE_OPTIONS;$originalPath=$env:PATH
$env:TEMP=Join-Path $output 'work';$env:TMP=$env:TEMP
[IO.Directory]::CreateDirectory($env:TEMP)|Out-Null
$env:NODE_OPTIONS='--max-old-space-size=512'
$env:PATH=(Split-Path -Parent $Node24Path)+';'+$env:PATH
try{
    $identity=Get-HyperWatchValidationIdentity $source
    if($Resume){
        $retained=Get-Content -LiteralPath (Join-Path $output 'source-sha256.json') -Raw|ConvertFrom-Json
        if(($retained|ConvertTo-Json -Depth 4 -Compress) -cne ($identity.manifest|ConvertTo-Json -Depth 4 -Compress)){throw 'Retained source manifest differs'}
    }else{Write-HyperWatchValidationJson (Join-Path $output 'source-sha256.json') $identity.manifest}
    $powershell=Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $plan=@(
        @{name='tool-node22';exe=$Node22Path;args=@('--version');expectedOutput='v22.23.5';timeoutSeconds=10;dependsOn=@();heavy=$false},
        @{name='tool-node24';exe=$Node24Path;args=@('--version');expectedOutput='v24.24.0';timeoutSeconds=10;dependsOn=@();heavy=$false},
        @{name='tool-python';exe=$PythonPath;args=@('--version');expectedOutput=('Python '+$PythonVersion);timeoutSeconds=10;dependsOn=@();heavy=$false}
    )
    foreach($runtime in @(@{name='node22';path=$Node22Path},@{name='node24';path=$Node24Path})){
        $plan+=@{name=($runtime.name+'-tests');exe=$runtime.path;args=@('--test',('--test-concurrency='+$TestConcurrency),'tests/*.test.mjs');timeoutSeconds=$NodeTimeoutSeconds;dependsOn=@('tool-'+$runtime.name);heavy=$true}
        $plan+=@{name=($runtime.name+'-smoke');exe=$runtime.path;args=@('tests/smoke.mjs');timeoutSeconds=300;dependsOn=@('tool-'+$runtime.name);heavy=$false}
    }
    $plan+=@{name='gateway-python';exe=$PythonPath;args=@('-I','-B','-m','unittest','discover','-s','tests','-p','test_gateway_*.py');timeoutSeconds=$PythonTimeoutSeconds;dependsOn=@('tool-python');heavy=$true}
    $plan+=@{name='powershell';exe=$powershell;args=@('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File','tests/powershell-validate.ps1');timeoutSeconds=900;dependsOn=@();heavy=$true}
    $plan+=@{name='disclosure-review';exe=$powershell;args=@('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File','scripts/Test-HyperWatchPublicReadiness.ps1');timeoutSeconds=300;dependsOn=@();heavy=$false}
    $report=Invoke-HyperWatchValidationPlan -Plan $plan -Source $source -Output $output -Identity $identity -ReadIdentity {Get-HyperWatchValidationIdentity $source} -Resume:$Resume -MinimumFreeGiB $MinimumFreeGiB
    Write-HyperWatchValidationJson (Join-Path $output 'local-results.json') $report
    $report.checks|ForEach-Object{Write-Output ($_.name+': '+$_.status)}
    if($report.status -ne 'PASS_LOCAL_PROFILE_ONLY'){exit 1}
}finally{$env:HYPERWATCH_PUBLIC_POLICY_PYTHON=$originalPolicyPython;$env:TEMP=$originalTemp;$env:TMP=$originalTmp;$env:NODE_OPTIONS=$originalOptions;$env:PATH=$originalPath}
