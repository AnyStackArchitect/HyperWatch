# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [Parameter(Mandatory=$true)]
    [string]$OutputPath,
    [ValidateSet(0,96,120,144)][int]$NativeDpi=0
)

$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest

# A Windows service executes in Session 0 and cannot prove native WinForms
# pixels. Fail early and explicitly instead of rendering blank input controls.
$OutputPath=[IO.Path]::GetFullPath($OutputPath)
if(Test-Path -LiteralPath $OutputPath){throw 'Visual evidence directory already exists; refusing to overwrite diagnostics.'}
New-Item -ItemType Directory -Path $OutputPath | Out-Null
$Root=Split-Path -Parent $PSScriptRoot
$visualSession=[Diagnostics.Process]::GetCurrentProcess().SessionId
function Read-VisualSource([string]$Object){
    $raw=& git -c "safe.directory=$Root" -C $Root rev-parse --verify $Object
    if($LASTEXITCODE -ne 0 -or [string]$raw -notmatch '^[a-f0-9]{40}$'){throw 'BLOCKED: Visual source provenance is unverifiable.'}
    return ([string]$raw).Trim()
}
$commit=Read-VisualSource 'HEAD^{commit}'
$tree=Read-VisualSource ($commit+'^{tree}')
function Assert-VisualClean {
    $dirty=& git -c "safe.directory=$Root" -C $Root status --porcelain
    if($LASTEXITCODE -ne 0 -or @($dirty).Count){throw 'BLOCKED: Visual checkout is dirty or status is unverifiable.'}
}
Assert-VisualClean
if($env:GITHUB_ACTIONS -eq 'true' -and ($env:GITHUB_SHA -notmatch '^[a-f0-9]{40}$' -or $commit -ne $env:GITHUB_SHA)){throw 'BLOCKED: Visual checkout does not match GITHUB_SHA.'}
$identity=@{commit=$commit;tree=$tree;runId=$env:GITHUB_RUN_ID;attempt=$env:GITHUB_RUN_ATTEMPT;sessionId=$visualSession;userInteractive=[Environment]::UserInteractive;runner=$env:RUNNER_NAME}
$identity | ConvertTo-Json | Set-Content (Join-Path $OutputPath 'identity.json') -Encoding UTF8
if($visualSession -eq 0 -or -not [Environment]::UserInteractive){
    'BLOCKED: No interactive desktop is available.' | Set-Content (Join-Path $OutputPath 'preflight-error.txt')
    throw 'BLOCKED: Real HyperWatch Setup screenshots require a logged-in unlocked interactive Windows desktop. Run the dedicated HyperWatch-Interactive runner with run.cmd, not as a Windows service.'
}
$elevated=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if(-not $elevated){
    'BLOCKED: The normal Setup manifest requires administrator elevation. Approve UAC when starting the dedicated desktop runner as administrator.' | Set-Content (Join-Path $OutputPath 'preflight-error.txt')
    throw 'BLOCKED: Start the dedicated interactive runner as administrator in the logged-in desktop; the normal installer manifest requires elevation.'
}

$Root=Split-Path -Parent $PSScriptRoot
$Source=Join-Path $Root 'installer\HyperWatch.Setup.cs'
$Manifest=Join-Path $Root 'installer\HyperWatch.Setup.manifest'
if(-not(Test-Path -LiteralPath $Source -PathType Leaf)){throw 'HyperWatch Setup source is missing.'}
if(-not(Test-Path -LiteralPath $Manifest -PathType Leaf)){throw 'HyperWatch Setup manifest is missing.'}

$candidates=@(
    (Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'),
    (Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe')
)
$csc=$candidates | Where-Object {Test-Path -LiteralPath $_ -PathType Leaf} | Select-Object -First 1
if(-not $csc){throw 'The .NET Framework C# compiler is unavailable for Setup visual proof.'}

$TempRoot=Join-Path $env:RUNNER_TEMP ('hyperwatch-setup-visual-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TempRoot -Force | Out-Null
$Exe=Join-Path $TempRoot 'HyperWatch-Setup-Visual.exe'

try{
    $compileArgs=@(
        '/nologo',
        '/target:exe',
        '/optimize+',
        '/define:HYPERWATCH_VISUAL_TEST',
        ('/out:'+ $Exe),
        '/reference:System.dll',
        '/reference:System.Core.dll',
        '/reference:System.Drawing.dll',
        '/reference:System.Security.dll',
        '/reference:System.Web.Extensions.dll',
        '/reference:System.Windows.Forms.dll',
        ('/win32manifest:'+ $Manifest),
        ('/win32icon:'+ (Join-Path $Root 'installer\HyperWatch.Setup.ico')),
        $Source
        (Join-Path $Root 'services\OwnedProcess.cs')
    )
    & $csc @compileArgs
    if($LASTEXITCODE -ne 0){throw 'The Step 12 visual-proof Setup build failed to compile.'}
    if(-not(Test-Path -LiteralPath $Exe -PathType Leaf)){throw 'The Step 12 visual-proof Setup executable was not created.'}

    $env:HYPERWATCH_VISUAL_PROOF='true'
    $savedErrorPreference=$ErrorActionPreference
    try{
        $ErrorActionPreference='Continue'
        if($NativeDpi){
            & $Exe --capture-native-visual $OutputPath $NativeDpi *> (Join-Path $OutputPath 'capture-console.log')
        }else{
            & $Exe --capture-visual $OutputPath *> (Join-Path $OutputPath 'capture-console.log')
        }
        $exitCode=$LASTEXITCODE
    }finally{$ErrorActionPreference=$savedErrorPreference}
    if($exitCode -eq 2){
        if(Test-Path (Join-Path $OutputPath 'visual-proof.json')){Get-Content (Join-Path $OutputPath 'visual-proof.json') -Raw | Set-Content (Join-Path $OutputPath 'preflight-error.txt')}
        Write-Host 'STEP12_INSTALLER_VISUAL_PROOF=BLOCKED'
        exit 2
    }
    if($exitCode -ne 0 -and $exitCode -ne 2){throw ('The Step 12 visual-proof renderer failed with exit code '+$exitCode+'.')}

    $proofPath=Join-Path $OutputPath 'visual-proof.json'
    if(-not(Test-Path -LiteralPath $proofPath -PathType Leaf)){throw 'The Step 12 visual-proof manifest is missing.'}
    $proof=Get-Content -LiteralPath $proofPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    if([string]$proof.verdict -ne 'PASS' -and -not($exitCode -eq 2 -and [string]$proof.verdict -eq 'BLOCKED')){
        $detail=@($proof.errors) -join ' | '
        throw ('The Step 12 installer visual proof did not pass: '+$detail)
    }

    $pngs=@(Get-ChildItem -LiteralPath $OutputPath -File -Filter '*.png')
    $scales=@(if($NativeDpi){[string]($NativeDpi*100/96)}else{'100';'125';'150'})
    $expectedImages=54*$scales.Count
    if($pngs.Count -ne $expectedImages){throw ('Expected '+$expectedImages+' Step 12 Setup proof images; found '+$pngs.Count+'.')}

    foreach($scale in $scales){
        $count=@($pngs | Where-Object {$_.Name -like ('setup-'+$scale+'-*.png')}).Count
        if($count -ne 27){throw ('Expected 27 Step 12 Setup proof images at '+$scale+'%; found '+$count+'.')}
        $constrainedCount=@($pngs | Where-Object {$_.Name -like ('setup-1366x768-'+$scale+'-*.png')}).Count
        if($constrainedCount -ne 27){throw ('Expected 27 constrained 1366x768 proof images at '+$scale+'%; found '+$constrainedCount+'.')}
    }
    $constrained=@($pngs | Where-Object {$_.Name -like 'setup-1366x768-*.png'}).Count
    if($constrained -ne 27*$scales.Count){throw ('Expected '+(27*$scales.Count)+' constrained 1366x768 proof images; found '+$constrained+'.')}

    Add-Type -AssemblyName System.Drawing
    foreach($file in $pngs){
        $image=[Drawing.Image]::FromFile($file.FullName)
        try{
            if($image.Width -lt 800 -or $image.Height -lt 600){
                throw ('Rendered installer proof is unexpectedly small: '+$file.Name+' '+$image.Width+'x'+$image.Height+'.')
            }
            if($file.Name -like 'setup-1366x768-*' -and ($image.Width -ne 1366 -or $image.Height -ne 768)){
                throw ('Constrained installer proof has incorrect dimensions: '+$file.Name+' '+$image.Width+'x'+$image.Height+'.')
            }
        }finally{
            $image.Dispose()
        }
    }

    $measurements=@{}
    foreach($result in $proof.results){foreach($measurement in $result.dpiMeasurements){if($measurements.ContainsKey($measurement.name)){throw 'Duplicate physical capture measurement.'};$measurements[$measurement.name]=$measurement}}
    function New-PhysicalImageEntry($File,[string]$Prefix){
        $key=$Prefix+$File.Name
        if(-not $measurements.ContainsKey($key)){throw ('Missing per-image DPI measurement: '+$key)}
        return @{name=$File.Name;sha256=(Get-FileHash -LiteralPath $File.FullName -Algorithm SHA256).Hash.ToLowerInvariant();dpi=$measurements[$key];commit=$commit;tree=$tree;runId=$env:GITHUB_RUN_ID;attempt=$env:GITHUB_RUN_ATTEMPT}
    }
    @($pngs | ForEach-Object {New-PhysicalImageEntry $_ ''}) | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $OutputPath 'screenshot-index.json') -Encoding UTF8
    $logs=@(Get-ChildItem -LiteralPath (Join-Path $OutputPath 'expanded-logs') -File -Filter '*.png')
    if($logs.Count -ne 4*$scales.Count){throw 'All expanded log screenshots for the requested scales are required.'}
    @($logs | ForEach-Object {New-PhysicalImageEntry $_ 'expanded-logs/'}) | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $OutputPath 'expanded-log-index.json') -Encoding UTF8
    $scrolled=@(Get-ChildItem -LiteralPath (Join-Path $OutputPath 'below-fold') -File -Filter '*.png' -ErrorAction SilentlyContinue)
    ConvertTo-Json -Depth 10 -InputObject @($scrolled | ForEach-Object {New-PhysicalImageEntry $_ 'below-fold/'}) | Set-Content (Join-Path $OutputPath 'below-fold-index.json') -Encoding UTF8
    if((Read-VisualSource 'HEAD^{commit}') -ne $commit -or (Read-VisualSource 'HEAD^{tree}') -ne $tree){throw 'Visual source changed during capture.'}
    Assert-VisualClean
    & node (Join-Path $PSScriptRoot 'Verify-SetupVisualEvidence.mjs') $OutputPath $commit $tree $env:GITHUB_RUN_ID $env:GITHUB_RUN_ATTEMPT $NativeDpi
    if($LASTEXITCODE -ne 0){throw 'Independent physical DPI/image evidence reconciliation failed.'}
    Write-Host 'STEP12_INSTALLER_VISUAL_PROOF=PASS'
    Write-Host ('STEP12_INSTALLER_VISUAL_IMAGES='+$pngs.Count)
    Write-Host ('STEP12_INSTALLER_VISUAL_OUTPUT='+$OutputPath)
}finally{
    Remove-Item Env:HYPERWATCH_VISUAL_PROOF -ErrorAction SilentlyContinue
    if(Test-Path -LiteralPath $TempRoot){Remove-Item -LiteralPath $TempRoot -Recurse -Force -ErrorAction SilentlyContinue}
}
