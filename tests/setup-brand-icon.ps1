# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([string]$CheckFormExe='')
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\Modules\Microsoft.PowerShell.Utility')
if($CheckFormExe){
    $assembly=[Reflection.Assembly]::LoadFrom($CheckFormExe)
    $form=[Activator]::CreateInstance($assembly.GetType('HyperWatch.Setup.SetupForm'))
    try{
        if(-not $form.ShowIcon -or -not $form.Icon){throw 'Setup window has no visible native icon'}
        $expected=[Drawing.Icon]::ExtractAssociatedIcon($CheckFormExe)
        $actualBitmap=$form.Icon.ToBitmap();$expectedBitmap=$expected.ToBitmap()
        try{
            if($actualBitmap.Size -ne $expectedBitmap.Size){throw 'Setup form icon dimensions differ from executable icon'}
            for($x=0;$x -lt $actualBitmap.Width;$x++){for($y=0;$y -lt $actualBitmap.Height;$y++){
                if($actualBitmap.GetPixel($x,$y) -ne $expectedBitmap.GetPixel($x,$y)){throw 'Setup form icon differs from branded executable icon'}
            }}
        }finally{$actualBitmap.Dispose();$expectedBitmap.Dispose();$expected.Dispose()}
    }finally{$form.Dispose()}
    'FORM_ICON_PASS'
    return
}
$root=Split-Path $PSScriptRoot -Parent
Import-Module (Join-Path $root 'scripts\HyperWatch.SetupIcon.psm1') -Force
$fixture=Join-Path ([IO.Path]::GetTempPath()) ('hw-setup-icon-'+[Guid]::NewGuid().ToString('N'))
$source=Join-Path $root 'installer\HyperWatch.Setup.cs'
$logo=Join-Path $root 'public\assets\hyperwatch-mark-64.png'
$icon=Join-Path $root 'installer\HyperWatch.Setup.ico'
$csc=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
New-Item -ItemType Directory -Path $fixture|Out-Null
$cases=0
try{
    $icoBytes=[IO.File]::ReadAllBytes($icon)
    $png=[IO.File]::ReadAllBytes($logo)
    if($icoBytes.Length -ne 22+$png.Length -or [Convert]::ToBase64String($icoBytes,22,$png.Length) -ne [Convert]::ToBase64String($png)){throw 'Visual fixture icon differs from reviewed product logo'};$cases++
    foreach($variant in @('generic','branded')){
        $exe=Join-Path $fixture ($variant+'.exe')
        $args=@('/nologo','/target:winexe','/define:HYPERWATCH_VISUAL_TEST',('/out:'+$exe),'/reference:System.dll','/reference:System.Core.dll','/reference:System.Drawing.dll','/reference:System.Security.dll','/reference:System.Web.Extensions.dll','/reference:System.Windows.Forms.dll',('/win32manifest:'+(Join-Path $root 'installer\HyperWatch.Setup.manifest')))
        if($variant -eq 'branded'){$args+=('/win32icon:'+$icon)}
        $output=@(& $csc @args $source (Join-Path $root 'services\OwnedProcess.cs') 2>&1)
        if($LASTEXITCODE -ne 0){throw ('Setup icon fixture compile failed: '+($output -join ' '))}
        $rejected=$false
        try{Assert-HyperWatchSetupIcon -ExecutablePath $exe -LogoPath $logo}catch{if($variant -eq 'branded'){throw};$rejected=$true}
        if($variant -eq 'generic' -and -not $rejected){throw 'Generic Windows application icon was accepted'};$cases++
        if($variant -eq 'branded'){
            $nativePowerShell=Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
            $formProof=@(& $nativePowerShell -NoProfile -NonInteractive -File $PSCommandPath -CheckFormExe $exe)
            if($LASTEXITCODE -ne 0 -or $formProof -notcontains 'FORM_ICON_PASS'){throw 'Production form icon check failed'}
            $cases++
            $wrongLogo=Join-Path $fixture 'different-logo.png';[IO.File]::WriteAllBytes($wrongLogo,[byte[]]@(1,2,3))
            $rejected=$false
            try{Assert-HyperWatchSetupIcon -ExecutablePath $exe -LogoPath $wrongLogo}catch{$rejected=$true}
            if(-not $rejected){throw 'Different icon payload was accepted'};$cases++
        }
    }
    @{verdict='PASS';cases=$cases;nativeResourcesChecked=$true;productionFormIconChecked=$true}|ConvertTo-Json -Compress
}finally{
    if((Split-Path $fixture -Parent) -ne ([IO.Path]::GetTempPath()).TrimEnd('\')){throw 'Fixture cleanup escaped temporary directory'}
    Remove-Item -LiteralPath $fixture -Recurse -Force
}
