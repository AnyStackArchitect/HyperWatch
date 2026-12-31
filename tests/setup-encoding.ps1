# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root=Split-Path $PSScriptRoot -Parent
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts\Build-HyperWatchPackage.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Build script parse failed'}
$read=$ast.Find({param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$SetupSourceText'},$true)
$fixture=Join-Path ([IO.Path]::GetTempPath()) ('hw-encoding-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixture|Out-Null
try{
    $SetupSource=Join-Path $fixture 'input.cs'
    $text=[IO.File]::ReadAllText((Join-Path $root 'installer\HyperWatch.Setup.cs'),[Text.Encoding]::UTF8)
    [IO.File]::WriteAllText($SetupSource,$text,[Text.UTF8Encoding]::new($false))
    . ([scriptblock]::Create($read.Extent.Text))
    if($SetupSourceText -cne $text){throw 'Production package binding corrupted BOM-less UTF-8 source'}
    $bound=Join-Path $fixture 'bound.cs'
    [IO.File]::WriteAllText($bound,$SetupSourceText,[Text.UTF8Encoding]::new($true))
    $exe=Join-Path $fixture 'setup.exe'
    $csc=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    $compile=@(& $csc /nologo /target:winexe ("/out:$exe") /reference:System.dll /reference:System.Core.dll /reference:System.Drawing.dll /reference:System.Security.dll /reference:System.Web.Extensions.dll /reference:System.Windows.Forms.dll $bound (Join-Path $root 'services\OwnedProcess.cs') 2>&1)
    if($LASTEXITCODE -ne 0){throw ($compile -join ' ')}
    # Load bytes so the fixture executable can be removed in this process.
    $assembly=[Reflection.Assembly]::Load([IO.File]::ReadAllBytes($exe))
    $form=$assembly.GetType('HyperWatch.Setup.SetupForm')
    $method=$form.GetMethod('ProgressStageText',[Reflection.BindingFlags]'NonPublic,Static')
    $actual=$method.Invoke($null,@('iis-https','Checking publication'))
    $expected='Configuring IIS and HTTPS '+[char]0x2014+' Checking publication'
    if($actual -cne $expected){throw 'Compiled production progress text is corrupted'}
    $type=$assembly.GetType('HyperWatch.Setup.CertificateItem')
    $item=[Runtime.Serialization.FormatterServices]::GetUninitializedObject($type)
    foreach($pair in @(@('Subject','fixture'),@('NotBefore',[DateTime]::Now.AddDays(-1)),@('NotAfter',[DateTime]::Now.AddDays(30)),@('Thumbprint','A'*40))){
        $type.GetField(('<'+$pair[0]+'>k__BackingField'),[Reflection.BindingFlags]'NonPublic,Instance').SetValue($item,$pair[1])
    }
    if(-not $item.ToString().Contains('Valid '+[char]0x00B7+' Expires')){throw 'Compiled production certificate text is corrupted'}
    [IO.File]::WriteAllBytes($SetupSource,[byte[]]@(0xFF,0xFF))
    $rejected=$false
    try{. ([scriptblock]::Create($read.Extent.Text))}catch{$rejected=$true}
    if(-not $rejected){throw 'Invalid UTF-8 was silently accepted'}
    @{verdict='PASS';cases=4;compiledProductionStrings=$true}|ConvertTo-Json -Compress
}finally{
    if((Split-Path $fixture -Parent) -ne ([IO.Path]::GetTempPath()).TrimEnd('\')){throw 'Fixture cleanup escaped temporary directory'}
    Remove-Item -LiteralPath $fixture -Recurse -Force
}
