# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [Parameter(Mandatory)][string]$CompilerRoot,
    [Parameter(Mandatory)][string]$OutputPath
)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if($PSVersionTable.PSEdition -cne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5){throw 'Compiler input capture requires Windows PowerShell 5.'}
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ReproduciblePackage.psm1') -Force
$CompilerRoot=[IO.Path]::GetFullPath($CompilerRoot).TrimEnd('\')
$programFiles=[Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles).TrimEnd('\')
if(-not $CompilerRoot.StartsWith($programFiles+'\Microsoft Visual Studio\',[StringComparison]::OrdinalIgnoreCase) -or -not $CompilerRoot.EndsWith('\MSBuild\Current\Bin\Roslyn',[StringComparison]::OrdinalIgnoreCase)){throw 'Use the installed protected Visual Studio Roslyn compiler directory.'}
$source=[IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot)).TrimEnd('\')
if(-not [IO.Path]::IsPathRooted($OutputPath)){throw 'Use an absolute private output path.'}
$output=[IO.Path]::GetFullPath($OutputPath)
if($output.StartsWith($source+'\',[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $output)){throw 'Compiler input manifest must be fresh and outside source.'}
function NoRedirect([string]$Path){$item=Get-Item -LiteralPath $Path -Force;for(;;){if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Redirected compiler input/output refused'};$parent=Split-Path -Parent $item.FullName;if(-not $parent -or $parent -ieq $item.FullName){break};$item=Get-Item -LiteralPath $parent -Force}}
NoRedirect $CompilerRoot;NoRedirect (Split-Path -Parent $output)
$referenceRoot=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFilesX86)) 'Reference Assemblies\Microsoft\Framework\.NETFramework\v4.8'
$rsp=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.rsp';NoRedirect $referenceRoot;NoRedirect $rsp
$defaults=@('mscorlib.dll')+@(Get-Content -LiteralPath $rsp|ForEach-Object{if($_ -match '^\s*/(?:r|reference):([^\s#]+)'){$matches[1].Trim('"')}})
$required=@('System.dll','System.Core.dll','System.Xml.dll','System.Web.dll','System.Configuration.dll','System.Security.dll','System.ServiceProcess.dll','System.Drawing.dll','System.Windows.Forms.dll','System.Web.Extensions.dll','System.DirectoryServices.Protocols.dll')
$seen=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$names=[string[]]@(foreach($name in @($defaults)+@($required)){if($seen.Add($name)){$name}});[Array]::Sort($names,[StringComparer]::Ordinal)
$compilerPaths=@(Get-ChildItem -LiteralPath $CompilerRoot -File -Recurse|ForEach-Object FullName)
if($compilerPaths.Count -gt 512){throw 'Compiler support inventory exceeds the reviewed bound.'}
$compilerFiles=@(foreach($path in (Get-HyperWatchOrdinalNames $compilerPaths)){NoRedirect $path;$file=Get-Item -LiteralPath $path;[ordered]@{path=$file.FullName.Substring($CompilerRoot.Length+1).Replace([char]92,[char]47);bytes=$file.Length;sha256=(Get-FileHash -LiteralPath $file.FullName).Hash.ToLowerInvariant()}})
if($compilerFiles.Count -gt 512){throw 'Compiler support inventory exceeds the reviewed bound.'}
$refs=@(foreach($name in $names){$p=Join-Path $referenceRoot $name;NoRedirect $p;$f=Get-Item -LiteralPath $p;[ordered]@{path=$name;bytes=$f.Length;sha256=(Get-FileHash -LiteralPath $p).Hash.ToLowerInvariant()}})
$runtime=@(foreach($folder in @('Framework64','Framework')){foreach($name in @('clr.dll','clrjit.dll','mscorlib.dll','System.dll','System.Core.dll','System.Xml.dll','System.Security.dll','System.Configuration.dll')){
    $p=Join-Path $env:WINDIR ('Microsoft.NET\'+$folder+'\v4.0.30319\'+$name);NoRedirect $p;$f=Get-Item -LiteralPath $p;[ordered]@{path=$p;bytes=$f.Length;sha256=(Get-FileHash -LiteralPath $p).Hash.ToLowerInvariant()}
}})
$m=[ordered]@{schema=1;profile='WindowsPowerShell5-NETFramework48-pinnedRoslyn-CSharp5-unsigned';compilerRoot=$CompilerRoot;compiler='csc.exe';compilerFiles=$compilerFiles;referenceRoot=$referenceRoot;references=$refs;defaultReferences=@($defaults|Select-Object -Unique);legacyResponseFile=[ordered]@{path=$rsp;sha256=(Get-FileHash -LiteralPath $rsp).Hash.ToLowerInvariant()};runtimeFiles=$runtime;requiredPowerShellEdition='Desktop';requiredPowerShellMajor=5;clrVersion=[Environment]::Version.ToString();targetFramework='v4.8'}
$data=[Text.UTF8Encoding]::new($false).GetBytes(($m|ConvertTo-Json -Depth 7)+"`n")
$stream=[IO.File]::Open($output,'CreateNew','Write','None');try{$stream.Write($data,0,$data.Length)}finally{$stream.Dispose()}
$hash=(Get-FileHash -LiteralPath $output).Hash.ToLowerInvariant()
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ReproduciblePackage.psm1') -Force
$null=Get-HyperWatchCompilerInputs $output $hash
[pscustomobject]@{manifestPath=$output;sha256=$hash;compilerFiles=$compilerFiles.Count;references=$refs.Count;runtimeFiles=$runtime.Count;status='CAPTURED_REVIEW_REQUIRED_NOT_A_BUILD'}|ConvertTo-Json
