# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

function Assert-HyperWatchBuildPath([string]$Path) {
    if(-not [IO.Path]::IsPathRooted($Path) -or $Path.StartsWith('\\')){throw 'Reproducible build inputs require a local absolute path.'}
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    for(;;){
        if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Redirected build input refused.'}
        $parent=Split-Path -Parent $item.FullName
        if(-not $parent -or $parent -ieq $item.FullName){break}
        $item=Get-Item -LiteralPath $parent -Force -ErrorAction Stop
    }
}
function Get-HyperWatchBuildTime([string]$UnixSeconds) {
    if($UnixSeconds -cnotmatch '\A[0-9]{1,12}\z'){throw 'Invalid source commit timestamp.'}
    return [DateTimeOffset]::FromUnixTimeSeconds([long]$UnixSeconds).UtcDateTime
}
function Get-HyperWatchZipTime([DateTime]$Time) {
    $utc=$Time.ToUniversalTime()
    $first=[DateTime]::SpecifyKind([DateTime]'1980-01-01',[DateTimeKind]::Utc)
    $last=[DateTime]::SpecifyKind([DateTime]'2107-12-31T23:59:58',[DateTimeKind]::Utc)
    if($utc -lt $first){$utc=$first};if($utc -gt $last){$utc=$last}
    return [DateTimeOffset]::new($utc.AddTicks(-($utc.Ticks % [TimeSpan]::TicksPerSecond)).AddSeconds(-($utc.Second % 2)))
}
function Get-HyperWatchCompilerInputs([string]$ManifestPath,[string]$ExpectedSha256) {
    if($ExpectedSha256 -cnotmatch '\A[a-f0-9]{64}\z'){throw 'Exact compiler-input manifest digest required.'}
    Assert-HyperWatchBuildPath $ManifestPath
    if((Get-Item -LiteralPath $ManifestPath).Length -gt 512KB -or (Get-FileHash -LiteralPath $ManifestPath).Hash.ToLowerInvariant() -cne $ExpectedSha256){throw 'Compiler-input manifest differs.'}
    $m=Get-Content -LiteralPath $ManifestPath -Raw|ConvertFrom-Json
    if($m.schema -ne 1 -or $m.requiredPowerShellEdition -cne 'Desktop' -or $m.requiredPowerShellMajor -ne 5 -or $PSVersionTable.PSEdition -cne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or [Environment]::Version.ToString() -cne $m.clrVersion -or $m.targetFramework -cne 'v4.8'){throw 'Reproducible compiler runtime profile differs.'}
    foreach($name in @('LIB','DOTNET_STARTUP_HOOKS','COR_ENABLE_PROFILING','COR_PROFILER','COMPLUS_Profiler','COMPLUS_ProfAPI_ProfilerCompatibilitySetting')){if([Environment]::GetEnvironmentVariable($name,'Process')){throw 'Inherited compiler loading override refused.'}}
    Assert-HyperWatchBuildPath $m.compilerRoot;Assert-HyperWatchBuildPath $m.referenceRoot
    $programFiles=[Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles).TrimEnd('\')
    $expectedReferences=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFilesX86)) 'Reference Assemblies\Microsoft\Framework\.NETFramework\v4.8'
    $compilerRoot=[IO.Path]::GetFullPath([string]$m.compilerRoot).TrimEnd('\')
    if(-not $compilerRoot.StartsWith($programFiles+'\Microsoft Visual Studio\',[StringComparison]::OrdinalIgnoreCase) -or -not $compilerRoot.EndsWith('\MSBuild\Current\Bin\Roslyn',[StringComparison]::OrdinalIgnoreCase) -or -not [string]::Equals([IO.Path]::GetFullPath([string]$m.referenceRoot).TrimEnd('\'),$expectedReferences.TrimEnd('\'),[StringComparison]::OrdinalIgnoreCase)){throw 'Compiler/reference inputs must use the fixed installed vendor roots.'}
    if($m.compiler -cne 'csc.exe' -or @($m.compilerFiles).Count -lt 3 -or @($m.compilerFiles).Count -gt 512 -or @($m.references).Count -lt 4 -or @($m.references).Count -gt 256 -or @($m.runtimeFiles).Count -lt 8 -or @($m.runtimeFiles).Count -gt 64){throw 'Compiler input inventory size differs.'}
    $inputs=New-Object 'System.Collections.Generic.List[object]'
    $refMap=New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach($group in @(@{root=$m.compilerRoot;entries=$m.compilerFiles;refs=$false},@{root=$m.referenceRoot;entries=$m.references;refs=$true})){
        $seen=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach($entry in $group.entries){
            $relative=([string]$entry.path).Replace([char]92,[char]47)
            if($relative -match '(^|[/\\])\.\.?([/\\]|$)|[:\r\n]' -or [IO.Path]::IsPathRooted($relative) -or -not $seen.Add($relative)){throw 'Unsafe or duplicate compiler input.'}
            if($group.refs -and [IO.Path]::GetFileName($relative) -cne $relative){throw 'Reference input must be a leaf name.'}
            $path=Join-Path $group.root $relative;Assert-HyperWatchBuildPath $path
            if($entry.sha256 -cnotmatch '\A[a-f0-9]{64}\z' -or $entry.bytes -lt 1 -or $entry.bytes -gt 128MB -or (Get-Item -LiteralPath $path).Length -ne $entry.bytes -or (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant() -cne $entry.sha256){throw 'Pinned compiler/reference bytes differ.'}
            $inputs.Add(@{path=$path;sha256=$entry.sha256})
            if($group.refs){$refMap.Add($relative,$path)}
        }
        if(-not $group.refs){
            $actual=@(Get-ChildItem -LiteralPath $group.root -File -Recurse)
            if($actual.Count -ne $seen.Count){throw 'Compiler support inventory changed.'}
            foreach($file in $actual){if(-not $seen.Contains($file.FullName.Substring($group.root.Length+1).Replace([char]92,[char]47))){throw 'Unknown compiler support file.'}}
            foreach($required in @('csc.exe','csc.exe.config','Microsoft.CodeAnalysis.dll','Microsoft.CodeAnalysis.CSharp.dll')){if(-not $seen.Contains($required)){throw 'Required compiler support input missing.'}}
        }
    }
    $runtimeSeen=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach($entry in @($m.runtimeFiles)+@($m.legacyResponseFile)){
        $runtimePath=[IO.Path]::GetFullPath([string]$entry.path)
        $allowed=@('Framework','Framework64'|ForEach-Object {(Join-Path $env:WINDIR ('Microsoft.NET\'+$_+'\v4.0.30319')).TrimEnd('\')+'\'})
        if(-not @($allowed|Where-Object {$runtimePath.StartsWith($_,[StringComparison]::OrdinalIgnoreCase)}).Count -or -not $runtimeSeen.Add($runtimePath)){throw 'Compiler runtime input is outside fixed framework roots or duplicated.'}
        Assert-HyperWatchBuildPath $entry.path
        if($entry.sha256 -cnotmatch '\A[a-f0-9]{64}\z' -or (Get-FileHash -LiteralPath $entry.path).Hash.ToLowerInvariant() -cne $entry.sha256){throw 'Compiler runtime/response-file bytes differ.'}
        $inputs.Add(@{path=$entry.path;sha256=$entry.sha256})
    }
    foreach($folder in @('Framework','Framework64')){foreach($name in @('clr.dll','clrjit.dll','mscorlib.dll','System.dll','System.Core.dll','System.Xml.dll','System.Security.dll','System.Configuration.dll')){if(-not $runtimeSeen.Contains((Join-Path $env:WINDIR ('Microsoft.NET\'+$folder+'\v4.0.30319\'+$name)))){throw 'Required compiler runtime input missing.'}}}
    if(-not [string]::Equals([IO.Path]::GetFullPath([string]$m.legacyResponseFile.path),(Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.rsp'),[StringComparison]::OrdinalIgnoreCase)){throw 'Legacy default reference source differs.'}
    $defaults=@('mscorlib.dll')+@(Get-Content -LiteralPath $m.legacyResponseFile.path|ForEach-Object{if($_ -match '^\s*/(?:r|reference):([^\s#]+)'){$matches[1].Trim('"')}})
    $defaults=@($defaults|Select-Object -Unique)
    if((($defaults|Sort-Object) -join ',') -cne (($m.defaultReferences|Sort-Object) -join ',')){throw 'Explicit legacy reference profile differs.'}
    foreach($name in $defaults){if(-not $refMap.ContainsKey($name)){throw 'Required explicit default reference missing.'}}
    return @{manifestPath=$ManifestPath;manifestSha256=$ExpectedSha256;compiler=(Join-Path $m.compilerRoot 'csc.exe');compilerSha256=(Get-FileHash -LiteralPath (Join-Path $m.compilerRoot 'csc.exe')).Hash.ToLowerInvariant();references=$refMap;defaults=$defaults;inputs=$inputs;profile=$m.profile;targetFramework=$m.targetFramework}
}
function Assert-HyperWatchCompilerInputs($Inputs) {
    $null=Get-HyperWatchCompilerInputs $Inputs.manifestPath $Inputs.manifestSha256
}
function New-HyperWatchPinnedCompiler($Inputs,[string]$SourceRoot,[string]$StageRoot) {
    foreach($path in @($SourceRoot,$StageRoot)){if($path -match '[,="\r\n]'){throw 'Unsupported path-map delimiter in build root.'}}
    $native=$Inputs.compiler;$references=$Inputs.references
    $common=@('/noconfig','/nostdlib+','/deterministic+','/debug-','/langversion:5',('/pathmap:'+$SourceRoot+'=/_/source,'+$StageRoot+'=/_/stage'))
    foreach($name in $Inputs.defaults){$common+=('/reference:'+$references[$name])}
    return {
        $mapped=@(foreach($arg in $args){
            $value=[string]$arg
            if($value.StartsWith('-') -or $value.StartsWith('@') -or $value -match '^/(noconfig|nostdlib|deterministic|debug|langversion|pathmap|shared|lib|analyzer|analyzerconfig)(:|[+-]|$)' -or $value -ieq '/warnaserror-'){throw 'Overriding fixed reproducible compiler switches is refused.'}
            if($value.StartsWith('/r:',[StringComparison]::OrdinalIgnoreCase)){$value='/reference:'+$value.Substring(3)}
            if($value.StartsWith('/reference:',[StringComparison]::OrdinalIgnoreCase)){
                $name=$value.Substring(11)
                if(-not $references.ContainsKey($name)){throw 'Unpinned compiler reference refused.'}
                '/reference:'+$references[$name]
            }else{$value}
        })
        & $native @common @mapped
        Set-Variable -Name LASTEXITCODE -Value $LASTEXITCODE -Scope 1
    }.GetNewClosure()
}
function Get-HyperWatchOrdinalNames([string[]]$Names) {
    $copy=[string[]]@($Names);[Array]::Sort($copy,[StringComparer]::Ordinal)
    return $copy
}
function Get-HyperWatchPackagingEnvironment {
    Add-Type -AssemblyName System.IO.Compression
    $null=@{warmup='JSON implementation'}|Microsoft.PowerShell.Utility\ConvertTo-Json
    $roles=[ordered]@{
        PowerShellHost=[Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        Automation=[System.Management.Automation.PSObject].Assembly.Location
        JsonCommand=(Get-Command ConvertTo-Json -CommandType Cmdlet).ImplementingType.Assembly.Location
        ZipArchive=[IO.Compression.ZipArchive].Assembly.Location
        DeflateStream=[IO.Compression.DeflateStream].Assembly.Location
        NativeCompression64=(Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\clrcompression.dll')
        NativeCompression32=(Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\clrcompression.dll')
    }
    foreach($assembly in [AppDomain]::CurrentDomain.GetAssemblies()){
        if($assembly.GetName().Name -in @('System.Web.Extensions','Newtonsoft.Json')){$roles['JsonDependency-'+$assembly.GetName().Name]=$assembly.Location}
    }
    $keys=[string[]]@($roles.Keys);[Array]::Sort($keys,[StringComparer]::Ordinal)
    $files=@(foreach($key in $keys){Assert-HyperWatchBuildPath $roles[$key];[ordered]@{role=$key;sha256=(Get-FileHash -LiteralPath $roles[$key]).Hash.ToLowerInvariant()}})
    return [ordered]@{powerShell=$PSVersionTable.PSVersion.ToString();edition=$PSVersionTable.PSEdition;clr=[Environment]::Version.ToString();operatingSystem=[Environment]::OSVersion.Version.ToString();implementations=$files}
}
function Write-HyperWatchCanonicalArchive([string]$Root,[string]$Destination,[DateTime]$SourceTime) {
    Assert-HyperWatchBuildPath $Root
    $rootPath=[IO.Path]::GetFullPath($Root).TrimEnd('\');$dest=[IO.Path]::GetFullPath($Destination)
    if($dest -ieq $rootPath -or $dest.StartsWith($rootPath+'\',[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $dest)){throw 'Archive output must be fresh and outside stage.'}
    Add-Type -AssemblyName System.IO.Compression
    $entries=New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    $pending=New-Object 'System.Collections.Generic.Stack[string]';$pending.Push($rootPath);$bytes=0L
    while($pending.Count){foreach($path in [IO.Directory]::EnumerateFileSystemEntries($pending.Pop())){
        $item=Get-Item -LiteralPath $path -Force
        if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked archive input refused.'}
        $relative=$item.FullName.Substring($rootPath.Length+1).Replace([char]92,[char]47)
        if($relative -match '(^|/)\.\.?(/|$)|[:\r\n]' -or $relative.StartsWith('/')){throw 'Invalid archive path.'}
        if($item.PSIsContainer){$relative+='/';$pending.Push($item.FullName)}else{$bytes+=$item.Length;if($item.Length -gt 2GB -or $bytes -gt 2GB){throw 'Archive input byte budget exceeded.'}}
        $entries.Add($relative,$item);if($entries.Count -gt 8192){throw 'Archive input count budget exceeded.'}
    }}
    $names=[string[]]@($entries.Keys);[Array]::Sort($names,[StringComparer]::Ordinal);$stamp=Get-HyperWatchZipTime $SourceTime
    $file=[IO.File]::Open($dest,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{
        $zip=[IO.Compression.ZipArchive]::new($file,[IO.Compression.ZipArchiveMode]::Create,$true)
        try{foreach($name in $names){
            $item=$entries[$name];$entry=$zip.CreateEntry($name,[IO.Compression.CompressionLevel]::Optimal);$entry.LastWriteTime=$stamp;$entry.ExternalAttributes=if($item.PSIsContainer){16}else{32}
            if(-not $item.PSIsContainer){$input=[IO.File]::Open($item.FullName,'Open','Read','Read');try{$output=$entry.Open();try{$input.CopyTo($output)}finally{$output.Dispose()}}finally{$input.Dispose()}}
        }}finally{$zip.Dispose()}
    }finally{$file.Dispose()}
}
Export-ModuleMember -Function Get-HyperWatchBuildTime,Get-HyperWatchZipTime,Get-HyperWatchCompilerInputs,Assert-HyperWatchCompilerInputs,New-HyperWatchPinnedCompiler,Get-HyperWatchOrdinalNames,Get-HyperWatchPackagingEnvironment,Write-HyperWatchCanonicalArchive
