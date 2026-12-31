# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [string]$SourcePath = ''
)
$ErrorActionPreference='Stop'

function Resolve-HyperWatchGitExecutable {
    $roots=@(
        [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles),
        [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFilesX86)
    ) | Where-Object {-not [string]::IsNullOrWhiteSpace($_)} | ForEach-Object {[IO.Path]::GetFullPath([string]$_)} | Select-Object -Unique

    $matches=New-Object System.Collections.Generic.List[string]
    foreach($root in $roots){
        $current=$root
        $trusted=$true
        foreach($segment in @('Git','cmd','git.exe')){
            $current=Join-Path $current $segment
            if(-not(Test-Path -LiteralPath $current)){ $trusted=$false; break }
            $item=Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
                throw "Disclosure-review Git trust path contains a reparse point: $current"
            }
        }
        if($trusted -and (Test-Path -LiteralPath $current -PathType Leaf)){
            [void]$matches.Add([IO.Path]::GetFullPath($current))
        }
    }

    $resolved=@($matches | Select-Object -Unique)
    if($resolved.Count -ne 1){throw "Public-readiness disclosure review requires exactly one Git for Windows executable under Windows Program Files known folders. Matches=$($resolved.Count)."}
    return $resolved[0]
}
$GitExe=Resolve-HyperWatchGitExecutable

function ConvertTo-HyperWatchProcessArgument {
    param([AllowEmptyString()][string]$Value)
    if($null -eq $Value -or $Value.Length -eq 0){return '""'}
    if($Value -notmatch '[\s"]'){return $Value}

    $quote=[char]34
    $backslash=[char]92
    $builder=New-Object System.Text.StringBuilder
    [void]$builder.Append($quote)
    $slashes=0
    foreach($ch in $Value.ToCharArray()){
        if($ch -eq $backslash){$slashes++;continue}
        if($ch -eq $quote){
            if($slashes -gt 0){[void]$builder.Append([string]::new($backslash,$slashes*2))}
            [void]$builder.Append($backslash)
            [void]$builder.Append($quote)
            $slashes=0
            continue
        }
        if($slashes -gt 0){[void]$builder.Append([string]::new($backslash,$slashes));$slashes=0}
        [void]$builder.Append($ch)
    }
    if($slashes -gt 0){[void]$builder.Append([string]::new($backslash,$slashes*2))}
    [void]$builder.Append($quote)
    return $builder.ToString()
}

function Invoke-HyperWatchGitRaw {
    param([string[]]$Arguments)
    $psi=New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName=$GitExe
    $psi.WorkingDirectory=$SourcePath
    $psi.UseShellExecute=$false
    $psi.RedirectStandardOutput=$true
    $psi.RedirectStandardError=$true
    $psi.CreateNoWindow=$true
    $effectiveArguments=@('--no-replace-objects') + @($Arguments)
    $psi.Arguments=(@($effectiveArguments | ForEach-Object {ConvertTo-HyperWatchProcessArgument ([string]$_)}) -join ' ')

    foreach($name in @(
        'GIT_DIR','GIT_WORK_TREE','GIT_COMMON_DIR','GIT_INDEX_FILE',
        'GIT_OBJECT_DIRECTORY','GIT_ALTERNATE_OBJECT_DIRECTORIES',
        'GIT_NAMESPACE','GIT_SHALLOW_FILE','GIT_GRAFT_FILE'
    )){
        [void]$psi.EnvironmentVariables.Remove($name)
    }
    $psi.EnvironmentVariables['GIT_NO_REPLACE_OBJECTS']='1'
    $psi.EnvironmentVariables['GIT_CONFIG_COUNT']='1'
    $psi.EnvironmentVariables['GIT_CONFIG_KEY_0']='safe.directory'
    $psi.EnvironmentVariables['GIT_CONFIG_VALUE_0']=$SourcePath
    $process=New-Object System.Diagnostics.Process
    $process.StartInfo=$psi
    if(-not $process.Start()){ throw 'Unable to start Git for disclosure review.' }
    $stdout=$process.StandardOutput.ReadToEnd()
    $stderr=$process.StandardError.ReadToEnd()
    $process.WaitForExit()
    if($process.ExitCode -ne 0){ throw ('Git disclosure command failed: ' + $stderr.Trim()) }
    return $stdout
}

function Split-HyperWatchNulList {
    param([string]$Raw)
    return @($Raw.Split([char]0) | Where-Object { $_ })
}

function ConvertTo-HyperWatchRepoPath {
    param([string]$Path)
    return ([string]$Path).Replace([char]92,'/')
}

if (-not $SourcePath) { $SourcePath=Split-Path -Parent $PSScriptRoot }
$SourcePath=(Resolve-Path $SourcePath).Path

$shallowState=(Invoke-HyperWatchGitRaw @('rev-parse','--is-shallow-repository')).Trim().ToLowerInvariant()
if($shallowState -ne 'false'){
    throw "Public-readiness history proof requires a complete non-shallow repository. Git reported: $shallowState"
}
$gitDirectory=(Invoke-HyperWatchGitRaw @('rev-parse','--absolute-git-dir')).Trim()
if([string]::IsNullOrWhiteSpace($gitDirectory)){throw 'Public-readiness history proof could not resolve the repository Git directory.'}
$graftFile=Join-Path $gitDirectory 'info\grafts'
if(Test-Path -LiteralPath $graftFile -PathType Leaf){
    throw 'Public-readiness history proof refuses local Git graft state.'
}
$replaceRefs=(Invoke-HyperWatchGitRaw @('for-each-ref','--format=%(refname)','refs/replace/')).Trim()
if(-not [string]::IsNullOrWhiteSpace($replaceRefs)){
    throw 'Public-readiness history proof refuses local Git replace refs.'
}

$required=@(
    'LICENSE',
    'NOTICE.md',
    'SECURITY.md',
    'CONTRIBUTING.md',
    'docs/THREAT-MODEL.md',
    'docs/OPERATIONS.md',
    'docs/ADMINISTRATION.md',
    'docs/TROUBLESHOOTING.md',
    'docs/SUPPLY-CHAIN.md',
    'docs/LEAST-PRIVILEGE-COLLECTION.md',
    'scripts/Build-HyperWatchPackage.ps1',
    'scripts/Test-HyperWatchPackage.ps1'
)
foreach($relative in $required){
    if(-not (Test-Path (Join-Path $SourcePath $relative) -PathType Leaf)){
        throw ('Public-readiness file is missing: ' + $relative)
    }
}

$package=Get-Content (Join-Path $SourcePath 'package.json') -Raw | ConvertFrom-Json
$expectedVersion='1.3.9'
if([string]$package.version -ne $expectedVersion){
    throw ('Public-readiness gate expected version ' + $expectedVersion + ', found ' + $package.version + '.')
}
if($package.dependencies -and @($package.dependencies.psobject.Properties).Count){ throw 'Runtime npm dependencies require explicit supply-chain review.' }
if($package.devDependencies -and @($package.devDependencies.psobject.Properties).Count){ throw 'Development npm dependencies require explicit supply-chain review.' }

$tracked=Split-HyperWatchNulList (Invoke-HyperWatchGitRaw @('ls-files','-z'))

$forbiddenExact=@(
    'config/hyperwatch.env.ps1',
    'data/hyperwatch.db',
    'data/.secret-key'
)
foreach($entry in $forbiddenExact){
    if($tracked -contains $entry){ throw ('Tracked secret or mutable host state is forbidden: ' + $entry) }
}

foreach($entry in $tracked){
    $normalized=ConvertTo-HyperWatchRepoPath $entry
    if($normalized -match '(^|/)(node_modules|artifacts|logs?)(/|$)'){
        throw ('Tracked generated/runtime directory is forbidden: ' + $entry)
    }
    if($normalized -match '[.](db|sqlite|sqlite3|pfx|p12|key|pem)$'){
        throw ('Tracked secret, certificate, or database artifact requires explicit disposition: ' + $entry)
    }
    if($normalized -match '(^|/)(backup|backups|tmp|temp|debug)(/|$)' -or $normalized -match '[.](bak|tmp|temp)$'){
        throw ('Tracked generated backup/temp/debug artifact requires explicit disposition: ' + $entry)
    }
}

$wordBoundary=[string][char]92 + 'b'
$secretPatterns=@(
    '-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----',
    ($wordBoundary + 'A' + 'KIA[0-9A-Z]{16}' + $wordBoundary),
    ($wordBoundary + 'gh' + 'p_[A-Za-z0-9]{20,}' + $wordBoundary),
    ($wordBoundary + 'github_' + 'pat_[A-Za-z0-9_]{20,}' + $wordBoundary),
    ($wordBoundary + 'xox' + '[baprs]-[A-Za-z0-9-]{10,}' + $wordBoundary)
)
$textExtensions=@('.md','.txt','.json','.yml','.yaml','.js','.mjs','.ps1','.psm1','.cs','.html','.css')
foreach($entry in $tracked){
    if((ConvertTo-HyperWatchRepoPath $entry) -eq 'scripts/Test-HyperWatchPublicReadiness.ps1'){ continue }
    $full=Join-Path $SourcePath $entry
    if(-not (Test-Path $full -PathType Leaf)){ continue }
    if($textExtensions -notcontains [IO.Path]::GetExtension($full).ToLowerInvariant()){ continue }
    $content=Get-Content $full -Raw
    foreach($pattern in $secretPatterns){
        if($content -match $pattern){ throw ('Potential committed secret pattern found in ' + $entry) }
    }
    $normalizedContent=$content.Replace([char]92,'/')
    if($normalizedContent -match 'C:/Users/[A-Za-z0-9._-]+/'){
        throw ('User-profile path found in tracked public material: ' + $entry)
    }
}

$historyPaths=Split-HyperWatchNulList (Invoke-HyperWatchGitRaw @('log','--all','-m','--name-only','-z','--pretty=format:'))
foreach($entry in @($historyPaths | Where-Object { $_ })){
    $normalized=ConvertTo-HyperWatchRepoPath $entry
    if(
        $normalized -eq 'config/hyperwatch.env.ps1' -or
        $normalized -match '(^|/)([.]secret-key|hyperwatch[.]db)$' -or
        $normalized -match '[.](db|sqlite|sqlite3|pfx|p12|key|pem)$'
    ){
        throw ('Sensitive artifact path exists in reachable repository history: ' + $entry)
    }
}

$historyText=Invoke-HyperWatchGitRaw @('log','--all','-m','-p','--no-ext-diff','--no-textconv')
foreach($pattern in $secretPatterns){
    if($historyText -match $pattern){ throw 'Potential secret pattern found in reachable repository history.' }
}
if($historyText.Replace([char]92,'/') -match 'C:/Users/[A-Za-z0-9._-]+/'){
    throw 'User-profile path found in reachable repository history.'
}

$imagePattern='[.](png|jpe?g|gif|webp|bmp|tiff?)$'
$approvedImages=@{
    'docs/images/hyperwatch-architecture.png' = @{
        blob='3a956251a4d11c880f5eb89b9c944fcfec282d16'
        width=1200
        height=1570
        software='www.inkscape.org'
    }
    'docs/images/hyperwatch-banner.png' = @{
        blob='05dc1911851289f836264daa47332925b8e335ef'
        width=1800
        height=450
        software='www.inkscape.org'
    }
    'docs/images/hyperwatch-clipboard.png' = @{
        blob='937ed445b69c4bda8abc6236e856712804558011'
        width=1200
        height=1470
        software='www.inkscape.org'
    }
    'docs/images/hyperwatch-gateways.png' = @{
        blob='6e93a12fe187cc2e3ce126c3b75ee0d97fe53f95'
        width=1200
        height=1400
        software='www.inkscape.org'
    }
    'docs/screenshots/access.png' = @{
        blob='7e872770de2916c70faae294f96f57385c937621'
        width=1440
        height=900
    }
    'docs/screenshots/alert-policy.png' = @{
        blob='39b86b6f9803e1fff2be1a6d52b8610fef943163'
        width=1440
        height=900
    }
    'docs/screenshots/alerts.png' = @{
        blob='11b4cb2c6e03db70fe35fcb5433441b2a6ef808f'
        width=1440
        height=900
    }
    'docs/screenshots/cluster.png' = @{
        blob='262b6539226b6101c535b7bd966a3e5a74b7b7ed'
        width=1440
        height=900
    }
    'docs/screenshots/connections.png' = @{
        blob='6c4323e2ffafb7ee203b0479c4900ed649476a1b'
        width=1440
        height=900
    }
    'docs/screenshots/dashboard.png' = @{
        blob='d70f97ce1572487c2bcbca888547ecbac835490a'
        width=1440
        height=900
    }
    'docs/screenshots/history.png' = @{
        blob='720f523bebf41e5faac29ad88b7a40f9162733c8'
        width=1440
        height=900
    }
    'docs/screenshots/remote-desktop.png' = @{
        blob='a8eab79e224e779825249758f38760d159257c4a'
        width=1440
        height=900
    }
    'docs/screenshots/setup-monitoring.png' = @{
        blob='f79fa4025525b72bc0f64ea08e1b98341c6f8bc1'
        width=958
        height=689
    }
    'docs/screenshots/setup-review.png' = @{
        blob='b98c21b2ed845bbc3ef455c33b7c4572082f4950'
        width=958
        height=689
    }
    'docs/screenshots/setup-system-check.png' = @{
        blob='db607de68e50537cc8b0efc3222fa8daab59b9b4'
        width=958
        height=689
    }
    'docs/screenshots/setup-welcome.png' = @{
        blob='72b68d42e328562e5ad58ef358effb41a57bd95d'
        width=958
        height=689
    }
    'docs/screenshots/standalone.png' = @{
        blob='732f4dc31595b8785fa648df1a67bf6f8f723512'
        width=1440
        height=900
    }
    'docs/screenshots/storage.png' = @{
        blob='8ed0508ba24855e999c9608511f6acaaaa690dad'
        width=1440
        height=900
    }
    'docs/screenshots/system.png' = @{
        blob='b6eb65e86fb4aa71bdc1220d7bcc6573a15b9bfe'
        width=1440
        height=900
    }
    'public/assets/hyperwatch-mark-64.png' = @{
        blob='f00a00b73ffc8d7601973326104a3c9e136cb4dc'
        width=64
        height=64
    }
}

function Get-HyperWatchUInt32BE {
    param([byte[]]$Bytes,[int]$Offset)
    if($Offset -lt 0 -or $Offset + 4 -gt $Bytes.Length){ throw 'PNG integer read exceeded the file boundary.' }
    return [uint32](
        ([uint32]$Bytes[$Offset] * 16777216) +
        ([uint32]$Bytes[$Offset + 1] * 65536) +
        ([uint32]$Bytes[$Offset + 2] * 256) +
        [uint32]$Bytes[$Offset + 3]
    )
}

function Assert-HyperWatchReviewedPng {
    param(
        [string]$RelativePath,
        [string]$ExpectedBlob,
        [int]$ExpectedWidth,
        [int]$ExpectedHeight,
        [string]$ExpectedSoftware = ''
    )

    $normalized=ConvertTo-HyperWatchRepoPath $RelativePath
    $full=Join-Path $SourcePath $normalized
    if(-not (Test-Path $full -PathType Leaf)){ throw ('Reviewed PNG is missing: ' + $normalized) }

    $currentBlob=(Invoke-HyperWatchGitRaw @('hash-object','--',$normalized)).Trim().ToLowerInvariant()
    if($currentBlob -ne $ExpectedBlob){
        throw ('Reviewed image changed and requires a new public-safety review: ' + $normalized + ' blob=' + $currentBlob + ' expected=' + $ExpectedBlob)
    }

    $bytes=[IO.File]::ReadAllBytes($full)
    $signature=[byte[]](137,80,78,71,13,10,26,10)
    if($bytes.Length -lt 20){ throw ('Reviewed PNG is truncated: ' + $normalized) }
    for($i=0;$i -lt $signature.Length;$i++){
        if($bytes[$i] -ne $signature[$i]){ throw ('Reviewed image is not a valid PNG signature: ' + $normalized) }
    }

    $offset=8
    $sawIhdr=$false
    $sawIend=$false
    $sawSoftware=$false
    $forbiddenMetadata=@('tEXt','zTXt','iTXt','eXIf','tIME')
    while($offset + 12 -le $bytes.Length){
        $length=[uint64](Get-HyperWatchUInt32BE -Bytes $bytes -Offset $offset)
        if($length -gt [int]::MaxValue){ throw ('PNG chunk is unreasonably large: ' + $normalized) }
        $chunkEnd=[uint64]$offset + 12 + $length
        if($chunkEnd -gt [uint64]$bytes.Length){ throw ('PNG chunk exceeds file boundary: ' + $normalized) }
        $type=[Text.Encoding]::ASCII.GetString($bytes,$offset + 4,4)

        if(-not $sawIhdr -and $type -ne 'IHDR'){ throw ('PNG does not begin with IHDR: ' + $normalized) }
        if($type -ceq 'tEXt' -and $ExpectedSoftware -and -not $sawSoftware -and
            [Text.Encoding]::ASCII.GetString($bytes,$offset + 8,[int]$length) -ceq ('Software' + [char]0 + $ExpectedSoftware)){
            # The reviewed name of the drawing program, exactly once. Any other metadata is refused.
            $sawSoftware=$true
        }
        elseif($forbiddenMetadata -contains $type){
            throw ('Reviewed PNG contains public-disclosure metadata chunk ' + $type + ' and requires remediation: ' + $normalized)
        }

        if($type -eq 'IHDR'){
            if($sawIhdr -or $length -ne 13){ throw ('PNG IHDR is invalid: ' + $normalized) }
            $sawIhdr=$true
            $width=[int](Get-HyperWatchUInt32BE -Bytes $bytes -Offset ($offset + 8))
            $height=[int](Get-HyperWatchUInt32BE -Bytes $bytes -Offset ($offset + 12))
            if($width -ne $ExpectedWidth -or $height -ne $ExpectedHeight){
                throw ('Reviewed PNG dimensions changed: ' + $normalized + ' ' + $width + 'x' + $height)
            }
        }

        $offset=[int]$chunkEnd
        if($type -eq 'IEND'){
            if($length -ne 0){ throw ('PNG IEND is invalid: ' + $normalized) }
            $sawIend=$true
            break
        }
    }

    if(-not $sawIhdr -or -not $sawIend){ throw ('Reviewed PNG is missing required terminal structure: ' + $normalized) }
    if($offset -ne $bytes.Length){ throw ('Reviewed PNG contains trailing payload after IEND: ' + $normalized) }

    $historyCommits=@(
        ((Invoke-HyperWatchGitRaw @('log','--all','--format=%H','--diff-filter=AM','--',$normalized)).Trim() -split '\r?\n') |
            Where-Object { $_ }
    )
    if($historyCommits.Count -eq 0){ throw ('Reviewed image has no reachable Git provenance: ' + $normalized) }

    foreach($commit in $historyCommits){
        $historySpec=([string]$commit + ':' + $normalized)
        $historyBlob=(Invoke-HyperWatchGitRaw @('rev-parse',$historySpec)).Trim().ToLowerInvariant()
        if($historyBlob -ne $ExpectedBlob){
            throw ('Reachable image history contains an unreviewed blob for ' + $normalized + ' at ' + $commit + ': ' + $historyBlob)
        }
    }
}

$trackedImages=@($tracked | Where-Object { $_ -match $imagePattern })
foreach($entry in $trackedImages){
    $normalized=ConvertTo-HyperWatchRepoPath $entry
    if(-not $approvedImages.ContainsKey($normalized)){
        throw ('Tracked image/screenshot asset requires explicit public-safety review before release: ' + $entry)
    }
    $approval=$approvedImages[$normalized]
    Assert-HyperWatchReviewedPng -RelativePath $normalized -ExpectedBlob ([string]$approval.blob) -ExpectedWidth ([int]$approval.width) -ExpectedHeight ([int]$approval.height) -ExpectedSoftware ([string]$approval.software)
}

$historyImages=@(
    $historyPaths |
        Where-Object { $_ -and $_ -match $imagePattern } |
        ForEach-Object { ConvertTo-HyperWatchRepoPath $_ } |
        Sort-Object -Unique
)
$unreviewedHistoryImages=@($historyImages | Where-Object { -not $approvedImages.ContainsKey($_) })
if($unreviewedHistoryImages.Count -gt 0){
    throw ('Image/screenshot assets exist in reachable repository history and require history remediation or explicit public-safety disposition before release: ' + ($unreviewedHistoryImages -join ', '))
}

Write-Host ('HyperWatch public-readiness source/history scan passed. Version=' + $package.version + ' Files=' + $tracked.Count)
