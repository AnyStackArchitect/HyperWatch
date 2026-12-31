# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([string]$CollectorRoot)
$ErrorActionPreference='Stop'
$root=if($CollectorRoot){$CollectorRoot}else{Split-Path $PSScriptRoot -Parent}
Import-Module (Join-Path $root 'collector\HyperWatch.Helpers.psm1') -Force
$source=[IO.File]::ReadAllText((Join-Path $root 'collector\Get-HyperWatchSnapshot.ps1'))
$start=$source.IndexOf('$csvPerf = @{}')
$end=$source.IndexOf('$csvs = foreach', $start)
if($start-lt0 -or $end-le$start){throw 'Production CSV aggregation block not found'}
$projectionEnd=$source.IndexOf('$missingCsvPerf =', $end)
$projection=[scriptblock]::Create($source.Substring($end,$projectionEnd-$end))
$tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseInput($source,[ref]$tokens,[ref]$errors)
foreach($name in @('Convert-HyperWatchPositiveInt64','Convert-HyperWatchNonNegativeInt64')){
 $fn=$ast.Find({param($n) $n-is[Management.Automation.Language.FunctionDefinitionAst] -and $n.Name-eq$name},$true)
 . ([scriptblock]::Create($fn.Extent.Text))
}
$aggregation=[scriptblock]::Create($source.Substring($start,$end-$start))

function Assert-True([bool]$Condition,[string]$Message){if(-not$Condition){throw $Message}}
function Get-Counter {
    [CmdletBinding()]
    param($ComputerName,$Counter,$MaxSamples)
    [pscustomobject]@{CounterSamples=$script:counterSamples}
}
# Counters are read through each node's identity-proven Kerberos session. The
# regression runs that script block locally against the mocked Get-Counter.
function Invoke-Command {
    [CmdletBinding()]
    param($Session,[scriptblock]$ScriptBlock)
    if($Session -cne 'proven-session'){throw 'Counter collection did not use the proven node session.'}
    & $ScriptBlock
}
function Test-Counters([object[]]$Samples,[int]$Nodes=1,[object[]]$StateRows=@([pscustomobject]@{Name='Cluster Disk 1';StateInfo='Direct';VolumeFriendlyName='Volume1'})) {
    $script:counterSamples=$Samples
    $clusterCsvs=@([pscustomobject]@{Name='Cluster Disk 1';OwnerNode=[pscustomobject]@{Name='NODE1'};State='Online';SharedVolumeInfo=[pscustomobject]@{FriendlyVolumeName='C:\ClusterStorage\Volume1';Partition=[pscustomobject]@{Size=1024;FreeSpace=512}}})
    $clusterNodes=@(1..$Nodes|ForEach-Object {[pscustomobject]@{Name=('NODE'+$_);State='Up'}})
    $Cluster='CSV-regression';$signals=@()
    $nodeConnections=@{};foreach($n in $clusterNodes){$nodeConnections[[string]$n.Name]=[pscustomobject]@{PSSession='proven-session'}}
    . $aggregation
    $csvStates=$StateRows;$csvStateKnown=$true
    . $projection
    [pscustomobject]@{csvs=@($csvs);performance=$csvPerf;failures=$csvPerfFailures;incomplete=$csvPerfIncompleteSamples;signals=$signals}
}

# Native Windows run 38150870841 returns lowercase paths, including valid idle zero values.
$samples=@('volume1','_total')|ForEach-Object {
    $instance=$_
    foreach($metric in @('reads/sec','writes/sec','avg. sec/read','avg. sec/write')){
        [pscustomobject]@{Path=('\\node\cluster csvfs('+ $instance +')\'+$metric);InstanceName=$instance;CookedValue=0.0;Status=0}
    }
}
$idle=Test-Counters $samples
Assert-True ($idle.failures-eq0 -and $idle.incomplete-eq0 -and $idle.signals.Count-eq0) 'Valid native idle counters were discarded'
Assert-True ($idle.csvs[0].performanceAvailable -and $idle.csvs[0].performanceComplete -and $idle.csvs[0].redirected-eq$false -and $idle.csvs[0].readIops-eq0 -and $idle.csvs[0].sizeBytes-eq1024) 'Production CSV projection must preserve actual idle metrics and Direct state'
Assert-True ($idle.performance['volume1'].ReadIops-eq0 -and $idle.performance['volume1'].SampledNodes.Count-eq1) 'Idle zero is valid sampled telemetry'

$mixed=@($samples|ForEach-Object {
    $value=switch($_.Path.Split('\')[-1]){'reads/sec'{5.0};'writes/sec'{3.0};'avg. sec/read'{0.002};'avg. sec/write'{0.010}}
    [pscustomobject]@{Path=$_.Path.ToUpperInvariant();InstanceName=$_.InstanceName;CookedValue=$value;Status=0}
})
$multi=Test-Counters $mixed 2
$perf=$multi.performance['volume1']
Assert-True ($multi.failures-eq0 -and $perf.ReadIops-eq10 -and $perf.WriteIops-eq6 -and $perf.SampledNodes.Count-eq2) 'Native path casing or multinode aggregation changed metrics'
Assert-True ([math]::Abs(($perf.LatencyWeight/$perf.IoWeight)-5)-lt0.00001) 'Latency must remain weighted by actual I/O'

foreach($broken in @('missing','null','negative','nan','infinity')){
    $bad=@($samples|ForEach-Object {
        if($_.Path.EndsWith('avg. sec/read')){
            if($broken-eq'missing'){return}
            $value=switch($broken){'null'{$null};'negative'{-1.0};'nan'{[double]::NaN};'infinity'{[double]::PositiveInfinity}}
            [pscustomobject]@{Path=$_.Path;InstanceName=$_.InstanceName;CookedValue=$value;Status=0}
        }else{$_}
    })
    $result=Test-Counters $bad
    Assert-True ($result.performance.Count-eq0 -and $result.failures-eq1 -and $result.incomplete-eq2) ('Invalid '+$broken+' counters must remain unknown')
    Assert-True ($result.signals.Count-eq2) 'Missing counter evidence must retain warnings'
}

$direct=[pscustomobject]@{StateInfo='Direct';FileSystemRedirectedIOReason='NotFileSystemRedirected';BlockRedirectedIOReason='NotBlockRedirected'}
$fs=[pscustomobject]@{StateInfo='FileSystemRedirected';FileSystemRedirectedIOReason='IncompatibleFileSystemFilter'}
$block=[pscustomobject]@{StateInfo='BlockRedirected';BlockRedirectedIOReason='NoDiskConnectivity'}
$state=Get-HyperWatchCsvStateEvidence @($direct,$direct)
Assert-True ($state.known -and $state.redirected-eq$false -and $state.reason-eq'') 'Native Direct StateInfo must not open a false redirected alert'
$state=Get-HyperWatchCsvStateEvidence @($direct,$fs,$block)
Assert-True ($state.known -and $state.redirected -and $state.reason-match'IncompatibleFileSystemFilter' -and $state.reason-match'NoDiskConnectivity') 'Native file-system and block redirected reasons were lost'
foreach($unknown in @(@(),@([pscustomobject]@{State='Direct'}),@([pscustomobject]@{StateInfo='Paused'}),@([pscustomobject]@{StateInfo='Unavailable'}),@([pscustomobject]@{StateInfo='FutureState'}),@($direct,[pscustomobject]@{}))){
    $state=Get-HyperWatchCsvStateEvidence -StateRows $unknown
    Assert-True (-not$state.known -and $null-eq$state.redirected) 'Unknown or incomplete native state must not claim Direct or redirected I/O'
}
$state=Get-HyperWatchCsvStateEvidence @($block,[pscustomobject]@{})
Assert-True (-not$state.known -and $state.redirected) 'Incomplete state must retain a positively observed redirected fault'
$unknownProjection=Test-Counters $samples 1 @([pscustomobject]@{Name='Cluster Disk 1';StateInfo='Unavailable'})
Assert-True ($null-eq$unknownProjection.csvs[0].redirected -and @($unknownProjection.signals|Where-Object title -eq 'CSV state unavailable').Count-eq1) 'Production projection must retain unavailable state warning'
Write-Host 'Native CSV telemetry regressions passed.'
