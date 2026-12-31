# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([string]$CollectorRoot)
$ErrorActionPreference='Stop'
$root=if($CollectorRoot){$CollectorRoot}else{Split-Path $PSScriptRoot -Parent}
Import-Module (Join-Path $root 'collector\HyperWatch.Helpers.psm1') -Force

$vm=[pscustomobject]@{Id=[guid]'11111111-0000-0000-0000-000000000003'}
$bracketed='C:\ClusterStorage\Volume1\[OLD] web\[OLD] web.vhdx'
$global:calls=@()
function global:Get-VHD {
    [CmdletBinding(DefaultParameterSetName='Path')]param($CimSession,[Parameter(ParameterSetName='Path')][string]$Path,[Parameter(ParameterSetName='VMId')][guid[]]$VMId)
    if($CimSession -cne 'proven-session'){throw 'The disk lookup did not use the proven node session.'}
    $global:calls+=$PSCmdlet.ParameterSetName
    if($VMId){
        Write-Error "'Disk 1 64.00 GB Bus 0 Lun 1 Target 0' is not an existing virtual hard disk file."
        foreach($row in 'C:\ClusterStorage\Volume1\data.vhdx','c:\clusterstorage\volume1\[old] web\[old] web.vhdx'){[pscustomobject]@{Path=$row;FileSize=$row.Length}}
        return
    }
    # As the real command: a path with square brackets is a pattern, and finds nothing.
    if($Path -match '[\[\]]' -or $Path -like '*missing*'){throw "'$Path' is not an existing virtual hard disk file."}
    [pscustomobject]@{Path=$Path;FileSize=7}
}
function Get-Failure([scriptblock]$Action){try{$null=& $Action}catch{return $_.Exception.Message};return ''}

$row=Get-HyperWatchVhd -CimSession 'proven-session' -VM $vm -Path 'C:\ClusterStorage\Volume1\data.vhdx'
if($row.FileSize -ne 7 -or ($global:calls -join ',') -ne 'Path'){throw 'An ordinary path must be read by its path'}
$global:calls=@()
$row=@(Get-HyperWatchVhd -CimSession 'proven-session' -VM $vm -Path $bracketed)
if($row.Count -ne 1 -or $row[0].FileSize -ne $bracketed.Length -or ($global:calls -join ',') -ne 'VMId'){throw 'A path with square brackets must be read through its VM'}
if((Get-Failure {Get-HyperWatchVhd -CimSession 'proven-session' -VM $vm -Path 'C:\[gone]\disk.vhdx'}) -notmatch 'returned no data for'){throw 'A disk that Hyper-V does not report must stay a failure'}
if((Get-Failure {Get-HyperWatchVhd -CimSession 'proven-session' -VM $vm -Path 'C:\missing.vhdx'}) -notmatch 'not an existing virtual hard disk'){throw 'A failed read must stay a failure'}
Write-Output 'Cluster VHD lookup passed.'
