# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop

$script:archiveRoot=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-GatewayArchives'
$script:archiveIdPattern='\A[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\.[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\z'
# Snapshot order in GatewayRemovedMetadataArchive. Initialized rollback uses a separate receipt.
$script:archiveSections=@('gateway','gateway-bundles','gateway-inbox','gateway-staging','gateway-import',
    'gateway-import-history','gateway-import-origin','gateway-import-transition','gateway-import-publication',
    'gateway-import-committed','gateway-import-retirement','gateway-key-envelope','gateway-runtime-key',
    'gateway-vhd-mount','HyperWatch-GatewayData')

function Read-GatewayArchiveReceipt([string]$ArchivePath){
    $marker=Join-Path $ArchivePath 'ARCHIVE-COMPLETE.bin'
    $stream=[IO.File]::Open($marker,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        Assert-HyperWatchStateObject -Path $marker -OpenStream $stream
        if($stream.Length -gt 1MB){throw 'GW_ARCHIVE_RECEIPT_BOUNDS'}
        $reader=[IO.BinaryReader]::new($stream,[Text.UTF8Encoding]::new($false,$true),$true)
        try{
            if($reader.ReadString() -cne 'HyperWatch/removed-gateway-metadata/1.3.7/schema9' -or
               $reader.ReadString() -cne 'ALL_ORIGINAL_OBJECTS_PRESERVED_NO_RESTORE_AUTHORITY'){
                throw 'GW_ARCHIVE_INCOMPLETE'
            }
            $recordLength=$reader.ReadInt32()
            if($recordLength -le 0 -or $recordLength -gt $stream.Length-$stream.Position){throw 'GW_ARCHIVE_RECEIPT_BOUNDS'}
            $null=$stream.Seek($recordLength,[IO.SeekOrigin]::Current)
            if($reader.ReadString() -cnotmatch '\A[0-9a-f]{64}\z' -or
               $reader.ReadString() -cnotmatch '\A[0-9a-f]{64}\z' -or
               $reader.ReadInt32() -ne $script:archiveSections.Count){throw 'GW_ARCHIVE_RECEIPT_FORMAT'}
            $logicalBytes=[long]0
            $payloads=[Collections.Generic.List[object]]::new()
            foreach($section in $script:archiveSections){
                $rows=$reader.ReadInt32()
                if($rows -lt 1 -or $rows -gt 512){throw 'GW_ARCHIVE_RECEIPT_BOUNDS'}
                $paths=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                for($index=0;$index -lt $rows;$index++){
                    $fields=$reader.ReadString().Split([char]'|')
                    if($fields.Count -ne 6 -or $fields[0] -cnotin @('D','F') -or
                       -not $paths.Add($fields[1]) -or ($index -eq 0 -and ($fields[0] -cne 'D' -or $fields[1] -cne '.'))){
                        throw 'GW_ARCHIVE_RECEIPT_FORMAT'
                    }
                    if($fields[0] -ceq 'D'){continue}
                    $length=[long]0
                    if(-not [long]::TryParse($fields[4],[Globalization.NumberStyles]::None,[Globalization.CultureInfo]::InvariantCulture,[ref]$length) -or
                       $length -gt 8GB -or $fields[5] -cnotmatch '\A[0-9a-f]{64}\z'){throw 'GW_ARCHIVE_RECEIPT_FORMAT'}
                    $logicalBytes+=$length
                    $isBundle=$section -cin @('gateway-bundles','gateway-inbox') -and $fields[1] -cmatch '\A[0-9a-f]{64}\\hyperwatch-gateway-rootfs\.tar\z'
                    $isImport=$section -ceq 'gateway-import' -and $fields[1] -cmatch '\A[0-9a-f-]{36}\.[0-9a-f-]{36}\\rootfs\.tar\z'
                    if($isBundle -or $isImport){
                        if($fields[3] -cnotmatch '\A[0-9a-f]{64}\z'){throw 'GW_ARCHIVE_RECEIPT_FORMAT'}
                        $payloads.Add([pscustomobject]@{relativePath=Join-Path $section $fields[1];bytes=$length;sha256=$fields[5];aclSha256=$fields[3]})
                    }
                }
            }
            if($stream.Position -ne $stream.Length -or $payloads.Count -ne 3){throw 'GW_ARCHIVE_RECEIPT_FORMAT'}
            return [pscustomobject]@{logicalBytes=$logicalBytes;payloads=$payloads.ToArray()}
        }finally{$reader.Dispose()}
    }finally{$stream.Dispose()}
}

function Get-HyperWatchGatewayArchiveInventory {
    $completed=@()
    $otherArchives=0
    if(Test-Path -LiteralPath $script:archiveRoot){
        Assert-HyperWatchStateObject $script:archiveRoot
        $directories=@(Get-ChildItem -LiteralPath $script:archiveRoot -Force -Directory | Select-Object -First 257)
        if($directories.Count -gt 256){throw 'GW_ARCHIVE_INVENTORY_BOUNDS'}
        $completed=@(foreach($directory in $directories){
            if($directory.Name -cnotmatch $script:archiveIdPattern){$otherArchives++;continue}
            try{
                Assert-HyperWatchStateObject $directory.FullName
                $receipt=Read-GatewayArchiveReceipt $directory.FullName
                $payloadBytes=($receipt.payloads | Measure-Object -Property bytes -Sum).Sum
                [pscustomobject]@{archiveId=$directory.Name;logicalBytes=$receipt.logicalBytes;rootfsBytes=[long]$payloadBytes}
            }catch{$otherArchives++}
        })
    }
    $total=[long]0
    $rootfsTotal=[long]0
    foreach($archive in $completed){
        $total+=$archive.logicalBytes
        $rootfsTotal+=$archive.rootfsBytes
    }
    [pscustomobject]@{completed=$completed;completedLogicalBytes=$total;completedRootfsBytes=$rootfsTotal;otherArchives=$otherArchives}
}

function Assert-GatewayArchivePayloadSecurity([string]$Path,[string]$ExpectedSha256){
    Assert-HyperWatchStatePath $Path
    # Native removal preserves the source ACL, which can include read-only
    # service principals. Admit only the exact owner/DACL recorded at removal.
    $sections=[Security.AccessControl.AccessControlSections]'Owner,Access'
    $acl=[Security.AccessControl.FileSecurity]::new($Path,$sections)
    $sha=[Security.Cryptography.SHA256]::Create()
    try{$digest=[BitConverter]::ToString($sha.ComputeHash($acl.GetSecurityDescriptorBinaryForm())).Replace('-','').ToLowerInvariant()}
    finally{$sha.Dispose()}
    if($digest -cne $ExpectedSha256){throw 'GW_ARCHIVE_PAYLOAD_ACL_CHANGED'}
    $readers=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|ForEach-Object {$_.IdentityReference.Value}|Select-Object -Unique)
    Assert-HyperWatchStateObject -Path $Path -Readers $readers
}

function Compress-HyperWatchCompletedGatewayArchive {
    param([Parameter(Mandatory)][string]$ArchiveId,[Parameter(Mandatory)]$Lease)
    if($Lease -isnot [HyperWatch.Lifecycle.NativeLease+SetupLease] -or $ArchiveId -cnotmatch $script:archiveIdPattern){
        throw 'GW_ARCHIVE_COMPRESSION_SCOPE'
    }
    $mutation=$Lease.EnterMutation()
    try{
        $archive=Join-Path $script:archiveRoot $ArchiveId
        Assert-HyperWatchStateObject $script:archiveRoot
        Assert-HyperWatchStateObject $archive
        $drive=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($archive))
        if($drive.DriveFormat -cne 'NTFS'){throw 'GW_ARCHIVE_COMPRESSION_REQUIRES_NTFS'}
        $receipt=Read-GatewayArchiveReceipt $archive
        $files=@(foreach($payload in $receipt.payloads){
            $path=Join-Path $archive $payload.relativePath
            Assert-GatewayArchivePayloadSecurity $path $payload.aclSha256
            $file=Get-Item -LiteralPath $path -Force
            if($file.PSIsContainer -or $file.Length -ne $payload.bytes -or
               (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ine $payload.sha256){
                throw 'GW_ARCHIVE_PAYLOAD_CHANGED'
            }
            [pscustomobject]@{path=$path;payload=$payload;writtenUtc=$file.LastWriteTimeUtc;acl=(Get-Acl -LiteralPath $path).Sddl}
        })
        $before=$drive.AvailableFreeSpace
        $changed=0
        $compact=Join-Path ([Environment]::GetFolderPath('System')) 'compact.exe'
        foreach($entry in $files){
            Assert-GatewayArchivePayloadSecurity $entry.path $entry.payload.aclSha256
            if(((Get-Item -LiteralPath $entry.path -Force).Attributes -band [IO.FileAttributes]::Compressed) -eq 0){
                $null=& $compact /C /Q /A $entry.path
                if($LASTEXITCODE -ne 0){throw 'GW_ARCHIVE_COMPRESSION_FAILED'}
                $changed++
            }
            Assert-GatewayArchivePayloadSecurity $entry.path $entry.payload.aclSha256
            $readback=Get-Item -LiteralPath $entry.path -Force
            if(($readback.Attributes -band [IO.FileAttributes]::Compressed) -eq 0 -or $readback.Length -ne $entry.payload.bytes -or
               $readback.LastWriteTimeUtc -ne $entry.writtenUtc -or (Get-Acl -LiteralPath $entry.path).Sddl -cne $entry.acl -or
               (Get-FileHash -LiteralPath $entry.path -Algorithm SHA256).Hash -ine $entry.payload.sha256){
                throw 'GW_ARCHIVE_COMPRESSION_READBACK'
            }
        }
        [pscustomobject]@{archiveId=$ArchiveId;verifiedPayloads=$files.Count;newlyCompressed=$changed;
            freeBytesBefore=$before;freeBytesAfter=$drive.AvailableFreeSpace}
    }finally{$mutation.Dispose()}
}

Export-ModuleMember -Function Get-HyperWatchGatewayArchiveInventory,Compress-HyperWatchCompletedGatewayArchive
