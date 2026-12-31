# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySetupSafety.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySelection.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Lifecycle.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Offline.psm1') -ErrorAction Stop
$script:PublicationRecoveryBudget=$null
function Assert-PublicationRecoveryBudget {
    if($null-ne$script:PublicationRecoveryBudget-and$script:PublicationRecoveryBudget.ElapsedMilliseconds-ge300000){throw 'GW_PUBLICATION_RECOVERY_DEADLINE'}
}

function Move-PublicationRecoveryDirectory([string]$Source,[string]$Destination,[int]$RetryMilliseconds=5000){
    # A virus scanner or a backup can hold a file in the folder for a moment.
    # With these errors Windows has renamed nothing.
    $clock=[Diagnostics.Stopwatch]::StartNew()
    while($true){
        Assert-PublicationRecoveryBudget
        try{[IO.Directory]::Move($Source,$Destination);return}catch{
            if(($_.Exception.GetBaseException().HResult -band 0xffff) -notin @(5,32,33) -or $clock.ElapsedMilliseconds -ge $RetryMilliseconds){throw}
            Start-Sleep -Milliseconds 100
        }
    }
}

# This transition owns only Setup publication. It never opens, removes or
# fabricates a native owner/distro journal. Every native namespace stays a HOLD.
function Get-PublicationRecoveryHash([byte[]]$Bytes){
    $sha=[Security.Cryptography.SHA256]::Create()
    try{[BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
}
# Installed package files inherit ordinary Program Files readers, so they are
# held to installed-execution trust (no untrusted writer, owner or extra link)
# rather than to the private state policy.
function Read-PublicationRecoveryInstalledFile([string]$Path,[int]$Maximum){
    Assert-PublicationRecoveryBudget
    Assert-HyperWatchInstalledExecutionTrust $Path
    $file=[IO.File]::Open($Path,'Open','Read','Read')
    try{
        if($file.Length-lt1-or$file.Length-gt$Maximum){throw 'GW_PUBLICATION_RECOVERY_FILE_BOUND'}
        $bytes=New-Object byte[] ([int]$file.Length);$offset=0
        while($offset-lt$bytes.Length){$n=$file.Read($bytes,$offset,$bytes.Length-$offset);if($n-lt1){throw 'GW_PUBLICATION_RECOVERY_TRUNCATED'};$offset+=$n}
        return ,$bytes
    }finally{$file.Dispose()}
}
function Read-PublicationRecoveryFile([string]$Path,[int]$Maximum,[string[]]$Readers=@()){
    Assert-PublicationRecoveryBudget
    Assert-HyperWatchStateObject $Path $Readers
    $file=[IO.File]::Open($Path,'Open','Read','Read')
    try{
        Assert-HyperWatchStateObject $Path $Readers $file
        if($file.Length-lt1-or$file.Length-gt$Maximum){throw 'GW_PUBLICATION_RECOVERY_FILE_BOUND'}
        $bytes=New-Object byte[] ([int]$file.Length);$offset=0
        while($offset-lt$bytes.Length){Assert-PublicationRecoveryBudget;$n=$file.Read($bytes,$offset,$bytes.Length-$offset);if($n-lt1){throw 'GW_PUBLICATION_RECOVERY_TRUNCATED'};$offset+=$n}
        if($file.ReadByte()-ne-1-or$file.Length-ne$bytes.Length){throw 'GW_PUBLICATION_RECOVERY_CHANGED'}
        return ,$bytes
    }finally{$file.Dispose()}
}
function ConvertFrom-PublicationRecoveryJson([byte[]]$Bytes){
    [Text.UTF8Encoding]::new($false,$true).GetString($Bytes).TrimStart([char]0xfeff)|ConvertFrom-Json -ErrorAction Stop
}
function Assert-PublicationRecoveryKeys($Value,[string[]]$Keys){
    $actual=@($Value.PSObject.Properties|ForEach-Object Name|Sort-Object)
    if(($actual-join ',')-cne(($Keys|Sort-Object)-join ',')){throw 'GW_PUBLICATION_RECOVERY_SCHEMA'}
}
function Get-PublicationRecoveryPaths([string]$InstallPath,[string]$DataPath,[string]$SetupStateRoot){
    $helper=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-HostHelper'
    $roots=@($InstallPath,$DataPath,$SetupStateRoot,$helper|ForEach-Object {[IO.Path]::GetFullPath($_).TrimEnd('\')})
    foreach($root in $roots){if([IO.Path]::GetPathRoot($root)-cnotmatch '\A[A-Za-z]:\\\z'){throw 'GW_PUBLICATION_RECOVERY_LOCAL_VOLUME_REQUIRED'}}
    # Both replacements and the large directory rename must be possible before
    # stopping Core or publishing a pending transaction. Data is never moved.
    if([IO.Path]::GetPathRoot($roots[0])-ine[IO.Path]::GetPathRoot($roots[2])-or[IO.Path]::GetPathRoot($roots[2])-ine[IO.Path]::GetPathRoot($roots[3])){throw 'GW_PUBLICATION_RECOVERY_SAME_VOLUME_REQUIRED'}
    for($i=0;$i-lt$roots.Count;$i++){
        Assert-HyperWatchStatePath $roots[$i]
        for($j=$i+1;$j-lt$roots.Count;$j++){
            if($roots[$i].Equals($roots[$j],[StringComparison]::OrdinalIgnoreCase)-or
                $roots[$i].StartsWith($roots[$j]+'\',[StringComparison]::OrdinalIgnoreCase)-or
                $roots[$j].StartsWith($roots[$i]+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'GW_PUBLICATION_RECOVERY_ROOT_OVERLAP'}
        }
    }
    [pscustomobject]@{install=$roots[0];data=$roots[1];setup=$roots[2];helper=$roots[3];
        inbox=Join-Path $roots[3] 'gateway-inbox';pending=Join-Path $roots[3] 'gateway-publication-recovery';
        history=Join-Path $roots[2] 'gateway-publication-history';config=Join-Path $roots[0] 'config/hyperwatch.env.ps1';
        selection=Join-Path $roots[2] 'gateway-selection.json';backup=Join-Path $roots[2] 'gateway-original-config.bin';
        ledger=Join-Path $roots[2] 'setup-state.json'}
}
function Assert-PublicationRecoveryRuntimeFence([string]$InstallPath){
    # Older private candidates cannot honor the persistent fence after process
    # loss/reboot. Refuse them before service changes. Examine literal metadata
    # only; never execute an installed DLL to obtain a capability assertion.
    $path=Join-Path $InstallPath 'runtime/service/HyperWatch.GatewayOwner.dll'
    $file=[IO.File]::Open($path,'Open','Read','Read')
    try{
        Initialize-HyperWatchStateFileLinks
        if($file.Length-lt1-or$file.Length-gt4194304-or[HyperWatch.StateFileLinks]::Count($file.SafeFileHandle)-ne1){throw 'GW_PUBLICATION_RECOVERY_RUNTIME_BOUND'}
        $bytes=New-Object byte[] ([int]$file.Length);$offset=0
        while($offset-lt$bytes.Length){Assert-PublicationRecoveryBudget;$n=$file.Read($bytes,$offset,$bytes.Length-$offset);if($n-lt1){throw 'GW_PUBLICATION_RECOVERY_RUNTIME_TRUNCATED'};$offset+=$n}
        $assembly=[Reflection.Assembly]::ReflectionOnlyLoad($bytes)
        $type=$assembly.GetType('HyperWatch.GatewayOwner.GatewayInspection',$false)
        $field=if($type){$type.GetField('PublicationRecoveryFenceVersion',([Reflection.BindingFlags]::Public-bor[Reflection.BindingFlags]::Static-bor[Reflection.BindingFlags]::DeclaredOnly))}else{$null}
        if(-not$assembly.ReflectionOnly-or$null-eq$field-or-not$field.IsLiteral-or$field.FieldType.FullName-cne'System.Int32'-or$field.GetRawConstantValue()-isnot[int]-or$field.GetRawConstantValue()-ne1){throw 'GW_PUBLICATION_RECOVERY_RUNTIME_FENCE_UNSUPPORTED'}
    }finally{$file.Dispose()}
}
function Get-PublicationRecoveryItem([string]$Path){
    Assert-HyperWatchStatePath $Path
    try{return Get-Item -LiteralPath $Path -Force -ErrorAction Stop}
    catch [Management.Automation.ItemNotFoundException]{return $null}
}
function Assert-PublicationRecoveryNoNativeState($Paths){
    $safety=Get-Module HyperWatch.GatewaySetupSafety
    foreach($path in @(& $safety {Get-HyperWatchGatewayResidueLocations})){
        if($path-ieq$Paths.inbox-or$path-ieq$Paths.pending){continue}
        if($null-ne(Get-PublicationRecoveryItem $path)-and$null-ne(& $safety {param($Path)Get-HyperWatchGatewayResidueItem $Path} $path)){throw 'GW_PUBLICATION_RECOVERY_NATIVE_OR_UNKNOWN_STATE'}
    }
}
function Get-PublicationRecoveryEntries([string]$Path,[int]$Maximum){
    Assert-HyperWatchStateObject $Path
    $enumerator=[IO.Directory]::EnumerateFileSystemEntries($Path).GetEnumerator();$names=[Collections.Generic.List[string]]::new()
    try{while($enumerator.MoveNext()){
        Assert-PublicationRecoveryBudget
        if($names.Count-ge$Maximum){throw 'GW_PUBLICATION_RECOVERY_EXTRA_ENTRY'}
        $name=[IO.Path]::GetFileName($enumerator.Current)
        if($name-cnotmatch '\A[A-Za-z0-9_.-]{1,128}\z'){throw 'GW_PUBLICATION_RECOVERY_ENTRY_NAME'}
        $names.Add($name)
    }}finally{$enumerator.Dispose()}
    return @($names|Sort-Object)
}
function Assert-PublicationRecoveryInbox([string]$Root,$Admission){
    $top=@(Get-PublicationRecoveryEntries $Root 1)
    if($top.Count-ne1-or$top[0]-cne$Admission.digest){throw 'GW_PUBLICATION_RECOVERY_INBOX_ROOT'}
    $directory=Join-Path $Root $Admission.digest
    $expected=@('MANAGED-GATEWAY-BUNDLE.json')+@($Admission.members|ForEach-Object path)
    if((@(Get-PublicationRecoveryEntries $directory 5)-join ',')-cne(($expected|Sort-Object)-join ',')){throw 'GW_PUBLICATION_RECOVERY_INBOX_INVENTORY'}
    if((Get-PublicationRecoveryHash (Read-PublicationRecoveryFile (Join-Path $directory 'MANAGED-GATEWAY-BUNDLE.json') 65536))-cne$Admission.digest){throw 'GW_PUBLICATION_RECOVERY_BUNDLE_CHANGED'}
    foreach($member in $Admission.members){
        $path=Join-Path $directory $member.path;Assert-HyperWatchStateObject $path
        $file=[IO.File]::Open($path,'Open','Read','Read');$sha=[Security.Cryptography.SHA256]::Create()
        try{
            Assert-HyperWatchStateObject $path @() $file
            if($file.Length-ne$member.bytes){throw 'GW_PUBLICATION_RECOVERY_PAYLOAD_CHANGED'}
            $buffer=New-Object byte[] 65536;$count=0L
            while(($n=$file.Read($buffer,0,$buffer.Length))-gt0){Assert-PublicationRecoveryBudget;$null=$sha.TransformBlock($buffer,0,$n,$buffer,0);$count+=$n}
            $null=$sha.TransformFinalBlock($buffer,0,0)
            if($count-ne$member.bytes-or[BitConverter]::ToString($sha.Hash).Replace('-','').ToLowerInvariant()-cne$member.sha256-or$file.Length-ne$member.bytes){throw 'GW_PUBLICATION_RECOVERY_PAYLOAD_CHANGED'}
        }finally{$sha.Dispose();$file.Dispose()}
    }
}
# A Repair that removed the old gateway provisions the new one from a private
# journal under gateway-provisioning\<id>, not the top-level journal, which
# still describes the removed gateway. Find the one journal bound to the
# ledger's gateway. Several candidates, or an unbound one, stay held.
function Resolve-PublicationRecoveryJournal($Paths,[byte[]]$LedgerBytes,[string]$ConfigHash){
    $resolved=$Paths.PSObject.Copy()
    $resolved|Add-Member -NotePropertyName provisioning -NotePropertyValue '' -Force
    $ledger=ConvertFrom-PublicationRecoveryJson $LedgerBytes
    if(-not$ledger.PSObject.Properties['gateway']){return $resolved}
    $gateway=$ledger.gateway
    $bound={param($File)
        $journal=ConvertFrom-PublicationRecoveryJson (Read-PublicationRecoveryFile $File 65536)
        return ($journal.PSObject.Properties['phase']-and$journal.phase-ceq'selection-published'-and
            $journal.PSObject.Properties['sourceCommit']-and$journal.sourceCommit-ceq$gateway.sourceCommit-and
            $journal.PSObject.Properties['sourceTree']-and$journal.sourceTree-ceq$gateway.sourceTree-and
            $journal.PSObject.Properties['bundleManifestSha256']-and$journal.bundleManifestSha256-ceq$gateway.bundleManifestSha256)
    }
    $found=[Collections.Generic.List[string]]::new()
    if($null-ne(Get-PublicationRecoveryItem $Paths.selection)-and(& $bound $Paths.selection)){$found.Add('')}
    $root=Join-Path $Paths.setup 'gateway-provisioning'
    if($null-ne(Get-PublicationRecoveryItem $root)){
        foreach($name in @(Get-PublicationRecoveryEntries $root 64)){
            if($name-cnotmatch '\A[0-9a-f]{32}\z'){throw 'GW_PUBLICATION_RECOVERY_PROVISIONING_ENTRY'}
            $file=Join-Path (Join-Path $root $name) 'gateway-selection.json'
            if($null-ne(Get-PublicationRecoveryItem $file)-and(& $bound $file)){$found.Add($name)}
        }
    }
    if($found.Count-gt1){
        # Repair builds the gateway from the package that is installed, so the
        # journals of removed gateways name the same source. Only the last
        # publication wrote the current configuration.
        $found=@($found|Where-Object {
            $file=if($_){Join-Path (Join-Path $root $_) 'gateway-selection.json'}else{$Paths.selection}
            (ConvertFrom-PublicationRecoveryJson (Read-PublicationRecoveryFile $file 65536)).selectedConfigSha256-ceq$ConfigHash
        })
        if($found.Count-ne1){throw 'GW_PUBLICATION_RECOVERY_AMBIGUOUS_JOURNAL'}
    }
    if($found.Count-eq1-and$found[0]){Set-PublicationRecoveryProvisioning $resolved $found[0]}
    return $resolved
}
function Set-PublicationRecoveryProvisioning($Paths,[string]$Id){
    if($Id-cnotmatch '\A[0-9a-f]{32}\z'){throw 'GW_PUBLICATION_RECOVERY_PROVISIONING_ENTRY'}
    $directory=Join-Path (Join-Path $Paths.setup 'gateway-provisioning') $Id
    $Paths.selection=Join-Path $directory 'gateway-selection.json'
    $Paths.backup=Join-Path $directory 'gateway-original-config.bin'
    $Paths.provisioning=$Id
}
function Get-PublicationRecoveryAdmission($Paths,[byte[]]$JournalBytes,[byte[]]$Original,[byte[]]$Selected,[byte[]]$LedgerBytes){
    $fresh=[bool]$Paths.provisioning
    $journal=ConvertFrom-PublicationRecoveryJson $JournalBytes
    if((Get-PublicationRecoveryHash ([Text.UTF8Encoding]::new($false).GetBytes(($journal|ConvertTo-Json -Depth 8 -Compress))))-cne(Get-PublicationRecoveryHash $JournalBytes)){throw 'GW_PUBLICATION_RECOVERY_NONCANONICAL_JOURNAL'}
    Assert-PublicationRecoveryKeys $journal @('formatVersion','sourceCommit','sourceTree','bundleManifestSha256','publicOrigin','phase','nativeQualified','gatewayReady','inbox','originalConfigSha256','selectedConfigSha256')
    if($journal.formatVersion-ne1-or$journal.phase-cne'selection-published'-or$journal.nativeQualified-isnot[bool]-or$journal.nativeQualified-or$journal.gatewayReady-isnot[bool]-or$journal.gatewayReady){throw 'GW_PUBLICATION_RECOVERY_NOT_PRENATIVE_PUBLICATION'}
    $selectionModule=Get-Module HyperWatch.GatewaySelection
    $parsed=& $selectionModule {param($Bytes)Read-GatewayMaintenanceConfig $Bytes} $Selected
    $receipt=Get-HyperWatchPackagedGatewaySelection -PackageRoot $Paths.install -PublicOrigin $parsed.origin
    $view=Get-HyperWatchGatewaySelectionView $receipt
    if($journal.sourceCommit-cne$view.sourceCommit-or$journal.sourceTree-cne$view.sourceTree-or$journal.bundleManifestSha256-cne$view.bundleManifestSha256-or$journal.publicOrigin-cne$view.publicOrigin-or
        $journal.inbox-cne(Join-Path $Paths.inbox $view.bundleManifestSha256)-or$parsed.digest-cne$view.bundleManifestSha256-or
        $journal.originalConfigSha256-cne(Get-PublicationRecoveryHash $Original)-or$journal.selectedConfigSha256-cne(Get-PublicationRecoveryHash $Selected)){throw 'GW_PUBLICATION_RECOVERY_PUBLICATION_BINDING'}
    # Reconstruct the actual ordinary Publish delta, not merely two matching
    # hashes supplied by a journal. Other phases stay held.
    $text=[Text.UTF8Encoding]::new($false,$true).GetString($Original).TrimStart([char]0xfeff)
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);$origin=$null
    foreach($line in $text.Split("`n")){
        if(-not$line.Trim()-or$line.TrimStart().StartsWith('#')){continue}
        $m=[regex]::Match($line.TrimEnd("`r"),'\A\s*\$env:([A-Za-z_][A-Za-z0-9_]*)\s*=\s*''((?:[^'']|'''')*)''\s*(?:#.*)?\z')
        if(-not$m.Success-or-not$seen.Add($m.Groups[1].Value)){throw 'GW_PUBLICATION_RECOVERY_ORIGINAL_LITERAL'}
        $name=$m.Groups[1].Value.ToUpperInvariant()
        # Fresh provisioning replaced the removed gateway's selection lines.
        if(($name-ne'PORT'-and$name-ne'NODE_ENV'-and$name-cnotmatch '\AHYPERWATCH_[A-Z0-9_]+\z')-or(-not$fresh-and$name-cmatch '\AHYPERWATCH_GATEWAY_(MODE|BUNDLE_SHA256|STARTUP)\z')){throw 'GW_PUBLICATION_RECOVERY_ORIGINAL_LITERAL'}
        if($name-ceq'HYPERWATCH_PUBLIC_ORIGIN'){$origin=$m.Groups[2].Value.Replace("''","'")}
    }
    $suffix="`r`n`$env:HYPERWATCH_GATEWAY_MODE='LocalManagedWsl'`r`n`$env:HYPERWATCH_GATEWAY_BUNDLE_SHA256='$($view.bundleManifestSha256)'`r`n`$env:HYPERWATCH_GATEWAY_STARTUP='install'`r`n"
    [byte[]]$base=$Original
    if($fresh){
        # Same delta as Publish-HyperWatchGatewaySelection -FreshProvisioning.
        $lines=@($text.Split("`n")|Where-Object {$_-notmatch '^\s*\$env:HYPERWATCH_GATEWAY_(MODE|BUNDLE_SHA256|STARTUP)\s*='}|ForEach-Object {$_.TrimEnd("`r")})
        $base=[Text.UTF8Encoding]::new($false).GetBytes(($lines-join "`r`n")+"`r`n")
    }
    [byte[]]$expected=$base+[Text.UTF8Encoding]::new($false).GetBytes($suffix)
    if($origin-cne$view.publicOrigin-or(Get-PublicationRecoveryHash $expected)-cne(Get-PublicationRecoveryHash $Selected)){throw 'GW_PUBLICATION_RECOVERY_SELECTION_DELTA'}
    $ledger=ConvertFrom-PublicationRecoveryJson $LedgerBytes
    if($ledger.formatVersion-ne2-or$ledger.packageVersion-cne'1.3.9'-or[IO.Path]::GetFullPath([string]$ledger.installPath)-ine$Paths.install-or[IO.Path]::GetFullPath([string]$ledger.dataPath)-ine$Paths.data-or
        -not$ledger.PSObject.Properties['gateway']-or$ledger.gateway.mode-cne'LocalManagedWsl'-or$ledger.gateway.phase-cne'native-starting'-or$ledger.gateway.sourceCommit-cne$view.sourceCommit-or$ledger.gateway.sourceTree-cne$view.sourceTree-or$ledger.gateway.bundleManifestSha256-cne$view.bundleManifestSha256-or
        $ledger.gateway.nativeQualified-isnot[bool]-or$ledger.gateway.nativeQualified-or$ledger.gateway.gatewayReady-isnot[bool]-or$ledger.gateway.gatewayReady){throw 'GW_PUBLICATION_RECOVERY_LEDGER_BINDING'}
    # An Install publication had no gateway before it. A Repair had already
    # removed the old gateway: return to the state the next Repair resumes
    # from, with no inbox and no native owner.
    if($fresh){$ledger.gateway.phase='preparing-selection'}else{$ledger.PSObject.Properties.Remove('gateway')}
    # Preserve unrelated ledger values; refuse serialization truncation. This
    # exact postimage is replaced atomically rather than serialized a second
    # time through a writer with a shorter depth limit.
    [byte[]]$after=[Text.UTF8Encoding]::new($false).GetBytes(($ledger|ConvertTo-Json -Depth 100 -Compress -WarningAction Stop))
    $manifestBytes=Read-PublicationRecoveryInstalledFile (Join-Path $Paths.install 'gateway-bundle/MANAGED-GATEWAY-BUNDLE.json') 65536
    if((Get-PublicationRecoveryHash $manifestBytes)-cne$view.bundleManifestSha256){throw 'GW_PUBLICATION_RECOVERY_INSTALLED_BUNDLE'}
    $manifest=ConvertFrom-PublicationRecoveryJson $manifestBytes
    if($manifest.files.Count-ne4){throw 'GW_PUBLICATION_RECOVERY_COMPONENT_COUNT'};$total=0L
    foreach($member in $manifest.files){
        if($member.path-isnot[string]-or$member.path-cnotmatch '\A[A-Za-z0-9_.-]{1,120}\z'-or$member.path-ceq'MANAGED-GATEWAY-BUNDLE.json'-or$member.sha256-cnotmatch '\A[0-9a-f]{64}\z'-or$member.bytes-lt1-or$member.bytes-gt1073741824){throw 'GW_PUBLICATION_RECOVERY_COMPONENT_BOUND'}
        $total+=[long]$member.bytes
    }
    if($total-gt1610612736){throw 'GW_PUBLICATION_RECOVERY_TOTAL_BOUND'}
    [pscustomobject]@{digest=$view.bundleManifestSha256;commit=$view.sourceCommit;tree=$view.sourceTree;members=@($manifest.files);ledgerAfter=$after}
}
function Write-PublicationRecoveryPreimage([string]$Path,[byte[]]$Bytes){
    Assert-HyperWatchStateObject (Split-Path -Parent $Path)
    $file=[IO.File]::Open($Path,'CreateNew','Write','None')
    try{$file.Write($Bytes,0,$Bytes.Length);$file.Flush($true)}finally{$file.Dispose()}
    Protect-HyperWatchStateObject $Path
    if((Get-PublicationRecoveryHash (Read-PublicationRecoveryFile $Path ([Math]::Max(1,$Bytes.Length))))-cne(Get-PublicationRecoveryHash $Bytes)){throw 'GW_PUBLICATION_RECOVERY_ARCHIVE_READBACK'}
}
function Assert-PublicationRecoveryProgress($Record,$Facts){
    $allowed=@{
        prepared=@('active|selected|active|active|before','archived|selected|active|active|before')
        'inbox-archived'=@('archived|selected|active|active|before','archived|original|active|active|before')
        'config-restored'=@('archived|original|active|active|before','archived|original|archived|active|before')
        'journal-archived'=@('archived|original|archived|active|before','archived|original|archived|archived|before')
        'records-archived'=@('archived|original|archived|archived|before','archived|original|archived|archived|after')
        'ledger-reconciled'=@('archived|original|archived|archived|after')
        complete=@('archived|original|archived|archived|after')
    }
    $tuple=@($Facts.inbox,$Facts.config,$Facts.selection,$Facts.backup,$Facts.ledger)-join '|'
    if(-not$allowed.ContainsKey([string]$Record.phase)-or$tuple-cnotin$allowed[[string]$Record.phase]){throw 'GW_PUBLICATION_RECOVERY_INTERRUPTED_STATE_UNRECOGNIZED'}
}
function Get-PublicationRecoveryFacts($Paths,[string]$Archive,$Preimages,$Admission,[string[]]$Readers){
    Assert-PublicationRecoveryNoNativeState $Paths
    $sddl=(Get-Acl -LiteralPath $Paths.config -ErrorAction Stop).GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::All)
    if($sddl-cne[Text.UTF8Encoding]::new($false,$true).GetString($Preimages.security)){throw 'GW_PUBLICATION_RECOVERY_CONFIG_ACL_DRIFT'}
    $active=Get-PublicationRecoveryItem $Paths.inbox;$archived=Get-PublicationRecoveryItem (Join-Path $Archive 'inbox')
    if(($null-ne$active)-eq($null-ne$archived)){throw 'GW_PUBLICATION_RECOVERY_INBOX_COLLISION_OR_LOSS'}
    $inbox=if($active){Assert-PublicationRecoveryInbox $Paths.inbox $Admission;'active'}else{Assert-PublicationRecoveryInbox (Join-Path $Archive 'inbox') $Admission;'archived'}
    $current=Get-PublicationRecoveryHash (Read-PublicationRecoveryFile $Paths.config 65536 $Readers)
    $config=if($current-ceq(Get-PublicationRecoveryHash $Preimages.original)){'original'}elseif($current-ceq(Get-PublicationRecoveryHash $Preimages.selected)){'selected'}else{throw 'GW_PUBLICATION_RECOVERY_CONFIG_DRIFT'}
    $locations=@{}
    foreach($entry in @(@('selection',$Paths.selection,'retired-selection.json',$Preimages.journal),@('backup',$Paths.backup,'retired-original-config.bin',$Preimages.original))){
        $a=Get-PublicationRecoveryItem $entry[1];$z=Get-PublicationRecoveryItem (Join-Path $Archive $entry[2])
        if(($null-ne$a)-eq($null-ne$z)){throw 'GW_PUBLICATION_RECOVERY_RECORD_COLLISION_OR_LOSS'}
        $file=if($a){$entry[1]}else{Join-Path $Archive $entry[2]}
        if((Get-PublicationRecoveryHash (Read-PublicationRecoveryFile $file 65536))-cne(Get-PublicationRecoveryHash $entry[3])){throw 'GW_PUBLICATION_RECOVERY_RECORD_DRIFT'}
        $locations[$entry[0]]=if($a){'active'}else{'archived'}
    }
    $ledger=Get-PublicationRecoveryHash (Read-PublicationRecoveryFile $Paths.ledger 1048576)
    $ledgerPhase=if($ledger-ceq(Get-PublicationRecoveryHash $Preimages.ledger)){'before'}elseif($ledger-ceq(Get-PublicationRecoveryHash $Admission.ledgerAfter)){'after'}else{throw 'GW_PUBLICATION_RECOVERY_LEDGER_DRIFT'}
    @{inbox=$inbox;config=$config;selection=$locations.selection;backup=$locations.backup;ledger=$ledgerPhase}
}
function Replace-PublicationRecoveryFile([string]$Path,[string]$Archive,[byte[]]$Bytes,[string[]]$Readers=@()){
    # A failed attempt remains private evidence in this transaction. Never
    # overwrite/delete a colliding temporary file or expose private config in
    # the inherited executable-tree ACL, even briefly.
    $temp=Join-Path $Archive ('replacement-attempt-'+[guid]::NewGuid().ToString('N')+'.tmp')
    Write-PublicationRecoveryPreimage $temp $Bytes
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $sddl=$acl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::All)
    Set-Acl -LiteralPath $temp -AclObject $acl -ErrorAction Stop
    Assert-HyperWatchStateObject $temp $Readers
    $replace=[IO.File].GetMethod('Replace',[type[]]@([string],[string],[string],[bool]))
    $null=$replace.Invoke($null,[object[]]@([string]$temp,[string]$Path,$null,[bool]$false))
    if((Get-Acl -LiteralPath $Path -ErrorAction Stop).GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::All)-cne$sddl){throw 'GW_PUBLICATION_RECOVERY_REPLACEMENT_ACL_CHANGED'}
    if((Get-PublicationRecoveryHash (Read-PublicationRecoveryFile $Path ([Math]::Max(1,$Bytes.Length)) $Readers))-cne(Get-PublicationRecoveryHash $Bytes)){throw 'GW_PUBLICATION_RECOVERY_REPLACEMENT_READBACK'}
}
function Get-PublicationRecoveryCoreBefore($Paths){
    $definitions=@(Get-HyperWatchServiceDefinitions $Paths.install|Where-Object Name -ceq 'HyperWatchCore')
    if($definitions.Count-ne1){throw 'GW_PUBLICATION_RECOVERY_CORE_DEFINITION'}
    $before=Get-HyperWatchOwnedServiceState $definitions[0] $Paths.install
    if($before.Name-cne'HyperWatchCore'-or$before.State-cnotin@('Running','Stopped')){throw 'GW_PUBLICATION_RECOVERY_CORE_IDENTITY'}
    return $before
}
function Stop-PublicationRecoveryCore($Before,[string]$InstallPath){
    $current=Assert-HyperWatchServiceLeaseIdentity $Before $InstallPath
    if($current.State-cnotin@('Running','Stopped')){throw 'GW_PUBLICATION_RECOVERY_CORE_TRANSITION'}
    if($current.State-ceq'Running'){
        Stop-Service -Name HyperWatchCore -ErrorAction Stop
        (Get-Service -Name HyperWatchCore -ErrorAction Stop).WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(60))
    }
    if((Assert-HyperWatchServiceLeaseIdentity $Before $InstallPath).State-cne'Stopped'){throw 'GW_PUBLICATION_RECOVERY_CORE_NOT_STOPPED'}
}
function Invoke-HyperWatchGatewayPublicationReconciliation {
    [CmdletBinding()]param([Parameter(Mandatory)]$Lease,[Parameter(Mandatory)][string]$InstallPath,[Parameter(Mandatory)][string]$DataPath,[Parameter(Mandatory)][string]$SetupStateRoot,[switch]$Resume)
    if($Lease-isnot[HyperWatch.Lifecycle.NativeLease+SetupLease]){throw 'GW_PUBLICATION_RECOVERY_REAL_SETUP_LEASE_REQUIRED'}
    if($null-ne$script:PublicationRecoveryBudget){throw 'GW_PUBLICATION_RECOVERY_REENTRANT'}
    $script:PublicationRecoveryBudget=[Diagnostics.Stopwatch]::StartNew()
    try{
    $paths=Get-PublicationRecoveryPaths $InstallPath $DataPath $SetupStateRoot
    $paths=$paths.PSObject.Copy();$paths|Add-Member -NotePropertyName provisioning -NotePropertyValue '' -Force
    Assert-HyperWatchInstalledExecutionTrust $paths.install;Assert-HyperWatchStateObject $paths.setup
    Assert-PublicationRecoveryRuntimeFence $paths.install
    Assert-PublicationRecoveryNoNativeState $paths
    $pending=Get-PublicationRecoveryItem $paths.pending
    if(($null-ne$pending)-ne[bool]$Resume){throw 'GW_PUBLICATION_RECOVERY_EXPLICIT_NEW_OR_RESUME_REQUIRED'}
    if(-not$pending-and$null-eq(Get-PublicationRecoveryItem $paths.inbox)){throw 'GW_PUBLICATION_RECOVERY_NO_PUBLICATION'}
    # This strictly pre-native transition captures exclusion BEFORE stopping
    # Core. Busy/abandoned/unknown refuses without a service change. The native
    # owner uses the same mutex; a running Core without a native owner does not.
    $Lease.CaptureRuntime()
    $mutation=$Lease.EnterMutation()
    try{
        $before=Get-PublicationRecoveryCoreBefore $paths
        Assert-PublicationRecoveryNoNativeState $paths
        $accountSid=if($before.StartName-in@('LocalSystem','NT AUTHORITY\SYSTEM')){'S-1-5-18'}else{([Security.Principal.NTAccount]::new([string]$before.StartName).Translate([Security.Principal.SecurityIdentifier])).Value}
        $readers=@($before.ServiceSid,$accountSid|Select-Object -Unique)
        $preimages=@{};$record=$null;$archive=$null
        $names=@{original='original-config.bin';selected='selected-config.bin';journal='selection-before.json';ledger='setup-state-before.json';security='config-security.sddl'}
        if($pending){
            Assert-HyperWatchStateObject $paths.pending
            $record=ConvertFrom-PublicationRecoveryJson (Read-PublicationRecoveryFile (Join-Path $paths.pending 'pending.json') 32768)
            $keys=@('formatVersion','id','installPath','dataPath','setupStateRoot','sourceCommit','sourceTree','bundleManifestSha256','phase','coreWasRunning','serviceRestored','preimageHashes')
            if($record.PSObject.Properties['provisioning']){
                Assert-PublicationRecoveryKeys $record ($keys+'provisioning')
                if($record.provisioning-isnot[string]){throw 'GW_PUBLICATION_RECOVERY_PENDING_BINDING'}
                if($record.provisioning){Set-PublicationRecoveryProvisioning $paths $record.provisioning}
            }else{Assert-PublicationRecoveryKeys $record $keys}
            if($record.formatVersion-ne1-or$record.id-cnotmatch '\A[0-9a-f]{32}\z'-or$record.installPath-cne$paths.install-or$record.dataPath-cne$paths.data-or$record.setupStateRoot-cne$paths.setup-or$record.coreWasRunning-isnot[bool]-or$record.serviceRestored-isnot[bool]){throw 'GW_PUBLICATION_RECOVERY_PENDING_BINDING'}
            $archive=Join-Path $paths.history $record.id
            foreach($key in $names.Keys){$preimages[$key]=Read-PublicationRecoveryFile (Join-Path $archive $names[$key]) $(if($key-ceq'ledger'){1048576}else{65536})}
        }else{
            $configHash=Get-PublicationRecoveryHash (Read-PublicationRecoveryFile $paths.config 65536 $readers)
            $paths=Resolve-PublicationRecoveryJournal $paths (Read-PublicationRecoveryFile $paths.ledger 1048576) $configHash
            $preimages.original=Read-PublicationRecoveryFile $paths.backup 65536
            $preimages.selected=Read-PublicationRecoveryFile $paths.config 65536 $readers
            $preimages.journal=Read-PublicationRecoveryFile $paths.selection 65536
            $preimages.ledger=Read-PublicationRecoveryFile $paths.ledger 1048576
            $preimages.security=[Text.UTF8Encoding]::new($false).GetBytes((Get-Acl -LiteralPath $paths.config -ErrorAction Stop).GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::All))
        }
        $admission=Get-PublicationRecoveryAdmission $paths $preimages.journal $preimages.original $preimages.selected $preimages.ledger
        if($record){
            Assert-PublicationRecoveryKeys $record.preimageHashes @('original','selected','journal','ledger','security')
            if($record.sourceCommit-cne$admission.commit-or$record.sourceTree-cne$admission.tree-or$record.bundleManifestSha256-cne$admission.digest){throw 'GW_PUBLICATION_RECOVERY_PENDING_SOURCE'}
            foreach($key in $names.Keys){if($record.preimageHashes.$key-cne(Get-PublicationRecoveryHash $preimages[$key])){throw 'GW_PUBLICATION_RECOVERY_PREIMAGE_CHANGED'}}
        }else{
            Assert-PublicationRecoveryInbox $paths.inbox $admission
            if([IO.Path]::GetPathRoot($paths.inbox)-ine[IO.Path]::GetPathRoot($paths.history)){throw 'GW_PUBLICATION_RECOVERY_SAME_VOLUME_REQUIRED'}
            Initialize-HyperWatchStateDirectory $paths.history
            $id=[guid]::NewGuid().ToString('N');$archive=Join-Path $paths.history $id
            if($null-ne(Get-PublicationRecoveryItem $archive)){throw 'GW_PUBLICATION_RECOVERY_ARCHIVE_COLLISION'}
            Initialize-HyperWatchStateDirectory $archive
            $hashes=@{};foreach($key in $names.Keys){Write-PublicationRecoveryPreimage (Join-Path $archive $names[$key]) $preimages[$key];$hashes[$key]=Get-PublicationRecoveryHash $preimages[$key]}
            $record=[ordered]@{formatVersion=1;id=$id;installPath=$paths.install;dataPath=$paths.data;setupStateRoot=$paths.setup;sourceCommit=$admission.commit;sourceTree=$admission.tree;bundleManifestSha256=$admission.digest;phase='prepared';coreWasRunning=[bool]$before.Running;serviceRestored=$false;preimageHashes=$hashes;provisioning=[string]$paths.provisioning}
            # Publish the populated fence by same-volume rename. A crash while
            # preparing this directory leaves the original inbox intact and
            # blocked; it cannot strand an empty active fence with no identity.
            $staging=Join-Path $archive 'pending-staging'
            Initialize-HyperWatchStateDirectory $staging
            Write-HyperWatchStateJson (Join-Path $staging 'pending.json') $record
            Move-PublicationRecoveryDirectory $staging $paths.pending
        }
        # Original disposition is now durable, and the verified installed
        # runtime honors this marker even after process loss or reboot.
        Stop-PublicationRecoveryCore $before $paths.install
        foreach($step in @('prepared','inbox-archived','config-restored','journal-archived','records-archived','ledger-reconciled','complete')){
            if($record.phase-cne$step){continue}
            Assert-PublicationRecoveryBudget
            $facts=Get-PublicationRecoveryFacts $paths $archive $preimages $admission $readers
            Assert-PublicationRecoveryProgress $record $facts
            switch($step){
                prepared {if($facts.inbox-ceq'active'){Move-PublicationRecoveryDirectory $paths.inbox (Join-Path $archive 'inbox')};$record.phase='inbox-archived'}
                'inbox-archived' {if($facts.config-ceq'selected'){Replace-PublicationRecoveryFile $paths.config $archive $preimages.original $readers};$record.phase='config-restored'}
                'config-restored' {if($facts.selection-ceq'active'){[IO.File]::Move($paths.selection,(Join-Path $archive 'retired-selection.json'))};$record.phase='journal-archived'}
                'journal-archived' {if($facts.backup-ceq'active'){[IO.File]::Move($paths.backup,(Join-Path $archive 'retired-original-config.bin'))};$record.phase='records-archived'}
                'records-archived' {
                    if($facts.ledger-ceq'before'){Replace-PublicationRecoveryFile $paths.ledger $archive $admission.ledgerAfter}
                    $record.phase='ledger-reconciled'
                }
                'ledger-reconciled' {$record.phase='complete'}
                complete {
                    # Restore service disposition before retiring the last
                    # durable fence. Loss here is resumable without data replay;
                    # loss after marker retirement leaves no promised work.
                    $before.Running=[bool]$record.coreWasRunning
                    Resume-HyperWatchCoreAfterLifecycle -Before $before -InstallPath $paths.install
                    $running=Assert-HyperWatchServiceLeaseIdentity $before $paths.install
                    if(($record.coreWasRunning-and$running.State-cne'Running')-or(-not$record.coreWasRunning-and$running.State-cne'Stopped')){throw 'GW_PUBLICATION_RECOVERY_SERVICE_RESTORATION_UNCONFIRMED'}
                    $record.serviceRestored=$true
                    Write-HyperWatchStateJson (Join-Path $paths.pending 'pending.json') $record
                    $complete=Join-Path $archive 'complete.json'
                    if($null-eq(Get-PublicationRecoveryItem $complete)){Write-HyperWatchStateJson $complete $record}
                    else{
                        $saved=ConvertFrom-PublicationRecoveryJson (Read-PublicationRecoveryFile $complete 32768)
                        if(($saved|ConvertTo-Json -Depth 8 -Compress)-cne($record|ConvertTo-Json -Depth 8 -Compress)){throw 'GW_PUBLICATION_RECOVERY_COMPLETION_COLLISION'}
                    }
                    Move-PublicationRecoveryDirectory $paths.pending (Join-Path $archive 'completed-marker')
                    Assert-HyperWatchNoGatewayResidue
                    return [pscustomobject]@{status='PUBLICATION_RECONCILED_NO_GATEWAY_OWNER_EFFECTS';archive=$archive;provisioning=[string]$paths.provisioning;sourceCommit=$admission.commit;sourceTree=$admission.tree;coreBefore=$before;coreWasRunning=$record.coreWasRunning;serviceRestored=$true;nativeQualified=$false;gatewayReady=$false;installationRetried=$false}
                }
            }
            Write-HyperWatchStateJson (Join-Path $paths.pending 'pending.json') $record
        }
        throw 'GW_PUBLICATION_RECOVERY_TERMINAL_UNCONFIRMED'
    }finally{$mutation.Dispose()}
    }finally{$script:PublicationRecoveryBudget.Stop();$script:PublicationRecoveryBudget=$null}
}
Export-ModuleMember -Function Invoke-HyperWatchGatewayPublicationReconciliation
