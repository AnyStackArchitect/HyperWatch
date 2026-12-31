# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

# Compile this fixed query type before HostHelper admits any gateway owner.
# Compilation itself invokes no declared native API and changes no platform state.
function Initialize-HyperWatchStateFileLinks {
    if(-not ('HyperWatch.StateFileLinks' -as [type])){
        Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
namespace HyperWatch { public static class StateFileLinks {
 [StructLayout(LayoutKind.Sequential)] struct Info { public uint Attr; public System.Runtime.InteropServices.ComTypes.FILETIME Created,Accessed,Written; public uint Volume,High,Low,Links,IndexHigh,IndexLow; }
 [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h,out Info i);
 [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
 private static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
 [StructLayout(LayoutKind.Sequential)] private struct SecurityAttributes { public int Length; public IntPtr Descriptor; public int Inherit; }
 [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
 private static extern bool CreateDirectoryW(string path, ref SecurityAttributes attributes);
 [DllImport("kernel32.dll", EntryPoint="CreateDirectoryW", CharSet=CharSet.Unicode, SetLastError=true)]
 private static extern bool CreateInheritedDirectory(string path, IntPtr security);
 [DllImport("kernel32.dll", EntryPoint="CreateNamedPipeW", CharSet=CharSet.Unicode, SetLastError=true)]
 private static extern Microsoft.Win32.SafeHandles.SafePipeHandle CreateNamedPipe(string name, uint openMode, uint pipeMode, uint maxInstances, uint outBuffer, uint inBuffer, uint timeout, ref SecurityAttributes security);
 // Windows PowerShell runs on .NET Framework, whose PipeOptions has no
 // FirstPipeInstance. PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
 // FILE_FLAG_FIRST_PIPE_INSTANCE; byte mode, remote clients rejected, one instance.
 public static Microsoft.Win32.SafeHandles.SafePipeHandle CreateFirstPipeInstance(string name, byte[] descriptor, int inBuffer, int outBuffer) {
   GCHandle pinned = GCHandle.Alloc(descriptor, GCHandleType.Pinned);
   try {
     SecurityAttributes attributes = new SecurityAttributes();
     attributes.Length = Marshal.SizeOf(typeof(SecurityAttributes));
     attributes.Descriptor = pinned.AddrOfPinnedObject();
     attributes.Inherit = 0;
     Microsoft.Win32.SafeHandles.SafePipeHandle handle = CreateNamedPipe(@"\\.\pipe\" + name, 0x00000003u | 0x40000000u | 0x00080000u, 0x00000008u, 1u, (uint)outBuffer, (uint)inBuffer, 0u, ref attributes);
     if (handle.IsInvalid) { int error = Marshal.GetLastWin32Error(); handle.Dispose(); throw new System.ComponentModel.Win32Exception(error); }
     return handle;
   } finally { pinned.Free(); }
 }
 public static void CreateNewChild(string path) {
   if (!CreateInheritedDirectory(path, IntPtr.Zero)) throw new System.ComponentModel.Win32Exception();
 }
 public static void CreateNewDirectory(string path, byte[] descriptor) {
   GCHandle pinned = GCHandle.Alloc(descriptor, GCHandleType.Pinned);
   try {
     SecurityAttributes attributes = new SecurityAttributes();
     attributes.Length = Marshal.SizeOf(typeof(SecurityAttributes));
     attributes.Descriptor = pinned.AddrOfPinnedObject();
     if (!CreateDirectoryW(path, ref attributes)) throw new System.ComponentModel.Win32Exception();
   } finally { pinned.Free(); }
 }
 public static string DirectoryId(string path) { return ObjectId(path, true); }
 public static string ObjectId(string path, bool directory) {
   // FILE_READ_ATTRIBUTES, share read/write/delete, OPEN_EXISTING, BACKUP_SEMANTICS | OPEN_REPARSE_POINT.
   using (SafeFileHandle h = CreateFile(path, 0x80, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero)) {
     if (h.IsInvalid) throw new System.ComponentModel.Win32Exception();
     return HandleId(h,directory);
   }
 }
 public static string HandleId(SafeFileHandle h, bool directory) {
     Info i; if (!GetFileInformationByHandle(h, out i)) throw new System.ComponentModel.Win32Exception();
     if ((i.Attr & 0x410) != (directory ? 0x10U : 0U) || (!directory && i.Links != 1) || (i.IndexHigh == 0 && i.IndexLow == 0)) throw new System.IO.IOException("A plain, single-object filesystem identity is required.");
     return String.Format("{0:X8}:{1:X8}{2:X8}", i.Volume, i.IndexHigh, i.IndexLow);
 }
 [DllImport("kernel32.dll", SetLastError=true)]
 private static extern bool SetFileInformationByHandle(SafeFileHandle file, int kind, ref byte disposition, uint length);
 public static void RemoveClaimedObject(string path, bool directory, string expectedId) {
   // Mark the verified object for deletion through its own handle. Windows
   // rejects disposition on a nonempty directory; this never walks children.
   using (SafeFileHandle h = CreateFile(path, 0x10080, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero)) {
     if (h.IsInvalid) throw new System.ComponentModel.Win32Exception();
     if (!String.Equals(HandleId(h,directory),expectedId,StringComparison.Ordinal))
       throw new System.IO.IOException("The claimed destination entry was replaced.");
     byte disposition = 1;
     if (!SetFileInformationByHandle(h,4,ref disposition,1)) throw new System.ComponentModel.Win32Exception();
   }
 }
 public static uint Count(SafeFileHandle h) { Info i; if(!GetFileInformationByHandle(h,out i)) throw new System.ComponentModel.Win32Exception(); return i.Links; }
}}
'@
    }
}
function Assert-HyperWatchStateAncestor([string]$Path){
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $trusted=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $owner=$acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if($owner -notin $trusted){throw 'Protected state ancestor has an untrusted owner.'}
    $replacement=[System.Security.AccessControl.FileSystemRights]::Delete -bor
        [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [System.Security.AccessControl.FileSystemRights]::TakeOwnership -bor 0x10000000
    foreach($rule in $acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])){
        if($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow -or
           ($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly)){continue}
        if($rule.IdentityReference.Value -notin $trusted -and ($rule.FileSystemRights -band $replacement)){
            throw 'Protected state ancestor grants an untrusted principal replacement or security-changing rights.'
        }
    }
}
function Assert-HyperWatchStatePath([string]$Path){
    $full=[IO.Path]::GetFullPath($Path);$drive=[IO.Path]::GetPathRoot($full);$current=$full
    if($full.TrimEnd('\','/') -eq $drive.TrimEnd('\','/')){throw 'Protected state cannot be a drive root.'}
    while($current){
        if(Test-Path -LiteralPath $current){
            $item=Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Protected state cannot traverse a reparse point.'}
            if($current -ne $full){Assert-HyperWatchStateAncestor $current}
        }
        if($current -eq $drive){break}
        $current=Split-Path -Parent $current
    }
}
function Assert-HyperWatchStateObject([string]$Path,[string[]]$Readers=@(),[IO.FileStream]$OpenStream=$null,[string[]]$Writers=@()){
    Assert-HyperWatchStatePath $Path
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $owner=$acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if($owner -notin @('S-1-5-18','S-1-5-32-544')){throw 'Protected state has an untrusted owner.'}
    $mutable=[System.Security.AccessControl.FileSystemRights]::Write -bor [System.Security.AccessControl.FileSystemRights]::Delete -bor
        [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor [System.Security.AccessControl.FileSystemRights]::TakeOwnership
    $writerForbidden=[System.Security.AccessControl.FileSystemRights]::Delete -bor [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor [System.Security.AccessControl.FileSystemRights]::TakeOwnership
    foreach($rule in $acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])){
        if($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow){throw 'Protected state contains an unexpected deny rule.'}
        $sid=$rule.IdentityReference.Value
        if($sid -in @('S-1-5-18','S-1-5-32-544')){continue}
        if($sid -in $Writers){
            if($rule.FileSystemRights -band $writerForbidden){throw 'Protected state writer can replace or change protected state security.'}
            continue
        }
        if($sid -notin $Readers -or ($rule.FileSystemRights -band $mutable)){throw 'Protected state permits an untrusted principal.'}
    }
    if($null -ne $OpenStream -and ($item.PSIsContainer -or -not $OpenStream.CanRead -or
       $OpenStream.SafeFileHandle.IsClosed -or -not $OpenStream.Name.Equals([IO.Path]::GetFullPath($Path),[StringComparison]::OrdinalIgnoreCase))){
        throw 'Protected state handle must be the open readable stream for this exact file.'
    }
    if(-not $item.PSIsContainer){
        Initialize-HyperWatchStateFileLinks
        $stream=$OpenStream
        if($null -eq $stream){$stream=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)}
        try{if([HyperWatch.StateFileLinks]::Count($stream.SafeFileHandle) -ne 1){throw 'Protected state must be a single-link file.'}}
        finally{if($null -eq $OpenStream){$stream.Dispose()}}
    }
}
function Assert-HyperWatchExecutionTreeTrust([string]$Path,[string[]]$Trusted){
    $mutable=[Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor
        [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [Security.AccessControl.FileSystemRights]::TakeOwnership -bor 0x10000000 -bor 0x40000000
    $replacement=[Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership -bor 0x10000000
    function Assert-ExecutionObject([string]$ObjectPath,[bool]$Ancestor){
        $item=Get-Item -LiteralPath $ObjectPath -Force -ErrorAction Stop
        if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Installed execution path cannot traverse a reparse point.'}
        $acl=Get-Acl -LiteralPath $ObjectPath -ErrorAction Stop
        if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $Trusted){throw 'Installed execution path has an untrusted owner.'}
        $danger=if($Ancestor){$replacement}else{$mutable}
        foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
            if($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or
                ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)){continue}
            if($rule.IdentityReference.Value -notin $Trusted -and ($rule.FileSystemRights -band $danger)){
                throw 'Installed execution path is mutable by an untrusted principal.'
            }
        }
        if(-not $Ancestor -and -not $item.PSIsContainer){
            Initialize-HyperWatchStateFileLinks
            $stream=[IO.File]::Open($ObjectPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
            try{if([HyperWatch.StateFileLinks]::Count($stream.SafeFileHandle) -ne 1){throw 'Installed execution files must have a single link.'}}finally{$stream.Dispose()}
        }
    }
    $full=[IO.Path]::GetFullPath($Path)
    $drive=[IO.Path]::GetPathRoot($full)
    if($full.TrimEnd('\','/') -eq $drive.TrimEnd('\','/')){throw 'Installed execution root cannot be a drive root.'}
    # Check ancestry before descending, so traversal never enters a junction.
    $ancestor=Split-Path -Parent $full
    while($ancestor){
        Assert-ExecutionObject $ancestor $true
        if($ancestor -eq $drive){break}
        $ancestor=Split-Path -Parent $ancestor
    }
    $pending=New-Object 'System.Collections.Generic.Stack[string]';$pending.Push($full)
    while($pending.Count){
        $current=$pending.Pop();Assert-ExecutionObject $current $false
        if((Get-Item -LiteralPath $current -Force).PSIsContainer){
            foreach($child in @(Get-ChildItem -LiteralPath $current -Force -ErrorAction Stop)){$pending.Push([string]$child.FullName)}
        }
    }
}
function Assert-HyperWatchInstalledExecutionTrust([string]$Path){
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    $principal=[Security.Principal.WindowsPrincipal]::new($identity)
    if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Installed execution validation requires an elevated administrator token.'}
    $trusted=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',[string]$identity.User.Value)
    Assert-HyperWatchExecutionTreeTrust $Path $trusted
}
function Get-HyperWatchFreshRootCustody([string]$Path,[switch]$Application){
    $full=[IO.Path]::GetFullPath($Path)
    Assert-HyperWatchStatePath $full
    # A bare return becomes {} when Windows PowerShell 5.1 serializes the checkpoint.
    if(-not (Test-Path -LiteralPath $full -ErrorAction Stop)){return $null}
    $item=Get-Item -LiteralPath $full -Force -ErrorAction Stop
    if(-not $item.PSIsContainer -or @(Get-ChildItem -LiteralPath $full -Force -ErrorAction Stop).Count){
        throw 'A fresh destination must be an absent or empty plain directory.'
    }
    $acl=Get-Acl -LiteralPath $full -ErrorAction Stop
    $raw=[Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(),0)
    if($null -eq $raw.DiscretionaryAcl -or $raw.DiscretionaryAcl.Count -eq 0 -or
       $null -eq $raw.Owner -or $raw.Owner.Value -notin @('S-1-5-18','S-1-5-32-544')){
        throw 'A pre-existing destination needs a SYSTEM or Administrators owner and an explicit access policy.'
    }
    foreach($ace in $raw.DiscretionaryAcl){
        if($ace.AceType -ne [Security.AccessControl.AceType]::AccessAllowed){throw 'Unexpected access rule on the fresh destination.'}
    }
    if($Application){
        # Only the empty application directory can inherit ordinary Program Files
        # readers. No user-supplied writer or current-user exception is accepted.
        $trusted=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
        Assert-HyperWatchExecutionTreeTrust $full $trusted
    }else{
        Assert-HyperWatchStateObject $full
    }
    Initialize-HyperWatchStateFileLinks
    $sections=[Security.AccessControl.AccessControlSections]'Owner,Group,Access'
    [pscustomobject]@{path=$full;identity=[HyperWatch.StateFileLinks]::DirectoryId($full);security=$acl.GetSecurityDescriptorSddlForm($sections)}
}
function Test-HyperWatchFreshCustodyCheckpoint($Recorded,[hashtable]$Expected){
    # Compare the JSON fields to the roots observed by this transaction. Reject
    # missing or malformed fields before PowerShell can coerce their values.
    if($null -eq $Recorded -or $null -eq $Expected){return $false}
    foreach($name in @('application','data','initiallyAbsent')){
        if(-not $Recorded.PSObject.Properties[$name] -or -not $Expected.ContainsKey($name)){return $false}
    }
    $paths=$Recorded.initiallyAbsent
    $expectedPaths=$Expected.initiallyAbsent
    if($paths -isnot [array] -or $expectedPaths -isnot [array] -or $paths.Length -ne $expectedPaths.Length){return $false}
    for($i=0;$i -lt $paths.Length;$i++){
        if($paths[$i] -isnot [string] -or $paths[$i] -ine $expectedPaths[$i]){return $false}
    }
    foreach($role in @('application','data')){
        $saved=$Recorded.$role
        $current=$Expected[$role]
        if($null -eq $current){
            if($null -ne $saved){return $false}
            continue
        }
        if($null -eq $saved){return $false}
        foreach($field in @('path','identity','security')){
            $property=$saved.PSObject.Properties[$field]
            if(-not $property -or $property.MemberType -ne 'NoteProperty' -or $property.Value -isnot [string]){return $false}
        }
        if($saved.path -ine $current.path -or $saved.identity -cne $current.identity -or $saved.security -cne $current.security){return $false}
    }
    return $true
}
function Assert-HyperWatchRootIdentity([string]$Path,$Record){
    Assert-HyperWatchStatePath $Path
    Initialize-HyperWatchStateFileLinks
    if(-not $Record -or [IO.Path]::GetFullPath($Path) -ine $Record.path -or
       [HyperWatch.StateFileLinks]::DirectoryId($Path) -cne $Record.identity){
        throw 'The original fresh destination was replaced. Preserve it for ownership review.'
    }
}
function Restore-HyperWatchFreshRootSecurity([string]$Path,$Record){
    Assert-HyperWatchRootIdentity $Path $Record
    if(@(Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop).Count){throw 'A caller-owned directory must be empty before its access policy is restored.'}
    $sections=[Security.AccessControl.AccessControlSections]'Owner,Group,Access'
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    if($acl.GetSecurityDescriptorSddlForm($sections) -cne $Record.security){
        $prior=[Security.AccessControl.DirectorySecurity]::new()
        $prior.SetSecurityDescriptorSddlForm($Record.security,$sections)
        Set-Acl -LiteralPath $Path -AclObject $prior -ErrorAction Stop
        $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
        if($acl.GetSecurityDescriptorSddlForm($sections) -cne $Record.security){throw 'Could not restore the original destination access policy.'}
    }
}
function New-HyperWatchExclusiveDirectory([string]$Path,[hashtable]$Created){
    $parent=Split-Path -Parent $Path
    if(-not $parent){throw 'A dedicated directory below a trusted parent is required.'}
    if(-not (Test-Path -LiteralPath $parent -PathType Container)){New-HyperWatchExclusiveDirectory $parent $Created}
    Assert-HyperWatchStatePath $Path
    Initialize-HyperWatchStateFileLinks
    $security=New-HyperWatchStateSecurity $true
    [HyperWatch.StateFileLinks]::CreateNewDirectory($Path,$security.GetSecurityDescriptorBinaryForm())
    if($null -ne $Created){
        $full=[IO.Path]::GetFullPath($Path)
        $Created[$full]=$null
        $Created[$full]=[HyperWatch.StateFileLinks]::DirectoryId($Path)
    }
}
function Initialize-HyperWatchFreshRoot([string]$Path,$Before,[switch]$Application,[hashtable]$Created){
    $current=Get-HyperWatchFreshRootCustody $Path -Application:$Application
    if($null -ne $Before){
        Assert-HyperWatchRootIdentity $Path $Before
        if($current.security -cne $Before.security){throw 'The fresh destination access policy changed before installation.'}
        try{
            Protect-HyperWatchStateObject $Path
            Assert-HyperWatchStateObject $Path
            $actual=Get-Acl -LiteralPath $Path -ErrorAction Stop
            $expected=New-HyperWatchStateSecurity $true
            $expected.SetOwner(([Security.AccessControl.RawSecurityDescriptor]::new($Before.security)).Owner)
            if(-not (Test-HyperWatchStateSecurityEqual $actual $expected)){throw 'The restricted destination access policy was not established.'}
            Assert-HyperWatchRootIdentity $Path $Before
            if(@(Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop).Count){throw 'The destination changed before payload staging.'}
        }catch{
            Restore-HyperWatchFreshRootSecurity $Path $Before
            throw
        }
    }else{
        if($null -ne $current){throw 'The fresh destination appeared before installation.'}
        New-HyperWatchExclusiveDirectory $Path $Created
        Assert-HyperWatchStateObject $Path
    }
    Initialize-HyperWatchStateFileLinks
    [pscustomobject]@{path=[IO.Path]::GetFullPath($Path);identity=[HyperWatch.StateFileLinks]::DirectoryId($Path);entries=@{};original=$Before}
}
# A clean Install owns only the entries its producers created. Store relative
# paths and filesystem identities in the live, delegated transaction.
function Add-HyperWatchFreshEntry($Claim,[string]$Path,[bool]$Directory){
    $prefix=$Claim.path.TrimEnd('\')+'\'
    $full=[IO.Path]::GetFullPath($Path)
    if(-not $full.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)){throw 'Created entry lies outside the claimed destination.'}
    $key=$full.Substring($prefix.Length)
    $identity=[HyperWatch.StateFileLinks]::ObjectId($full,$Directory)
    if($Claim.entries.ContainsKey($key) -and $Claim.entries[$key] -cne $identity){throw 'A transaction-created entry was replaced.'}
    $Claim.entries[$key]=$identity
}
# Started services open the claimed SQLite databases, and SQLite then creates
# -journal, -wal and -shm companions that no installer producer registered.
# A companion is transaction-owned only when it is a plain file beside an exact
# claimed .db entry whose filesystem identity is unchanged. Anything else stays
# unrecognized and keeps the whole destination.
function Test-HyperWatchFreshSqliteCompanion($Claim,[string]$Key,[bool]$Directory){
    if($Directory -or $Key -cnotmatch '\A(?<db>(?:[^\\]+\\)*[^\\]+\.db)-(?:journal|wal|shm)\z'){return $false}
    $database=$Matches['db']
    if(-not $Claim.entries.ContainsKey($database)){return $false}
    Initialize-HyperWatchStateFileLinks
    try{$current=[HyperWatch.StateFileLinks]::ObjectId((Join-Path $Claim.path $database),$false)}catch{return $false}
    return $current -ceq $Claim.entries[$database]
}
function Get-HyperWatchFreshClaimItems($Claim,[IO.FileStream]$HeldFile=$null){
    Assert-HyperWatchRootIdentity $Claim.path $Claim
    $pending=[Collections.Generic.Stack[string]]::new()
    $pending.Push($Claim.path)
    while($pending.Count){
        foreach($item in @(Get-ChildItem -LiteralPath $pending.Pop() -Force -ErrorAction Stop)){
            $key=$item.FullName.Substring($Claim.path.TrimEnd('\').Length+1)
            # Offline maintenance exclusively holds .runtime-lease. Query the
            # proven open stream instead of opening the same file again.
            $identity=if($null -ne $HeldFile -and $item.FullName -ieq $HeldFile.Name){
                [HyperWatch.StateFileLinks]::HandleId($HeldFile.SafeFileHandle,$false)
            }else{[HyperWatch.StateFileLinks]::ObjectId($item.FullName,$item.PSIsContainer)}
            if(-not $Claim.entries.ContainsKey($key) -and (Test-HyperWatchFreshSqliteCompanion $Claim $key $item.PSIsContainer)){
                $Claim.entries[$key]=$identity
            }
            if(-not $Claim.entries.ContainsKey($key) -or $identity -cne $Claim.entries[$key]){
                throw 'An unrecognized or replaced entry remains in a fresh destination. Its contents were retained.'
            }
            $item
            if($item.PSIsContainer){$pending.Push($item.FullName)}
        }
    }
}
function Test-HyperWatchFreshClaimEntries($Claim,[IO.FileStream]$HeldFile=$null){
    $null=Get-HyperWatchFreshClaimItems $Claim $HeldFile
}
function Restore-HyperWatchFreshClaim($Claim){
    if(-not $Claim){return}
    if(-not (Test-Path -LiteralPath $Claim.path -ErrorAction Stop)){
        if($Claim.original){throw 'The original destination is missing.'}
        return
    }
    $prefix=$Claim.path.TrimEnd('\')+'\'
    $items=@(Get-HyperWatchFreshClaimItems $Claim)
    # Delete only observed objects below the claimed root, children first.
    # Recheck their identities at use. Directories must already be empty.
    foreach($item in @($items | Sort-Object {$_.FullName.Length} -Descending)){
        $file=[IO.Path]::GetFullPath($item.FullName)
        if(-not $file.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)){throw 'Cleanup left the claimed destination.'}
        $key=$file.Substring($prefix.Length)
        [HyperWatch.StateFileLinks]::RemoveClaimedObject($file,$item.PSIsContainer,$Claim.entries[$key])
    }
    Assert-HyperWatchRootIdentity $Claim.path $Claim
    if($Claim.original){Restore-HyperWatchFreshRootSecurity $Claim.path $Claim.original}
    else{[HyperWatch.StateFileLinks]::RemoveClaimedObject($Claim.path,$true,$Claim.identity)}
}
function Get-HyperWatchInitiallyAbsentDirectories([string[]]$Paths){
    $missing=@{}
    foreach($path in $Paths){
        $current=[IO.Path]::GetFullPath($path)
        while($current -and $current -ine [IO.Path]::GetPathRoot($current) -and -not (Test-Path -LiteralPath $current -ErrorAction Stop)){
            $missing[$current]=$true
            $current=Split-Path -Parent $current
        }
    }
    $missing.Keys | Sort-Object
}
function Complete-HyperWatchFreshRootRollback([string[]]$Paths,[hashtable]$Created,[string[]]$InitiallyAbsent){
    # Derive candidates exclusively from selected destinations. Protect shared
    # parents until all selected leaves have been processed.
    $pathsToCheck=@{}
    foreach($path in $Paths){
        $current=[IO.Path]::GetFullPath($path)
        while($current -and $current -ine [IO.Path]::GetPathRoot($current)){
            if($Created.ContainsKey($current) -and $InitiallyAbsent -contains $current){$pathsToCheck[$current]=$true}
            $current=Split-Path -Parent $current
        }
    }
    foreach($candidate in @($pathsToCheck.Keys | Sort-Object Length -Descending)){
        if(Test-Path -LiteralPath $candidate -ErrorAction Stop){
            if(-not $Created[$candidate]){throw "Creation of $candidate was observed but its filesystem identity could not be established."}
            Assert-HyperWatchStatePath $candidate
            [HyperWatch.StateFileLinks]::RemoveClaimedObject($candidate,$true,$Created[$candidate])
        }
    }
    foreach($path in $InitiallyAbsent){
        if(Test-Path -LiteralPath $path -ErrorAction Stop){throw "An originally absent destination or ancestor remains at $path. Its contents were retained."}
    }
}
function Assert-HyperWatchFreshRootRestored([string]$Path,$Original){
    if($Original){
        Assert-HyperWatchRootIdentity $Path $Original
        $sections=[Security.AccessControl.AccessControlSections]'Owner,Group,Access'
        $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
        if(@(Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop).Count -or $acl.GetSecurityDescriptorSddlForm($sections) -cne $Original.security){
            throw "The original destination contents or access policy differ at $Path. The observed state was preserved."
        }
    }
    elseif(Test-Path -LiteralPath $Path -ErrorAction Stop){throw "The originally absent destination still exists at $Path. Its contents were preserved."}
}
function New-HyperWatchStateSecurity([bool]$Directory,[string[]]$Readers=@(),[string[]]$Writers=@()){
    $acl=if($Directory){[System.Security.AccessControl.DirectorySecurity]::new()}else{[System.Security.AccessControl.FileSecurity]::new()}
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner([System.Security.Principal.SecurityIdentifier]'S-1-5-32-544')
    $inherit=if($Directory){[System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'}else{[System.Security.AccessControl.InheritanceFlags]::None}
    $identities=@('S-1-5-18','S-1-5-32-544')+@($Readers)+@($Writers)
    foreach($sid in @($identities|Select-Object -Unique)){
        $rights=if($sid -in @('S-1-5-18','S-1-5-32-544')){
            [System.Security.AccessControl.FileSystemRights]::FullControl
        }elseif($sid -in $Writers){
            [System.Security.AccessControl.FileSystemRights]::ReadAndExecute -bor [System.Security.AccessControl.FileSystemRights]::Write
        }else{[System.Security.AccessControl.FileSystemRights]::ReadAndExecute}
        $entryInherit=if($sid -in @('S-1-5-18','S-1-5-32-544')){$inherit}else{[System.Security.AccessControl.InheritanceFlags]::None}
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new([System.Security.Principal.SecurityIdentifier]$sid,$rights,$entryInherit,[System.Security.AccessControl.PropagationFlags]::None,[System.Security.AccessControl.AccessControlType]::Allow))
    }
    return $acl
}
function Test-HyperWatchStateSecurityEqual($Current,$Expected){
    $a=[System.Security.AccessControl.RawSecurityDescriptor]::new($Current.GetSecurityDescriptorBinaryForm(),0)
    $b=[System.Security.AccessControl.RawSecurityDescriptor]::new($Expected.GetSecurityDescriptorBinaryForm(),0)
    if($null -eq $a.Owner -or $null -eq $b.Owner -or $a.Owner.Value -cne $b.Owner.Value -or
       $null -eq $a.DiscretionaryAcl -or $null -eq $b.DiscretionaryAcl){return $false}
    $protected=[System.Security.AccessControl.ControlFlags]::DiscretionaryAclProtected
    if(($a.ControlFlags -band $protected) -eq 0 -or ($b.ControlFlags -band $protected) -eq 0){return $false}
    $mask=[System.Security.AccessControl.ControlFlags]'OwnerDefaulted,DiscretionaryAclPresent,DiscretionaryAclDefaulted,DiscretionaryAclProtected,DiscretionaryAclAutoInheritRequired,DiscretionaryAclUntrusted,ServerSecurity'
    if(($a.ControlFlags -band $mask) -ne ($b.ControlFlags -band $mask)){return $false}
    if($a.DiscretionaryAcl.BinaryLength -ne $b.DiscretionaryAcl.BinaryLength){return $false}
    $left=[byte[]]::new($a.DiscretionaryAcl.BinaryLength);$right=[byte[]]::new($b.DiscretionaryAcl.BinaryLength)
    $a.DiscretionaryAcl.GetBinaryForm($left,0);$b.DiscretionaryAcl.GetBinaryForm($right,0)
    for($i=0;$i -lt $left.Length;$i++){if($left[$i] -ne $right[$i]){return $false}}
    # This writer sets owner/DACL only. Group/SACL are not requested changes.
    # AutoInherited is bookkeeping, not an ACE or the protection bit. Avoiding
    # a redundant parent write preserves exact native descendant fingerprints;
    # their strict retirement comparisons remain unchanged.
    return $true
}
function Protect-HyperWatchStateObject([string]$Path,[string[]]$Readers=@(),[string[]]$Writers=@()){
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    $acl=New-HyperWatchStateSecurity ([bool]$item.PSIsContainer) $Readers $Writers
    $current=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $owner=$current.GetOwner([System.Security.Principal.SecurityIdentifier])
    # Both owners are already accepted by Assert-HyperWatchStateObject.
    # Preserve a native SYSTEM owner rather than rewriting it to Administrators.
    if($owner.Value -in @('S-1-5-18','S-1-5-32-544')){$acl.SetOwner($owner)}
    if(Test-HyperWatchStateSecurityEqual $current $acl){return}
    Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
}
function Assert-HyperWatchStateTree([string]$Path){
    $pending=New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push([IO.Path]::GetFullPath($Path))
    while($pending.Count){
        $current=$pending.Pop();Assert-HyperWatchStateObject $current
        if((Get-Item -LiteralPath $current -Force).PSIsContainer){
            foreach($child in @(Get-ChildItem -LiteralPath $current -Force -ErrorAction Stop)){$pending.Push([string]$child.FullName)}
        }
    }
}
function Initialize-HyperWatchStateDirectory([string]$Path,[string[]]$Readers=@()){
    Assert-HyperWatchStatePath $Path
    if(Test-Path -LiteralPath $Path){
        Assert-HyperWatchStateObject $Path $Readers
        if(-not (Get-Item -LiteralPath $Path).PSIsContainer){throw 'Protected state root must be a directory.'}
    }else{
        # Windows PowerShell's .NET Framework overload applies the restrictive
        # DACL at creation, before predictable state children can be preplanted.
        $security=New-HyperWatchStateSecurity $true $Readers
        [void][IO.Directory]::CreateDirectory($Path,$security)
        Assert-HyperWatchStateObject $Path $Readers
    }
    Protect-HyperWatchStateObject $Path $Readers
}
function Write-HyperWatchStateJson([string]$Path,$Value){
    $root=Split-Path -Parent $Path
    Initialize-HyperWatchStateDirectory $root
    if(Test-Path -LiteralPath $Path){Assert-HyperWatchStateObject $Path}
    $temp=Join-Path $root (([guid]::NewGuid().ToString('D'))+'.tmp')
    $stream=[IO.File]::Open($temp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{
        $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($Value|ConvertTo-Json -Depth 8 -Compress))
        $stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)
    }finally{$stream.Dispose()}
    try{
        Protect-HyperWatchStateObject $temp
        if(Test-Path -LiteralPath $Path){
            $backup=$temp+'.bak'
            $clock=[Diagnostics.Stopwatch]::StartNew()
            try{
                while($true){
                    try{[IO.File]::Replace($temp,$Path,$backup,$true);break}catch{
                        # A virus scanner or a backup can hold the file for a moment.
                        # With these errors Windows has changed neither file.
                        if(($_.Exception.GetBaseException().HResult -band 0xffff) -notin @(5,32,33,1175) -or $clock.ElapsedMilliseconds -ge 5000){throw}
                        Start-Sleep -Milliseconds 100
                    }
                }
            }
            finally{if(Test-Path -LiteralPath $backup){Remove-Item -LiteralPath $backup -Force}}
        }
        else{[IO.File]::Move($temp,$Path)}
    }finally{if(Test-Path -LiteralPath $temp){Remove-Item -LiteralPath $temp -Force}}
}
function Get-HyperWatchAccessGroupRecoveryPath([string]$SetupStateRoot,[string]$GroupSource){
    if([string]::IsNullOrWhiteSpace($SetupStateRoot)){
        $SetupStateRoot=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-Setup'
    }
    $path=Join-Path ([IO.Path]::GetFullPath($SetupStateRoot)) 'access-groups.json'
    if(-not(Test-Path -LiteralPath $path -PathType Leaf)){
        if(([string]$GroupSource).Trim() -ieq 'bridge-role'){throw 'Bridge-role recovery requires the protected access-group ledger in the selected Setup state root.'}
        return $null
    }
    # Includes ancestry, owner, DACL, reparse and single-link validation.
    Assert-HyperWatchStateObject $path
    return $path
}
Export-ModuleMember -Function Test-HyperWatchFreshSqliteCompanion,Test-HyperWatchFreshCustodyCheckpoint,Get-HyperWatchInitiallyAbsentDirectories,Complete-HyperWatchFreshRootRollback,Assert-HyperWatchFreshRootRestored,Add-HyperWatchFreshEntry,Test-HyperWatchFreshClaimEntries,Restore-HyperWatchFreshClaim,Get-HyperWatchFreshRootCustody,Assert-HyperWatchRootIdentity,Restore-HyperWatchFreshRootSecurity,Initialize-HyperWatchFreshRoot,Initialize-HyperWatchStateFileLinks,Assert-HyperWatchInstalledExecutionTrust,Assert-HyperWatchStatePath,Assert-HyperWatchStateObject,Assert-HyperWatchStateTree,Protect-HyperWatchStateObject,Initialize-HyperWatchStateDirectory,Write-HyperWatchStateJson,Get-HyperWatchAccessGroupRecoveryPath
