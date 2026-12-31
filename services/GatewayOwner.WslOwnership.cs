// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    internal static class GatewayObjectIdentity
    {
        internal static void Assert(string value)
        {
            if (!Regex.IsMatch(value ?? "", "\\A[0-9a-f]{8}:[0-9a-f]{16}:[0-9a-f]{16}\\z") ||
                value.Substring(0,8) == "00000000" || value.Substring(9,16) == "0000000000000000" || value.Substring(26,16) == "0000000000000000")
                throw new OwnerFailure("GW_STATE_STORAGE_IDENTITY");
        }
    }
    internal interface IWslOwnershipAuthority : IDisposable
    {
        void AssertBinding(OwnerBinding binding);
        void Check();
    }
    internal interface IOwnedWslFactory
    {
        // Construction/ownership inspection only; no process launch effects.
        IWslOwnershipAuthority Open(GatewayRecord record);
        IWorkerPlatform Worker(IWslOwnershipAuthority authority, OwnerBinding binding);
        IFiniteWslFactory Controls(IWslOwnershipAuthority authority);
    }
    internal sealed class NativeOwnedWslFactory : IOwnedWslFactory
    {
        private readonly Func<GatewayRecord,GatewayVhdMountRecovery> recover;
        internal NativeOwnedWslFactory(Func<GatewayRecord,GatewayVhdMountRecovery> stopRecovery=null){recover=stopRecovery;}
        public IWslOwnershipAuthority Open(GatewayRecord record) {return new NativeWslOwnership(record,recover);}
        public IWorkerPlatform Worker(IWslOwnershipAuthority authority,OwnerBinding binding) {return new NativeWorkerPlatform(authority,binding);}
        public IFiniteWslFactory Controls(IWslOwnershipAuthority authority) {return new NativeWslControlFactory(authority);}
    }
    internal interface IWslOwnershipBackend : IDisposable
    {
        string DirectoryIdentity { get; }
        string DiskIdentity { get; }
        void CheckOwner();
        void CheckProfile();
        void CheckConfig();
        void CheckStorage();
        WslRegistrationFacts ReadRegistration(bool fresh);
    }
    internal sealed class WslOwnershipLease : IWslOwnershipAuthority
    {
        private readonly GatewayRecord record;
        private readonly string root;
        private readonly IWslOwnershipBackend backend;
        private bool closed;
        internal WslOwnershipLease(GatewayRecord expected, string storageRoot, IWslOwnershipBackend measured)
        {
            if(measured==null)throw new OwnerFailure("GW_WSL_AUTHORITY");
            record=expected.Copy();root=storageRoot;backend=measured;Check();
        }
        public void AssertBinding(OwnerBinding binding)
        {WslOwnershipPolicy.AssertBinding(record.Binding(),binding);Check();}
        public void Check()
        {
            if(closed)throw new OwnerFailure("GW_WSL_OWNERSHIP_CLOSED");
            backend.CheckOwner();backend.CheckProfile();backend.CheckConfig();backend.CheckStorage();
            WslOwnershipPolicy.Assert(record,backend.ReadRegistration(false),root,backend.DirectoryIdentity,backend.DiskIdentity);
            WslOwnershipPolicy.Assert(record,backend.ReadRegistration(true),root,backend.DirectoryIdentity,backend.DiskIdentity);
            backend.CheckStorage();backend.CheckConfig();
        }
        public void Dispose() {if(closed)return;backend.Dispose();closed=true;}
    }
    internal static class WslRegistryValue
    {
        internal static object Decode(uint type,byte[] buffer,uint size,RegistryValueKind kind)
        {
            if(buffer==null || size>2048 || size>buffer.Length || type!=(uint)kind)throw new OwnerFailure("GW_WSL_REGISTRATION_METADATA");
            if(kind==RegistryValueKind.DWord)
            {if(size!=4)throw new OwnerFailure("GW_WSL_REGISTRATION_METADATA");return BitConverter.ToInt32(buffer,0);}
            if(kind!=RegistryValueKind.String || size<2 || (size&1)!=0 || buffer[size-1]!=0 || buffer[size-2]!=0)throw new OwnerFailure("GW_WSL_REGISTRATION_METADATA");
            string value;
            try {value=new UnicodeEncoding(false,false,true).GetString(buffer,0,(int)size-2);}
            catch {throw new OwnerFailure("GW_WSL_REGISTRATION_METADATA");}
            if(value.IndexOf('\0')>=0)throw new OwnerFailure("GW_WSL_REGISTRATION_METADATA");return value;
        }
    }
    internal static class WslRegistryLayout
    {
        internal const int MaximumValues=15;
        internal static void AssertNames(string[] names)
        {
            if(names==null || names.Length<6)throw new OwnerFailure("GW_WSL_REGISTRATION_LAYOUT");
            HashSet<string> actual=AssertKnown(names);
            foreach(string required in new string[] {"DistributionName","BasePath","Version","Flags","DefaultUid","State"})
                if(!actual.Contains(required))throw new OwnerFailure("GW_WSL_REGISTRATION_LAYOUT");
        }
        internal static HashSet<string> AssertKnown(string[] names)
        {
            if(names==null || names.Length>MaximumValues)throw new OwnerFailure("GW_WSL_REGISTRATION_LAYOUT");
            HashSet<string> allowed=new HashSet<string>(new string[] {"DistributionName","BasePath","Version","Flags","DefaultUid","State",
                "RunOOBE","VhdFileName","PackageFamilyName","KernelCommandLine","Modern","Flavor","OsVersion","ShortcutPath","TerminalProfilePath"},StringComparer.OrdinalIgnoreCase);
            HashSet<string> actual=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach(string name in names)if(name==null || !allowed.Contains(name) || !actual.Add(name))throw new OwnerFailure("GW_WSL_REGISTRATION_LAYOUT");
            return actual;
        }
    }
    internal static class WslRegistryPresentationMetadata
    {
        // WSL 2.6 creates these typed distribution/launcher metadata values for
        // imported Ubuntu. They are never native ownership or launch authority.
        internal static void Assert(OwnerBinding binding,string profile,int oobe,int modern,string kernel,string flavor,string version,string shortcut,string terminal)
        {
            if(binding==null || oobe!=0 || (modern!=0 && modern!=1) || kernel!="" || flavor==null || version==null || shortcut==null || terminal==null ||
                (flavor!="" && flavor!="ubuntu") || (version!="" && version!="24.04") || (flavor=="")!=(version=="") || (modern==1 && flavor==""))throw new OwnerFailure("GW_WSL_CONFIGURATION");
            GatewayPath.AssertAbsolute(profile);
            foreach(string path in new[]{shortcut,terminal})if(path!=""){
                if(path.Length>1024 || path.IndexOfAny(new[]{'\r','\n','\0'})>=0)throw new OwnerFailure("GW_WSL_CONFIGURATION");GatewayPath.AssertAbsolute(path);
                if(!String.Equals(Path.GetFullPath(path),path,StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_WSL_CONFIGURATION");
            }
            if(shortcut!="" && !String.Equals(shortcut,Path.Combine(profile,@"AppData\Roaming\Microsoft\Windows\Start Menu",binding.DistributionName+".lnk"),StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_WSL_CONFIGURATION");
            if(terminal!=""){
                string parent=Path.Combine(profile,@"AppData\Local\Microsoft\Windows Terminal\Fragments\Microsoft.WSL");Guid id;
                string leaf=Path.GetFileNameWithoutExtension(terminal);
                if(!String.Equals(Path.GetDirectoryName(terminal),parent,StringComparison.OrdinalIgnoreCase) || !terminal.EndsWith(".json",StringComparison.OrdinalIgnoreCase) ||
                    !(Guid.TryParseExact(leaf,"D",out id) || Guid.TryParseExact(leaf,"B",out id)) || id==Guid.Empty)throw new OwnerFailure("GW_WSL_CONFIGURATION");
            }
        }
    }
    internal sealed class RegistryNameResult
    {
        internal int Status;
        internal string Name;
        internal uint Length;
    }
    internal static class BoundedRegistryNames
    {
        internal static string[] Read(Func<uint,int,RegistryNameResult> enumerate,int maximum,int characters)
        {
            if(enumerate==null || maximum<1 || maximum>WslRegistryLayout.MaximumValues || characters<2 || characters>64)throw new OwnerFailure("GW_WSL_REGISTRATION_ENUMERATION");
            List<string> names=new List<string>();
            for(uint index=0;index<=(uint)maximum;index++)
            {
                RegistryNameResult result=enumerate(index,characters);
                if(result==null)throw new OwnerFailure("GW_WSL_REGISTRATION_ENUMERATION");
                if(result.Status==259)return names.ToArray();
                if(result.Status!=0 || index==(uint)maximum || result.Name==null || result.Length==0 || result.Length>=characters || result.Name.Length!=result.Length)
                    throw new OwnerFailure("GW_WSL_REGISTRATION_ENUMERATION");
                foreach(char value in result.Name)if(Char.IsControl(value) || Char.IsSurrogate(value))throw new OwnerFailure("GW_WSL_REGISTRATION_ENUMERATION");
                names.Add(result.Name);
            }
            throw new OwnerFailure("GW_WSL_REGISTRATION_ENUMERATION");
        }
    }
    internal sealed class WslRegistrationFacts
    {
        internal string OwnerSid, Registration, Name, BasePath, VhdName, PackageFamily;
        internal uint Version, DefaultUid, Flags, State;
    }
    internal static class WslOwnershipPolicy
    {
        internal static void AssertBinding(OwnerBinding expected, OwnerBinding actual)
        {
            if (expected == null || actual == null || expected.InstallationId != actual.InstallationId || expected.OwnerSid != actual.OwnerSid ||
                expected.SourceCommit != actual.SourceCommit || expected.SourceTree != actual.SourceTree || expected.BundleSha256 != actual.BundleSha256)
                throw new OwnerFailure("GW_WSL_BINDING");
        }
        internal static void Assert(GatewayRecord record, WslRegistrationFacts facts, string root, string directoryIdentity, string diskIdentity)
        {
            record.Validate(); GatewayPath.AssertAbsolute(root);
            if ((record.Phase != "stopped" && record.Phase != "imported") || record.Registration == "" ||
                !String.Equals(record.Storage, Path.Combine(root, record.InstallationId), StringComparison.OrdinalIgnoreCase)) throw new OwnerFailure("GW_WSL_STORAGE_NAMESPACE");
            if (facts == null || facts.OwnerSid != record.OwnerSid || facts.Registration != record.Registration || facts.Name != record.DistributionName ||
                !String.Equals(facts.BasePath, record.Storage, StringComparison.OrdinalIgnoreCase) || facts.VhdName != "ext4.vhdx" || facts.PackageFamily != "")
                throw new OwnerFailure("GW_WSL_REGISTRATION");
            // Supported imported WSL2 layout only. Interop, inherited Windows
            // PATH and automatic drive mounts must all be disabled. State here
            // rejects install/remove/convert transitions; it is NOT stop proof.
            if (facts.Version != 2 || facts.DefaultUid != 10001 || (facts.Flags & ~8u) != 0 || (facts.State != 1 && facts.State != 2))
                throw new OwnerFailure("GW_WSL_CONFIGURATION");
            if (directoryIdentity != record.StorageIdentity || diskIdentity != record.DiskIdentity) throw new OwnerFailure("GW_WSL_STORAGE_IDENTITY");
        }
        internal static void AssertStorageAcl(byte[] bytes, string owner, bool directory)
        {
            RawSecurityDescriptor raw;
            try { raw = new RawSecurityDescriptor(bytes,0); } catch { throw new OwnerFailure("GW_WSL_STORAGE_ACL"); }
            if (raw.Owner == null || (raw.Owner.Value != "S-1-5-18" && raw.Owner.Value != "S-1-5-32-544") ||
                (raw.ControlFlags & ControlFlags.DiscretionaryAclPresent) == 0 || raw.DiscretionaryAcl == null ||
                (raw.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0) throw new OwnerFailure("GW_WSL_STORAGE_ACL");
            HashSet<string> full = new HashSet<string>();
            foreach (GenericAce entry in raw.DiscretionaryAcl)
            {
                CommonAce ace = entry as CommonAce;
                if (ace == null || ace.IsCallback || ace.AceQualifier != AceQualifier.AccessAllowed) throw new OwnerFailure("GW_WSL_STORAGE_ACL");
                string sid = ace.SecurityIdentifier.Value;
                if (sid != "S-1-5-18" && sid != "S-1-5-32-544" && sid != owner) throw new OwnerFailure("GW_WSL_STORAGE_ACL");
                if (sid == owner && (ace.AccessMask & unchecked((int)0x500D0040)) != 0) throw new OwnerFailure("GW_WSL_STORAGE_ACL");
                if (sid != owner && (ace.AceFlags & AceFlags.InheritOnly) == 0 && (ace.AccessMask & 0x1F01FF) == 0x1F01FF &&
                    (!directory || (ace.AceFlags & (AceFlags.ContainerInherit | AceFlags.ObjectInherit)) == (AceFlags.ContainerInherit | AceFlags.ObjectInherit))) full.Add(sid);
            }
            if (full.Count != 2) throw new OwnerFailure("GW_WSL_STORAGE_ACL");
        }
    }

    // No-follow, no-delete file handles bind the mutable VHD by volume/file ID
    // and creation time, NOT its changing contents or the rootfs archive hash.
    internal sealed class WslStorageCustody : IDisposable
    {
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out WorkerNative.FileInformation information);
        private sealed class Held
        {
            internal string Path, Identity;
            internal bool Directory, Owned;
            internal SafeFileHandle Handle;
        }
        private readonly List<Held> handles = new List<Held>();
        private readonly string owner;
        private readonly GatewayVhdMountRecovery recovery;
        internal readonly string DirectoryIdentity, DiskIdentity;
        private bool closed;
        internal WslStorageCustody(GatewayRecord record,GatewayVhdMountRecovery stopRecovery=null)
        {
            owner = record.OwnerSid;recovery=stopRecovery;
            string storage = record.Storage; GatewayPath.AssertAbsolute(storage);
            List<string> paths = new List<string>(); string current = storage;
            while (current != null) { paths.Add(current); DirectoryInfo parent = System.IO.Directory.GetParent(current); current = parent == null ? null : parent.FullName; }
            paths.Reverse(); paths.Add(Path.Combine(storage,"ext4.vhdx"));
            try
            {
                for (int i=0; i<paths.Count; i++)
                {
                    Held held = new Held {Path=paths[i], Directory=i!=paths.Count-1, Owned=i>=paths.Count-2};
                    held.Handle = CreateFileW(held.Path,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero); handles.Add(held);
                    held.Identity = Measure(held); CheckHeld(held);
                }
                DirectoryIdentity=handles[handles.Count-2].Identity; DiskIdentity=handles[handles.Count-1].Identity;
            }
            catch { Dispose(); throw; }
        }
        private static string Measure(Held held)
        {
            WorkerNative.FileInformation info;
            if (held.Handle.IsInvalid || held.Handle.IsClosed || !GetFileInformationByHandle(held.Handle,out info)) throw new OwnerFailure("GW_WSL_STORAGE_HANDLE");
            if ((info.Attributes & 0x400)!=0 || ((info.Attributes & 0x10)!=0)!=held.Directory || (!held.Directory && info.Links!=1)) throw new OwnerFailure("GW_WSL_STORAGE_HANDLE");
            string value=info.Volume.ToString("x8")+":"+(((ulong)info.IndexHigh<<32)|info.IndexLow).ToString("x16")+":"+
                (((ulong)(uint)info.Created.dwHighDateTime<<32)|(uint)info.Created.dwLowDateTime).ToString("x16");
            GatewayObjectIdentity.Assert(value); return value;
        }
        private void CheckHeld(Held held)
        {
            if (Measure(held)!=held.Identity) throw new OwnerFailure("GW_WSL_STORAGE_IDENTITY");
            FileSystemSecurity acl=held.Directory ? (FileSystemSecurity)System.IO.Directory.GetAccessControl(held.Path,AccessControlSections.Owner|AccessControlSections.Access) :
                File.GetAccessControl(held.Path,AccessControlSections.Owner|AccessControlSections.Group|AccessControlSections.Access);
            if (held.Owned) {
                byte[] descriptor=acl.GetSecurityDescriptorBinaryForm();
                if(!held.Directory)descriptor=recovery!=null && !recovery.Complete?recovery.BaselineForStop(held.Path,held.Identity,descriptor):GatewayVhdMountLease.BaselineIfActive(held.Path,descriptor,owner);
                WslOwnershipPolicy.AssertStorageAcl(descriptor,owner,held.Directory);
            }
            else ProfileAcl.Assert(acl.GetSecurityDescriptorBinaryForm(),ProfileAcl.Administrators(),unchecked((int)0x500D0040));
        }
        internal void Check()
        { if (closed) throw new OwnerFailure("GW_WSL_STORAGE_CLOSED"); foreach (Held held in handles) CheckHeld(held); }
        public void Dispose() { if (closed) return; for(int i=handles.Count-1;i>=0;i--) handles[i].Handle.Dispose(); handles.Clear(); closed=true; }
    }

    // Explicit HKU\<measured SID>, never SYSTEM's cached HKCU. Open each key
    // itself (REG_OPTION_OPEN_LINK), reject registry links and untrusted writers,
    // and keep the original handles to detect deletion/recreation during use.
    internal sealed partial class NativeWslRegistration : IDisposable
    {
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode)]
        private static extern int RegOpenKeyExW(SafeRegistryHandle key, string name, uint options, int access, out SafeRegistryHandle result);
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode)]
        private static extern int RegQueryValueExW(SafeRegistryHandle key, string name, IntPtr reserved, out uint type, byte[] buffer, ref uint size);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]
        private static extern int RegEnumKeyExW(SafeRegistryHandle key,uint index,StringBuilder name,ref uint length,IntPtr reserved,IntPtr className,IntPtr classLength,IntPtr lastWrite);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]
        private static extern int RegEnumValueW(SafeRegistryHandle key,uint index,StringBuilder name,ref uint length,IntPtr reserved,out uint type,IntPtr data,IntPtr dataLength);
        private readonly List<RegistryKey> keys=new List<RegistryKey>();
        private readonly OwnerBinding binding;private readonly string registration;
        private bool closed,opened;
        internal NativeWslRegistration(GatewayRecord expected):this(expected.Binding(),expected.Registration){}
        // Read-only actual registration observation; no synthesized record or
        // ordinary ownership/mutation capability follows from this constructor.
        internal NativeWslRegistration(OwnerBinding expected,string actualRegistration):this(expected,actualRegistration,true){OpenRetained();}
        private NativeWslRegistration(OwnerBinding expected,string actualRegistration,bool deferred)
        {
            if(expected==null)throw new OwnerFailure("GW_WSL_REGISTRATION");Guid id;if(!Guid.TryParseExact(actualRegistration,"B",out id) || id==Guid.Empty || id.ToString("B")!=actualRegistration)throw new OwnerFailure("GW_WSL_REGISTRATION");binding=expected;registration=actualRegistration;
        }
        internal static NativeWslRegistration PrepareRetained(OwnerBinding expected,string actualRegistration)
        {return new NativeWslRegistration(expected,actualRegistration,true);}
        internal void OpenRetained()
        {
            if(opened || closed)throw new OwnerFailure("GW_WSL_REGISTRATION_USED");opened=true;
            try
            {
                RegistryKey current=OpenReadOnlyUsersRoot(); keys.Add(current);
                ValidateKey(current,true);
                foreach(string part in new string[] {binding.OwnerSid,"Software","Microsoft","Windows","CurrentVersion","Lxss",registration})
                {
                    SafeRegistryHandle next;
                    int result=RegOpenKeyExW(current.Handle,part,8,0x20119,out next);
                    if(result!=0) {if(next!=null) next.Dispose(); throw new OwnerFailure(result==2 ? "GW_WSL_REGISTRATION_MISSING" : "GW_WSL_REGISTRATION_UNREADABLE");}
                    try {current=RegistryKey.FromHandle(next,RegistryView.Registry64);keys.Add(current);}
                    catch {next.Dispose();throw;}
                    ValidateKey(current,false);
                }
                Read();
            }
            catch {Dispose();throw;}
        }
        internal static RegistryKey OpenReadOnlyUsersRoot()
        {
            // Framework's predefined base-key Handle getter requests read/write
            // access. Retain an explicitly read-only root before any Handle use;
            // ordinary owner observation must never require root write rights.
            using(RegistryKey root=RegistryKey.OpenBaseKey(RegistryHive.Users,RegistryView.Registry64))
            {RegistryKey retained=root.OpenSubKey("",RegistryKeyPermissionCheck.ReadSubTree,RegistryRights.ReadKey);if(retained==null)throw new OwnerFailure("GW_WSL_REGISTRATION_UNREADABLE");return retained;}
        }
        private static object Value(RegistryKey key,string name,RegistryValueKind kind,bool optional,object fallback)
        {
            byte[] buffer=new byte[2048];uint size=(uint)buffer.Length,type;
            int result=RegQueryValueExW(key.Handle,name,IntPtr.Zero,out type,buffer,ref size);
            if(result==2 && optional) return fallback;
            if(result!=0) throw new OwnerFailure("GW_WSL_REGISTRATION_METADATA");
            return WslRegistryValue.Decode(type,buffer,size,kind);
        }
        private static uint Dword(RegistryKey key,string name)
        {return unchecked((uint)(int)Value(key,name,RegistryValueKind.DWord,false,null));}
        private static string[] Names(RegistryKey key,bool values)
        {
            return BoundedRegistryNames.Read(delegate(uint index,int capacity){
                StringBuilder name=new StringBuilder(capacity);uint length=(uint)capacity,type;int status;
                if(values)status=RegEnumValueW(key.Handle,index,name,ref length,IntPtr.Zero,out type,IntPtr.Zero,IntPtr.Zero);
                else status=RegEnumKeyExW(key.Handle,index,name,ref length,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero);
                return new RegistryNameResult {Status=status,Name=status==0?name.ToString():null,Length=length};
            },values?WslRegistryLayout.MaximumValues:1,values?64:40);
        }
        private void ValidateKey(RegistryKey key,bool hiveRoot)
        {
            HashSet<string> trusted=ProfileAcl.Administrators();if(!hiveRoot)trusted.Add(binding.OwnerSid);
            ProfileAcl.Assert(key.GetAccessControl().GetSecurityDescriptorBinaryForm(),trusted,0x500D0026);
            uint size=0,type;int result=RegQueryValueExW(key.Handle,"SymbolicLinkValue",IntPtr.Zero,out type,null,ref size);
            if(result!=2)throw new OwnerFailure("GW_WSL_REGISTRATION_LINK");
        }
        internal WslRegistrationFacts Read()
        {
            if(closed || !opened) throw new OwnerFailure("GW_WSL_REGISTRATION_CLOSED");
            for(int i=0;i<keys.Count;i++)ValidateKey(keys[i],i==0);
            if(keys[keys.Count-2].SubKeyCount!=1) throw new OwnerFailure("GW_WSL_REGISTRATION_NAMESPACE");
            string[] registrations=Names(keys[keys.Count-2],false);
            if(registrations.Length!=1 || !String.Equals(registrations[0],registration,StringComparison.OrdinalIgnoreCase)) throw new OwnerFailure("GW_WSL_REGISTRATION_NAMESPACE");
            RegistryKey leaf=keys[keys.Count-1];
            if(leaf.ValueCount>WslRegistryLayout.MaximumValues)throw new OwnerFailure("GW_WSL_REGISTRATION_LAYOUT");
            WslRegistryLayout.AssertNames(Names(leaf,true));
            string path=(string)Value(leaf,"BasePath",RegistryValueKind.String,false,null);
            if(path.StartsWith(@"\\?\",StringComparison.Ordinal)) path=path.Substring(4);
            GatewayPath.AssertAbsolute(path);
            uint profilesLength=32768;StringBuilder profiles=new StringBuilder((int)profilesLength);
            OwnerNative.Check(OwnerNative.GetProfilesDirectoryW(profiles,ref profilesLength),"GW_PROFILES_DIRECTORY");
            WslRegistryPresentationMetadata.Assert(binding,Path.Combine(profiles.ToString(),binding.AccountName),
                (int)Value(leaf,"RunOOBE",RegistryValueKind.DWord,true,0),(int)Value(leaf,"Modern",RegistryValueKind.DWord,true,0),
                (string)Value(leaf,"KernelCommandLine",RegistryValueKind.String,true,""),(string)Value(leaf,"Flavor",RegistryValueKind.String,true,""),
                (string)Value(leaf,"OsVersion",RegistryValueKind.String,true,""),(string)Value(leaf,"ShortcutPath",RegistryValueKind.String,true,""),
                (string)Value(leaf,"TerminalProfilePath",RegistryValueKind.String,true,""));
            return new WslRegistrationFacts {OwnerSid=binding.OwnerSid,Registration=registration,
                Name=(string)Value(leaf,"DistributionName",RegistryValueKind.String,false,null),BasePath=path,
                VhdName=(string)Value(leaf,"VhdFileName",RegistryValueKind.String,true,"ext4.vhdx"),
                PackageFamily=(string)Value(leaf,"PackageFamilyName",RegistryValueKind.String,true,""),
                Version=Dword(leaf,"Version"),DefaultUid=Dword(leaf,"DefaultUid"),Flags=Dword(leaf,"Flags"),State=Dword(leaf,"State")};
        }
        internal void AssertRemovalBinding(GatewayRecord actual)
        {
            if(actual==null || registration!=actual.Registration)throw new OwnerFailure("GW_WSL_REMOVAL_REGISTRATION");
            WslOwnershipPolicy.AssertBinding(binding,actual.Binding());
        }
        internal void ConfirmOriginalDeleted()
        {
            // This proves deletion of the originally retained leaf AND absence
            // at its original name. A fresh not-found result alone cannot
            // establish that unregister affected the original registration.
            if(closed || !opened || keys.Count!=8)throw new OwnerFailure("GW_WSL_REMOVAL_REGISTRATION");
            new NativeOwnerPlatform().AssertHelper();
            uint size=0,type;
            int status=RegQueryValueExW(keys[keys.Count-1].Handle,"DistributionName",IntPtr.Zero,out type,null,ref size);
            GatewayWslRemovalObservation.Registration(status);
            for(int i=0;i<keys.Count-1;i++)ValidateKey(keys[i],i==0);
            RegistryKey parent=keys[keys.Count-2];
            if(Names(parent,false).Length!=0)throw new OwnerFailure("GW_WSL_REMOVAL_FOREIGN_REGISTRATION");
            SafeRegistryHandle fresh;status=RegOpenKeyExW(parent.Handle,registration,8,0x20119,out fresh);
            if(fresh!=null)fresh.Dispose();
            if(status!=2)throw new OwnerFailure("GW_WSL_REMOVAL_REGISTRATION_NAME");
            // Every original ancestor must remain live after the absence read;
            // deletion/replacement of a whole HKU subtree is never accepted.
            for(int i=0;i<keys.Count-1;i++)ValidateKey(keys[i],i==0);
        }
        public void Dispose() {if(closed)return;for(int i=keys.Count-1;i>=0;i--)keys[i].Dispose();keys.Clear();closed=true;}
    }

    internal sealed class NativeWslOwnershipBackend : IWslOwnershipBackend
    {
        private readonly GatewayRecord record;
        private NativeWslRegistration registration;
        private WslStorageCustody storage;
        private OwnerConfigLease config;
        private bool closed;
        internal NativeWslOwnershipBackend(GatewayRecord expected,GatewayVhdMountRecovery recovery=null)
        {
            new NativeOwnerPlatform().AssertHelper();
            record=expected.Copy();
            if((record.Phase!="stopped" && record.Phase!="imported") || !String.Equals(record.Storage,Path.Combine(NativeWslOwnership.StorageRoot,record.InstallationId),StringComparison.OrdinalIgnoreCase))
                throw new OwnerFailure("GW_WSL_STORAGE_NAMESPACE");
            CheckOwner();CheckProfile();
            try
            {
                IOwnerConfigFile file=new NativeOwnerConfigFile(record.Profile,record.OwnerSid,false);
                try {config=new OwnerConfigLease(file,record.OwnerSid);file=null;}finally {if(file!=null)file.Dispose();}
                storage=new WslStorageCustody(record,recovery);registration=new NativeWslRegistration(record);
            }
            catch {Dispose();throw;}
        }
        public string DirectoryIdentity {get {return storage.DirectoryIdentity;}}
        public string DiskIdentity {get {return storage.DiskIdentity;}}
        public void CheckOwner()
        {
            if(closed) throw new OwnerFailure("GW_WSL_OWNERSHIP_CLOSED");
            GatewayProvision.AssertOwner(record);
        }
        public void CheckProfile() {using(RegistryKey mapping=ProfileMapping.Open(record.OwnerSid))ProfileMapping.Assert(mapping,record.Profile);}
        public void CheckConfig() {config.Check();}
        public void CheckStorage() {storage.Check();}
        public WslRegistrationFacts ReadRegistration(bool freshRead)
        {
            if(!freshRead)return registration.Read();
            using(NativeWslRegistration fresh=new NativeWslRegistration(record))
                return fresh.Read();
        }
        public void Dispose()
        {if(closed)return;if(registration!=null)registration.Dispose();if(storage!=null)storage.Dispose();if(config!=null)config.Dispose();closed=true;}
    }
    internal sealed class NativeWslOwnership : IWslOwnershipAuthority
    {
        internal static string StorageRoot {get {return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"HyperWatch-GatewayData");}}
        private readonly WslOwnershipLease lease;
        private GatewayVhdMountRecovery recovery;
        internal NativeWslOwnership(GatewayRecord record,Func<GatewayRecord,GatewayVhdMountRecovery> stopRecovery=null)
        {
            NativeWslOwnershipBackend backend=null;
            try {if(stopRecovery!=null)recovery=stopRecovery(record);backend=new NativeWslOwnershipBackend(record,recovery);lease=new WslOwnershipLease(record,StorageRoot,backend);}
            catch {if(backend!=null)backend.Dispose();if(recovery!=null)recovery.Dispose();throw;}
        }
        internal void AssertOrdinaryLaunch(){if(recovery!=null && !recovery.Complete)throw new OwnerFailure("GW_VHD_RECOVERY_STOP_ONLY");Check();}
        // Called only by the context after its finite shutdown worker has
        // independently confirmed Linux stop and all Windows clients exited.
        internal void RestoreMountAfterStop(Action stoppedFence)
        {if(recovery!=null){recovery.RestoreAfterStop(delegate{Check();stoppedFence();Check();});Check();}}
        public void AssertBinding(OwnerBinding binding) {lease.AssertBinding(binding);}
        public void Check() {lease.Check();}
        public void Dispose() {lease.Dispose();if(recovery!=null)recovery.Dispose();}
    }
    internal sealed class NativeWslControlFactory : IFiniteWslFactory
    {
        private readonly IWslOwnershipAuthority ownership;
        internal NativeWslControlFactory(IWslOwnershipAuthority authority)
        {if(authority==null)throw new OwnerFailure("GW_WSL_AUTHORITY");ownership=authority;}
        public IFiniteWslPlatform Create() {return new NativeWorkerPlatform(ownership);}
    }
}
