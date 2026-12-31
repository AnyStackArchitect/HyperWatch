// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    // A first-run preference, never distribution ownership, import success or
    // runtime authority. WSL 3.0.3 launches its Windows settings OOBE otherwise.
    internal static class OwnerHeadlessPolicy
    {
        internal const string ValueName="OOBEComplete";
        internal static bool Canonical(string[] names,RegistryValueKind kind,object value)
        {return names!=null && names.Length==1 && String.Equals(names[0],ValueName,StringComparison.OrdinalIgnoreCase) && kind==RegistryValueKind.DWord && value is int && (int)value==1;}
        internal static bool Canonical(RegistryKey key)
        {
            string[] names=key.GetValueNames();
            return names.Length==1 && String.Equals(names[0],ValueName,StringComparison.OrdinalIgnoreCase) && Canonical(names,key.GetValueKind(ValueName),key.GetValue(ValueName,null,RegistryValueOptions.DoNotExpandEnvironmentNames));
        }
    }
    internal static class OwnerHeadlessRegistry
    {
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]
        private static extern int RegOpenKeyExW(SafeRegistryHandle key,string name,uint options,int access,out SafeRegistryHandle opened);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]
        private static extern int RegQueryValueExW(SafeRegistryHandle key,string name,IntPtr reserved,out uint type,byte[] data,ref uint size);
        private static void Check(RegistryKey key,string sid)
        {
            HashSet<string> trusted=ProfileAcl.Administrators();trusted.Add(sid);
            ProfileAcl.Assert(key.GetAccessControl().GetSecurityDescriptorBinaryForm(),trusted,0x500D0026);
            uint size=0,type;if(RegQueryValueExW(key.Handle,"SymbolicLinkValue",IntPtr.Zero,out type,null,ref size)!=2)throw new OwnerFailure("GW_OWNER_HEADLESS_LINK");
        }
        // Only NativeProfile supplies the measured loaded owner-hive handle in
        // production. No HKCU, caller path, desktop user or machine policy key.
        internal static void Create(RegistryKey hive,string sid,Action fence)
        {
            if(hive==null || fence==null || String.IsNullOrEmpty(sid))throw new OwnerFailure("GW_OWNER_HEADLESS_ARGUMENT");
            List<RegistryKey> held=new List<RegistryKey>();
            Action check=delegate{fence();Check(hive,sid);foreach(RegistryKey key in held)Check(key,sid);};
            try
            {
                check();RegistryKey current=hive;
                foreach(string part in new string[]{"Software","Microsoft","Windows","CurrentVersion","Lxss"})
                {
                    SafeRegistryHandle handle;int status=RegOpenKeyExW(current.Handle,part,8,0x2001f,out handle);
                    if(status==2)
                    {
                        if(handle!=null)handle.Dispose();check();
                        using(RegistryKey created=current.CreateSubKey(part,RegistryKeyPermissionCheck.ReadWriteSubTree))
                        {if(created==null)throw new OwnerFailure("GW_OWNER_HEADLESS_CREATE");Check(created,sid);}
                        status=RegOpenKeyExW(current.Handle,part,8,0x2001f,out handle);
                    }
                    if(status!=0){if(handle!=null)handle.Dispose();throw new OwnerFailure("GW_OWNER_HEADLESS_OPEN");}
                    try{current=RegistryKey.FromHandle(handle,RegistryView.Registry64);held.Add(current);}catch{handle.Dispose();throw;}
                    check();
                }
                string[] names=current.GetValueNames();
                if(current.SubKeyCount!=0 || (names.Length!=0 && !OwnerHeadlessPolicy.Canonical(current)))throw new OwnerFailure("GW_OWNER_HEADLESS_OCCUPIED");
                if(names.Length==0){check();current.SetValue(OwnerHeadlessPolicy.ValueName,1,RegistryValueKind.DWord);current.Flush();}
                check();if(current.SubKeyCount!=0 || !OwnerHeadlessPolicy.Canonical(current))throw new OwnerFailure("GW_OWNER_HEADLESS_READBACK");check();
            }
            finally{for(int i=held.Count-1;i>=0;i--)held[i].Dispose();}
        }
    }
    internal sealed partial class NativeProfile
    {
        internal void CreateHeadlessBootstrap(string sid,IProfileCustody custody,Action fence)
        {
            new NativeOwnerPlatform().AssertHelper();
            if(profile==IntPtr.Zero || custody==null || fence==null || !String.Equals(Directory,custody.Directory,StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_OWNER_HEADLESS_PROFILE");
            using(WindowsIdentity identity=new WindowsIdentity(token.DangerousGetHandle()))
                if(identity.User.Value!=sid)throw new OwnerFailure("GW_OWNER_HEADLESS_SID");
            custody.Check();fence();
            using(RegistryKey hive=RegistryKey.FromHandle(new SafeRegistryHandle(profile,false),RegistryView.Registry64))
                OwnerHeadlessRegistry.Create(hive,sid,delegate{custody.Check();fence();});
            custody.Check();fence();
        }
    }
    internal sealed class OwnerConfigFacts
    {
        internal string Identity;
        internal long Length;
        internal bool Present, Directory, Reparse;
        internal uint Links;
        internal byte[] Acl;
        internal byte[] Content;
    }
    internal interface IOwnerConfigFile : IDisposable {OwnerConfigFacts Measure();}
    internal interface IOwnerConfigCreation {IOwnerConfigFile CreateNew();}
    internal static class OwnerConfigPolicy
    {
        internal static byte[] Canonical {get{return Encoding.ASCII.GetBytes("[wsl2]\r\nvmIdleTimeout=1000\r\n");}}
        internal static byte[] Security(string owner)
        {
            RawSecurityDescriptor acl=new RawSecurityDescriptor("O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x120089;;;"+owner+")");
            byte[] bytes=new byte[acl.BinaryLength];acl.GetBinaryForm(bytes,0);return bytes;
        }
        internal static void Assert(OwnerConfigFacts facts,string owner)
        {
            if(facts==null || !facts.Present)throw new OwnerFailure("GW_OWNER_CONFIG_REQUIRED");
            byte[] expected=Canonical;
            if(facts.Directory || facts.Reparse || facts.Links!=1 || facts.Length!=expected.Length || facts.Content==null || facts.Content.Length!=expected.Length)throw new OwnerFailure("GW_OWNER_CONFIG_CONTENT");
            for(int index=0;index<expected.Length;index++)if(facts.Content[index]!=expected[index])throw new OwnerFailure("GW_OWNER_CONFIG_CONTENT");
            GatewayObjectIdentity.Assert(facts.Identity);
            RawSecurityDescriptor raw;
            try {raw=new RawSecurityDescriptor(facts.Acl,0);}catch {throw new OwnerFailure("GW_OWNER_CONFIG_ACL");}
            if(raw.Owner==null || (raw.Owner.Value!="S-1-5-18" && raw.Owner.Value!="S-1-5-32-544") ||
                (raw.ControlFlags&ControlFlags.DiscretionaryAclPresent)==0 || raw.DiscretionaryAcl==null ||
                (raw.ControlFlags&ControlFlags.DiscretionaryAclProtected)==0)throw new OwnerFailure("GW_OWNER_CONFIG_ACL");
            HashSet<string> full=new HashSet<string>();bool ownerReads=false;
            foreach(GenericAce entry in raw.DiscretionaryAcl)
            {
                CommonAce ace=entry as CommonAce;
                if(ace==null || ace.IsCallback || ace.AceQualifier!=AceQualifier.AccessAllowed)throw new OwnerFailure("GW_OWNER_CONFIG_ACL");
                string sid=ace.SecurityIdentifier.Value;
                if(sid!=owner && sid!="S-1-5-18" && sid!="S-1-5-32-544")throw new OwnerFailure("GW_OWNER_CONFIG_ACL");
                if(sid==owner)
                {
                    if((ace.AccessMask&unchecked((int)~0x80120089u))!=0)throw new OwnerFailure("GW_OWNER_CONFIG_ACL");
                    if((ace.AceFlags&AceFlags.InheritOnly)==0 && (ace.AccessMask&0x120089)==0x120089)ownerReads=true;
                }
                else if((ace.AceFlags&AceFlags.InheritOnly)==0 && (ace.AccessMask&0x1F01FF)==0x1F01FF)full.Add(sid);
            }
            if(full.Count!=2 || !ownerReads)throw new OwnerFailure("GW_OWNER_CONFIG_ACL");
        }
    }
    // An absence observation never grants authority: a required canonical,
    // protected exact-content .wslconfig is held read-only without write/delete
    // sharing. Only this dedicated owner's idle VM timeout is shortened; no
    // caller settings, other profiles or global shutdown are accepted.
    // Profile ancestry is retained too, so a parent rename cannot redirect WSL.
    internal sealed class OwnerConfigLease : IDisposable
    {
        private readonly IOwnerConfigFile file;
        private readonly string owner,identity;
        private bool closed;
        internal OwnerConfigLease(IOwnerConfigFile held,string sid)
        {
            if(held==null)throw new OwnerFailure("GW_OWNER_CONFIG_REQUIRED");file=held;owner=sid;
            OwnerConfigFacts facts=file.Measure();OwnerConfigPolicy.Assert(facts,owner);identity=facts.Identity;
        }
        internal void Check()
        {
            if(closed)throw new OwnerFailure("GW_OWNER_CONFIG_CLOSED");
            OwnerConfigFacts facts=file.Measure();OwnerConfigPolicy.Assert(facts,owner);
            if(facts.Identity!=identity)throw new OwnerFailure("GW_OWNER_CONFIG_IDENTITY");
        }
        public void Dispose() {if(closed)return;file.Dispose();closed=true;}
        internal static void Create(IOwnerConfigCreation creation,string owner)
        {
            IOwnerConfigFile file=creation.CreateNew();
            try {using(OwnerConfigLease lease=new OwnerConfigLease(file,owner)){file=null;lease.Check();}}
            finally {if(file!=null)file.Dispose();}
        }
    }
    internal sealed class NativeOwnerConfigFile : IOwnerConfigFile
    {
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        private static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr attributes,uint creation,uint flags,IntPtr template);
        [DllImport("kernel32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle handle,out WorkerNative.FileInformation information);
        [DllImport("kernel32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
        private static extern bool FlushFileBuffers(SafeFileHandle file);
        private sealed class DirectoryHandle
        {internal SafeFileHandle Handle;internal string Identity;}
        private readonly List<DirectoryHandle> parents=new List<DirectoryHandle>();
        private readonly string profile,owner,path;
        private SafeFileHandle file;
        private bool closed;
        private readonly object io=new object();
        private static string Identity(WorkerNative.FileInformation info)
        {
            string value=info.Volume.ToString("x8")+":"+(((ulong)info.IndexHigh<<32)|info.IndexLow).ToString("x16")+":"+
                (((ulong)(uint)info.Created.dwHighDateTime<<32)|(uint)info.Created.dwLowDateTime).ToString("x16");
            GatewayObjectIdentity.Assert(value);return value;
        }
        private bool acquired;
        internal NativeOwnerConfigFile(string directory,string sid)
        {GatewayPath.AssertAbsolute(directory);profile=directory;owner=sid;path=Path.Combine(profile,".wslconfig");}
        internal NativeOwnerConfigFile(string directory,string sid,bool create):this(directory,sid)
        {try{Acquire(create);}catch{Dispose();throw;}}
        internal void Acquire(bool create){AcquireCore(create,null);}
        internal void AcquireForInstallation(bool create,OwnerContext.NativeInstallation.Claim claim,NativeGatewayStore store)
        {if(claim==null)throw new OwnerFailure("GW_INSTALLATION_CLAIM");AcquireCore(create,delegate{claim.FenceOwnerEffect(store);});}
        private void AcquireCore(bool create,Action finalFence)
        {
            if(acquired || closed)throw new OwnerFailure("GW_OWNER_CONFIG_USED");acquired=true;
            new NativeOwnerPlatform().AssertHelper();
            {
                List<string> paths=new List<string>();string current=profile;
                while(current!=null){paths.Add(current);DirectoryInfo parent=Directory.GetParent(current);current=parent==null?null:parent.FullName;}paths.Reverse();
                foreach(string parent in paths)
                {
                    DirectoryHandle held=new DirectoryHandle();held.Handle=CreateFileW(parent,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);parents.Add(held);
                    WorkerNative.FileInformation info;
                    if(held.Handle.IsInvalid || !GetFileInformationByHandle(held.Handle,out info) || (info.Attributes&0x410)!=0x10)throw new OwnerFailure("GW_OWNER_CONFIG_PARENT");
                    held.Identity=Identity(info);
                }
                new NativeOwnerPlatform().ValidateProfile(profile,owner);
                IntPtr attributes=IntPtr.Zero,descriptor=IntPtr.Zero;
                try
                {
                    if(create)
                    {
                        byte[] bytes=OwnerConfigPolicy.Security(owner);descriptor=Marshal.AllocHGlobal(bytes.Length);Marshal.Copy(bytes,0,descriptor,bytes.Length);
                        WorkerNative.SecurityAttributes restricted=new WorkerNative.SecurityAttributes();restricted.Size=Marshal.SizeOf(typeof(WorkerNative.SecurityAttributes));restricted.Descriptor=descriptor;
                        attributes=Marshal.AllocHGlobal(restricted.Size);Marshal.StructureToPtr(restricted,attributes,false);
                    }
                    if(finalFence!=null)finalFence();file=CreateFileW(path,create?0xC0020080u:0x80020080u,1,attributes,create?1u:3u,0x02200080,IntPtr.Zero);
                    if(file.IsInvalid)
                    {
                        int error=Marshal.GetLastWin32Error();
                        throw new OwnerFailure(create && (error==80 || error==183)?"GW_OWNER_CONFIG_COLLISION":!create && (error==2 || error==3)?"GW_OWNER_CONFIG_REQUIRED":"GW_OWNER_CONFIG_UNREADABLE");
                    }
                    if(create){if(finalFence!=null)finalFence();WriteCanonical();if(finalFence!=null)finalFence();OwnerNative.Check(FlushFileBuffers(file),"GW_OWNER_CONFIG_FLUSH");if(finalFence!=null)finalFence();}
                }
                finally {if(attributes!=IntPtr.Zero)Marshal.FreeHGlobal(attributes);if(descriptor!=IntPtr.Zero)Marshal.FreeHGlobal(descriptor);}
                OwnerConfigPolicy.Assert(Measure(),owner);
            }
        }
        private void WriteCanonical()
        {
            bool held=false;
            try{file.DangerousAddRef(ref held);using(SafeFileHandle borrowed=new SafeFileHandle(file.DangerousGetHandle(),false))using(FileStream stream=new FileStream(borrowed,FileAccess.Write)){
                byte[] bytes=OwnerConfigPolicy.Canonical;stream.Write(bytes,0,bytes.Length);stream.Flush();
            }}finally{if(held)file.DangerousRelease();}
        }
        private byte[] ReadCanonical(long length)
        {
            if(length!=OwnerConfigPolicy.Canonical.Length)return null;
            bool held=false;
            try{file.DangerousAddRef(ref held);using(SafeFileHandle borrowed=new SafeFileHandle(file.DangerousGetHandle(),false))using(FileStream stream=new FileStream(borrowed,FileAccess.Read)){
                stream.Position=0;byte[] bytes=new byte[(int)length];int offset=0;
                while(offset<bytes.Length){int count=stream.Read(bytes,offset,bytes.Length-offset);if(count<1)throw new OwnerFailure("GW_OWNER_CONFIG_CONTENT");offset+=count;}
                if(stream.ReadByte()!=-1)throw new OwnerFailure("GW_OWNER_CONFIG_CONTENT");return bytes;
            }}finally{if(held)file.DangerousRelease();}
        }
        public OwnerConfigFacts Measure()
        {lock(io){
            if(closed)throw new OwnerFailure("GW_OWNER_CONFIG_CLOSED");
            new NativeOwnerPlatform().ValidateProfile(profile,owner);
            foreach(DirectoryHandle parent in parents)
            {
                WorkerNative.FileInformation info;
                if(parent.Handle.IsClosed || !GetFileInformationByHandle(parent.Handle,out info) || (info.Attributes&0x410)!=0x10 || Identity(info)!=parent.Identity)
                    throw new OwnerFailure("GW_OWNER_CONFIG_PARENT");
            }
            WorkerNative.FileInformation facts;
            if(file==null || file.IsClosed || !GetFileInformationByHandle(file,out facts))throw new OwnerFailure("GW_OWNER_CONFIG_UNREADABLE");
            long length=checked((long)(((ulong)facts.SizeHigh<<32)|facts.SizeLow));
            return new OwnerConfigFacts {Present=true,Identity=Identity(facts),Directory=(facts.Attributes&0x10)!=0,Reparse=(facts.Attributes&0x400)!=0,
                Links=facts.Links,Length=length,Content=ReadCanonical(length),Acl=File.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm()};
        }}
        public void Dispose()
        {lock(io){if(closed)return;if(file!=null)file.Dispose();for(int i=parents.Count-1;i>=0;i--)parents[i].Handle.Dispose();parents.Clear();closed=true;}}
    }
    internal sealed class NativeOwnerConfigCreation : IOwnerConfigCreation
    {
        private readonly string profile,owner;
        internal NativeOwnerConfigCreation(string directory,string sid) {profile=directory;owner=sid;}
        public IOwnerConfigFile CreateNew() {return new NativeOwnerConfigFile(profile,owner,true);}
    }
}
