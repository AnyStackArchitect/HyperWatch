// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    // This is a pending-import input, not registration, process or stop authority.
    internal sealed class GatewayImportInputPlan
    {
        private readonly GatewayRecord intent;
        internal readonly string Parent,Directory,Path,OwnerSid;
        internal GatewayImportInputPlan(GatewayRecord record)
        {
            record.Validate();
            if(record.Phase!="profile" || record.Pending!="import" || record.PossiblyRunning || record.Registration!="" || record.Storage!="")throw new OwnerFailure("GW_IMPORT_INPUT_INTENT");
            intent=record.Copy();OwnerSid=record.OwnerSid;
            Parent=System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"HyperWatch-HostHelper","gateway-import");
            Directory=System.IO.Path.Combine(Parent,record.InstallationId+"."+record.OperationId);Path=System.IO.Path.Combine(Directory,"rootfs.tar");
            GatewayPath.AssertAbsolute(Parent);GatewayPath.AssertAbsolute(Directory);GatewayPath.AssertAbsolute(Path);
        }
        internal GatewayRecord Record {get{return intent.Copy();}}
        internal void Assert(GatewayRecord actual)
        {
            if(actual==null)throw new OwnerFailure("GW_IMPORT_INPUT_BINDING");
            byte[] expected=GatewayRecordCodec.Encode(intent),bytes=GatewayRecordCodec.Encode(actual);
            if(expected.Length!=bytes.Length)throw new OwnerFailure("GW_IMPORT_INPUT_BINDING");
            for(int i=0;i<bytes.Length;i++)if(bytes[i]!=expected[i])throw new OwnerFailure("GW_IMPORT_INPUT_BINDING");
        }
    }
    internal static class GatewayImportInputAcl
    {
        internal static byte[] Security(string owner,bool directory)
        {
            string flags=directory?"OICI":"",read=directory?"0x1200a9":"0x120089";
            RawSecurityDescriptor raw=new RawSecurityDescriptor("O:SYG:SYD:P(A;"+flags+";FA;;;SY)(A;"+flags+";FA;;;BA)(A;;"+read+";;;"+owner+")");
            byte[] bytes=new byte[raw.BinaryLength];raw.GetBinaryForm(bytes,0);return bytes;
        }
        internal static void Assert(byte[] bytes,string owner,bool directory)
        {
            RawSecurityDescriptor raw;
            try{raw=new RawSecurityDescriptor(bytes,0);}catch{throw new OwnerFailure("GW_IMPORT_INPUT_ACL");}
            if(raw.Owner==null || (raw.Owner.Value!="S-1-5-18" && raw.Owner.Value!="S-1-5-32-544") || raw.DiscretionaryAcl==null ||
                (raw.ControlFlags&ControlFlags.DiscretionaryAclPresent)==0 || (raw.ControlFlags&ControlFlags.DiscretionaryAclProtected)==0)throw new OwnerFailure("GW_IMPORT_INPUT_ACL");
            HashSet<string> full=new HashSet<string>(StringComparer.Ordinal);bool reads=false;
            foreach(GenericAce item in raw.DiscretionaryAcl)
            {
                CommonAce ace=item as CommonAce;if(ace==null || ace.IsCallback || ace.AceQualifier!=AceQualifier.AccessAllowed)throw new OwnerFailure("GW_IMPORT_INPUT_ACL");
                string sid=ace.SecurityIdentifier.Value;
                if(sid==owner)
                {
                    int mask=directory?0x1200a9:0x120089;
                    if(ace.AceFlags!=AceFlags.None || ace.AccessMask!=mask)throw new OwnerFailure("GW_IMPORT_INPUT_ACL");reads=true;
                }
                else
                {
                    AceFlags flags=directory?(AceFlags.ContainerInherit|AceFlags.ObjectInherit):AceFlags.None;
                    if((sid!="S-1-5-18" && sid!="S-1-5-32-544") || ace.AceFlags!=flags || ace.AccessMask!=0x1f01ff)throw new OwnerFailure("GW_IMPORT_INPUT_ACL");full.Add(sid);
                }
            }
            if(!reads || full.Count!=2)throw new OwnerFailure("GW_IMPORT_INPUT_ACL");
        }
    }
    internal interface IGatewayImportInputFile : IGatewayBundleFile
    { string Path{get;}string Identity{get;}byte[] Acl{get;} }
    internal interface IGatewayImportInputBackend : IDisposable
    {
        void AssertIntent(GatewayImportInputPlan plan);
        void CreateNew(GatewayImportInputPlan plan);
        Stream Output{get;}
        void FlushAndCloseWriter(long bytes);
        IGatewayImportInputFile OpenRead();
    }
    internal sealed class GatewayImportInput : IDisposable
    {
        private readonly object gate=new object();
        private readonly GatewayBundleLease bundle;private readonly GatewayImportInputPlan plan;private readonly IGatewayImportInputBackend backend;
        private IGatewayImportInputFile file;private GatewayBundleEntry rootfs;private string identity;private bool used,closed;
        internal string State{get;private set;}
        internal GatewayImportInput(GatewayBundleLease source,GatewayRecord record,GatewayBuildIdentity build,IGatewayImportInputBackend platform)
        {
            if(source==null || record==null || build==null || platform==null)throw new OwnerFailure("GW_IMPORT_INPUT_ARGUMENT");
            plan=new GatewayImportInputPlan(record);source.AssertBinding(record);source.AssertBuild(build);bundle=source;backend=platform;State="new";
        }
        internal static GatewayImportInput PrepareNative(NativeGatewayStore store)
        {
            if(store==null)throw new OwnerFailure("GW_IMPORT_INPUT_STORE");GatewayRecord record=store.Read();GatewayBuildIdentity build=GatewayBuildIdentity.Current();
            GatewayBundleLease source=new GatewayBundleLease(new DeferredNativeGatewayImportBundle(record.BundleSha256),build,record);
            return new GatewayImportInput(source,record,build,new NativeGatewayImportInputBackend(store));
        }
        internal void Prepare()
        {
            lock(gate)
            {
                if(used || closed)throw new OwnerFailure("GW_IMPORT_INPUT_USED");used=true;
                try
                {
                    bundle.Verify();bundle.Check();foreach(GatewayBundleEntry entry in bundle.Inventory())if(entry.Role=="rootfs")rootfs=entry;
                    if(rootfs==null)throw new OwnerFailure("GW_IMPORT_INPUT_ROOTFS");
                    backend.AssertIntent(plan);backend.CreateNew(plan);State="copying";
                    bundle.CopyRootfs(backend.Output);backend.FlushAndCloseWriter(rootfs.Bytes);file=backend.OpenRead();
                    if(file==null || file.Path!=plan.Path || file.Length!=rootfs.Bytes)throw new OwnerFailure("GW_IMPORT_INPUT_PATH");
                    file.Check();GatewayImportInputAcl.Assert(file.Acl,plan.OwnerSid,false);GatewayObjectIdentity.Assert(file.Identity);identity=file.Identity;
                    if(GatewayBundleLease.Hash(file.Input,rootfs.Bytes,null)!=rootfs.Sha256)throw new OwnerFailure("GW_IMPORT_INPUT_HASH");
                    backend.AssertIntent(plan);bundle.Check();file.Check();State="ready";CheckCore(plan.Record);
                }
                catch{State="blocked";throw;}
            }
        }
        private void CheckCore(GatewayRecord intent)
        {
            if(closed || State!="ready")throw new OwnerFailure("GW_IMPORT_INPUT_NOT_READY");
            plan.Assert(intent);backend.AssertIntent(plan);bundle.Check();file.Check();
            GatewayImportInputAcl.Assert(file.Acl,plan.OwnerSid,false);
            if(file.Path!=plan.Path || file.Identity!=identity || file.Length!=rootfs.Bytes)throw new OwnerFailure("GW_IMPORT_INPUT_DRIFT");
        }
        internal string AssertInput(GatewayRecord intent)
        {
            lock(gate){try{CheckCore(intent);return plan.Path;}catch{State="blocked";throw;}}
        }
        public void Dispose()
        {
            lock(gate){if(closed)return;State="closing";backend.Dispose();bundle.Dispose();closed=true;State="closed";}
        }
    }
    internal sealed class DeferredNativeGatewayImportBundle : IGatewayBundleSource
    {
        private readonly string digest;private NativeGatewayBundleSource source;private bool closed;
        internal DeferredNativeGatewayImportBundle(string value){GatewayBundleManifest.Digest(value);digest=value;}
        public void Check(){if(closed)throw new OwnerFailure("GW_IMPORT_INPUT_CLOSED");if(source==null)source=new NativeGatewayBundleSource(digest);source.Check();}
        public string[] Names(){Check();return source.Names();}
        public IGatewayBundleFile Open(string name){Check();return source.Open(name);}
        public void Dispose(){if(closed)return;if(source!=null)source.Dispose();closed=true;}
    }
    internal sealed class NativeGatewayImportInputBackend : IGatewayImportInputBackend
    {
        private readonly NativeGatewayStore store;private GatewayImportInputPlan plan;private GatewayPathCustody parent;
        private SafeFileHandle directory,writerHandle;private FileStream writer;private NativeGatewayImportInputFile file;
        private string directoryIdentity;private bool used,closed;
        internal NativeGatewayImportInputBackend(NativeGatewayStore protectedStore){store=protectedStore;}
        public void AssertIntent(GatewayImportInputPlan expected)
        {
            if(closed)throw new OwnerFailure("GW_IMPORT_INPUT_CLOSED");new NativeOwnerPlatform().AssertHelper();expected.Assert(store.Read());
            GatewayRecord record=expected.Record;GatewayBuildIdentity build=GatewayBuildIdentity.Current();
            if(record.SourceCommit!=build.Commit || record.SourceTree!=build.Tree)throw new OwnerFailure("GW_IMPORT_INPUT_BINDING");
            GatewayProvision.AssertOwner(record);new NativeOwnerPlatform().ValidateProfile(record.Profile,record.OwnerSid);
            if(directory!=null)CheckDirectory();
        }
        private static T WithSecurity<T>(byte[] bytes,Func<WorkerNative.SecurityAttributes,T> action)
        {
            IntPtr descriptor=Marshal.AllocHGlobal(bytes.Length);
            try{Marshal.Copy(bytes,0,descriptor,bytes.Length);return action(new WorkerNative.SecurityAttributes{Size=Marshal.SizeOf(typeof(WorkerNative.SecurityAttributes)),Descriptor=descriptor});}
            finally{Marshal.FreeHGlobal(descriptor);}
        }
        private void CheckDirectory()
        {
            if(directory.IsInvalid || GatewayStageNative.Identity(directory,true)!=directoryIdentity)throw new OwnerFailure("GW_IMPORT_INPUT_DIRECTORY");
            using(SafeFileHandle fresh=GatewayStageNative.CreateFileW(plan.Directory,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero))
                if(fresh.IsInvalid || GatewayStageNative.Identity(fresh,true)!=directoryIdentity)throw new OwnerFailure("GW_IMPORT_INPUT_DIRECTORY");
            GatewayImportInputAcl.Assert(System.IO.Directory.GetAccessControl(plan.Directory,AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),plan.OwnerSid,true);
        }
        public void CreateNew(GatewayImportInputPlan expected)
        {
            if(used || closed)throw new OwnerFailure("GW_IMPORT_INPUT_USED");used=true;store.AssertForwardCore();plan=expected;AssertIntent(plan);
            parent=new GatewayPathCustody(plan.Parent,true,true);
            WithSecurity(GatewayImportInputAcl.Security(plan.OwnerSid,true),delegate(WorkerNative.SecurityAttributes attributes){store.AssertForwardCore();OwnerNative.Check(GatewayStageNative.CreateDirectoryW(plan.Directory,ref attributes),"GW_IMPORT_INPUT_DIRECTORY_CREATE_NEW");return true;});
            directory=GatewayStageNative.CreateFileW(plan.Directory,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);if(directory.IsInvalid)throw new OwnerFailure("GW_IMPORT_INPUT_DIRECTORY");
            directoryIdentity=GatewayStageNative.Identity(directory,true);CheckDirectory();
            writerHandle=WithSecurity(GatewayImportInputAcl.Security(plan.OwnerSid,false),delegate(WorkerNative.SecurityAttributes attributes){
                IntPtr native=Marshal.AllocHGlobal(attributes.Size);
                try{Marshal.StructureToPtr(attributes,native,false);store.AssertForwardCore();return GatewayStageNative.CreateFileW(plan.Path,0xc0020080,0,native,1,0x08200000,IntPtr.Zero);}
                finally{Marshal.FreeHGlobal(native);}
            });
            if(writerHandle.IsInvalid)throw new OwnerFailure("GW_IMPORT_INPUT_FILE_CREATE_NEW");writer=new FileStream(writerHandle,FileAccess.ReadWrite,1,false);store.AssertForwardCore();
        }
        public Stream Output{get{if(closed || writer==null)throw new OwnerFailure("GW_IMPORT_INPUT_WRITER");return new GatewayInstallationStream(writer,store.AssertForwardCore);}}
        public void FlushAndCloseWriter(long bytes)
        {
            if(closed || writer==null || bytes<1 || bytes>8589934592L)throw new OwnerFailure("GW_IMPORT_INPUT_WRITER");store.AssertForwardCore();writer.Flush(true);store.AssertForwardCore();
            if(writer.Length!=bytes)throw new OwnerFailure("GW_IMPORT_INPUT_LENGTH");CheckDirectory();writer.Dispose();writer=null;writerHandle=null;
        }
        public IGatewayImportInputFile OpenRead()
        {
            if(closed || writer!=null || file!=null)throw new OwnerFailure("GW_IMPORT_INPUT_READBACK");CheckDirectory();
            file=new NativeGatewayImportInputFile(plan.Path,plan.OwnerSid,CheckDirectory);return file;
        }
        public void Dispose()
        {
            if(closed)return;if(file!=null){file.Dispose();file=null;}if(writer!=null){writer.Dispose();writer=null;writerHandle=null;}
            if(writerHandle!=null){writerHandle.Dispose();writerHandle=null;}if(directory!=null){directory.Dispose();directory=null;}
            if(parent!=null){parent.Dispose();parent=null;}closed=true;
        }
    }
    internal sealed class NativeGatewayImportInputFile : IGatewayImportInputFile
    {
        private readonly string path,owner;private readonly Action checkDirectory;private readonly SafeFileHandle handle;private FileStream stream;
        private readonly WorkerNative.FileInformation original;private bool closed;
        internal NativeGatewayImportInputFile(string name,string sid,Action checkParent)
        {
            path=name;owner=sid;checkDirectory=checkParent;handle=GatewayStageNative.CreateFileW(path,0x80020080,1,IntPtr.Zero,3,0x08200000,IntPtr.Zero);
            try{if(handle.IsInvalid)throw new OwnerFailure("GW_IMPORT_INPUT_READBACK");WorkerNative.FileInformation info;OwnerNative.Check(GatewayStageNative.GetFileInformationByHandle(handle,out info),"GW_IMPORT_INPUT_INFORMATION");original=info;Check();stream=new FileStream(handle,FileAccess.Read,GatewayBundleLease.ReadBytes,false);}
            catch{handle.Dispose();throw;}
        }
        public string Path{get{return path;}}
        public string Identity{get{return GatewayStageNative.Identity(handle,false);}}
        public long Length{get{return ((long)original.SizeHigh<<32)|original.SizeLow;}}
        public byte[] Acl{get{return File.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm();}}
        public Stream Input{get{if(closed || stream==null)throw new OwnerFailure("GW_IMPORT_INPUT_CLOSED");return stream;}}
        public void Check()
        {
            if(closed)throw new OwnerFailure("GW_IMPORT_INPUT_CLOSED");checkDirectory();GatewayStageNative.Identity(handle,false);
            WorkerNative.FileInformation info;OwnerNative.Check(GatewayStageNative.GetFileInformationByHandle(handle,out info),"GW_IMPORT_INPUT_INFORMATION");
            if(info.SizeHigh!=original.SizeHigh || info.SizeLow!=original.SizeLow || info.Volume!=original.Volume || info.IndexHigh!=original.IndexHigh || info.IndexLow!=original.IndexLow ||
                info.Created.dwHighDateTime!=original.Created.dwHighDateTime || info.Created.dwLowDateTime!=original.Created.dwLowDateTime || info.Written.dwHighDateTime!=original.Written.dwHighDateTime || info.Written.dwLowDateTime!=original.Written.dwLowDateTime)throw new OwnerFailure("GW_IMPORT_INPUT_DRIFT");
            GatewayImportInputAcl.Assert(Acl,owner,false);
        }
        public void Dispose(){if(closed)return;if(stream!=null)stream.Dispose();else handle.Dispose();closed=true;}
    }
}
