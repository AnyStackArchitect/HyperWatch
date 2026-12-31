// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    // Deliberate additional protected recovery copy of the EXISTING encrypted
    // Windows credential inside the original private record. No new credential
    // is generated/decrypted. Retain until separately reviewed finite cleanup.
    internal static class GatewayImportOriginImage
    {
        internal const int MaximumBytes=65536;
        private static byte[] Header()
        {using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s,new UTF8Encoding(false,true))){w.Write(0x48574f31);w.Write(1);w.Write("1.3.7");w.Write(9);w.Flush();return s.ToArray();}}
        internal static byte[] Encode(GatewayRecord record)
        {
            if(record==null)throw new OwnerFailure("GW_ORIGIN_ARGUMENT");
            record=new GatewayImportInputPlan(record).Record;byte[] image=GatewayRecordCodec.Encode(record),anchor=new GatewayImportAttemptPlan(record).Encode();
            if(image.Length>32768 || anchor.Length>2048)throw new OwnerFailure("GW_ORIGIN_BOUNDS");
            using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s,new UTF8Encoding(false,true)))
            {
                w.Write(Header());w.Write(image.Length);w.Write(image);w.Write(anchor.Length);w.Write(anchor);w.Flush();byte[] digest;
                using(SHA256 hash=SHA256.Create())digest=hash.ComputeHash(s.ToArray());w.Write(digest);w.Flush();return s.ToArray();
            }
        }
        internal static GatewayRecord Decode(byte[] bytes)
        {
            if(bytes==null || bytes.Length<40 || bytes.Length>MaximumBytes)throw new OwnerFailure("GW_ORIGIN_BOUNDS");
            try
            {
                using(MemoryStream s=new MemoryStream(bytes,false))using(BinaryReader r=new BinaryReader(s,new UTF8Encoding(false,true)))
                {
                    byte[] header=Header();if(!GatewayImportAttemptLog.Equal(header,r.ReadBytes(header.Length)))throw new OwnerFailure("GW_ORIGIN_HEADER");
                    int size=r.ReadInt32();if(size<1 || size>32768 || size>s.Length-s.Position-36)throw new OwnerFailure("GW_ORIGIN_BOUNDS");
                    GatewayRecord record=GatewayRecordCodec.Decode(r.ReadBytes(size));byte[] anchor=new GatewayImportAttemptPlan(record).Encode();int count=r.ReadInt32();
                    if(count!=anchor.Length || !GatewayImportAttemptLog.Equal(anchor,r.ReadBytes(count)) || s.Length-s.Position!=32 || !GatewayImportAttemptLog.Equal(Encode(record),bytes))throw new OwnerFailure("GW_ORIGIN_ENCODING");return record;
                }
            }
            catch(OwnerFailure){throw;}catch{throw new OwnerFailure("GW_ORIGIN_CORRUPT");}
        }
        internal static byte[] Read(Stream input)
        {
            if(input==null || !input.CanRead || !input.CanSeek || input.Length<1 || input.Length>MaximumBytes)throw new OwnerFailure("GW_ORIGIN_BOUNDS");
            byte[] bytes=new byte[(int)input.Length];input.Position=0;int offset=0;
            while(offset<bytes.Length){int count=input.Read(bytes,offset,bytes.Length-offset);if(count==0)throw new OwnerFailure("GW_ORIGIN_READBACK");offset+=count;}
            if(input.Length!=bytes.Length || input.ReadByte()!=-1)throw new OwnerFailure("GW_ORIGIN_READBACK");return bytes;
        }
    }
    internal interface IGatewayImportOriginBackend : IDisposable
    {
        void AssertIntent(GatewayImportAttemptPlan plan);
        Stream CreateNew(GatewayImportAttemptPlan plan);
        byte[] OpenExisting(GatewayImportAttemptPlan plan);
        void Flush();
        void Verify(byte[] expected);
    }
    // Native recovery currently requires the actual main record STILL pending
    // import. Completed-state recovery/publication remains closed; no old record
    // is fabricated from new fields, and no origin alone grants authority.
    internal sealed class GatewayImportOrigin : IDisposable
    {
        private readonly object gate=new object();private readonly GatewayPublicationReservation publication=new GatewayPublicationReservation();private readonly GatewayRecord original;private readonly GatewayImportAttemptPlan plan;private readonly IGatewayImportOriginBackend backend;
        private byte[] image;private bool used,closed;private string state="new";
        internal string State {get{lock(gate)return state;}}
        internal GatewayImportOrigin(GatewayRecord pending,IGatewayImportOriginBackend platform)
        {if(pending==null || platform==null)throw new OwnerFailure("GW_ORIGIN_ARGUMENT");original=new GatewayImportInputPlan(pending).Record;plan=new GatewayImportAttemptPlan(original);backend=platform;}
        internal static GatewayImportOrigin OpenNative(NativeGatewayStore store)
        {if(store==null)throw new OwnerFailure("GW_ORIGIN_STORE");return new GatewayImportOrigin(store.Read(),new NativeGatewayImportOriginBackend(store));}
        private void Check()
        {
            publication.AssertAccess();
            if(closed || state=="blocked" || state=="closing" || image==null)throw new OwnerFailure("GW_ORIGIN_CLOSED");
            backend.AssertIntent(plan);plan.Assert(GatewayImportOriginImage.Decode(image));backend.Verify((byte[])image.Clone());backend.AssertIntent(plan);
        }
        internal void Preserve()
        {
            lock(gate)
            {
                publication.AssertAccess();
                if(used || closed || state!="new")throw new OwnerFailure("GW_ORIGIN_USED");used=true;
                try{backend.AssertIntent(plan);Stream stream=backend.CreateNew(plan);image=GatewayImportOriginImage.Encode(original);stream.Write(image,0,image.Length);backend.Flush();Check();state="preserved";}
                catch{state="blocked";throw new OwnerFailure("GW_ORIGIN_PRESERVE_BLOCKED");}
            }
        }
        internal void RecoverPending()
        {
            lock(gate)
            {
                publication.AssertAccess();
                if(used || closed || state!="new")throw new OwnerFailure("GW_ORIGIN_USED");used=true;
                try{backend.AssertIntent(plan);byte[] bytes=backend.OpenExisting(plan);if(bytes==null || bytes.Length<1 || bytes.Length>GatewayImportOriginImage.MaximumBytes)throw new OwnerFailure("GW_ORIGIN_BOUNDS");image=(byte[])bytes.Clone();Check();state="recovered";}
                catch{state="blocked";throw new OwnerFailure("GW_ORIGIN_RECOVERY_BLOCKED");}
            }
        }
        internal GatewayRecord ReadOriginal()
        {
            lock(gate)
            {
                publication.AssertAccess();
                try{if(state!="preserved" && state!="recovered")throw new OwnerFailure("GW_ORIGIN_CLOSED");Check();return GatewayImportOriginImage.Decode(image);}
                catch{if(!closed)state="blocked";throw new OwnerFailure("GW_ORIGIN_REJECTED");}
            }
        }
        internal void PinPublication(object owner,GatewayRecord record,Action action){publication.Pin(gate,owner,delegate{new GatewayImportAttemptPlan(record).Assert(ReadOriginal());},action);}
        private void CloseCore(){if(closed)return;state="closing";backend.Dispose();closed=true;state="closed";}
        internal void DisposePublication(object owner){publication.Close(gate,owner,CloseCore);}
        public void Dispose(){lock(gate){if(closed)return;publication.AssertOrdinaryClose();CloseCore();}}
    }
    internal sealed class NativeGatewayImportOriginBackend : IGatewayImportOriginBackend
    {
        internal static string Root {get{return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"HyperWatch-HostHelper","gateway-import-origin");}}
        private readonly NativeGatewayStore store;private GatewayPathCustody parent;private SafeFileHandle directory,reservation,handle;private FileStream file;
        private string directoryId,fileId,path;private bool used,closed;
        internal NativeGatewayImportOriginBackend(NativeGatewayStore state){store=state;}
        public void AssertIntent(GatewayImportAttemptPlan plan)
        {
            if(closed)throw new OwnerFailure("GW_ORIGIN_CLOSED");new NativeOwnerPlatform().AssertHelper();GatewayRecord record=store.Read();plan.Assert(record);GatewayBuildIdentity build=GatewayBuildIdentity.Current();
            if(build.Commit!=plan.Commit || build.Tree!=plan.Tree)throw new OwnerFailure("GW_ORIGIN_BUILD");GatewayProvision.AssertOwner(record);new NativeOwnerPlatform().ValidateProfile(record.Profile,record.OwnerSid);if(file!=null)Check();
        }
        private static SafeFileHandle Open(string name,uint access,uint share,uint creation,Action beforeCreate=null)
        {
            return GatewayStageNative.WithSecurity(false,delegate(WorkerNative.SecurityAttributes attributes){
                IntPtr memory=System.Runtime.InteropServices.Marshal.AllocHGlobal(attributes.Size);
                try{System.Runtime.InteropServices.Marshal.StructureToPtr(attributes,memory,false);if(beforeCreate!=null)beforeCreate();SafeFileHandle h=GatewayStageNative.CreateFileW(name,access,share,memory,creation,0x08200000,IntPtr.Zero);if(h.IsInvalid){h.Dispose();throw new OwnerFailure("GW_ORIGIN_OPEN");}return h;}
                finally{System.Runtime.InteropServices.Marshal.FreeHGlobal(memory);}
            });
        }
        private static void Acl(string name,bool directory)
        {
            FileSystemSecurity security=directory?(FileSystemSecurity)Directory.GetAccessControl(name,AccessControlSections.Owner|AccessControlSections.Access):File.GetAccessControl(name,AccessControlSections.Owner|AccessControlSections.Access);
            byte[] bytes=security.GetSecurityDescriptorBinaryForm();GatewayPathCustody.AssertPrivate(bytes,directory);if((new RawSecurityDescriptor(bytes,0).ControlFlags&ControlFlags.DiscretionaryAclProtected)==0)throw new OwnerFailure("GW_ORIGIN_ACL");
        }
        private void Begin(GatewayImportAttemptPlan plan,bool create)
        {
            if(used || closed)throw new OwnerFailure("GW_ORIGIN_USED");used=true;if(create)store.AssertForwardCore();AssertIntent(plan);parent=new GatewayPathCustody(Root,true,true);
            directory=GatewayStageNative.CreateFileW(Root,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);if(directory.IsInvalid)throw new OwnerFailure("GW_ORIGIN_DIRECTORY");directoryId=GatewayStageNative.Identity(directory,true);Acl(Root,true);
            string lockPath=Path.Combine(Root,".origin.lock");reservation=Open(lockPath,create?0xc0020080u:0x80020080u,0,create?4u:3u,create?(Action)store.AssertForwardCore:null);GatewayStageNative.Identity(reservation,false);Acl(lockPath,false);
            WorkerNative.FileInformation info;if(!GatewayStageNative.GetFileInformationByHandle(reservation,out info) || info.SizeHigh!=0 || info.SizeLow!=0)throw new OwnerFailure("GW_ORIGIN_LOCK");
            path=Path.Combine(Root,plan.InstallationId+"."+plan.OperationId+".origin");GatewayPath.AssertAbsolute(path);Namespace(create);
            handle=Open(path,create?0xc0020080u:0x80020080u,1,create?1u:3u,create?(Action)store.AssertForwardCore:null);fileId=GatewayStageNative.Identity(handle,false);Acl(path,false);file=new FileStream(handle,create?FileAccess.ReadWrite:FileAccess.Read,create?1:4096,false);Check();if(create)store.AssertForwardCore();
        }
        private void Namespace(bool fresh)
        {
            int count=0;bool found=false,locked=false;foreach(string entry in Directory.EnumerateFileSystemEntries(Root))
            {if(++count>(fresh?1:2))throw new OwnerFailure("GW_ORIGIN_RECONCILIATION_REQUIRED");if(entry==Path.Combine(Root,".origin.lock"))locked=true;else if(!fresh && entry==path)found=true;else throw new OwnerFailure("GW_ORIGIN_RECONCILIATION_REQUIRED");}
            if(!locked || (!fresh && !found))throw new OwnerFailure("GW_ORIGIN_RECONCILIATION_REQUIRED");
        }
        private void Check()
        {
            if(closed || file==null || GatewayStageNative.Identity(directory,true)!=directoryId || GatewayStageNative.Identity(handle,false)!=fileId)throw new OwnerFailure("GW_ORIGIN_CUSTODY");
            using(SafeFileHandle fresh=GatewayStageNative.CreateFileW(Root,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero))if(fresh.IsInvalid || GatewayStageNative.Identity(fresh,true)!=directoryId)throw new OwnerFailure("GW_ORIGIN_DIRECTORY");Acl(Root,true);Acl(path,false);Namespace(false);
        }
        public Stream CreateNew(GatewayImportAttemptPlan plan){Begin(plan,true);return new GatewayInstallationStream(file,store.AssertForwardCore);}
        private static byte[] Read(FileStream input){return GatewayImportOriginImage.Read(input);}
        public byte[] OpenExisting(GatewayImportAttemptPlan plan){Begin(plan,false);byte[] bytes=Read(file);Check();return bytes;}
        public void Flush(){if(closed || file==null)throw new OwnerFailure("GW_ORIGIN_CLOSED");store.AssertForwardCore();file.Flush(true);store.AssertForwardCore();}
        public void Verify(byte[] expected)
        {
            Check();using(SafeFileHandle fresh=Open(path,0x80020080,3,3))
            {if(GatewayStageNative.Identity(fresh,false)!=fileId)throw new OwnerFailure("GW_ORIGIN_IDENTITY");using(FileStream read=new FileStream(fresh,FileAccess.Read,4096,false))if(!GatewayImportAttemptLog.Equal(Read(read),expected) || GatewayStageNative.Identity(fresh,false)!=fileId)throw new OwnerFailure("GW_ORIGIN_READBACK");}Check();
        }
        public void Dispose(){if(closed)return;if(file!=null)file.Dispose();if(handle!=null)handle.Dispose();if(directory!=null)directory.Dispose();if(parent!=null)parent.Dispose();if(reservation!=null)reservation.Dispose();closed=true;}
    }
}
