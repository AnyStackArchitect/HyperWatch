// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    // PREPARED INTENT only. Even an exact completed main record is historical
    // consistency, never proof that authorized native publication/stop ran.
    internal sealed class GatewayImportTransitionPlan
    {
        private readonly GatewayRecord original,completed;
        private readonly GatewayImportStopPlan stopped;
        internal GatewayImportStopPlan StopPlan{get{return stopped;}}
        private readonly byte[] metadata;
        internal readonly string InstallationId,OperationId,Commit,Tree,SupervisorSha256,Digest,StopDigest;
        internal GatewayImportTransitionPlan(GatewayRecord pending,byte[] history,byte[] envelope,GatewayBuildIdentity build)
        {
            if(pending==null || history==null || envelope==null || build==null)throw new OwnerFailure("GW_TRANSITION_ARGUMENT");
            original=new GatewayImportInputPlan(pending).Record;GatewayImportAttemptPlan before=new GatewayImportAttemptPlan(original);
            if(build.Commit!=before.Commit || build.Tree!=before.Tree || history.Length<1 || history.Length>GatewayImportAttemptLog.MaximumBytes || envelope.Length<1 || envelope.Length>GatewayInitializationKeyEnvelope.MaximumBytes)throw new OwnerFailure("GW_TRANSITION_BINDING");
            history=(byte[])history.Clone();envelope=(byte[])envelope.Clone();GatewayImportAttemptFrame frame=GatewayImportHistory.Inspect(history,before);
            if(frame.Phase!="initialized" || GatewayImportAttemptPlan.Hash(envelope)!=frame.KeyEnvelopeSha256)throw new OwnerFailure("GW_TRANSITION_HISTORY");
            GatewayInitializationKeyEnvelope.Decode(new GatewayInitializationKeyPlan(original,frame.KeyGeneration),envelope);
            stopped=new GatewayImportStopPlan(original,history);StopDigest=stopped.Digest;completed=stopped.Candidate;completed.Revision=checked(original.Revision+1);
            GatewayImportCompletionBinding binding=new GatewayImportCompletionBinding(original,history,new GatewayInitializationKeyRecovery.Receipt(GatewayImportAttemptPlan.Hash(history),frame.KeyEnvelopeSha256,frame.KeyGeneration,"initialized"),completed);
            InstallationId=before.InstallationId;OperationId=before.OperationId;Commit=before.Commit;Tree=before.Tree;SupervisorSha256=build.SupervisorSha256;
            using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s,new UTF8Encoding(false,true)))
            {
                w.Write("HyperWatch/PREPARED-import-transition/1.3.7/schema9");byte[] bytes=binding.Encode();w.Write(bytes.Length);w.Write(bytes);
                foreach(string field in new string[]{SupervisorSha256,GatewayImportAttemptPlan.Hash(GatewayImportOriginImage.Encode(original)),frame.Nonce,completed.Registration,completed.Storage,completed.StorageIdentity,completed.DiskIdentity})w.Write(field);
                w.Flush();metadata=s.ToArray();if(metadata.Length>4096)throw new OwnerFailure("GW_TRANSITION_BOUNDS");Digest=GatewayImportAttemptPlan.Hash(metadata);
            }
        }
        internal GatewayRecord Original{get{return original.Copy();}}
        internal GatewayRecord Completed{get{return completed.Copy();}}
        internal byte[] Encode(){return (byte[])metadata.Clone();}
        internal byte[] Entropy(){using(SHA256 hash=SHA256.Create())return hash.ComputeHash(Encoding.UTF8.GetBytes("HyperWatch/import-transition-seal/1.3.7/schema9\n"+Digest));}
        internal void AssertSame(GatewayImportTransitionPlan other){if(other==null || other.Digest!=Digest)throw new OwnerFailure("GW_TRANSITION_BINDING");}
        internal string Classify(GatewayRecord current)
        {
            if(current==null)throw new OwnerFailure("GW_TRANSITION_CURRENT");byte[] bytes=GatewayRecordCodec.Encode(current);
            if(GatewayImportAttemptLog.Equal(bytes,GatewayRecordCodec.Encode(original)))return "pending";
            if(GatewayImportAttemptLog.Equal(bytes,GatewayRecordCodec.Encode(completed)))return "completed";
            throw new OwnerFailure("GW_TRANSITION_CURRENT");
        }
    }
    internal interface IImportTransitionCrypto
    {
        byte[] Protect(byte[] metadata,byte[] entropy);
        byte[] Unprotect(byte[] cipher,byte[] entropy);
    }
    internal interface IImportTransitionBackend : IDisposable
    {
        bool? Preparation {get;}
        GatewayImportTransitionPlan Capture();
        GatewayRecord Current();
        Stream CreateNew(GatewayImportTransitionPlan plan);
        byte[] OpenExisting(GatewayImportTransitionPlan plan);
        void Flush();
        void Verify(byte[] expected);
    }
    internal sealed class GatewayImportTransition : IDisposable
    {
        internal const int MaximumBytes=16384;
        private readonly object gate=new object();private readonly GatewayPublicationReservation publication=new GatewayPublicationReservation();private readonly IImportTransitionBackend backend;private readonly IImportTransitionCrypto crypto;
        private bool used,closed;private string state="new",classification="";private GatewayImportTransitionPlan plan;private byte[] image;
        internal string State {get{lock(gate)return state;}}
        internal string Classification {get{lock(gate){Check();return classification;}}}
        internal GatewayImportTransition(IImportTransitionBackend platform,IImportTransitionCrypto protector)
        {if(platform==null || protector==null)throw new OwnerFailure("GW_TRANSITION_ARGUMENT");backend=platform;crypto=protector;}
        internal static GatewayImportTransition PrepareNative(NativeGatewayStore store,GatewayImportOrigin origin,GatewayImportAttempt history,GatewayInitializationKey key)
        {if(store==null || origin==null || history==null || key==null)throw new OwnerFailure("GW_TRANSITION_ARGUMENT");return new GatewayImportTransition(new NativeImportTransitionBackend(store,origin,history,key),new NativeImportTransitionCrypto(store.RequireForwardCore()));}
        internal static GatewayImportTransition RecoverNative(NativeGatewayStore store)
        {if(store==null)throw new OwnerFailure("GW_TRANSITION_ARGUMENT");return new GatewayImportTransition(new NativeImportTransitionBackend(store,null,null,null),new NativeImportTransitionCrypto());}
        private static byte[] Image(byte[] cipher)
        {
            if(cipher==null || cipher.Length<1 || cipher.Length>MaximumBytes-64)throw new OwnerFailure("GW_TRANSITION_CIPHER");
            using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s,new UTF8Encoding(false,true)))
            {w.Write(0x48575431);w.Write(1);w.Write(cipher.Length);w.Write(cipher);w.Flush();using(SHA256 hash=SHA256.Create())w.Write(hash.ComputeHash(s.ToArray()));w.Flush();return s.ToArray();}
        }
        private static byte[] Cipher(byte[] bytes)
        {
            if(bytes==null || bytes.Length<45 || bytes.Length>MaximumBytes)throw new OwnerFailure("GW_TRANSITION_BOUNDS");
            using(MemoryStream s=new MemoryStream(bytes,false))using(BinaryReader r=new BinaryReader(s))
            {if(r.ReadInt32()!=0x48575431 || r.ReadInt32()!=1)throw new OwnerFailure("GW_TRANSITION_HEADER");int count=r.ReadInt32();if(count<1 || count!=s.Length-s.Position-32)throw new OwnerFailure("GW_TRANSITION_BOUNDS");byte[] cipher=r.ReadBytes(count);if(!GatewayImportAttemptLog.Equal(Image(cipher),bytes))throw new OwnerFailure("GW_TRANSITION_ENCODING");return cipher;}
        }
        internal static void AuthenticateImage(GatewayImportTransitionPlan expected,byte[] bytes,IImportTransitionCrypto protector)
        {
            byte[] clear=null;
            try{clear=protector.Unprotect(Cipher(bytes),expected.Entropy());if(clear==null || clear.Length>4096 || !GatewayImportAttemptLog.Equal(clear,expected.Encode()))throw new OwnerFailure("GW_TRANSITION_AUTHENTICATION");}
            finally{if(clear!=null)Array.Clear(clear,0,clear.Length);}
        }
        private void Authenticate(){AuthenticateImage(plan,image,crypto);}
        private void Check()
        {
            publication.AssertAccess();
            try
            {
                if(closed || state=="blocked" || state=="closing" || image==null || plan==null)throw new OwnerFailure("GW_TRANSITION_CLOSED");
                plan.AssertSame(backend.Capture());Authenticate();backend.Verify((byte[])image.Clone());
                if(plan.Classify(backend.Current())!=classification)throw new OwnerFailure("GW_TRANSITION_MODE_DRIFT");plan.AssertSame(backend.Capture());
                if(plan.Classify(backend.Current())!=classification)throw new OwnerFailure("GW_TRANSITION_MODE_DRIFT");
            }
            catch{if(!closed)state="blocked";throw new OwnerFailure("GW_TRANSITION_REJECTED");}
        }
        private void Run(bool create)
        {
            lock(gate)
            {
                publication.AssertAccess();
                if(used || closed || state!="new")throw new OwnerFailure("GW_TRANSITION_USED");used=true;
                try
                {
                    bool? mode=backend.Preparation;if(mode.HasValue && mode.Value!=create)throw new OwnerFailure("GW_TRANSITION_MODE");
                    plan=backend.Capture();GatewayRecord first=backend.Current();
                    if(create)
                    {
                        if(plan.Classify(first)!="pending")throw new OwnerFailure("GW_TRANSITION_NOT_PENDING");
                        byte[] cipher=crypto.Protect(plan.Encode(),plan.Entropy());image=Image(cipher);Authenticate();
                        plan.AssertSame(backend.Capture());if(plan.Classify(backend.Current())!="pending")throw new OwnerFailure("GW_TRANSITION_MODE_DRIFT");
                        Stream output=backend.CreateNew(plan);output.Write(image,0,image.Length);backend.Flush();
                    }
                    else{byte[] read=backend.OpenExisting(plan);if(read==null || read.Length>MaximumBytes)throw new OwnerFailure("GW_TRANSITION_BOUNDS");image=(byte[])read.Clone();Authenticate();}
                    // Authentication precedes exposing even historical mode.
                    classification=plan.Classify(first);Check();state=create?"prepared-intent":"recovered-intent";
                }
                catch{state="blocked";throw new OwnerFailure("GW_TRANSITION_BLOCKED");}
            }
        }
        internal void Preserve(){Run(true);}
        internal void Recover(){Run(false);}
        internal GatewayImportTransitionPlan RecoveredPlan(out string imageHash){lock(gate){Check();if(state!="recovered-intent")throw new OwnerFailure("GW_TRANSITION_MODE");imageHash=GatewayImportAttemptPlan.Hash(image);return plan;}}
        internal string PreparedImageSha256(){lock(gate){Check();if(state!="prepared-intent" || classification!="pending")throw new OwnerFailure("GW_PUBLICATION_INTENT");return GatewayImportAttemptPlan.Hash(image);}}
        internal void PinPublication(object owner,Action action){publication.Pin(gate,owner,delegate{PreparedImageSha256();},action);}
        private void CloseCore(){if(closed)return;state="closing";backend.Dispose();closed=true;state="closed";}
        internal void DisposePublication(object owner){publication.Close(gate,owner,CloseCore);}
        public void Dispose(){lock(gate){if(closed)return;publication.AssertOrdinaryClose();CloseCore();}}
    }
    // Machine DPAPI provides sealed metadata, not an exclusive SYSTEM signer.
    // Author trust requires the independently checked protected SYS/BA custody.
    internal sealed class NativeImportTransitionCrypto : IImportTransitionCrypto
    {
        private readonly GatewayCoreLifetimeChannel.NativeClaim core;private readonly System.Diagnostics.Stopwatch originalAge;
        internal NativeImportTransitionCrypto(){}
        internal NativeImportTransitionCrypto(GatewayCoreLifetimeChannel.NativeClaim actual,System.Diagnostics.Stopwatch age=null){originalAge=age;if(actual==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");actual.Check();core=actual;}
        private void Fence(bool protect){if(core!=null)core.Check();else if(protect)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");if(originalAge!=null)GatewayPublicationHold.AssertFresh(originalAge.ElapsedMilliseconds,originalAge.IsRunning);}

        [StructLayout(LayoutKind.Sequential)]private struct Blob{internal uint Length;internal IntPtr Data;}
        [DllImport("crypt32.dll",CharSet=CharSet.Unicode,SetLastError=true)][return:MarshalAs(UnmanagedType.Bool)]private static extern bool CryptProtectData(ref Blob input,string description,ref Blob entropy,IntPtr reserved,IntPtr prompt,uint flags,out Blob output);
        [DllImport("crypt32.dll",SetLastError=true)][return:MarshalAs(UnmanagedType.Bool)]private static extern bool CryptUnprotectData(ref Blob input,IntPtr description,ref Blob entropy,IntPtr reserved,IntPtr prompt,uint flags,out Blob output);
        [DllImport("kernel32.dll")]private static extern IntPtr LocalFree(IntPtr memory);
        private static Blob Copy(byte[] bytes){Blob b=new Blob {Length=(uint)bytes.Length,Data=Marshal.AllocHGlobal(bytes.Length)};try{Marshal.Copy(bytes,0,b.Data,bytes.Length);return b;}catch{Clear(ref b,false);throw;}}
        private static void Clear(ref Blob b,bool local){if(b.Data!=IntPtr.Zero){for(uint i=0;i<b.Length;i++)Marshal.WriteByte(b.Data,(int)i,0);if(local)LocalFree(b.Data);else Marshal.FreeHGlobal(b.Data);b.Data=IntPtr.Zero;b.Length=0;}}
        private byte[] Transform(bool protect,byte[] bytes,byte[] additional)
        {
            Fence(protect);new NativeOwnerPlatform().AssertHelper();
            if(bytes==null || bytes.Length<1 || bytes.Length>(protect?4096:GatewayImportTransition.MaximumBytes-64) || additional==null || additional.Length!=32)throw new OwnerFailure("GW_TRANSITION_CRYPTO");
            Blob input=new Blob(),entropy=new Blob(),output=new Blob();byte[] result=null;
            try
            {
                input=Copy(bytes);entropy=Copy(additional);Fence(protect);bool okay=protect?CryptProtectData(ref input,null,ref entropy,IntPtr.Zero,IntPtr.Zero,5,out output):CryptUnprotectData(ref input,IntPtr.Zero,ref entropy,IntPtr.Zero,IntPtr.Zero,1,out output);
                if(!okay || output.Data==IntPtr.Zero || output.Length<1 || output.Length>(protect?GatewayImportTransition.MaximumBytes-64:4096))throw new OwnerFailure("GW_TRANSITION_CRYPTO");
                result=new byte[output.Length];Marshal.Copy(output.Data,result,0,result.Length);Fence(protect);return result;
            }
            catch{if(result!=null)Array.Clear(result,0,result.Length);throw new OwnerFailure("GW_TRANSITION_CRYPTO");}finally{Clear(ref input,false);Clear(ref entropy,false);Clear(ref output,true);}
        }
        public byte[] Protect(byte[] metadata,byte[] entropy){return Transform(true,metadata,entropy);}
        public byte[] Unprotect(byte[] cipher,byte[] entropy){return Transform(false,cipher,entropy);}
    }
    internal sealed class NativeImportTransitionBackend : IImportTransitionBackend
    {
        internal static string Root {get{return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"HyperWatch-HostHelper","gateway-import-transition");}}
        private readonly NativeGatewayStore store;private readonly GatewayImportOrigin origin;private readonly GatewayImportAttempt history;private readonly GatewayInitializationKey key;
        private EvidenceFile originalFile,historyFile,keyFile,transition;private bool closed;
        internal NativeImportTransitionBackend(NativeGatewayStore state,GatewayImportOrigin image,GatewayImportAttempt journal,GatewayInitializationKey envelope){store=state;origin=image;history=journal;key=envelope;}
        public bool? Preparation {get{return origin!=null;}}
        public GatewayRecord Current(){if(closed)throw new OwnerFailure("GW_TRANSITION_CLOSED");return store.Read();}
        public GatewayImportTransitionPlan Capture()
        {
            if(closed)throw new OwnerFailure("GW_TRANSITION_CLOSED");new NativeOwnerPlatform().AssertHelper();GatewayRecord current=store.Read(),pending;byte[] journal,envelope;
            if(origin!=null)
            {
                pending=origin.ReadOriginal();new GatewayImportAttemptPlan(pending).Assert(current);journal=history.ReadInitializedRecord(pending);key.AssertPendingRecord(pending);envelope=key.ReadEncryptedTransitionEnvelope(pending);
            }
            else
            {
                if(originalFile==null)originalFile=new EvidenceFile(NativeGatewayImportOriginBackend.Root,".origin.lock",null,GatewayImportOriginImage.MaximumBytes,current.InstallationId);
                pending=GatewayImportOriginImage.Decode(originalFile.ReadExisting());
                if(pending.InstallationId!=current.InstallationId || originalFile.Name!=pending.InstallationId+"."+pending.OperationId+".origin")throw new OwnerFailure("GW_TRANSITION_ORIGIN");
                if(historyFile==null)historyFile=new EvidenceFile(NativeGatewayImportAttemptBackend.Root,".attempt.lock",pending.InstallationId+"."+pending.OperationId+".attempt",GatewayImportAttemptLog.MaximumBytes,null);
                journal=historyFile.ReadExisting();GatewayImportAttemptFrame frame=GatewayImportHistory.Inspect(journal,new GatewayImportAttemptPlan(pending));
                if(frame.Phase!="initialized")throw new OwnerFailure("GW_TRANSITION_HISTORY");
                if(keyFile==null)keyFile=new EvidenceFile(NativeInitializationKeyBackend.Root,".key.lock",pending.InstallationId+"."+frame.KeyGeneration+".key",GatewayInitializationKeyEnvelope.MaximumBytes,null);
                envelope=keyFile.ReadExisting();
            }
            GatewayBuildIdentity build=GatewayBuildIdentity.Current();GatewayImportTransitionPlan plan=new GatewayImportTransitionPlan(pending,journal,envelope,build);plan.Classify(current);plan.Classify(store.Read());
            GatewayProvision.AssertOwner(pending);new NativeOwnerPlatform().ValidateProfile(pending.Profile,pending.OwnerSid);return plan;
        }
        private EvidenceFile Select(GatewayImportTransitionPlan plan)
        {if(transition!=null)throw new OwnerFailure("GW_TRANSITION_USED");transition=new EvidenceFile(Root,".transition.lock",plan.InstallationId+"."+plan.OperationId+".transition",GatewayImportTransition.MaximumBytes,null,origin==null?null:store.RequireForwardCore());return transition;}
        public Stream CreateNew(GatewayImportTransitionPlan plan){if(origin==null)throw new OwnerFailure("GW_TRANSITION_MODE");plan.AssertSame(Capture());if(plan.Classify(store.Read())!="pending")throw new OwnerFailure("GW_TRANSITION_NOT_PENDING");return Select(plan).Create();}
        public byte[] OpenExisting(GatewayImportTransitionPlan plan){if(origin!=null)throw new OwnerFailure("GW_TRANSITION_MODE");plan.AssertSame(Capture());return Select(plan).ReadExisting();}
        public void Flush(){if(closed || transition==null)throw new OwnerFailure("GW_TRANSITION_CLOSED");transition.Flush();}
        public void Verify(byte[] expected){if(closed || transition==null)throw new OwnerFailure("GW_TRANSITION_CLOSED");if(!GatewayImportAttemptLog.Equal(transition.ReadExisting(),expected))throw new OwnerFailure("GW_TRANSITION_READBACK");}
        public void Dispose(){if(closed)return;if(transition!=null)transition.Dispose();if(keyFile!=null)keyFile.Dispose();if(historyFile!=null)historyFile.Dispose();if(originalFile!=null)originalFile.Dispose();closed=true;}
        // Fixed native evidence paths only. No directory creation, replacement,
        // deletion, adoption, ownership changes or recovery-time writes.
        private sealed class EvidenceFile : IDisposable
        {
            private readonly GatewayCoreLifetimeChannel.NativeClaim core;private readonly string root,lockName,installation;private readonly int bound;internal string Name;
            private GatewayPathCustody parent;private SafeFileHandle directory,reservation,handle;private FileStream file;private string directoryId,fileId,path;private bool begun,closed;
            internal EvidenceFile(string parentPath,string reservationName,string name,int maximum,string discover,GatewayCoreLifetimeChannel.NativeClaim captured=null){core=captured;root=parentPath;lockName=reservationName;Name=name;bound=maximum;installation=discover;}
            private static SafeFileHandle Open(string path,uint access,uint share,uint creation,Action beforeCreate=null)
            {return GatewayStageNative.WithSecurity(false,delegate(WorkerNative.SecurityAttributes a){IntPtr p=Marshal.AllocHGlobal(a.Size);try{Marshal.StructureToPtr(a,p,false);if(beforeCreate!=null)beforeCreate();SafeFileHandle h=GatewayStageNative.CreateFileW(path,access,share,p,creation,0x08200000,IntPtr.Zero);if(h.IsInvalid){h.Dispose();throw new OwnerFailure("GW_TRANSITION_OPEN");}return h;}finally{Marshal.FreeHGlobal(p);}});}
            private static void Acl(string path,bool directory)
            {FileSystemSecurity acl=directory?(FileSystemSecurity)Directory.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access):File.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access);byte[] bytes=acl.GetSecurityDescriptorBinaryForm();GatewayPathCustody.AssertPrivate(bytes,directory);if((new RawSecurityDescriptor(bytes,0).ControlFlags&ControlFlags.DiscretionaryAclProtected)==0)throw new OwnerFailure("GW_TRANSITION_ACL");}
            private void Begin(bool create)
            {
                if(begun || closed)throw new OwnerFailure("GW_TRANSITION_USED");begun=true;if(create)Forward();parent=new GatewayPathCustody(root,true,true);
                directory=GatewayStageNative.CreateFileW(root,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);if(directory.IsInvalid)throw new OwnerFailure("GW_TRANSITION_DIRECTORY");directoryId=GatewayStageNative.Identity(directory,true);Acl(root,true);
                reservation=Open(Path.Combine(root,lockName),create?0xc0020080u:0x80020080u,0,create?4u:3u,create?(Action)Forward:null);GatewayStageNative.Identity(reservation,false);Acl(Path.Combine(root,lockName),false);
                WorkerNative.FileInformation f;if(!GatewayStageNative.GetFileInformationByHandle(reservation,out f) || f.SizeHigh!=0 || f.SizeLow!=0)throw new OwnerFailure("GW_TRANSITION_LOCK");
                if(Name==null)
                {
                    foreach(string entry in Directory.EnumerateFileSystemEntries(root))
                    {if(entry==Path.Combine(root,lockName))continue;if(Name!=null)throw new OwnerFailure("GW_TRANSITION_NAMESPACE");string n=Path.GetFileName(entry),prefix=installation+".";if(!n.StartsWith(prefix,StringComparison.Ordinal) || !n.EndsWith(".origin",StringComparison.Ordinal) || n.Length!=prefix.Length+36+7)throw new OwnerFailure("GW_TRANSITION_NAMESPACE");GatewayImportAttemptPlan.Uuid(n.Substring(prefix.Length,36));Name=n;}
                    if(Name==null)throw new OwnerFailure("GW_TRANSITION_NAMESPACE");
                }
                path=Path.Combine(root,Name);GatewayPath.AssertAbsolute(path);Namespace(create);
                handle=Open(path,create?0xc0020080u:0x80020080u,1,create?1u:3u,create?(Action)Forward:null);fileId=GatewayStageNative.Identity(handle,false);Acl(path,false);file=new FileStream(handle,create?FileAccess.ReadWrite:FileAccess.Read,create?1:4096,false);Check();if(create)Forward();
            }
            private void Namespace(bool fresh)
            {int count=0;bool found=false,locked=false;foreach(string e in Directory.EnumerateFileSystemEntries(root)){if(++count>(fresh?1:2))throw new OwnerFailure("GW_TRANSITION_NAMESPACE");if(e==Path.Combine(root,lockName))locked=true;else if(!fresh && e==path)found=true;else throw new OwnerFailure("GW_TRANSITION_NAMESPACE");}if(!locked || (!fresh && !found))throw new OwnerFailure("GW_TRANSITION_NAMESPACE");}
            private void Check()
            {if(closed || file==null || GatewayStageNative.Identity(directory,true)!=directoryId || GatewayStageNative.Identity(handle,false)!=fileId)throw new OwnerFailure("GW_TRANSITION_CUSTODY");using(SafeFileHandle fresh=GatewayStageNative.CreateFileW(root,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero))if(fresh.IsInvalid || GatewayStageNative.Identity(fresh,true)!=directoryId)throw new OwnerFailure("GW_TRANSITION_DIRECTORY");Acl(root,true);Acl(path,false);Namespace(false);}
            private byte[] Read(Stream input)
            {if(input.Length<1 || input.Length>bound)throw new OwnerFailure("GW_TRANSITION_BOUNDS");input.Position=0;byte[] bytes=new byte[(int)input.Length];int offset=0;while(offset<bytes.Length){int n=input.Read(bytes,offset,bytes.Length-offset);if(n==0)throw new OwnerFailure("GW_TRANSITION_READBACK");offset+=n;}if(input.Length!=bytes.Length || input.ReadByte()!=-1)throw new OwnerFailure("GW_TRANSITION_READBACK");return bytes;}
            internal byte[] ReadExisting()
            {if(!begun)Begin(false);Check();byte[] bytes=Read(file);using(SafeFileHandle fresh=Open(path,0x80020080,3,3)){if(GatewayStageNative.Identity(fresh,false)!=fileId)throw new OwnerFailure("GW_TRANSITION_IDENTITY");using(FileStream stream=new FileStream(fresh,FileAccess.Read,4096,false))if(!GatewayImportAttemptLog.Equal(Read(stream),bytes) || GatewayStageNative.Identity(fresh,false)!=fileId)throw new OwnerFailure("GW_TRANSITION_READBACK");}Check();return bytes;}
            private void Forward(){if(core==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");core.Check();}
            internal Stream Create(){Begin(true);return new GatewayInstallationStream(file,Forward);}
            internal void Flush(){Check();Forward();file.Flush(true);Check();Forward();}
            public void Dispose(){if(closed)return;if(file!=null)file.Dispose();if(handle!=null)handle.Dispose();if(directory!=null)directory.Dispose();if(parent!=null)parent.Dispose();if(reservation!=null)reservation.Dispose();closed=true;}
        }
    }
}
