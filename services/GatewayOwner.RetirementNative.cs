// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    internal interface IRetirementPreparationBackend : IRetirementRecoveryBackend
    {
        bool Preparation{get;}
        Stream CreateInitial(GatewayRetirementPlan plan,byte[] image);
        void FlushInitial();void VerifyInitial(byte[] expected);
    }
    // Metadata preparation only. Ownership of the backend precedes any effects;
    // failures retain it for explicit close-only retry, never automatic replay.
    internal sealed class GatewayRetirementPreparation : IDisposable
    {
        private readonly object gate=new object();private readonly IRetirementPreparationBackend files;private readonly IImportTransitionCrypto crypto;
        private bool used,blocked,closed;private string state="new";
        internal GatewayRetirementPreparation(IRetirementPreparationBackend backend,IImportTransitionCrypto protector)
        {if(backend==null || protector==null)throw new OwnerFailure("GW_RETIRE_PREP_ARGUMENT");files=backend;crypto=protector;}
        internal static GatewayRetirementPreparation PrepareNative(NativeGatewayStore store)
        {if(store==null)throw new OwnerFailure("GW_RETIRE_PREP_ARGUMENT");return new GatewayRetirementPreparation(new NativeRetirementBackend(store,true),new NativeImportTransitionCrypto(store.RequireForwardCore()));}
        internal string State{get{lock(gate){if(blocked || closed)throw new OwnerFailure("GW_RETIRE_PREP_BLOCKED");return state;}}}
        internal void Preserve()
        {
            lock(gate)
            {
                if(used || closed)throw new OwnerFailure("GW_RETIRE_PREP_USED");used=true;
                try
                {
                    if(!files.Preparation)throw new OwnerFailure("GW_RETIRE_PREP_READONLY");GatewayRetirementSnapshot snapshot=files.Capture();GatewayRetirementPlan plan=GatewayRetirementPlan.Derive(snapshot,crypto);
                    byte[] image=GatewayRetirementJournal.Begin(plan,snapshot.Witness,crypto);snapshot.AssertSame(files.Capture());
                    Stream output=files.CreateInitial(plan,image);GatewayPublicationFileWrite.Write(output,image,GatewayRetirementFormat.MaximumJournal,files.FlushInitial,delegate{snapshot.AssertSame(files.Capture());});
                    files.VerifyInitial(image);snapshot.AssertSame(files.Capture());byte[] actual=files.ReadJournal();
                    if(!GatewayImportAttemptLog.Equal(image,actual))throw new OwnerFailure("GW_RETIRE_PREP_READBACK");GatewayRetirementJournal read=GatewayRetirementJournal.Read(actual,snapshot.Witness,crypto);
                    if(read.Frames!=0 || read.Plan.Digest!=plan.Digest)throw new OwnerFailure("GW_RETIRE_PREP_READBACK");read.Plan.Classify(snapshot,0,crypto);snapshot.AssertSame(files.Capture());state="prepared-retirement-journal-hold";
                }
                catch{blocked=true;throw new OwnerFailure("GW_RETIRE_PREP_BLOCKED");}
            }
        }
        public void Dispose(){lock(gate){if(closed)return;blocked=true;files.Dispose();closed=true;}}
    }
    internal static class GatewayRetirementAcquisition
    {
        internal static void Acquire(Action journal,Action<int> source,Action committed)
        {journal();for(int i=0;i<5;i++)source(i);committed();}
    }
    internal static class GatewayRetirementFileBinding
    {
        internal static void Assert(string expected,string actual,string expectedAcl,string actualAcl)
        {GatewayObjectIdentity.Assert(expected);GatewayObjectIdentity.Assert(actual);GatewayRetirementFormat.Hex(expectedAcl);GatewayRetirementFormat.Hex(actualAcl);if(expected!=actual || expectedAcl!=actualAcl)throw new OwnerFailure("GW_RETIRE_NATIVE_DRIFT");}
    }
    internal static class GatewayRetirementEffect
    {
        internal static void Fence(Action actor,Stopwatch age)
        {actor();if(age==null)throw new OwnerFailure("GW_RETIRE_NATIVE_CLOCK");GatewayPublicationHold.AssertFresh(age.ElapsedMilliseconds,age.IsRunning);}
    }
    internal sealed class GatewayRetirementInitialUse
    {
        private int phase;private void Move(int before,int after){if(System.Threading.Interlocked.CompareExchange(ref phase,after,before)!=before)throw new OwnerFailure("GW_RETIRE_NATIVE_USED");}
        internal void Create(){Move(0,1);}internal void Write(){Move(1,2);}internal void CompleteWrite(){Move(2,3);}internal void Flush(){Move(3,4);}internal void CompleteFlush(){Move(4,5);}
        internal bool Flushed{get{return System.Threading.Volatile.Read(ref phase)==5;}}internal bool Writable{get{return System.Threading.Volatile.Read(ref phase)==1;}}
        internal static void AssertEmpty(Stream stream){if(stream.Length!=0 || stream.Position!=0)throw new OwnerFailure("GW_RETIRE_NATIVE_POSITION");}
        internal static byte[] Copy(byte[] expected,byte[] bytes,int offset,int count)
        {if(expected==null || bytes==null || offset<0 || count!=expected.Length || offset>bytes.Length-count)throw new OwnerFailure("GW_RETIRE_NATIVE_BYTES");byte[] copy=new byte[count];Buffer.BlockCopy(bytes,offset,copy,0,count);if(!GatewayImportAttemptLog.Equal(copy,expected))throw new OwnerFailure("GW_RETIRE_NATIVE_BYTES");return copy;}
    }
    // Every operation, including direct caller Dispose, shares the backend gate.
    // This same stream is exercised with fake effects in the offline harness.
    internal sealed class GatewayRetirementGuardedStream : Stream
    {
        private readonly object gate;private readonly Stream file;private readonly Action<byte[],int,int> write;private readonly Action flush,close;private readonly Func<bool> closed,readback,writable;
        internal GatewayRetirementGuardedStream(object mutex,Stream actual,Action<byte[],int,int> writer,Action flusher,Action closer,Func<bool> isClosed,Func<bool> canReadback,Func<bool> canWrite)
        {gate=mutex;file=actual;write=writer;flush=flusher;close=closer;closed=isClosed;readback=canReadback;writable=canWrite;}
        private void Open(){if(closed())throw new OwnerFailure("GW_RETIRE_NATIVE_CLOSED");}
        private long BoundedLength(){long n=file.Length;if(n<0 || n>GatewayRetirementFormat.MaximumJournal)throw new OwnerFailure("GW_RETIRE_NATIVE_BOUNDS");return n;}
        public override bool CanRead{get{lock(gate)return !closed() && readback();}}public override bool CanSeek{get{lock(gate)return !closed();}}public override bool CanWrite{get{lock(gate)return !closed() && writable();}}
        public override long Length{get{lock(gate){Open();return BoundedLength();}}}
        public override long Position{get{lock(gate){Open();long n=file.Position;if(n<0 || n>BoundedLength())throw new OwnerFailure("GW_RETIRE_NATIVE_POSITION");return n;}}set{lock(gate){Open();PositionTo(value);}}}
        private void PositionTo(long value){long length=BoundedLength();if(value<0 || value>length || (!readback() && (value!=0 || length!=0)))throw new OwnerFailure("GW_RETIRE_NATIVE_POSITION");file.Position=value;}
        public override long Seek(long offset,SeekOrigin origin)
        {lock(gate){Open();long start;if(origin==SeekOrigin.Begin)start=0;else if(origin==SeekOrigin.Current)start=file.Position;else if(origin==SeekOrigin.End)start=BoundedLength();else throw new OwnerFailure("GW_RETIRE_NATIVE_POSITION");long target=checked(start+offset);PositionTo(target);return target;}}
        public override int Read(byte[] bytes,int offset,int count){lock(gate){Open();if(!readback())throw new OwnerFailure("GW_RETIRE_NATIVE_UNFLUSHED");BoundedLength();return file.Read(bytes,offset,count);}}
        public override void SetLength(long length){lock(gate)throw new OwnerFailure("GW_RETIRE_NATIVE_READONLY");}
        public override void Write(byte[] bytes,int offset,int count){lock(gate){Open();if(!writable())throw new OwnerFailure("GW_RETIRE_NATIVE_USED");GatewayRetirementInitialUse.AssertEmpty(file);write(bytes,offset,count);}}
        public override void Flush(){lock(gate){Open();flush();}}
        protected override void Dispose(bool disposing){if(disposing)lock(gate){if(!closed())close();}base.Dispose(disposing);}
    }
    internal static class GatewayRetirementNativeFacts
    {
        internal static void File(uint attributes,uint links,long length,int bound,bool empty)
        {if((attributes&0x410)!=0 || links!=1 || length<0 || length>bound || (empty?length!=0:length<1))throw new OwnerFailure("GW_RETIRE_NATIVE_FILE");}
        internal static bool Missing(int error){if(error!=2)throw new OwnerFailure("GW_RETIRE_NATIVE_ABSENCE");return true;}
    }
    // Cold-only. Constructors are pure. The caller owns the supplied store;
    // this backend never disposes it or calls pending-only recovery facades.
    internal sealed partial class NativeRetirementBackend : IRetirementPreparationBackend
    {
        internal static string Root{get{return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"HyperWatch-HostHelper","gateway-import-retirement");}}
        private readonly object gate=new object();private readonly NativeGatewayStore store;private readonly bool preparation,resuming;
        private readonly NativeRetirementSlot[] slots=new NativeRetirementSlot[5];private NativeRetirementSlot journal;private NativeCommittedReader committed;
        private GatewayCommittedSnapshot witness;private GatewayCommittedRecord record;private bool begun,closed,createAttempted;private InitialWriter writer;
        public bool Preparation{get{return preparation;}}
        internal NativeRetirementBackend(NativeGatewayStore held,bool prepare,bool resume=false){if(held==null || (prepare && resume))throw new OwnerFailure("GW_RETIRE_NATIVE_ARGUMENT");store=held;preparation=prepare;resuming=resume;}
        internal void FenceForward(Stopwatch age){store.AssertForwardCore();if(age==null)throw new OwnerFailure("GW_RETIRE_STOP_CLOCK");GatewayPublicationHold.AssertFresh(age.ElapsedMilliseconds,age.IsRunning);}
        private void Begin()
        {
            if(begun || closed)throw new OwnerFailure("GW_RETIRE_NATIVE_USED");begun=true;new NativeOwnerPlatform().AssertHelper();
            // Immediate sharing failure is HOLD; never wait for a live writer.
            GatewayRetirementAcquisition.Acquire(delegate{journal=new NativeRetirementSlot(5);journal.Begin();},delegate(int i){slots[i]=new NativeRetirementSlot(i);slots[i].Begin();},delegate{committed=new NativeCommittedReader(store);witness=committed.Capture();record=GatewayRetirementPlan.AuthenticateWitness(witness,new NativeImportTransitionCrypto());});
            for(int i=0;i<5;i++)slots[i].Bind(GatewayRetirementFormat.Name(i,record));journal.Bind(record.Installation+"."+record.Operation+".retirement");
            journal.CheckNamespace(preparation?0:1);for(int i=0;i<5;i++)slots[i].CheckNamespace(-1);
        }
        public GatewayRetirementSnapshot Capture()
        {
            lock(gate)
            {
                if(closed)throw new OwnerFailure("GW_RETIRE_NATIVE_CLOSED");new NativeOwnerPlatform().AssertHelper();if(!begun)Begin();
                witness.AssertSame(committed.Capture());journal.CheckAnchor();GatewayRetirementObservation[] observations=new GatewayRetirementObservation[5];
                for(int i=0;i<5;i++)observations[i]=slots[i].Observe(i);witness.AssertSame(committed.Capture());
                GatewayRetirementSnapshot snapshot=new GatewayRetirementSnapshot(witness,observations);for(int i=0;i<5;i++)observations[i].AssertNamespace(record);journal.CheckAnchor();return snapshot;
            }
        }
        public byte[] ReadJournal()
        {lock(gate){if(closed)throw new OwnerFailure("GW_RETIRE_NATIVE_CLOSED");if(!begun)Begin();if(writer!=null && !writer.Closed)throw new OwnerFailure("GW_RETIRE_NATIVE_WRITER_HELD");journal.CheckNamespace(1);return journal.ReadRequired();}}
        public Stream CreateInitial(GatewayRetirementPlan supplied,byte[] image)
        {
            lock(gate)
            {
                // Mode is checked before capture, crypto, namespace or create.
                if(!preparation)throw new OwnerFailure("GW_RETIRE_NATIVE_READONLY");if(closed || createAttempted)throw new OwnerFailure("GW_RETIRE_NATIVE_USED");createAttempted=true;store.AssertForwardCore();
                GatewayRetirementSnapshot snapshot=Capture();GatewayRetirementPlan actual=GatewayRetirementPlan.Derive(snapshot,new NativeImportTransitionCrypto());
                if(supplied==null || supplied.Digest!=actual.Digest || image==null || image.Length<1 || image.Length>GatewayRetirementFormat.MaximumJournal)throw new OwnerFailure("GW_RETIRE_NATIVE_PLAN");
                byte[] expected=(byte[])image.Clone();GatewayRetirementJournal parsed=GatewayRetirementJournal.Read(expected,snapshot.Witness,new NativeImportTransitionCrypto());
                if(parsed.Frames!=0 || parsed.Plan.Digest!=actual.Digest)throw new OwnerFailure("GW_RETIRE_NATIVE_PLAN");journal.CheckNamespace(0);snapshot.AssertSame(Capture());RequireRuntimeKeyCopy(snapshot);
                writer=new InitialWriter(this,snapshot,expected);return writer.Create();
            }
        }
        public void FlushInitial(){lock(gate){if(closed || writer==null)throw new OwnerFailure("GW_RETIRE_NATIVE_WRITER");writer.Flush();}}
        public void VerifyInitial(byte[] expected)
        {
            lock(gate)
            {
                if(closed || writer==null)throw new OwnerFailure("GW_RETIRE_NATIVE_WRITER");writer.CloseForReadback();journal.ExpectCreated(writer.Identity);writer.CheckReadbackAcl();byte[] actual=journal.ReadRequired();writer.CheckReadbackAcl();
                if(!GatewayImportAttemptLog.Equal(actual,expected) || !GatewayImportAttemptLog.Equal(actual,writer.Expected))throw new OwnerFailure("GW_RETIRE_NATIVE_READBACK");writer.Source.AssertSame(Capture());writer.Fence();
            }
        }
        public void Dispose()
        {
            lock(gate){if(closed)return;if(writer!=null)writer.Dispose();if(stepWriter!=null)stepWriter.Dispose();CloseRuntimeKeyReader();if(committed!=null)committed.Dispose();for(int i=4;i>=0;i--)if(slots[i]!=null)slots[i].Dispose();if(journal!=null)journal.Dispose();closed=true;}
        }
        // Private native issuer, exact byte/file binding and one-use effects.
        // No caller-supplied crypto, source receipt, bool or timestamp mints it.
        private sealed class InitialWriter : IDisposable
        {
            private readonly NativeRetirementBackend owner;internal readonly GatewayRetirementSnapshot Source;private readonly byte[] expected;private readonly Stopwatch age;
            private SafeFileHandle handle;private FileStream file;private GatewayRetirementGuardedStream stream;private string fileAcl;private readonly GatewayRetirementInitialUse use=new GatewayRetirementInitialUse();internal bool Closed{get;private set;}internal string Identity{get;private set;}
            internal byte[] Expected{get{return (byte[])expected.Clone();}}
            internal InitialWriter(NativeRetirementBackend backend,GatewayRetirementSnapshot actual,byte[] bytes){owner=backend;Source=actual;expected=(byte[])bytes.Clone();age=Stopwatch.StartNew();}
            internal void Fence(){if(owner.closed)throw new OwnerFailure("GW_RETIRE_NATIVE_CLOSED");GatewayRetirementEffect.Fence(new NativeOwnerPlatform().AssertHelper,age);owner.CheckRuntimeKeyCopy();GatewayRetirementEffect.Fence(new NativeOwnerPlatform().AssertHelper,age);owner.FenceForward(age);}
            private void AdmitCreate(){Source.AssertSame(owner.Capture());owner.journal.CheckNamespace(0);Fence();use.Create();}
            internal Stream Create()
            {
                GatewayStageNative.WithSecurity(false,delegate(WorkerNative.SecurityAttributes a){IntPtr p=Marshal.AllocHGlobal(a.Size);try{Marshal.StructureToPtr(a,p,false);AdmitCreate();handle=GatewayStageNative.CreateFileW(owner.journal.LeafPath,0xc0020080,1,p,1,0x08200000,IntPtr.Zero);if(handle.IsInvalid){handle.Dispose();throw new OwnerFailure("GW_RETIRE_NATIVE_CREATE");}return true;}finally{Marshal.FreeHGlobal(p);}});
                Identity=GatewayStageNative.Identity(handle,false);fileAcl=GatewayImportAttemptPlan.Hash(NativeRetirementSlot.Acl(owner.journal.LeafPath,false));file=new FileStream(handle,FileAccess.ReadWrite,1,false);stream=new GatewayRetirementGuardedStream(owner.gate,file,Write,Flush,Dispose,delegate{return Closed || owner.closed;},delegate{return use.Flushed;},delegate{return use.Writable;});return stream;
            }
            private void CheckFile(){if(Closed || handle==null || file==null)throw new OwnerFailure("GW_RETIRE_NATIVE_CLOSED");GatewayRetirementFileBinding.Assert(Identity,GatewayStageNative.Identity(handle,false),fileAcl,GatewayImportAttemptPlan.Hash(NativeRetirementSlot.Acl(owner.journal.LeafPath,false)));}
            internal void CheckReadbackAcl(){GatewayRetirementFileBinding.Assert(Identity,Identity,fileAcl,GatewayImportAttemptPlan.Hash(NativeRetirementSlot.Acl(owner.journal.LeafPath,false)));}
            private void Write(byte[] bytes,int offset,int count)
            {
                byte[] copy=GatewayRetirementInitialUse.Copy(expected,bytes,offset,count);Source.AssertSame(owner.Capture());owner.journal.CheckNamespace(1);GatewayRetirementInitialUse.AssertEmpty(file);CheckFile();Fence();use.Write();file.Write(copy,0,copy.Length);Fence();use.CompleteWrite();
            }
            internal void Flush(){owner.journal.CheckNamespace(1);CheckFile();Fence();use.Flush();file.Flush(true);Fence();use.CompleteFlush();}
            internal void CloseForReadback(){if(!use.Flushed)throw new OwnerFailure("GW_RETIRE_NATIVE_UNFLUSHED");Dispose();}
            public void Dispose(){if(Closed)return;if(file!=null){file.Dispose();file=null;}if(handle!=null){handle.Dispose();handle=null;}Closed=true;}

        }
    }
    // A retained lazy holder owns every handle before subsequent metadata/read
    // failures. No directory, lock, source leaf or arbitrary path is created.
    internal sealed partial class NativeRetirementSlot : IDisposable
    {
        private readonly string root,lockName;private readonly int bound;private string name,rootId,lockId,rootAcl,lockAcl,expectedFile;private GatewayPathCustody parent;private SafeFileHandle directory,reservation;private HeldLeaf leaf;private bool begun,closed;
        internal string LeafPath{get{if(name==null)throw new OwnerFailure("GW_RETIRE_NATIVE_UNBOUND");return Path.Combine(root,name);}}
        // Slots 0 to 4 are the evidence, slot 5 is the journal of its retirement.
        internal static string Folder(int slot)
        {switch(slot){case 0:return NativeGatewayImportOriginBackend.Root;case 1:return NativeGatewayImportAttemptBackend.Root;case 2:return NativeInitializationKeyBackend.Root;case 3:return NativeImportTransitionBackend.Root;case 4:return GatewayPublicationHold.Root;case 5:return NativeRetirementBackend.Root;default:throw new OwnerFailure("GW_RETIRE_SLOT");}}
        internal static string Lock(int slot){return slot==5?".retirement.lock":GatewayRetirementFormat.LockName(slot);}
        internal NativeRetirementSlot(int slot)
        {root=Folder(slot);lockName=Lock(slot);bound=slot==5?GatewayRetirementFormat.MaximumJournal:GatewayRetirementFormat.Bound(slot);}
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]private static extern uint GetFileAttributesW(string path);
        private static SafeFileHandle Open(string path,uint access,uint share,bool dir)
        {SafeFileHandle h=GatewayStageNative.CreateFileW(path,access,share,IntPtr.Zero,3,dir?0x02200000u:0x08200000u,IntPtr.Zero);if(h.IsInvalid){h.Dispose();throw new OwnerFailure("GW_RETIRE_NATIVE_OPEN");}return h;}
        internal static byte[] Acl(string path,bool dir)
        {FileSystemSecurity acl=dir?(FileSystemSecurity)Directory.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access):File.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access);byte[] bytes=acl.GetSecurityDescriptorBinaryForm();GatewayRetirementFormat.Acl(bytes,dir);return bytes;}
        internal void Begin()
        {if(begun || closed)throw new OwnerFailure("GW_RETIRE_NATIVE_USED");begun=true;parent=new GatewayPathCustody(root,true,true);directory=Open(root,0x20080,3,true);rootId=GatewayStageNative.Identity(directory,true);rootAcl=GatewayImportAttemptPlan.Hash(Acl(root,true));reservation=Open(Path.Combine(root,lockName),0x80020080,0,false);lockId=GatewayStageNative.Identity(reservation,false);lockAcl=GatewayImportAttemptPlan.Hash(Acl(Path.Combine(root,lockName),false));CheckAnchor();}
        internal void Bind(string fixedName)
        {if(name!=null || String.IsNullOrEmpty(fixedName) || Path.GetFileName(fixedName)!=fixedName || fixedName.IndexOfAny(new char[]{'/', '\\', ':'})>=0)throw new OwnerFailure("GW_RETIRE_NATIVE_NAME");name=fixedName;}
        internal void CheckAnchor()
        {
            if(closed || directory==null || reservation==null || GatewayStageNative.Identity(directory,true)!=rootId || GatewayStageNative.Identity(reservation,false)!=lockId)throw new OwnerFailure("GW_RETIRE_NATIVE_CUSTODY");
            WorkerNative.FileInformation f;if(!GatewayStageNative.GetFileInformationByHandle(reservation,out f))throw new OwnerFailure("GW_RETIRE_NATIVE_LOCK");GatewayRetirementNativeFacts.File(f.Attributes,f.Links,((long)f.SizeHigh<<32)|f.SizeLow,0,true);if(rootAcl!=GatewayImportAttemptPlan.Hash(Acl(root,true)) || lockAcl!=GatewayImportAttemptPlan.Hash(Acl(Path.Combine(root,lockName),false)))throw new OwnerFailure("GW_RETIRE_NATIVE_DRIFT");
            using(SafeFileHandle fresh=Open(root,0x20080,3,true))if(GatewayStageNative.Identity(fresh,true)!=rootId)throw new OwnerFailure("GW_RETIRE_NATIVE_DRIFT");
        }
        private bool Exists()
        {uint a=GetFileAttributesW(LeafPath);int error=Marshal.GetLastWin32Error();if(a==UInt32.MaxValue){GatewayRetirementNativeFacts.Missing(error);return false;}if((a&0x410)!=0)throw new OwnerFailure("GW_RETIRE_NATIVE_FILE");return true;}
        private string[] Names()
        {System.Collections.Generic.List<string> result=new System.Collections.Generic.List<string>();foreach(string entry in Directory.EnumerateFileSystemEntries(root)){if(result.Count==2)throw new OwnerFailure("GW_RETIRE_NATIVE_NAMESPACE");result.Add(Path.GetFileName(entry));}return result.ToArray();}
        internal void CheckNamespace(int expected)
        {CheckAnchor();bool present=Exists();if((expected==0 && present) || (expected==1 && !present))throw new OwnerFailure("GW_RETIRE_NATIVE_NAMESPACE");string[] names=Names();if(names.Length!=(present?2:1))throw new OwnerFailure("GW_RETIRE_NATIVE_NAMESPACE");bool locked=false,found=false;foreach(string item in names){if(item==lockName && !locked)locked=true;else if(present && item==name && !found)found=true;else throw new OwnerFailure("GW_RETIRE_NATIVE_NAMESPACE");}if(!locked || (present && !found))throw new OwnerFailure("GW_RETIRE_NATIVE_NAMESPACE");}
        internal void ExpectCreated(string identity){GatewayObjectIdentity.Assert(identity);if(expectedFile!=null && expectedFile!=identity)throw new OwnerFailure("GW_RETIRE_NATIVE_DRIFT");expectedFile=identity;}
        private byte[] ReadLeaf()
        {if(leaf==null)leaf=new HeldLeaf(LeafPath,bound);byte[] bytes=leaf.Read();if(expectedFile!=null && leaf.Identity!=expectedFile)throw new OwnerFailure("GW_RETIRE_NATIVE_DRIFT");return bytes;}
        internal byte[] ReadRequired(){CheckNamespace(1);byte[] bytes=ReadLeaf();CheckNamespace(1);return bytes;}
        internal GatewayRetirementObservation Observe(int slot)
        {
            CheckNamespace(-1);bool present=Exists();if(!present && leaf!=null)throw new OwnerFailure("GW_RETIRE_NATIVE_DRIFT");byte[] bytes=present?ReadLeaf():null;CheckNamespace(present?1:0);
            GatewayRetirementObservation result=new GatewayRetirementObservation(slot,rootId,Acl(root,true),lockId,Acl(Path.Combine(root,lockName),false),0,present?leaf.Identity:null,present?Acl(LeafPath,false):null,bytes,present?0:2,Names());CheckNamespace(present?1:0);return result;
        }
        public void Dispose(){if(closed)return;if(leaf!=null)leaf.Dispose();if(deletion!=null)deletion.Dispose();if(directory!=null)directory.Dispose();if(parent!=null)parent.Dispose();if(reservation!=null)reservation.Dispose();closed=true;}
        private sealed class HeldLeaf : IDisposable
        {
            private readonly string path;private readonly int bound;private SafeFileHandle handle;private FileStream file;private string fileAcl;internal string Identity{get;private set;}private bool begun,closed;
            internal string AclHash{get{return fileAcl;}}
            internal HeldLeaf(string fixedPath,int limit){path=fixedPath;bound=limit;}
            internal byte[] Read()
            {
                if(!begun){begun=true;handle=Open(path,0x80020080,1,false);Identity=GatewayStageNative.Identity(handle,false);fileAcl=GatewayImportAttemptPlan.Hash(Acl(path,false));file=new FileStream(handle,FileAccess.Read,4096,false);}
                if(closed || file==null || GatewayStageNative.Identity(handle,false)!=Identity)throw new OwnerFailure("GW_RETIRE_NATIVE_CUSTODY");WorkerNative.FileInformation f;if(!GatewayStageNative.GetFileInformationByHandle(handle,out f))throw new OwnerFailure("GW_RETIRE_NATIVE_FILE");GatewayRetirementNativeFacts.File(f.Attributes,f.Links,((long)f.SizeHigh<<32)|f.SizeLow,bound,false);if(fileAcl!=GatewayImportAttemptPlan.Hash(Acl(path,false)))throw new OwnerFailure("GW_RETIRE_NATIVE_DRIFT");byte[] bytes=GatewayPublicationFileWrite.Read(file,bound);
                using(SafeFileHandle fresh=Open(path,0x80020080,1,false)){if(GatewayStageNative.Identity(fresh,false)!=Identity)throw new OwnerFailure("GW_RETIRE_NATIVE_DRIFT");using(FileStream input=new FileStream(fresh,FileAccess.Read,4096,false))if(!GatewayImportAttemptLog.Equal(bytes,GatewayPublicationFileWrite.Read(input,bound)))throw new OwnerFailure("GW_RETIRE_NATIVE_READBACK");}if(GatewayStageNative.Identity(handle,false)!=Identity)throw new OwnerFailure("GW_RETIRE_NATIVE_DRIFT");if(fileAcl!=GatewayImportAttemptPlan.Hash(Acl(path,false)))throw new OwnerFailure("GW_RETIRE_NATIVE_DRIFT");return bytes;
            }
            public void Dispose(){if(closed)return;if(file!=null)file.Dispose();if(handle!=null)handle.Dispose();closed=true;}
        }
    }
}
