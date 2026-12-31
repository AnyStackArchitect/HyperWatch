// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    // Non-thread-affine ownership survives every uncertain operation prefix.
    // Monitor scopes only protect active use; no Monitor survives return/throw.
    internal sealed class GatewayPublicationReservation
    {
        private object owner;private int thread;
        internal void AssertAccess(){if(owner!=null && thread!=Thread.CurrentThread.ManagedThreadId)throw new OwnerFailure("GW_PUBLICATION_SOURCE_RESERVED");}
        internal void AssertOrdinaryClose(){if(owner!=null)throw new OwnerFailure("GW_PUBLICATION_SOURCE_RESERVED");}
        // True only on the thread that is inside this claim's use right now.
        internal bool Uses(object claim){return claim!=null && Object.ReferenceEquals(owner,claim) && thread==Thread.CurrentThread.ManagedThreadId;}
        internal void Pin(object gate,object claim,Action validate,Action action)
        {
            if(claim==null || validate==null || action==null)throw new OwnerFailure("GW_PUBLICATION_ARGUMENT");
            if(!Monitor.TryEnter(gate,30000))throw new OwnerFailure("GW_PUBLICATION_SOURCE_BUSY");
            try{if(owner!=null)throw new OwnerFailure("GW_PUBLICATION_SOURCE_RESERVED");validate();owner=claim;thread=Thread.CurrentThread.ManagedThreadId;try{action();}finally{thread=0;}}
            finally{Monitor.Exit(gate);}
        }
        // Explicit repeated use by the same transferred recovery owner. The
        // claim precedes fallible validation and survives every failed prefix.
        internal void Use(object gate,object claim,Action validate,Action action)
        {
            if(claim==null || validate==null || action==null)throw new OwnerFailure("GW_PUBLICATION_ARGUMENT");
            if(!Monitor.TryEnter(gate,30000))throw new OwnerFailure("GW_PUBLICATION_SOURCE_BUSY");
            try
            {
                if((owner!=null && !Object.ReferenceEquals(owner,claim)) || thread!=0)throw new OwnerFailure("GW_PUBLICATION_SOURCE_RESERVED");
                owner=claim;thread=Thread.CurrentThread.ManagedThreadId;try{validate();action();}finally{thread=0;}
            }
            finally{Monitor.Exit(gate);}
        }
        internal void Close(object gate,object claim,Action close)
        {
            if(claim==null || close==null)throw new OwnerFailure("GW_PUBLICATION_ARGUMENT");
            if(!Monitor.TryEnter(gate,30000))throw new OwnerFailure("GW_PUBLICATION_SOURCE_BUSY");
            try{if((owner!=null && !Object.ReferenceEquals(owner,claim)) || thread!=0)throw new OwnerFailure("GW_PUBLICATION_SOURCE_RESERVED");owner=claim;close();}
            finally{Monitor.Exit(gate);}
        }
    }
    internal static class GatewayPublicationHold
    {
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]private static extern uint GetFileAttributesW(string path);
        internal static string Root {get{return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"HyperWatch-HostHelper","gateway-import-publication");}}
        internal static void AssertFacts(uint attributes,int error)
        {if(attributes!=UInt32.MaxValue || (error!=2 && error!=3))throw new OwnerFailure("GW_PUBLICATION_RECONCILIATION_REQUIRED");}
        internal static string[] HoldRoots(){return new string[]{Root,NativeCommittedFiles.Root,NativeRetirementBackend.Root,GatewayRuntimeKeyFiles.Root,NativeGatewayVhdMountIntent.Root};}
        internal static void AssertAbsent(){foreach(string path in HoldRoots()){uint a=GetFileAttributesW(path);int e=Marshal.GetLastWin32Error();AssertFacts(a,e);}}
        internal static void AssertReplacementIdentity(string stage,string previous,string actual)
        {GatewayObjectIdentity.Assert(stage);GatewayObjectIdentity.Assert(previous);GatewayObjectIdentity.Assert(actual);if(stage.Substring(0,8)!=previous.Substring(0,8) || actual!=stage.Substring(0,26)+previous.Substring(26))throw new OwnerFailure("GW_PUBLICATION_IDENTITY");}
        // A step that uses a stop proof lists every process several times and
        // flushes its journal. At full load that took longer than five seconds.
        // Each step also checks custody and the owner's processes itself.
        internal const int FreshMilliseconds=30000;
        internal static void AssertFresh(long age,bool running)
        {if(!running || age<0 || age>=FreshMilliseconds)throw new OwnerFailure("GW_PUBLICATION_PROOF_EXPIRED");}
    }
    internal static class GatewayPublicationFileWrite
    {
        internal static byte[] Read(Stream stream,int bound)
        {
            if(stream==null || !stream.CanRead || !stream.CanSeek || stream.Length<1 || stream.Length>bound)throw new OwnerFailure("GW_PUBLICATION_BOUNDS");stream.Position=0;byte[] bytes=new byte[(int)stream.Length];int offset=0;
            while(offset<bytes.Length){int n=stream.Read(bytes,offset,bytes.Length-offset);if(n==0)throw new OwnerFailure("GW_PUBLICATION_READBACK");offset+=n;}
            if(stream.Length!=bytes.Length || stream.ReadByte()!=-1)throw new OwnerFailure("GW_PUBLICATION_READBACK");return bytes;
        }
        internal static void Write(Stream stream,byte[] expected,int bound,Action flush){Write(stream,expected,bound,flush,null);}
        internal static void Write(Stream stream,byte[] expected,int bound,Action flush,Action beforeWrite)
        {
            if(stream==null || !stream.CanWrite || !stream.CanSeek || stream.Length!=0 || expected==null || expected.Length<1 || expected.Length>bound || flush==null)throw new OwnerFailure("GW_PUBLICATION_BOUNDS");
            byte[] bytes=(byte[])expected.Clone();if(beforeWrite!=null)beforeWrite();stream.Write(bytes,0,bytes.Length);flush();if(!GatewayImportAttemptLog.Equal(Read(stream,bound),bytes))throw new OwnerFailure("GW_PUBLICATION_READBACK");
        }
    }
    internal static class GatewayPublicationAuthorization
    {
        // Derivable after a crash from actual canonical evidence. Never use an
        // attempt nonce that can only be recovered by decrypting this WAL.
        internal static byte[] Entropy(string planDigest)
        {
            if(!System.Text.RegularExpressions.Regex.IsMatch(planDigest??"", "\\A[0-9a-f]{64}\\z"))throw new OwnerFailure("GW_PUBLICATION_AUTHORIZATION");
            using(System.Security.Cryptography.SHA256 hash=System.Security.Cryptography.SHA256.Create())return hash.ComputeHash(System.Text.Encoding.UTF8.GetBytes("HyperWatch/authorized-replace/1.3.7/schema9\n"+planDigest));
        }
    }
    internal sealed class GatewayPublicationPermitUse
    {
        private int phase;
        internal void BeginConsume(){if(Interlocked.CompareExchange(ref phase,1,0)!=0)throw new OwnerFailure("GW_PUBLICATION_PERMIT");}
        internal void Accept(){if(Interlocked.CompareExchange(ref phase,2,1)!=1)throw new OwnerFailure("GW_PUBLICATION_PERMIT");}
        internal void BeginReplace(){if(Interlocked.CompareExchange(ref phase,3,2)!=2)throw new OwnerFailure("GW_PUBLICATION_PERMIT");}
        internal void AssertEffect(){if(Volatile.Read(ref phase)!=3)throw new OwnerFailure("GW_PUBLICATION_PERMIT");}
    }
    internal interface IImportPublicationAttempt : IDisposable
    {
        void WithSources(Action action);
        void Prepare();
        void Replace(long generation,Stopwatch freshness);
    }
    public sealed partial class OwnerContext
    {
        private bool importPublicationAttempted,importPublicationClosing;
        private IImportPublicationAttempt importPublicationResources;
        internal string AttemptImportReplacement(GatewayImportStopPlan plan,long epoch,Action check,IImportPublicationAttempt attempt)
        {
            lock(admission)lock(sync)
            {
                if(importPublicationAttempted || attempt==null)throw new OwnerFailure("GW_PUBLICATION_ALREADY_ATTEMPTED");
                AssertImportStop(plan,epoch,check);importPublicationAttempted=true;importPublicationResources=attempt;
                ImportStopOperationChanged();ownedStopRequired=true;retained=this;
                try
                {
                    attempt.WithSources(delegate{
                        attempt.Prepare();GatewayImportStopPlan stopped;
                        long fresh=ConfirmImportStop(delegate{return plan;},delegate{check();},ownedFactory,out stopped);
                        Stopwatch age=Stopwatch.StartNew();
                        try{AssertImportStop(stopped,fresh,check);attempt.Replace(fresh,age);}
                        finally{ImportStopOperationChanged();ownedStopRequired=true;retained=this;}
                    });
                    return "replaced-uncommitted-hold";
                }
                catch{importStopConfirmed=false;ownedStopRequired=true;retained=this;throw new OwnerRecoveryRequired(this);}
            }
        }
    }
    internal sealed partial class NativeImportStopReceipt
    {
        private int publicationUsed;
        internal string AttemptReplacement()
        {
            if(Interlocked.CompareExchange(ref publicationUsed,1,0)!=0)throw new OwnerFailure("GW_PUBLICATION_ALREADY_ATTEMPTED");
            NativePublicationAttempt attempt=new NativePublicationAttempt(sources,plan,generation);
            return context.AttemptImportReplacement(plan,generation,delegate{sources.CheckKey(plan);GatewayProvision.AssertNoOwnerProcesses(plan.Original.OwnerSid);},attempt);
        }
        // Only the hardwired native attempt can construct this store-specific
        // permit. It is consumed once, even when replacement/readback fails.
        internal sealed class PublicationPermit
        {
            private readonly NativeGatewayStore store;private readonly GatewayRecord original,next;private readonly NativePublicationFiles files;private readonly Stopwatch age;private readonly long generation;private readonly GatewayPublicationPermitUse use=new GatewayPublicationPermitUse();
            private PublicationPermit(NativeGatewayStore held,GatewayRecord before,GatewayRecord after,NativePublicationFiles stage,Stopwatch clock,long epoch)
            {generation=epoch;store=held;original=before.Copy();next=after.Copy();files=stage;age=clock;}
            internal static PublicationPermit Issue(object issuer,Stopwatch clock)
            {
                NativePublicationAttempt attempt=issuer as NativePublicationAttempt;
                if(attempt==null || !attempt.ClaimPermit())throw new OwnerFailure("GW_PUBLICATION_PERMIT");
                return new PublicationPermit(attempt.Store,attempt.Before,attempt.After,attempt.Files,clock,attempt.Generation);
            }
            internal GatewayRecord Consume(NativeGatewayStore actual,GatewayRecord current)
            {
                use.BeginConsume();if(generation<1 || !Object.ReferenceEquals(store,actual) || !GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(original),GatewayRecordCodec.Encode(current)))throw new OwnerFailure("GW_PUBLICATION_PERMIT");
                GatewayPublicationHold.AssertFresh(age.ElapsedMilliseconds,age.IsRunning);files.AssertReady(next);use.Accept();return next.Copy();
            }
            internal void Replace(string target){use.BeginReplace();GatewayPublicationHold.AssertFresh(age.ElapsedMilliseconds,age.IsRunning);files.Replace(target,age);}
            internal void AssertPublished(string target){use.AssertEffect();files.AssertPublished(target,next);}
        }
        private sealed class NativePublicationAttempt : IImportPublicationAttempt
        {
            private readonly Sources held;private readonly GatewayImportStopPlan stop;private readonly long originalGeneration;private readonly object claim=new object();
            private GatewayImportTransition transition;private GatewayImportTransitionPlan prepared;private NativePublicationFiles files;private int permitIssued;private long freshGeneration;
            internal long Generation{get{return freshGeneration;}}
            internal NativeGatewayStore Store{get{return held.Store;}}
            internal GatewayRecord Before{get{return prepared.Original;}}
            internal GatewayRecord After{get{return prepared.Completed;}}
            internal NativePublicationFiles Files{get{return files;}}
            internal bool ClaimPermit(){return Interlocked.CompareExchange(ref permitIssued,1,0)==0;}
            internal NativePublicationAttempt(Sources sources,GatewayImportStopPlan plan,long generation){held=sources;stop=plan;originalGeneration=generation;}
            public void WithSources(Action action)
            {GatewayRecord r=stop.Original;held.Key.PinPublication(claim,r,delegate{held.History.PinPublication(claim,r,delegate{held.Origin.PinPublication(claim,r,action);});});}
            public void Prepare()
            {
                held.CheckKey(stop);GatewayRecord before=stop.Original;byte[] journal=held.History.ReadInitializedRecord(before);
                prepared=new GatewayImportTransitionPlan(before,journal,held.Key.ReadEncryptedTransitionEnvelope(before),GatewayBuildIdentity.Current());
                transition=GatewayImportTransition.PrepareNative(held.Store,held.Origin,held.History,held.Key);transition.Preserve();
                string image=transition.PreparedImageSha256();files=new NativePublicationFiles(prepared,stop,originalGeneration,image,held.Store.RequireForwardCore());files.Prepare();held.CheckKey(stop);
            }
            public void Replace(long generation,Stopwatch age)
            {
                if(generation<=originalGeneration || files==null || transition==null)throw new OwnerFailure("GW_PUBLICATION_GENERATION");
                freshGeneration=generation;transition.PinPublication(claim,delegate{
                    held.CheckKey(stop);PublicationPermit permit=PublicationPermit.Issue(this,age);held.Store.ReplaceImported(permit);
                });
            }
            public void Dispose()
            {
                if(files!=null)files.Dispose();if(transition!=null)transition.DisposePublication(claim);
                held.Key.DisposePublication(claim);held.History.DisposePublication(claim);held.Origin.DisposePublication(claim);
            }
        }
    }
    // AUTHORIZED-TO-ATTEMPT WAL and staged state remain retained on failure or
    // replacement. No COMMITTED witness, cleanup or normal lifecycle authority.
    internal sealed class NativePublicationFiles : IDisposable
    {
        private readonly GatewayCoreLifetimeChannel.NativeClaim core;private readonly GatewayImportTransitionPlan plan;private readonly GatewayImportStopPlan stop;private readonly long originalGeneration;private readonly string preparedImage,attempt;
        private readonly string root,stagePath,walPath;private GatewayPathCustody parent;private SafeFileHandle directory,reservation,stage;private FileStream writer,reader,walWriter;private SafeFileHandle walHandle;private string directoryId,stageId,walId,targetBeforeId,mainDirectoryId,publishedId;private byte[] authorization;private bool used,closed,replaced;
        internal NativePublicationFiles(GatewayImportTransitionPlan metadata,GatewayImportStopPlan stopped,long generation,string image,GatewayCoreLifetimeChannel.NativeClaim captured)
        {if(captured==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");captured.Check();core=captured;plan=metadata;stop=stopped;originalGeneration=generation;preparedImage=image;attempt=Guid.NewGuid().ToString("D");root=GatewayPublicationHold.Root;stagePath=Path.Combine(root,plan.InstallationId+"."+plan.OperationId+".state");walPath=Path.Combine(root,plan.InstallationId+"."+plan.OperationId+".authorized");}
        private static SafeFileHandle Open(string path,uint access,uint share,uint creation,Action beforeCreate=null)
        {
            return GatewayStageNative.WithSecurity(false,delegate(WorkerNative.SecurityAttributes a){IntPtr p=Marshal.AllocHGlobal(a.Size);try{Marshal.StructureToPtr(a,p,false);if(beforeCreate!=null)beforeCreate();SafeFileHandle h=GatewayStageNative.CreateFileW(path,access,share,p,creation,0x08200000,IntPtr.Zero);if(h.IsInvalid){h.Dispose();throw new OwnerFailure("GW_PUBLICATION_OPEN");}return h;}finally{Marshal.FreeHGlobal(p);}});
        }
        private static void Acl(string path,bool directory)
        {FileSystemSecurity a=directory?(FileSystemSecurity)Directory.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access):File.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access);byte[] bytes=a.GetSecurityDescriptorBinaryForm();GatewayPathCustody.AssertPrivate(bytes,directory);if((new RawSecurityDescriptor(bytes,0).ControlFlags&ControlFlags.DiscretionaryAclProtected)==0)throw new OwnerFailure("GW_PUBLICATION_ACL");}
        private byte[] Authorization()
        {
            return new GatewayPublicationAuthorizationRecord(plan.Digest,stop.Digest,preparedImage,attempt,directoryId,stageId,targetBeforeId,mainDirectoryId,GatewayImportAttemptPlan.Hash(GatewayRecordCodec.Encode(plan.Original)),GatewayImportAttemptPlan.Hash(GatewayRecordCodec.Encode(plan.Completed)),originalGeneration).Encode();
        }
        private byte[] Entropy(){return GatewayPublicationAuthorization.Entropy(plan.Digest);}
        private static byte[] Read(Stream stream,int bound){return GatewayPublicationFileWrite.Read(stream,bound);}
        private void Namespace(int expected)
        {int count=0;foreach(string e in Directory.EnumerateFileSystemEntries(root)){if(++count>expected || (e!=Path.Combine(root,".publication.lock") && e!=walPath && (!(!replaced && e==stagePath))))throw new OwnerFailure("GW_PUBLICATION_NAMESPACE");}if(count!=expected)throw new OwnerFailure("GW_PUBLICATION_NAMESPACE");}
        internal void Prepare()
        {
            if(used || closed)throw new OwnerFailure("GW_PUBLICATION_ALREADY_ATTEMPTED");used=true;core.Check();new NativeOwnerPlatform().AssertHelper();parent=new GatewayPathCustody(root,true,true);
            directory=GatewayStageNative.CreateFileW(root,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);if(directory.IsInvalid)throw new OwnerFailure("GW_PUBLICATION_DIRECTORY");directoryId=GatewayStageNative.Identity(directory,true);Acl(root,true);
            reservation=Open(Path.Combine(root,".publication.lock"),0xc0020080,0,4,core.Check);GatewayStageNative.Identity(reservation,false);Acl(Path.Combine(root,".publication.lock"),false);
            WorkerNative.FileInformation f;if(!GatewayStageNative.GetFileInformationByHandle(reservation,out f) || f.SizeHigh!=0 || f.SizeLow!=0)throw new OwnerFailure("GW_PUBLICATION_LOCK");Namespace(1);
            stage=Open(stagePath,0xc0020080,1,1,core.Check);stageId=GatewayStageNative.Identity(stage,false);Acl(stagePath,false);writer=new FileStream(stage,FileAccess.ReadWrite,1,false);
            byte[] bytes=GatewayRecordCodec.Encode(plan.Completed);GatewayPublicationFileWrite.Write(writer,bytes,32768,delegate{core.Check();writer.Flush(true);core.Check();},core.Check);writer.Dispose();writer=null;stage.Dispose();stage=null;
            stage=Open(stagePath,0x80020080,1,3);if(GatewayStageNative.Identity(stage,false)!=stageId)throw new OwnerFailure("GW_PUBLICATION_IDENTITY");reader=new FileStream(stage,FileAccess.Read,4096,false);
            NativeImportTransitionCrypto crypto=new NativeImportTransitionCrypto(core);
            using(SafeFileHandle main=GatewayStageNative.CreateFileW(NativeGatewayStore.StateRoot,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero))
            {if(main.IsInvalid)throw new OwnerFailure("GW_PUBLICATION_DIRECTORY");mainDirectoryId=GatewayStageNative.Identity(main,true);if(mainDirectoryId.Substring(0,8)!=stageId.Substring(0,8))throw new OwnerFailure("GW_PUBLICATION_VOLUME");}
            using(SafeFileHandle old=Open(Path.Combine(NativeGatewayStore.StateRoot,"installation.state"),0x80020080,1,3))
            {targetBeforeId=GatewayStageNative.Identity(old,false);using(FileStream input=new FileStream(old,FileAccess.Read,4096,false))if(!GatewayImportAttemptLog.Equal(Read(input,32768),GatewayRecordCodec.Encode(plan.Original)))throw new OwnerFailure("GW_PUBLICATION_CURRENT");}
            authorization=crypto.Protect(Authorization(),Entropy());
            walHandle=Open(walPath,0xc0020080,1,1,core.Check);walId=GatewayStageNative.Identity(walHandle,false);Acl(walPath,false);walWriter=new FileStream(walHandle,FileAccess.ReadWrite,1,false);GatewayPublicationFileWrite.Write(walWriter,authorization,16384,delegate{core.Check();walWriter.Flush(true);core.Check();},core.Check);walWriter.Dispose();walWriter=null;walHandle.Dispose();walHandle=null;
            AssertReady(plan.Completed);core.Check();
        }
        private void CheckDirectory()
        {if(closed || directory==null || GatewayStageNative.Identity(directory,true)!=directoryId)throw new OwnerFailure("GW_PUBLICATION_CUSTODY");using(SafeFileHandle fresh=GatewayStageNative.CreateFileW(root,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero))if(fresh.IsInvalid || GatewayStageNative.Identity(fresh,true)!=directoryId)throw new OwnerFailure("GW_PUBLICATION_DIRECTORY");Acl(root,true);}
        private void CheckWal()
        {
            using(SafeFileHandle h=Open(walPath,0x80020080,1,3))
            {if(GatewayStageNative.Identity(h,false)!=walId)throw new OwnerFailure("GW_PUBLICATION_IDENTITY");Acl(walPath,false);using(FileStream stream=new FileStream(h,FileAccess.Read,4096,false))if(!GatewayImportAttemptLog.Equal(Read(stream,16384),authorization))throw new OwnerFailure("GW_PUBLICATION_READBACK");}
            byte[] clear=null;try{clear=new NativeImportTransitionCrypto().Unprotect(authorization,Entropy());if(!GatewayImportAttemptLog.Equal(clear,Authorization()))throw new OwnerFailure("GW_PUBLICATION_AUTHORIZATION");}finally{if(clear!=null)Array.Clear(clear,0,clear.Length);}
        }
        private void CheckState(string path,GatewayRecord next)
        {
            if(reader==null || GatewayStageNative.Identity(stage,false)!=(replaced?publishedId:stageId) || !GatewayImportAttemptLog.Equal(Read(reader,32768),GatewayRecordCodec.Encode(next)))throw new OwnerFailure("GW_PUBLICATION_CUSTODY");
            using(SafeFileHandle fresh=Open(path,0x80020080,7,3)){if(GatewayStageNative.Identity(fresh,false)!=(replaced?publishedId:stageId))throw new OwnerFailure("GW_PUBLICATION_IDENTITY");Acl(path,false);using(FileStream s=new FileStream(fresh,FileAccess.Read,4096,false))if(!GatewayImportAttemptLog.Equal(Read(s,32768),GatewayRecordCodec.Encode(next)))throw new OwnerFailure("GW_PUBLICATION_READBACK");}
        }
        internal void AssertReady(GatewayRecord next){if(replaced)throw new OwnerFailure("GW_PUBLICATION_ALREADY_ATTEMPTED");CheckDirectory();Namespace(3);CheckWal();CheckState(stagePath,next);}
        internal void Replace(string target,Stopwatch age)
        {
            AssertReady(plan.Completed);
            using(SafeFileHandle main=GatewayStageNative.CreateFileW(Path.GetDirectoryName(target),0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero))
                if(main.IsInvalid || GatewayStageNative.Identity(main,true)!=mainDirectoryId)throw new OwnerFailure("GW_PUBLICATION_DIRECTORY");
            using(SafeFileHandle before=Open(target,0x80020080,1,3))
            {if(GatewayStageNative.Identity(before,false)!=targetBeforeId)throw new OwnerFailure("GW_PUBLICATION_IDENTITY");Acl(target,false);}
            // ReplaceFileW opens the replacement without sharing and preserves
            // the destination creation time. Release every staged-file handle
            // before the pathname operation; trusted SYS/BA namespace custody
            // is the authority across this deliberately small close/move gap.
            reader.Dispose();reader=null;stage.Dispose();stage=null;
            core.Check();GatewayPublicationHold.AssertFresh(age.ElapsedMilliseconds,age.IsRunning);File.Replace(stagePath,target,null,false);replaced=true;
            stage=Open(target,0x80020080,1,3);publishedId=GatewayStageNative.Identity(stage,false);GatewayPublicationHold.AssertReplacementIdentity(stageId,targetBeforeId,publishedId);reader=new FileStream(stage,FileAccess.Read,4096,false);core.Check();
        }
        internal void AssertPublished(string target,GatewayRecord next){if(!replaced)throw new OwnerFailure("GW_PUBLICATION_REPLACEMENT");CheckDirectory();Namespace(2);CheckWal();CheckState(target,next);}
        public void Dispose(){if(closed)return;if(writer!=null){writer.Dispose();writer=null;}if(walWriter!=null){walWriter.Dispose();walWriter=null;}if(walHandle!=null){walHandle.Dispose();walHandle=null;}if(reader!=null){reader.Dispose();reader=null;}if(stage!=null){stage.Dispose();stage=null;}if(directory!=null){directory.Dispose();directory=null;}if(parent!=null){parent.Dispose();parent=null;}if(reservation!=null){reservation.Dispose();reservation=null;}closed=true;}
    }
}
