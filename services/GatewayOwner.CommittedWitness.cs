// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Text;
using System.Security.Principal;
using System.Security.Cryptography;
using System.Diagnostics;
using System.Threading;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    // Authenticated historical admitted-witness bytes only. This is never a
    // current stop, timely flush, completed retirement or ordinary-launch grant.
    internal sealed class GatewayCommittedRecord
    {
        private const string Purpose="HyperWatch/COMMITTED-WITNESS-HOLD/1.3.7/schema9";
        private readonly string[] fields;
        internal readonly long Revision,Generation;
        internal string Installation{get{return fields[0];}}internal string Operation{get{return fields[1];}}
        internal string MainHash{get{return fields[12];}}internal string RootId{get{return fields[21];}}internal string FileId{get{return fields[25];}}
        internal GatewayCommittedRecord(string[] values,long revision,long generation)
        {
            if(values==null || values.Length!=26 || revision<1 || revision==Int64.MaxValue || generation<1)throw new OwnerFailure("GW_COMMITTED_FORMAT");fields=(string[])values.Clone();Revision=revision;Generation=generation;
            foreach(int i in new int[]{0,1,10,20})GatewayImportAttemptPlan.Uuid(fields[i]);foreach(int i in new int[]{2,3})Hex(fields[i],40);foreach(int i in new int[]{4,7,8,9,11,12,18,19,24})Hex(fields[i],64);
            foreach(int i in new int[]{13,14,15,16,17,21,25})GatewayObjectIdentity.Assert(fields[i]);
            SecurityIdentifier machine=new SecurityIdentifier(fields[5]),owner=new SecurityIdentifier(fields[6]);
            if(machine.Value!=fields[5] || owner.Value!=fields[6] || owner.AccountDomainSid==null || owner.AccountDomainSid.Value!=fields[5] || fields[5].Split('-').Length!=7)throw new OwnerFailure("GW_COMMITTED_OWNER");new OwnerBinding(fields[0],fields[6],fields[2],fields[3],fields[24]);
            Hex(fields[22],16);uint high,low;string[] logon=(fields[23]??"").Split('-');
            if(fields[22]=="0000000000000000" || fields[22]=="00000000000003e7" || !System.Text.RegularExpressions.Regex.IsMatch(fields[23]??"","\\AS-1-5-5-(?:0|[1-9][0-9]*)-(?:0|[1-9][0-9]*)\\z") || !uint.TryParse(logon[4],out high) || !uint.TryParse(logon[5],out low) || (high==0 && low==0))throw new OwnerFailure("GW_COMMITTED_LOGON");
            GatewayPublicationHold.AssertReplacementIdentity(fields[16],fields[17],fields[15]);
            foreach(int i in new int[]{13,14,15,16,17,21,25})if(fields[i].Substring(0,8)!=fields[15].Substring(0,8))throw new OwnerFailure("GW_COMMITTED_VOLUME");
            int[] distinct={13,14,15,17,21,25};for(int i=0;i<distinct.Length;i++)for(int j=0;j<i;j++)if(fields[distinct[i]].Substring(0,26)==fields[distinct[j]].Substring(0,26))throw new OwnerFailure("GW_COMMITTED_IDENTITY");
        }
        private static void Hex(string value,int count){if(!System.Text.RegularExpressions.Regex.IsMatch(value??"","\\A[0-9a-f]{"+count+"}\\z"))throw new OwnerFailure("GW_COMMITTED_FORMAT");}
        internal string[] Fields(){return (string[])fields.Clone();}
        internal byte[] Encode()
        {using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s,new UTF8Encoding(false,true))){w.Write(Purpose);foreach(string field in fields){if(field==null || field.Length>127)throw new OwnerFailure("GW_COMMITTED_BOUNDS");w.Write(field);}w.Write(Revision);w.Write(Generation);w.Flush();return s.ToArray();}}
        private static string Text(BinaryReader r)
        {int count=r.ReadByte();if(count<1 || count>127 || count>r.BaseStream.Length-r.BaseStream.Position)throw new OwnerFailure("GW_COMMITTED_BOUNDS");byte[] b=r.ReadBytes(count);foreach(byte v in b)if(v>127)throw new OwnerFailure("GW_COMMITTED_FORMAT");return Encoding.ASCII.GetString(b);}
        internal static GatewayCommittedRecord Decode(byte[] bytes)
        {
            if(bytes==null || bytes.Length<1 || bytes.Length>4096)throw new OwnerFailure("GW_COMMITTED_BOUNDS");
            using(MemoryStream s=new MemoryStream(bytes,false))using(BinaryReader r=new BinaryReader(s)){if(Text(r)!=Purpose)throw new OwnerFailure("GW_COMMITTED_FORMAT");string[] v=new string[26];for(int i=0;i<v.Length;i++)v[i]=Text(r);GatewayCommittedRecord value=new GatewayCommittedRecord(v,r.ReadInt64(),r.ReadInt64());if(s.Position!=s.Length || !GatewayImportAttemptLog.Equal(bytes,value.Encode()))throw new OwnerFailure("GW_COMMITTED_FORMAT");return value;}
        }
        internal static byte[] Entropy(GatewayRecord current)
        {current.Validate();using(SHA256 h=SHA256.Create())return h.ComputeHash(Encoding.UTF8.GetBytes(Purpose+"\n"+current.InstallationId+"\n"+current.SourceCommit+"\n"+current.SourceTree));}
        internal void AssertCurrent(GatewayRecord current,string mainRoot,string mainFile,string root,string file,GatewayBuildIdentity build)
        {
            current.Validate();if(current.Phase!="stopped" || current.Pending!="" || current.PossiblyRunning || current.Revision!=Revision || current.InstallationId!=fields[0] || current.SourceCommit!=fields[2] || current.SourceTree!=fields[3] || current.MachineSid!=fields[5] || current.OwnerSid!=fields[6] || current.BundleSha256!=fields[24] || GatewayImportAttemptPlan.Hash(GatewayRecordCodec.Encode(current))!=MainHash || mainRoot!=fields[14] || mainFile!=fields[15] || root!=RootId || file!=FileId || build==null || build.Commit!=fields[2] || build.Tree!=fields[3] || build.SupervisorSha256!=fields[4])throw new OwnerFailure("GW_COMMITTED_BINDING");
        }
    }
    internal sealed class GatewayCommittedPlan
    {
        private readonly GatewayPublicationRecoverySnapshot source;private readonly GatewayPublicationAuthorizationRecord authorization;
        internal GatewayRecord Current{get{return source.Plan.Completed;}}
        internal string RecordName(){return source.Plan.InstallationId+"."+source.Plan.OperationId+".committed";}
        internal GatewayCommittedPlan(GatewayPublicationRecoverySnapshot actual,GatewayPublicationAuthorizationRecord admitted)
        {
            if(actual==null || admitted==null)throw new OwnerFailure("GW_COMMITTED_ARGUMENT");admitted.AssertPlan(actual.Plan,actual.PreparedImage);
            if(actual.Stage!=null || actual.StageId!=null || actual.DirectoryId!=admitted.DirectoryId || actual.MainDirectoryId!=admitted.MainDirectoryId || !GatewayImportAttemptLog.Equal(actual.Main,GatewayRecordCodec.Encode(actual.Plan.Completed)))throw new OwnerFailure("GW_COMMITTED_NOT_REPLACED");GatewayPublicationHold.AssertReplacementIdentity(admitted.StageId,admitted.TargetId,actual.MainId);source=actual;authorization=admitted;
        }
        internal GatewayCommittedRecord Record(string root,string file,long epoch,string authentication,string logonSid)
        {
            GatewayRecord r=Current;GatewayImportTransitionPlan p=source.Plan;GatewayImportStopPlan stop=p.StopPlan;
            return new GatewayCommittedRecord(new string[]{r.InstallationId,p.OperationId,r.SourceCommit,r.SourceTree,p.SupervisorSha256,r.MachineSid,r.OwnerSid,p.Digest,p.StopDigest,source.PreparedImage,authorization.Attempt,GatewayImportAttemptPlan.Hash(source.Wal),GatewayImportAttemptPlan.Hash(source.Main),source.DirectoryId,source.MainDirectoryId,source.MainId,authorization.StageId,authorization.TargetId,stop.HistorySha256,stop.EnvelopeSha256,stop.Generation,root,authentication,logonSid,r.BundleSha256,file},r.Revision,epoch);
        }
        internal void AssertAnchor(GatewayRecord current,string root,string file)
        {if(root!=source.MainDirectoryId || file!=source.MainId || !GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(current),source.Main))throw new OwnerFailure("GW_COMMITTED_BINDING");}
    }
    internal sealed class GatewayCommittedPermitUse
    {
        private int phase;
        private void Move(int from,int to){if(Interlocked.CompareExchange(ref phase,to,from)!=from)throw new OwnerFailure("GW_COMMITTED_PERMIT");}
        internal void BeginConsume(){Move(0,1);}internal void Accept(){Move(1,2);}internal void AdmitCreate(){Move(2,3);}internal void BeginSeal(){Move(3,4);}internal void CompleteSeal(){Move(4,5);}
        internal void AssertSealed(){if(Volatile.Read(ref phase)!=5)throw new OwnerFailure("GW_COMMITTED_PERMIT");}
    }
    internal static class GatewayCommittedEffectFence
    {
        internal static T Create<T>(Action prepare,Action admit,Func<T> effect){prepare();admit();return effect();}
    }
    internal interface ICommittedWitnessAttempt : IDisposable
    {void Prepare();void Write(long generation,Stopwatch age,string authentication,string logonSid);}
    public sealed partial class OwnerContext
    {
        private bool committedWitnessAttempted;private ICommittedWitnessAttempt committedWitnessResources;
        internal string AttemptCommittedWitness(IPublicationRecoveryStopAttempt source,GatewayImportStopPlan prior,long epoch,ICommittedWitnessAttempt witness)
        {
            lock(admission)lock(sync)
            {
                if(importPublicationClosing)throw new OwnerFailure("GW_PUBLICATION_CLOSING");
                if(committedWitnessAttempted || witness==null)throw new OwnerFailure("GW_COMMITTED_ALREADY_ATTEMPTED");
                if(!recoveryStopAttempted || !Object.ReferenceEquals(source,recoveryStopResources))throw new OwnerFailure("GW_COMMITTED_SOURCE");
                AssertPublicationRecoveryStop(source,prior,epoch);committedWitnessAttempted=true;committedWitnessResources=witness;ImportStopOperationChanged();ownedStopRequired=true;retained=this;
                try
                {
                    source.WithEvidence(delegate{
                        witness.Prepare();GatewayImportStopPlan stopped;long fresh=ConfirmImportStop(source.Capture,source.CheckSafety,ownedFactory,out stopped);recoveryStopAge=Stopwatch.StartNew();
                        AssertImportStop(stopped,fresh,delegate{source.CheckFresh(stopped);source.AssertOwnerStopped();});AssertRecoveryStopFresh();
                        witness.Write(fresh,recoveryStopAge,AuthenticationId,ownerFacts.LogonSid);AssertImportStop(stopped,fresh,delegate{source.CheckFresh(stopped);source.AssertOwnerStopped();});AssertRecoveryStopFresh();
                    });return "authenticated-commit-witness-hold";
                }
                catch{throw new OwnerRecoveryRequired(this);}
                finally{ImportStopOperationChanged();ownedStopRequired=true;retained=this;}
            }
        }
    }
    internal sealed partial class NativePublicationRecoveryStopSession
    {
        private int committedUsed;
        internal string WriteCommittedWitness()
        {
            lock(gate)
            {
                if(plan==null || generation<1)throw new OwnerFailure("GW_RECOVERY_STOP_NOT_CONFIRMED");
                GatewayCoreLifetimeChannel.NativeClaim core=attempt.RequireForwardCore();context.AssertCoreClaim(core);
                if(Interlocked.CompareExchange(ref committedUsed,1,0)!=0)throw new OwnerFailure("GW_COMMITTED_ALREADY_ATTEMPTED");
                NativeCommittedAttempt witness=new NativeCommittedAttempt(attempt,core);try{return context.AttemptCommittedWitness(attempt,plan,generation,witness);}finally{generation=0;plan=null;}
            }
        }
        private sealed class NativeCommittedAttempt : ICommittedWitnessAttempt
        {
            private readonly GatewayCoreLifetimeChannel.NativeClaim core;private readonly NativeAttempt source;private NativeCommittedFiles files;private GatewayCommittedPlan metadata;private Stopwatch age;private long epoch;private string authentication,logonSid;private int issued;
            internal NativeCommittedFiles Files{get{return files;}}internal GatewayCommittedPlan Metadata{get{return metadata;}}internal Stopwatch Age{get{return age;}}internal long Epoch{get{return epoch;}}internal string Authentication{get{return authentication;}}internal string Logon{get{return logonSid;}}
            internal bool Claim(){return Interlocked.CompareExchange(ref issued,1,0)==0;}
            internal GatewayCoreLifetimeChannel.NativeClaim Core{get{core.Check();return core;}}
            internal NativeCommittedAttempt(NativeAttempt held,GatewayCoreLifetimeChannel.NativeClaim actual){actual.Check();source=held;core=actual;}
            public void Prepare()
            {
                GatewayPublicationRecoverySnapshot snapshot=source.FreshSnapshot();byte[] clear=null;
                try{clear=new NativeImportTransitionCrypto().Unprotect(snapshot.Wal,GatewayPublicationAuthorization.Entropy(snapshot.Plan.Digest));metadata=new GatewayCommittedPlan(snapshot,GatewayPublicationAuthorizationRecord.Decode(clear));}
                finally{if(clear!=null)Array.Clear(clear,0,clear.Length);}
                core.Check();files=new NativeCommittedFiles(metadata);files.Prepare();core.Check();
            }
            public void Write(long generation,Stopwatch clock,string auth,string logon)
            {epoch=generation;age=clock;authentication=auth;logonSid=logon;files.Write(CommittedPermit.Issue(this));}
            public void Dispose(){if(files!=null)files.Dispose();}
        }
        internal sealed class CommittedPermit
        {
            private readonly GatewayCoreLifetimeChannel.NativeClaim core;private readonly NativeCommittedFiles files;private readonly GatewayCommittedPlan plan;private readonly Stopwatch age;private readonly long epoch;private readonly string authentication,logonSid;private readonly GatewayCommittedPermitUse use=new GatewayCommittedPermitUse();
            private CommittedPermit(NativeCommittedAttempt issuer){core=issuer.Core;files=issuer.Files;plan=issuer.Metadata;age=issuer.Age;epoch=issuer.Epoch;authentication=issuer.Authentication;logonSid=issuer.Logon;}
            internal static CommittedPermit Issue(object issuer)
            {NativeCommittedAttempt native=issuer as NativeCommittedAttempt;if(native==null || native.Files==null || native.Metadata==null || native.Epoch<1 || !native.Claim())throw new OwnerFailure("GW_COMMITTED_PERMIT");return new CommittedPermit(native);}
            internal void Consume(NativeCommittedFiles actual){use.BeginConsume();if(!Object.ReferenceEquals(files,actual))throw new OwnerFailure("GW_COMMITTED_PERMIT");Age();use.Accept();}
            private void Age(){if(age==null)throw new OwnerFailure("GW_COMMITTED_PERMIT");core.Check();GatewayPublicationHold.AssertFresh(age.ElapsedMilliseconds,age.IsRunning);}
            internal void AdmitCreate(){Age();use.AdmitCreate();}
            internal void Fence(){use.AssertSealed();Age();}
            internal byte[] Seal(string root,string file)
            {Age();use.BeginSeal();GatewayCommittedRecord record=plan.Record(root,file,epoch,authentication,logonSid);byte[] cipher=new NativeImportTransitionCrypto(core,age).Protect(record.Encode(),GatewayCommittedRecord.Entropy(plan.Current));use.CompleteSeal();Age();return cipher;}
        }
    }
    internal sealed class NativeCommittedFiles : IDisposable
    {
        internal static string Root{get{return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"HyperWatch-HostHelper","gateway-import-committed");}}
        private readonly GatewayCommittedPlan plan;private NativeCommittedCustody custody;private SafeFileHandle handle;private FileStream writer;private bool begun,closed;
        internal NativeCommittedFiles(GatewayCommittedPlan metadata){plan=metadata;}
        internal void Prepare(){if(begun || closed)throw new OwnerFailure("GW_COMMITTED_ALREADY_ATTEMPTED");begun=true;new NativeOwnerPlatform().AssertHelper();custody=new NativeCommittedCustody(plan.Current,plan.RecordName(),true);custody.Begin();plan.AssertAnchor(custody.Current,custody.MainRootId,custody.MainId);}
        internal void Write(NativePublicationRecoveryStopSession.CommittedPermit permit)
        {
            if(closed || custody==null || permit==null)throw new OwnerFailure("GW_COMMITTED_PERMIT");permit.Consume(this);custody.Check(false);plan.AssertAnchor(custody.Current,custody.MainRootId,custody.MainId);
            handle=NativeCommittedCustody.Create(custody.Path,permit);string id=GatewayStageNative.Identity(handle,false);NativeCommittedCustody.Acl(custody.Path,false);writer=new FileStream(handle,FileAccess.ReadWrite,1,false);
            byte[] cipher=permit.Seal(custody.RootId,id);permit.Fence();GatewayPublicationFileWrite.Write(writer,cipher,GatewayImportTransition.MaximumBytes-64,delegate{permit.Fence();writer.Flush(true);permit.Fence();},permit.Fence);
            writer.Dispose();writer=null;handle.Dispose();handle=null;custody.AdoptCreated(id);GatewayCommittedSnapshot snapshot=custody.Capture();if(!GatewayImportAttemptLog.Equal(snapshot.Cipher,cipher))throw new OwnerFailure("GW_COMMITTED_READBACK");
            GatewayCommittedRecovery.Authenticate(snapshot,new NativeImportTransitionCrypto());permit.Fence();
        }
        public void Dispose(){if(closed)return;if(writer!=null){writer.Dispose();writer=null;}if(handle!=null){handle.Dispose();handle=null;}if(custody!=null)custody.Dispose();closed=true;}
    }
}

namespace HyperWatch.GatewayOwner
{
    internal sealed class GatewayCommittedSnapshot
    {
        private readonly GatewayRecord current;private readonly byte[] cipher;
        internal readonly string MainRoot,MainFile,Root,File,Name;internal readonly GatewayBuildIdentity Build;
        internal GatewayRecord Current{get{return current.Copy();}}internal byte[] Cipher{get{return (byte[])cipher.Clone();}}
        internal GatewayCommittedSnapshot(GatewayRecord record,string mainRoot,string mainFile,string root,string file,string name,byte[] bytes,GatewayBuildIdentity build)
        {
            if(record==null || bytes==null || bytes.Length<1 || bytes.Length>GatewayImportTransition.MaximumBytes-64 || build==null)throw new OwnerFailure("GW_COMMITTED_SNAPSHOT");
            current=record.Copy();foreach(string id in new string[]{mainRoot,mainFile,root,file})GatewayObjectIdentity.Assert(id);NativeCommittedCustody.AssertName(record.InstallationId,name);MainRoot=mainRoot;MainFile=mainFile;Root=root;File=file;Name=name;cipher=(byte[])bytes.Clone();Build=build;
        }
        internal void AssertSame(GatewayCommittedSnapshot other)
        {if(other==null || MainRoot!=other.MainRoot || MainFile!=other.MainFile || Root!=other.Root || File!=other.File || Name!=other.Name || Build.Commit!=other.Build.Commit || Build.Tree!=other.Build.Tree || Build.SupervisorSha256!=other.Build.SupervisorSha256 || !GatewayImportAttemptLog.Equal(cipher,other.cipher) || !GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(current),GatewayRecordCodec.Encode(other.current)))throw new OwnerFailure("GW_COMMITTED_DRIFT");}
    }
    internal interface ICommittedRecoveryBackend : IDisposable{GatewayCommittedSnapshot Capture();}
    internal sealed class GatewayCommittedRecovery : IDisposable
    {
        private readonly object gate=new object();private readonly ICommittedRecoveryBackend backend;private readonly IImportTransitionCrypto crypto;private GatewayCommittedSnapshot snapshot;private bool used,blocked,closed;
        internal GatewayCommittedRecovery(ICommittedRecoveryBackend files,IImportTransitionCrypto protector){if(files==null || protector==null)throw new OwnerFailure("GW_COMMITTED_ARGUMENT");backend=files;crypto=protector;}
        internal static GatewayCommittedRecovery RecoverNative(NativeGatewayStore store){if(store==null)throw new OwnerFailure("GW_COMMITTED_ARGUMENT");return new GatewayCommittedRecovery(new NativeCommittedReader(store),new NativeImportTransitionCrypto());}
        internal static void Authenticate(GatewayCommittedSnapshot snapshot,IImportTransitionCrypto crypto)
        {
            byte[] clear=null;try{clear=crypto.Unprotect(snapshot.Cipher,GatewayCommittedRecord.Entropy(snapshot.Current));GatewayCommittedRecord record=GatewayCommittedRecord.Decode(clear);record.AssertCurrent(snapshot.Current,snapshot.MainRoot,snapshot.MainFile,snapshot.Root,snapshot.File,snapshot.Build);if(snapshot.Name!=record.Installation+"."+record.Operation+".committed")throw new OwnerFailure("GW_COMMITTED_NAME");}
            finally{if(clear!=null)Array.Clear(clear,0,clear.Length);}
        }
        private void Check(){if(closed || blocked || snapshot==null)throw new OwnerFailure("GW_COMMITTED_CLOSED");snapshot.AssertSame(backend.Capture());Authenticate(snapshot,crypto);snapshot.AssertSame(backend.Capture());}
        internal void Recover(){lock(gate){if(used || closed)throw new OwnerFailure("GW_COMMITTED_USED");used=true;try{snapshot=backend.Capture();Authenticate(snapshot,crypto);Check();}catch{blocked=true;throw new OwnerFailure("GW_COMMITTED_BLOCKED");}}}
        internal string Classification{get{lock(gate){try{Check();return "authenticated-commit-witness-hold";}catch{blocked=true;throw new OwnerFailure("GW_COMMITTED_BLOCKED");}}}}
        public void Dispose(){lock(gate){if(closed)return;blocked=true;backend.Dispose();closed=true;}}
    }
    internal sealed class NativeCommittedReader : ICommittedRecoveryBackend
    {
        private readonly NativeGatewayStore store;private NativeCommittedCustody files;private bool closed;
        internal NativeCommittedReader(NativeGatewayStore held){store=held;}
        public GatewayCommittedSnapshot Capture()
        {
            if(closed)throw new OwnerFailure("GW_COMMITTED_CLOSED");new NativeOwnerPlatform().AssertHelper();GatewayRecord current=store.Read();if(current.MachineSid!=new NativeOwnerPlatform().MachineSid())throw new OwnerFailure("GW_COMMITTED_MACHINE");
            if(files==null){files=new NativeCommittedCustody(current,null,false);files.Begin();}GatewayCommittedSnapshot result=files.Capture();if(!GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(store.Read()),GatewayRecordCodec.Encode(result.Current)))throw new OwnerFailure("GW_COMMITTED_DRIFT");return result;
        }
        public void Dispose(){if(closed)return;if(files!=null)files.Dispose();closed=true;}
    }
    // Fixed preprovisioned root. Reader/lock opens are OPEN_EXISTING only;
    // witness CREATE_NEW is accessible only via the private native permit path.
    internal sealed class NativeCommittedCustody : IDisposable
    {
        private readonly GatewayRecord expected;private readonly bool creating;private string name,path;private GatewayPathCustody parent,mainParent;private SafeFileHandle root,mainRoot,reservation;private HeldFile main,witness;private string rootId,mainRootId,lockId,createdId;private bool begun,closed;
        internal string RootId{get{return rootId;}}internal string MainRootId{get{return mainRootId;}}internal string MainId{get{return main.Identity;}}internal string Path{get{return path;}}internal GatewayRecord Current{get{return GatewayRecordCodec.Decode(main.Read());}}
        internal NativeCommittedCustody(GatewayRecord current,string fileName,bool create){expected=current.Copy();name=fileName;creating=create;if(fileName!=null)AssertName(expected.InstallationId,fileName);}
        internal static void AssertName(string installation,string value)
        {string prefix=installation+".";if(value==null || !value.StartsWith(prefix,StringComparison.Ordinal) || !value.EndsWith(".committed",StringComparison.Ordinal) || value.Length!=prefix.Length+46)throw new OwnerFailure("GW_COMMITTED_NAME");GatewayImportAttemptPlan.Uuid(value.Substring(prefix.Length,36));}
        private static SafeFileHandle Open(string path,uint access,uint share,bool directory)
        {SafeFileHandle h=GatewayStageNative.CreateFileW(path,access,share,IntPtr.Zero,3,directory?0x02200000u:0x08200000u,IntPtr.Zero);if(h.IsInvalid){h.Dispose();throw new OwnerFailure("GW_COMMITTED_OPEN");}return h;}
        internal static SafeFileHandle Create(string path,NativePublicationRecoveryStopSession.CommittedPermit permit)
        {return GatewayStageNative.WithSecurity(false,delegate(WorkerNative.SecurityAttributes a){IntPtr p=Marshal.AllocHGlobal(a.Size);try{return GatewayCommittedEffectFence.Create(delegate{Marshal.StructureToPtr(a,p,false);},permit.AdmitCreate,delegate{SafeFileHandle h=GatewayStageNative.CreateFileW(path,0xc0020080,1,p,1,0x08200000,IntPtr.Zero);if(h.IsInvalid){h.Dispose();throw new OwnerFailure("GW_COMMITTED_CREATE");}return h;});}finally{Marshal.FreeHGlobal(p);}});}
        internal static void Acl(string path,bool directory)
        {FileSystemSecurity a=directory?(FileSystemSecurity)Directory.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access):System.IO.File.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access);byte[] bytes=a.GetSecurityDescriptorBinaryForm();GatewayPathCustody.AssertPrivate(bytes,directory);if((new RawSecurityDescriptor(bytes,0).ControlFlags&ControlFlags.DiscretionaryAclProtected)==0)throw new OwnerFailure("GW_COMMITTED_ACL");}
        internal void Begin()
        {
            if(begun || closed)throw new OwnerFailure("GW_COMMITTED_USED");begun=true;parent=new GatewayPathCustody(NativeCommittedFiles.Root,true,true);mainParent=new GatewayPathCustody(NativeGatewayStore.StateRoot,true,true);
            root=Open(NativeCommittedFiles.Root,0x20080,3,true);rootId=GatewayStageNative.Identity(root,true);mainRoot=Open(NativeGatewayStore.StateRoot,0x20080,3,true);mainRootId=GatewayStageNative.Identity(mainRoot,true);Acl(NativeCommittedFiles.Root,true);Acl(NativeGatewayStore.StateRoot,true);
            string lockPath=System.IO.Path.Combine(NativeCommittedFiles.Root,".committed.lock");reservation=Open(lockPath,0x80020080,0,false);lockId=GatewayStageNative.Identity(reservation,false);Acl(lockPath,false);
            if(name==null){foreach(string item in Directory.EnumerateFileSystemEntries(NativeCommittedFiles.Root)){if(item==lockPath)continue;if(name!=null)throw new OwnerFailure("GW_COMMITTED_NAMESPACE");name=System.IO.Path.GetFileName(item);AssertName(expected.InstallationId,name);}if(name==null)throw new OwnerFailure("GW_COMMITTED_NAMESPACE");}
            path=System.IO.Path.Combine(NativeCommittedFiles.Root,name);main=new HeldFile(System.IO.Path.Combine(NativeGatewayStore.StateRoot,"installation.state"),32768);if(!creating)witness=new HeldFile(path,GatewayImportTransition.MaximumBytes-64);Check(!creating);
            if(!GatewayImportAttemptLog.Equal(main.Read(),GatewayRecordCodec.Encode(expected)))throw new OwnerFailure("GW_COMMITTED_BINDING");
        }
        internal void Check(bool exists)
        {
            if(closed || root==null || GatewayStageNative.Identity(root,true)!=rootId || GatewayStageNative.Identity(mainRoot,true)!=mainRootId || GatewayStageNative.Identity(reservation,false)!=lockId)throw new OwnerFailure("GW_COMMITTED_CUSTODY");
            WorkerNative.FileInformation f;if(!GatewayStageNative.GetFileInformationByHandle(reservation,out f) || f.SizeHigh!=0 || f.SizeLow!=0)throw new OwnerFailure("GW_COMMITTED_LOCK");
            using(SafeFileHandle fresh=Open(NativeCommittedFiles.Root,0x20080,3,true))if(GatewayStageNative.Identity(fresh,true)!=rootId)throw new OwnerFailure("GW_COMMITTED_IDENTITY");using(SafeFileHandle fresh=Open(NativeGatewayStore.StateRoot,0x20080,3,true))if(GatewayStageNative.Identity(fresh,true)!=mainRootId)throw new OwnerFailure("GW_COMMITTED_IDENTITY");
            Acl(NativeCommittedFiles.Root,true);Acl(NativeGatewayStore.StateRoot,true);Acl(System.IO.Path.Combine(NativeCommittedFiles.Root,".committed.lock"),false);
            int count=0;foreach(string item in Directory.EnumerateFileSystemEntries(NativeCommittedFiles.Root)){if(++count>(exists?2:1) || (item!=System.IO.Path.Combine(NativeCommittedFiles.Root,".committed.lock") && !(exists && item==path)))throw new OwnerFailure("GW_COMMITTED_NAMESPACE");}if(count!=(exists?2:1))throw new OwnerFailure("GW_COMMITTED_NAMESPACE");
        }
        internal void AdoptCreated(string identity){if(!creating || witness!=null)throw new OwnerFailure("GW_COMMITTED_USED");createdId=identity;witness=new HeldFile(path,GatewayImportTransition.MaximumBytes-64);}
        internal GatewayCommittedSnapshot Capture()
        {
            Check(true);if(witness==null)throw new OwnerFailure("GW_COMMITTED_CLOSED");byte[] bytes=witness.Read();if(createdId!=null && witness.Identity!=createdId)throw new OwnerFailure("GW_COMMITTED_IDENTITY");GatewayRecord current=Current;if(!GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(current),GatewayRecordCodec.Encode(expected)))throw new OwnerFailure("GW_COMMITTED_BINDING");GatewayCommittedSnapshot result=new GatewayCommittedSnapshot(current,mainRootId,main.Identity,rootId,witness.Identity,name,bytes,GatewayBuildIdentity.Current());Check(true);return result;
        }
        public void Dispose(){if(closed)return;if(witness!=null)witness.Dispose();if(main!=null)main.Dispose();if(mainRoot!=null)mainRoot.Dispose();if(root!=null)root.Dispose();if(mainParent!=null)mainParent.Dispose();if(parent!=null)parent.Dispose();if(reservation!=null)reservation.Dispose();closed=true;}
        private sealed class HeldFile : IDisposable
        {
            private readonly string path;private readonly int bound;private SafeFileHandle handle;private FileStream file;internal string Identity{get;private set;}private bool begun,closed;
            internal HeldFile(string name,int limit){path=name;bound=limit;}
            internal byte[] Read()
            {
                if(!begun){begun=true;handle=Open(path,0x80020080,1,false);Identity=GatewayStageNative.Identity(handle,false);Acl(path,false);file=new FileStream(handle,FileAccess.Read,4096,false);}
                if(closed || file==null || GatewayStageNative.Identity(handle,false)!=Identity)throw new OwnerFailure("GW_COMMITTED_CUSTODY");Acl(path,false);byte[] bytes=GatewayPublicationFileWrite.Read(file,bound);
                using(SafeFileHandle fresh=Open(path,0x80020080,1,false)){if(GatewayStageNative.Identity(fresh,false)!=Identity)throw new OwnerFailure("GW_COMMITTED_IDENTITY");using(FileStream input=new FileStream(fresh,FileAccess.Read,4096,false))if(!GatewayImportAttemptLog.Equal(bytes,GatewayPublicationFileWrite.Read(input,bound)))throw new OwnerFailure("GW_COMMITTED_READBACK");}if(GatewayStageNative.Identity(handle,false)!=Identity)throw new OwnerFailure("GW_COMMITTED_IDENTITY");Acl(path,false);return bytes;
            }
            public void Dispose(){if(closed)return;if(file!=null)file.Dispose();if(handle!=null)handle.Dispose();closed=true;}
        }
    }
}
