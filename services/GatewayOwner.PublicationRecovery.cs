// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Text;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    // Historical authorization-to-attempt metadata, never a stopped/committed
    // capability. This codec preserves the original writer's byte contract.
    internal sealed class GatewayPublicationAuthorizationRecord
    {
        private const string Purpose="HyperWatch/AUTHORIZED-REPLACE-ATTEMPT/1.3.7/schema9";
        internal readonly string PlanDigest,StopDigest,PreparedImage,Attempt,DirectoryId,StageId,TargetId,MainDirectoryId,BeforeSha256,AfterSha256;
        internal readonly long Generation;
        internal GatewayPublicationAuthorizationRecord(string plan,string stop,string prepared,string attempt,string directory,string stage,string target,string main,string before,string after,long generation)
        {
            foreach(string digest in new string[]{plan,stop,prepared,before,after})if(!System.Text.RegularExpressions.Regex.IsMatch(digest??"","\\A[0-9a-f]{64}\\z"))throw new OwnerFailure("GW_PUBLICATION_AUTHORIZATION");
            GatewayImportAttemptPlan.Uuid(attempt);foreach(string identity in new string[]{directory,stage,target,main})GatewayObjectIdentity.Assert(identity);
            if(generation<1)throw new OwnerFailure("GW_PUBLICATION_AUTHORIZATION");
            string[] identities={directory,stage,target,main};for(int i=0;i<identities.Length;i++)for(int j=0;j<i;j++)if(identities[i].Substring(0,8)!=identities[j].Substring(0,8) || identities[i].Substring(0,26)==identities[j].Substring(0,26))throw new OwnerFailure("GW_PUBLICATION_AUTHORIZATION");
            PlanDigest=plan;StopDigest=stop;PreparedImage=prepared;Attempt=attempt;DirectoryId=directory;StageId=stage;TargetId=target;MainDirectoryId=main;BeforeSha256=before;AfterSha256=after;Generation=generation;
        }
        internal byte[] Encode()
        {
            using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s,new UTF8Encoding(false,true)))
            {w.Write(Purpose);foreach(string v in new string[]{PlanDigest,StopDigest,PreparedImage,Attempt,DirectoryId,StageId,TargetId,MainDirectoryId,BeforeSha256,AfterSha256})w.Write(v);w.Write(Generation);w.Flush();return s.ToArray();}
        }
        private static string Text(BinaryReader r)
        {
            // All existing fields are ASCII and shorter than 128 bytes. Reject
            // extended/noncanonical length prefixes before any allocation.
            int count=r.ReadByte();if(count<1 || count>127 || count>r.BaseStream.Length-r.BaseStream.Position)throw new OwnerFailure("GW_PUBLICATION_AUTHORIZATION");
            byte[] value=r.ReadBytes(count);foreach(byte b in value)if(b>127)throw new OwnerFailure("GW_PUBLICATION_AUTHORIZATION");return Encoding.ASCII.GetString(value);
        }
        internal static GatewayPublicationAuthorizationRecord Decode(byte[] bytes)
        {
            if(bytes==null || bytes.Length<1 || bytes.Length>4096)throw new OwnerFailure("GW_PUBLICATION_AUTHORIZATION");
            using(MemoryStream s=new MemoryStream(bytes,false))using(BinaryReader r=new BinaryReader(s))
            {
                if(Text(r)!=Purpose)throw new OwnerFailure("GW_PUBLICATION_AUTHORIZATION");string[] v=new string[10];for(int i=0;i<v.Length;i++)v[i]=Text(r);
                GatewayPublicationAuthorizationRecord value=new GatewayPublicationAuthorizationRecord(v[0],v[1],v[2],v[3],v[4],v[5],v[6],v[7],v[8],v[9],r.ReadInt64());
                if(s.Position!=s.Length || !GatewayImportAttemptLog.Equal(value.Encode(),bytes))throw new OwnerFailure("GW_PUBLICATION_AUTHORIZATION");return value;
            }
        }
        internal void AssertPlan(GatewayImportTransitionPlan plan,string image)
        {
            if(plan==null || PlanDigest!=plan.Digest || StopDigest!=plan.StopDigest || PreparedImage!=image || BeforeSha256!=GatewayImportAttemptPlan.Hash(GatewayRecordCodec.Encode(plan.Original)) || AfterSha256!=GatewayImportAttemptPlan.Hash(GatewayRecordCodec.Encode(plan.Completed)))throw new OwnerFailure("GW_PUBLICATION_AUTHORIZATION");
        }
    }
    internal sealed class GatewayPublicationRecoverySnapshot
    {
        internal readonly GatewayImportTransitionPlan Plan;
        internal readonly string PreparedImage,DirectoryId,MainDirectoryId,MainId,StageId;
        private readonly byte[] main,stage,wal;
        internal byte[] Main{get{return (byte[])main.Clone();}}
        internal byte[] Stage{get{return stage==null?null:(byte[])stage.Clone();}}
        internal byte[] Wal{get{return (byte[])wal.Clone();}}
        internal GatewayPublicationRecoverySnapshot(GatewayImportTransitionPlan plan,string image,string directory,string mainDirectory,string mainIdentity,byte[] mainBytes,string stageIdentity,byte[] stageBytes,byte[] authorization)
        {
            if(plan==null || mainBytes==null || mainBytes.Length<1 || mainBytes.Length>32768 || authorization==null || authorization.Length<1 || authorization.Length>GatewayImportTransition.MaximumBytes-64 || (stageBytes==null)!=(stageIdentity==null) || (stageBytes!=null && (stageBytes.Length<1 || stageBytes.Length>32768)))throw new OwnerFailure("GW_PUBLICATION_RECOVERY_SNAPSHOT");
            foreach(string id in new string[]{directory,mainDirectory,mainIdentity})GatewayObjectIdentity.Assert(id);if(stageIdentity!=null)GatewayObjectIdentity.Assert(stageIdentity);
            if(!System.Text.RegularExpressions.Regex.IsMatch(image??"","\\A[0-9a-f]{64}\\z"))throw new OwnerFailure("GW_PUBLICATION_RECOVERY_SNAPSHOT");
            Plan=plan;PreparedImage=image;DirectoryId=directory;MainDirectoryId=mainDirectory;MainId=mainIdentity;StageId=stageIdentity;main=(byte[])mainBytes.Clone();stage=stageBytes==null?null:(byte[])stageBytes.Clone();wal=(byte[])authorization.Clone();
        }
        internal void AssertSame(GatewayPublicationRecoverySnapshot other)
        {
            if(other==null || Plan.Digest!=other.Plan.Digest || PreparedImage!=other.PreparedImage || DirectoryId!=other.DirectoryId || MainDirectoryId!=other.MainDirectoryId || MainId!=other.MainId || StageId!=other.StageId || !GatewayImportAttemptLog.Equal(main,other.main) || !GatewayImportAttemptLog.Equal(wal,other.wal) || (stage==null)!=(other.stage==null) || (stage!=null && !GatewayImportAttemptLog.Equal(stage,other.stage)))throw new OwnerFailure("GW_PUBLICATION_RECOVERY_DRIFT");
        }
    }
    internal interface IImportPublicationRecoveryBackend : IDisposable
    {GatewayPublicationRecoverySnapshot Capture();}
    internal sealed class GatewayPublicationRecovery : IDisposable
    {
        private readonly object gate=new object();private readonly GatewayPublicationReservation stopOwner=new GatewayPublicationReservation();private readonly IImportPublicationRecoveryBackend backend;private readonly IImportTransitionCrypto crypto;
        private bool used,closed,blocked,recovered;private GatewayPublicationRecoverySnapshot snapshot;private string classification;
        internal GatewayPublicationRecovery(IImportPublicationRecoveryBackend files,IImportTransitionCrypto protector)
        {if(files==null || protector==null)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_ARGUMENT");backend=files;crypto=protector;}
        internal static GatewayPublicationRecovery RecoverNative(NativeGatewayStore store)
        {if(store==null)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_ARGUMENT");return new GatewayPublicationRecovery(new NativePublicationRecoveryBackend(store),new NativeImportTransitionCrypto());}
        internal GatewayCoreLifetimeChannel.NativeClaim RequireForwardCore()
        {lock(gate){if(closed || blocked || !recovered)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_CLOSED");NativePublicationRecoveryBackend native=backend as NativePublicationRecoveryBackend;if(native==null)throw new OwnerFailure("GW_RECOVERY_STOP_NATIVE_SOURCE");return native.RequireForwardCore();}}
        private string Authenticate(GatewayPublicationRecoverySnapshot facts)
        {
            byte[] clear=null;
            try
            {
                clear=crypto.Unprotect(facts.Wal,GatewayPublicationAuthorization.Entropy(facts.Plan.Digest));GatewayPublicationAuthorizationRecord record=GatewayPublicationAuthorizationRecord.Decode(clear);record.AssertPlan(facts.Plan,facts.PreparedImage);
                if(record.DirectoryId!=facts.DirectoryId || record.MainDirectoryId!=facts.MainDirectoryId)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_IDENTITY");
                byte[] before=GatewayRecordCodec.Encode(facts.Plan.Original),after=GatewayRecordCodec.Encode(facts.Plan.Completed);
                if(GatewayImportAttemptLog.Equal(facts.Main,before))
                {
                    if(facts.MainId!=record.TargetId || facts.StageId!=record.StageId || facts.Stage==null || !GatewayImportAttemptLog.Equal(facts.Stage,after))throw new OwnerFailure("GW_PUBLICATION_RECOVERY_PENDING");
                    return "pending-authorized-hold";
                }
                if(GatewayImportAttemptLog.Equal(facts.Main,after))
                {
                    if(facts.Stage!=null || facts.StageId!=null)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_STAGE");GatewayPublicationHold.AssertReplacementIdentity(record.StageId,record.TargetId,facts.MainId);return "replaced-uncommitted-hold";
                }
                throw new OwnerFailure("GW_PUBLICATION_RECOVERY_CURRENT");
            }
            finally{if(clear!=null)Array.Clear(clear,0,clear.Length);}
        }
        private void Check()
        {
            if(closed || blocked || snapshot==null)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_CLOSED");snapshot.AssertSame(backend.Capture());if(Authenticate(snapshot)!=classification)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_DRIFT");snapshot.AssertSame(backend.Capture());
        }
        internal void Recover()
        {
            lock(gate)
            {
                stopOwner.AssertAccess();if(used || closed)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_USED");used=true;
                try{snapshot=backend.Capture();if(snapshot==null)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_SNAPSHOT");classification=Authenticate(snapshot);Check();recovered=true;}
                catch{blocked=true;throw new OwnerFailure("GW_PUBLICATION_RECOVERY_BLOCKED");}
            }
        }
        internal string Classification{get{lock(gate){stopOwner.AssertAccess();try{Check();return classification;}catch{blocked=true;throw new OwnerFailure("GW_PUBLICATION_RECOVERY_BLOCKED");}}}}
        internal GatewayPublicationRecoverySnapshot NativeStopSource()
        {lock(gate){if(backend.GetType()!=typeof(NativePublicationRecoveryBackend) || crypto.GetType()!=typeof(NativeImportTransitionCrypto))throw new OwnerFailure("GW_RECOVERY_STOP_NATIVE_SOURCE");stopOwner.AssertOrdinaryClose();AssertHistorical();return snapshot;}}
        private void AssertHistorical(){if(!recovered || closed || snapshot==null)throw new OwnerFailure("GW_RECOVERY_STOP_NO_HISTORY");}
        internal void UseStop(object owner,Action action){stopOwner.Use(gate,owner,AssertHistorical,action);}
        internal GatewayPublicationRecoverySnapshot HistoricalStopSnapshot(){lock(gate){stopOwner.AssertAccess();AssertHistorical();return snapshot;}}
        internal GatewayPublicationRecoverySnapshot StopSnapshot(){lock(gate){stopOwner.AssertAccess();Check();return snapshot;}}
        private void CloseCore(){if(closed)return;blocked=true;backend.Dispose();closed=true;}
        internal void CloseStop(object owner){stopOwner.Close(gate,owner,CloseCore);}
        public void Dispose(){lock(gate){if(closed)return;stopOwner.AssertOrdinaryClose();CloseCore();}}
    }
    // Fixed paths, OPEN_EXISTING and read-only access. Caller retains the main
    // store reservation; transition recovery owns origin/history/key/intent in
    // that order, then this backend takes publication custody. No native effect
    // or ordinary mutation capability is exposed by this historical reader.
    internal sealed class NativePublicationRecoveryBackend : IImportPublicationRecoveryBackend
    {
        private readonly NativeGatewayStore store;private GatewayImportTransition transition;private NativePublicationRecoveryFiles files;private bool closed;
        internal NativePublicationRecoveryBackend(NativeGatewayStore held){store=held;}
        internal GatewayCoreLifetimeChannel.NativeClaim RequireForwardCore(){if(store==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");return store.RequireForwardCore();}
        public GatewayPublicationRecoverySnapshot Capture()
        {
            if(closed)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_CLOSED");new NativeOwnerPlatform().AssertHelper();
            if(transition==null){transition=GatewayImportTransition.RecoverNative(store);transition.Recover();}
            string image;GatewayImportTransitionPlan plan=transition.RecoveredPlan(out image);
            if(files==null)files=new NativePublicationRecoveryFiles(plan);GatewayPublicationRecoverySnapshot result=files.Capture(plan,image);
            string freshImage;plan.AssertSame(transition.RecoveredPlan(out freshImage));if(image!=freshImage || plan.Classify(store.Read())!=plan.Classify(GatewayRecordCodec.Decode(result.Main)))throw new OwnerFailure("GW_PUBLICATION_RECOVERY_DRIFT");return result;
        }
        public void Dispose(){if(closed)return;if(files!=null)files.Dispose();if(transition!=null)transition.Dispose();closed=true;}
    }
    internal sealed class NativePublicationRecoveryFiles : IDisposable
    {
        private readonly string root=GatewayPublicationHold.Root,mainRoot=NativeGatewayStore.StateRoot,walPath,stagePath,mainPath;
        private GatewayPathCustody parent,mainParent;private SafeFileHandle directory,mainDirectory,reservation;private ReadFile wal,main,stage;private string directoryId,mainDirectoryId,reservationId;private bool begun,closed,stagePresent;
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]private static extern uint GetFileAttributesW(string path);
        internal NativePublicationRecoveryFiles(GatewayImportTransitionPlan plan)
        {string name=plan.InstallationId+"."+plan.OperationId;walPath=Path.Combine(root,name+".authorized");stagePath=Path.Combine(root,name+".state");mainPath=Path.Combine(mainRoot,"installation.state");}
        private static SafeFileHandle Open(string path,uint access,uint share,bool isDirectory)
        {SafeFileHandle h=GatewayStageNative.CreateFileW(path,access,share,IntPtr.Zero,3,isDirectory?0x02200000u:0x08200000u,IntPtr.Zero);if(h.IsInvalid){h.Dispose();throw new OwnerFailure("GW_PUBLICATION_RECOVERY_OPEN");}return h;}
        private static void Acl(string path,bool isDirectory)
        {FileSystemSecurity a=isDirectory?(FileSystemSecurity)Directory.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access):File.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access);byte[] bytes=a.GetSecurityDescriptorBinaryForm();GatewayPathCustody.AssertPrivate(bytes,isDirectory);if((new RawSecurityDescriptor(bytes,0).ControlFlags&ControlFlags.DiscretionaryAclProtected)==0)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_ACL");}
        private static bool StageExists(string path)
        {uint attributes=GetFileAttributesW(path);int error=Marshal.GetLastWin32Error();if(attributes==UInt32.MaxValue){if(error==2)return false;throw new OwnerFailure("GW_PUBLICATION_RECOVERY_ABSENCE");}if((attributes&0x410)!=0)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_STAGE");return true;}
        private void Namespace()
        {int count=0;foreach(string path in Directory.EnumerateFileSystemEntries(root)){if(++count>(stagePresent?3:2) || (path!=Path.Combine(root,".publication.lock") && path!=walPath && !(stagePresent && path==stagePath)))throw new OwnerFailure("GW_PUBLICATION_RECOVERY_NAMESPACE");}if(count!=(stagePresent?3:2) || StageExists(stagePath)!=stagePresent)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_NAMESPACE");}
        private void Begin()
        {
            if(begun || closed)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_USED");begun=true;parent=new GatewayPathCustody(root,true,true);mainParent=new GatewayPathCustody(mainRoot,true,true);
            directory=Open(root,0x20080,3,true);directoryId=GatewayStageNative.Identity(directory,true);mainDirectory=Open(mainRoot,0x20080,3,true);mainDirectoryId=GatewayStageNative.Identity(mainDirectory,true);Acl(root,true);Acl(mainRoot,true);
            string lockPath=Path.Combine(root,".publication.lock");reservation=Open(lockPath,0x80020080,0,false);reservationId=GatewayStageNative.Identity(reservation,false);Acl(lockPath,false);WorkerNative.FileInformation f;if(!GatewayStageNative.GetFileInformationByHandle(reservation,out f) || f.SizeHigh!=0 || f.SizeLow!=0)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_LOCK");
            stagePresent=StageExists(stagePath);Namespace();wal=new ReadFile(walPath,GatewayImportTransition.MaximumBytes-64);main=new ReadFile(mainPath,32768);if(stagePresent)stage=new ReadFile(stagePath,32768);
        }
        private void Check()
        {
            if(closed || directory==null || GatewayStageNative.Identity(directory,true)!=directoryId || GatewayStageNative.Identity(mainDirectory,true)!=mainDirectoryId)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_CUSTODY");
            WorkerNative.FileInformation f;if(reservation==null || GatewayStageNative.Identity(reservation,false)!=reservationId || !GatewayStageNative.GetFileInformationByHandle(reservation,out f) || f.SizeHigh!=0 || f.SizeLow!=0)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_LOCK");Acl(Path.Combine(root,".publication.lock"),false);
            using(SafeFileHandle fresh=Open(root,0x20080,3,true))if(GatewayStageNative.Identity(fresh,true)!=directoryId)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_IDENTITY");
            using(SafeFileHandle fresh=Open(mainRoot,0x20080,3,true))if(GatewayStageNative.Identity(fresh,true)!=mainDirectoryId)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_IDENTITY");Acl(root,true);Acl(mainRoot,true);Namespace();
        }
        internal GatewayPublicationRecoverySnapshot Capture(GatewayImportTransitionPlan plan,string image)
        {if(!begun)Begin();Check();byte[] authorization=wal.Read(),current=main.Read(),staged=stage==null?null:stage.Read();Check();GatewayPublicationRecoverySnapshot result=new GatewayPublicationRecoverySnapshot(plan,image,directoryId,mainDirectoryId,main.Identity,current,stage==null?null:stage.Identity,staged,authorization);Check();return result;}
        public void Dispose(){if(closed)return;if(stage!=null)stage.Dispose();if(main!=null)main.Dispose();if(wal!=null)wal.Dispose();if(mainDirectory!=null)mainDirectory.Dispose();if(directory!=null)directory.Dispose();if(mainParent!=null)mainParent.Dispose();if(parent!=null)parent.Dispose();if(reservation!=null)reservation.Dispose();closed=true;}
        private sealed class ReadFile : IDisposable
        {
            private readonly string path;private readonly int bound;private SafeFileHandle handle;private FileStream stream;internal string Identity{get;private set;}private bool begun,closed;
            // Pure construction: the outer owner retains this object before
            // any fallible open, metadata or stream operation can occur.
            internal ReadFile(string file,int maximum){path=file;bound=maximum;}
            private void Begin()
            {
                if(begun || closed)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_USED");begun=true;
                handle=Open(path,0x80020080,1,false);Identity=GatewayStageNative.Identity(handle,false);Acl(path,false);stream=new FileStream(handle,FileAccess.Read,4096,false);
            }
            internal byte[] Read()
            {
                if(!begun)Begin();if(closed || stream==null || GatewayStageNative.Identity(handle,false)!=Identity)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_CUSTODY");Acl(path,false);byte[] bytes=GatewayPublicationFileWrite.Read(stream,bound);
                using(SafeFileHandle fresh=Open(path,0x80020080,1,false)){if(GatewayStageNative.Identity(fresh,false)!=Identity)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_IDENTITY");using(FileStream input=new FileStream(fresh,FileAccess.Read,4096,false))if(!GatewayImportAttemptLog.Equal(bytes,GatewayPublicationFileWrite.Read(input,bound)))throw new OwnerFailure("GW_PUBLICATION_RECOVERY_READBACK");}if(GatewayStageNative.Identity(handle,false)!=Identity)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_IDENTITY");Acl(path,false);return bytes;
            }
            public void Dispose(){if(closed)return;if(stream!=null)stream.Dispose();if(handle!=null)handle.Dispose();closed=true;}
        }
    }
}
