// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    internal interface IRuntimeAuditSource : IDisposable
    {
        GatewayRecord ReadActual();GatewayRuntimeAudit Capture();
        void WithClaim(object claim,Action action);void CloseClaim(object claim);
    }
    // A distinct historical-audit reader, never an exact-old-main reader with
    // weakened checks. Holds audit dependencies, not the evolving main leaf.
    internal sealed class NativeRuntimeAuditReader : IRuntimeAuditSource
    {
        private readonly object gate=new object();private readonly GatewayPublicationReservation reservation=new GatewayPublicationReservation();
        internal readonly NativeGatewayStore Store;
        private NativeRetirementSlot journal;private readonly NativeRetirementSlot[] slots=new NativeRetirementSlot[5];private WitnessFiles witness;private bool begun,closed;
        private string planHash,journalHash;private AuditFile mainCapture;
        internal NativeRuntimeAuditReader(NativeGatewayStore store){if(store==null)throw new OwnerFailure("GW_RUNTIME_AUDIT_ARGUMENT");Store=store;}
        public void WithClaim(object claim,Action action){reservation.Use(gate,claim,AssertOpen,action);}
        internal bool Uses(object claim){return reservation.Uses(claim);}
        private void AssertOpen(){if(closed)throw new OwnerFailure("GW_RUNTIME_AUDIT_CLOSED");}
        public GatewayRecord ReadActual()
        {lock(gate){reservation.AssertAccess();AssertOpen();new NativeOwnerPlatform().AssertHelper();OpenMainCapture();GatewayRecord actual=GatewayRecordCodec.Decode(mainCapture.Read());mainCapture.Check();CloseMainCapture();return actual;}}
        private void Begin(GatewayRecord current)
        {
            if(begun)throw new OwnerFailure("GW_RUNTIME_AUDIT_USED");begun=true;
            GatewayRetirementAcquisition.Acquire(delegate{journal=new NativeRetirementSlot(5);journal.Begin();},delegate(int i){slots[i]=new NativeRetirementSlot(i);slots[i].Begin();},delegate{witness=new WitnessFiles(current.InstallationId);witness.Begin();});
            byte[] clear=null;
            try{clear=new NativeImportTransitionCrypto().Unprotect(witness.Read(),GatewayCommittedRecord.Entropy(current));GatewayCommittedRecord historical=GatewayCommittedRecord.Decode(clear);GatewayRuntimeAudit.AssertWitnessName(historical,witness.Name);for(int i=0;i<5;i++)slots[i].Bind(GatewayRetirementFormat.Name(i,historical));journal.Bind(historical.Installation+"."+historical.Operation+".retirement");}
            finally{if(clear!=null)Array.Clear(clear,0,clear.Length);}
        }
        public GatewayRuntimeAudit Capture()
        {
            lock(gate)
            {
                reservation.AssertAccess();AssertOpen();new NativeOwnerPlatform().AssertHelper();NativeGatewayStore.AssertRuntimeNamespace();
                OpenMainCapture();
                {
                    GatewayRecord current=GatewayRecordCodec.Decode(mainCapture.Read());if(!begun)Begin(current);
                    if(current.MachineSid!=new NativeOwnerPlatform().MachineSid())throw new OwnerFailure("GW_RUNTIME_AUDIT_MACHINE");
                    GatewayRetirementObservation[] leaves=new GatewayRetirementObservation[5];for(int i=0;i<5;i++)leaves[i]=slots[i].Observe(i);
                    byte[] image=journal.ReadRequired(),cipher=witness.Read();GatewayRuntimeAudit result=new GatewayRuntimeAudit(current,GatewayBuildIdentity.Current(),witness.MainRootId,witness.RootId,witness.FileId,cipher,image,leaves,new NativeImportTransitionCrypto());
                    if(planHash!=null && (planHash!=result.Plan.Digest || journalHash!=result.JournalSha256))throw new OwnerFailure("GW_RUNTIME_AUDIT_DRIFT");
                    for(int i=0;i<5;i++)leaves[i].AssertSame(slots[i].Observe(i));if(!GatewayImportAttemptLog.Equal(image,journal.ReadRequired()) || !GatewayImportAttemptLog.Equal(cipher,witness.Read()) || !GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(current),mainCapture.Read()))throw new OwnerFailure("GW_RUNTIME_AUDIT_DRIFT");
                    mainCapture.Check();NativeGatewayStore.AssertRuntimeNamespace();CloseMainCapture();planHash=result.Plan.Digest;journalHash=result.JournalSha256;return result;
                }
            }
        }
        private void OpenMainCapture(){if(mainCapture!=null)throw new OwnerFailure("GW_RUNTIME_AUDIT_CAPTURE_RETAINED");mainCapture=new AuditFile(Path.Combine(NativeGatewayStore.StateRoot,"installation.state"),32768);}
        private void CloseMainCapture(){if(mainCapture!=null){mainCapture.Dispose();mainCapture=null;}}
        private void CloseCore(){if(closed)return;CloseMainCapture();if(witness!=null)witness.Dispose();for(int i=4;i>=0;i--)if(slots[i]!=null)slots[i].Dispose();if(journal!=null)journal.Dispose();closed=true;}
        public void CloseClaim(object claim){reservation.Close(gate,claim,CloseCore);}
        public void Dispose(){lock(gate){if(closed)return;reservation.AssertOrdinaryClose();CloseCore();}}
        private static SafeFileHandle Open(string path,uint access,uint share,bool directory)
        {SafeFileHandle h=GatewayStageNative.CreateFileW(path,access,share,IntPtr.Zero,3,directory?0x02200000u:0x08200000u,IntPtr.Zero);if(h.IsInvalid){h.Dispose();throw new OwnerFailure("GW_RUNTIME_AUDIT_OPEN");}return h;}
        private sealed class AuditFile : IDisposable
        {
            private readonly string path;private readonly int bound;private GatewayPathCustody ancestry;private SafeFileHandle handle;private FileStream file,freshStream;private SafeFileHandle freshHandle;private string identity,acl;private bool begun,closed;
            internal string Identity{get{return identity;}}
            internal AuditFile(string fixedPath,int limit){path=fixedPath;bound=limit;}
            internal byte[] Read()
            {
                if(!begun){begun=true;ancestry=new GatewayPathCustody(path,false,true);handle=Open(path,0x80020080,1,false);identity=GatewayStageNative.Identity(handle,false);acl=GatewayImportAttemptPlan.Hash(NativeRetirementSlot.Acl(path,false));file=new FileStream(handle,FileAccess.Read,1,false);}
                Check();byte[] bytes=GatewayPublicationFileWrite.Read(file,bound);if(freshHandle!=null || freshStream!=null)throw new OwnerFailure("GW_RUNTIME_AUDIT_CAPTURE_RETAINED");freshHandle=Open(path,0x80020080,1,false);freshStream=new FileStream(freshHandle,FileAccess.Read,1,false);if(GatewayStageNative.Identity(freshHandle,false)!=identity || !GatewayImportAttemptLog.Equal(bytes,GatewayPublicationFileWrite.Read(freshStream,bound)))throw new OwnerFailure("GW_RUNTIME_AUDIT_DRIFT");CloseFresh();Check();return bytes;
            }
            internal void Check()
            {
                if(closed || file==null || handle==null)throw new OwnerFailure("GW_RUNTIME_AUDIT_CLOSED");WorkerNative.FileInformation f;if(!GatewayStageNative.GetFileInformationByHandle(handle,out f))throw new OwnerFailure("GW_RUNTIME_AUDIT_FILE");GatewayRetirementNativeFacts.File(f.Attributes,f.Links,((long)f.SizeHigh<<32)|f.SizeLow,bound,false);GatewayRetirementFileBinding.Assert(identity,GatewayStageNative.Identity(handle,false),acl,GatewayImportAttemptPlan.Hash(NativeRetirementSlot.Acl(path,false)));
            }
            private void CloseFresh(){if(freshStream!=null){freshStream.Dispose();freshStream=null;}if(freshHandle!=null){freshHandle.Dispose();freshHandle=null;}}
            public void Dispose(){if(closed)return;CloseFresh();if(file!=null){file.Dispose();file=null;}if(handle!=null){handle.Dispose();handle=null;}if(ancestry!=null){ancestry.Dispose();ancestry=null;}closed=true;}
        }
        private sealed class WitnessFiles : IDisposable
        {
            private readonly string installation;private GatewayPathCustody parent,mainParent;private SafeFileHandle root,mainRoot,heldLock;private AuditFile leaf;private string rootId,mainRootId,lockId,rootAcl,mainAcl,lockAcl,name;private bool begun,closed;
            internal string Name{get{return name;}}internal string RootId{get{return rootId;}}internal string MainRootId{get{return mainRootId;}}internal string FileId{get{return leaf.Identity;}}
            internal WitnessFiles(string id){installation=id;}
            internal void Begin()
            {
                if(begun || closed)throw new OwnerFailure("GW_RUNTIME_AUDIT_USED");begun=true;parent=new GatewayPathCustody(NativeCommittedFiles.Root,true,true);mainParent=new GatewayPathCustody(NativeGatewayStore.StateRoot,true,true);
                root=Open(NativeCommittedFiles.Root,0x20080,3,true);mainRoot=Open(NativeGatewayStore.StateRoot,0x20080,3,true);heldLock=Open(Path.Combine(NativeCommittedFiles.Root,".committed.lock"),0x80020080,0,false);
                rootId=GatewayStageNative.Identity(root,true);mainRootId=GatewayStageNative.Identity(mainRoot,true);lockId=GatewayStageNative.Identity(heldLock,false);rootAcl=GatewayImportAttemptPlan.Hash(NativeRetirementSlot.Acl(NativeCommittedFiles.Root,true));mainAcl=GatewayImportAttemptPlan.Hash(NativeRetirementSlot.Acl(NativeGatewayStore.StateRoot,true));lockAcl=GatewayImportAttemptPlan.Hash(NativeRetirementSlot.Acl(Path.Combine(NativeCommittedFiles.Root,".committed.lock"),false));
                foreach(string entry in Directory.EnumerateFileSystemEntries(NativeCommittedFiles.Root)){string n=Path.GetFileName(entry);if(n==".committed.lock")continue;if(name!=null)throw new OwnerFailure("GW_RUNTIME_AUDIT_NAMESPACE");NativeCommittedCustody.AssertName(installation,n);name=n;}
                if(name==null)throw new OwnerFailure("GW_RUNTIME_AUDIT_NAMESPACE");leaf=new AuditFile(Path.Combine(NativeCommittedFiles.Root,name),GatewayImportTransition.MaximumBytes-64);Check();
            }
            private void Check()
            {
                if(closed)throw new OwnerFailure("GW_RUNTIME_AUDIT_CLOSED");GatewayRetirementFileBinding.Assert(rootId,GatewayStageNative.Identity(root,true),rootAcl,GatewayImportAttemptPlan.Hash(NativeRetirementSlot.Acl(NativeCommittedFiles.Root,true)));GatewayRetirementFileBinding.Assert(mainRootId,GatewayStageNative.Identity(mainRoot,true),mainAcl,GatewayImportAttemptPlan.Hash(NativeRetirementSlot.Acl(NativeGatewayStore.StateRoot,true)));GatewayRetirementFileBinding.Assert(lockId,GatewayStageNative.Identity(heldLock,false),lockAcl,GatewayImportAttemptPlan.Hash(NativeRetirementSlot.Acl(Path.Combine(NativeCommittedFiles.Root,".committed.lock"),false)));
                WorkerNative.FileInformation f;if(!GatewayStageNative.GetFileInformationByHandle(heldLock,out f))throw new OwnerFailure("GW_RUNTIME_AUDIT_LOCK");GatewayRetirementNativeFacts.File(f.Attributes,f.Links,((long)f.SizeHigh<<32)|f.SizeLow,0,true);
                int count=0;foreach(string entry in Directory.EnumerateFileSystemEntries(NativeCommittedFiles.Root)){if(++count>2 || (Path.GetFileName(entry)!=".committed.lock" && Path.GetFileName(entry)!=name))throw new OwnerFailure("GW_RUNTIME_AUDIT_NAMESPACE");}if(count!=2)throw new OwnerFailure("GW_RUNTIME_AUDIT_NAMESPACE");
            }
            internal byte[] Read(){Check();byte[] bytes=leaf.Read();Check();return bytes;}
            public void Dispose(){if(closed)return;if(leaf!=null)leaf.Dispose();if(root!=null)root.Dispose();if(mainRoot!=null)mainRoot.Dispose();if(parent!=null)parent.Dispose();if(mainParent!=null)mainParent.Dispose();if(heldLock!=null)heldLock.Dispose();closed=true;}
        }
    }
}
