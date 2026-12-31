// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Security.AccessControl;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    internal interface IInitializationKeyRecoveryBackend : IDisposable
    {
        void AssertIntent(GatewayImportAttemptPlan plan);
        byte[] OpenHistory(GatewayImportAttemptPlan plan);
        void VerifyHistory(byte[] expected);
        byte[] OpenEnvelope(GatewayInitializationKeyPlan plan);
        void VerifyEnvelope(byte[] expected);
    }
    // Read-only recovery of the ORIGINAL pending plan. This is not a completed
    // lifecycle binding, key getter, initialization replay or Linux stop proof.
    internal sealed class GatewayInitializationKeyRecovery : IDisposable
    {
        internal sealed class Receipt
        {
            internal readonly string HistorySha256,EnvelopeSha256,Generation,Phase;
            internal Receipt(string history,string envelope,string generation,string phase)
            {HistorySha256=history;EnvelopeSha256=envelope;Generation=generation;Phase=phase;}
        }
        private readonly object gate=new object();
        private readonly GatewayRecord original;
        private readonly GatewayImportAttemptPlan plan;
        private readonly IInitializationKeyRecoveryBackend backend;
        private readonly IInitializationKeyCrypto crypto;
        private GatewayInitializationKeyPlan keyPlan;
        private byte[] history,envelope;
        private bool used,closed;private string state="new";
        internal string State {get{lock(gate)return state;}}
        internal GatewayInitializationKeyRecovery(GatewayRecord intent,IInitializationKeyRecoveryBackend platform,IInitializationKeyCrypto protector)
        {
            if(intent==null || platform==null || protector==null)throw new OwnerFailure("GW_KEY_RECOVERY_ARGUMENT");
            original=new GatewayImportInputPlan(intent).Record;plan=new GatewayImportAttemptPlan(original);backend=platform;crypto=protector;
        }
        internal static GatewayInitializationKeyRecovery OpenNative(NativeGatewayStore store)
        {
            if(store==null)throw new OwnerFailure("GW_KEY_RECOVERY_STORE");
            return new GatewayInitializationKeyRecovery(store.Read(),new NativeInitializationKeyRecoveryBackend(store),new NativeInitializationKeyCrypto());
        }
        private GatewayImportAttemptFrame Inspect()
        {
            GatewayImportAttemptFrame frame=GatewayImportHistory.Inspect(history,plan);
            if(frame.Phase!="initialize-intent" && frame.Phase!="initialized")throw new OwnerFailure("GW_KEY_RECOVERY_PHASE");
            return frame;
        }
        private void Check()
        {
            if(closed || state=="blocked" || state=="closing")throw new OwnerFailure("GW_KEY_RECOVERY_CLOSED");
            backend.AssertIntent(plan);GatewayImportAttemptFrame frame=Inspect();
            if(frame.KeyGeneration!=keyPlan.Generation || frame.KeyEnvelopeSha256!=GatewayImportAttemptPlan.Hash(envelope))throw new OwnerFailure("GW_KEY_RECOVERY_BINDING");
            GatewayInitializationKeyEnvelope.Decode(keyPlan,envelope);
            backend.VerifyHistory((byte[])history.Clone());backend.VerifyEnvelope((byte[])envelope.Clone());backend.AssertIntent(plan);
        }
        internal Receipt Verify()
        {
            lock(gate)
            {
                if(used || closed || state!="new")throw new OwnerFailure("GW_KEY_RECOVERY_USED");used=true;byte[] key=null;
                try
                {
                    backend.AssertIntent(plan);byte[] read=backend.OpenHistory(plan);
                    if(read==null || read.Length<1 || read.Length>GatewayImportAttemptLog.MaximumBytes)throw new OwnerFailure("GW_KEY_RECOVERY_BOUNDS");history=(byte[])read.Clone();
                    GatewayImportAttemptFrame frame=Inspect();backend.VerifyHistory((byte[])history.Clone());backend.AssertIntent(plan);
                    keyPlan=new GatewayInitializationKeyPlan(original,frame.KeyGeneration);read=backend.OpenEnvelope(keyPlan);
                    if(read==null || read.Length<1 || read.Length>GatewayInitializationKeyEnvelope.MaximumBytes)throw new OwnerFailure("GW_KEY_RECOVERY_BOUNDS");envelope=(byte[])read.Clone();Check();
                    key=crypto.Unprotect(GatewayInitializationKeyEnvelope.Decode(keyPlan,envelope),keyPlan.Entropy());
                    if(key==null || key.Length!=16)throw new OwnerFailure("GW_KEY_RECOVERY_VALUE");int nonzero=0;foreach(byte value in key)nonzero|=value;if(nonzero==0)throw new OwnerFailure("GW_KEY_RECOVERY_VALUE");
                    Check();state="verified";return new Receipt(GatewayImportAttemptPlan.Hash(history),GatewayImportAttemptPlan.Hash(envelope),frame.KeyGeneration,frame.Phase);
                }
                catch{state="blocked";throw new OwnerFailure("GW_KEY_RECOVERY_BLOCKED");}
                finally{if(key!=null)Array.Clear(key,0,key.Length);}
            }
        }
        // Metadata receipt is historical only. Custody must remain held; no
        // caller is authorized to start, initialize, remove or clear history.
        internal sealed class InitializedSources
        {
            private readonly GatewayInitializationKeyRecovery owner;
            private readonly NativeGatewayStore store;
            private readonly GatewayCoreLifetimeChannel.NativeClaim core;
            private readonly bool removal;
            internal readonly GatewayImportStopPlan Plan;
            private InitializedSources(GatewayInitializationKeyRecovery actual,NativeGatewayStore state,GatewayCoreLifetimeChannel.NativeClaim claim,bool interrupted)
            {owner=actual;store=state;core=claim;removal=interrupted;Plan=Stopped(actual.original);Check();}
            private GatewayImportStopPlan Stopped(GatewayRecord pending)
            {return removal?GatewayImportStopPlan.ForRemoval(pending,owner.history):new GatewayImportStopPlan(pending,owner.history);}
            internal void Check()
            {
                lock(owner.gate){
                    if(owner.state!="verified" || owner.closed || !(owner.backend is NativeInitializationKeyRecoveryBackend) || !(owner.crypto is NativeInitializationKeyCrypto))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_NATIVE_SOURCES");
                    core.Check();store.RequireForwardCore();owner.Check();Plan.AssertSame(Stopped(store.Read()));core.Check();
                }
            }
            // Only a real held native reader can mint this capture; fake
            // backend/crypto fixtures cannot convert a receipt into authority.
            internal static InitializedSources Capture(GatewayInitializationKeyRecovery actual,NativeGatewayStore state,GatewayCoreLifetimeChannel.NativeClaim claim,bool interrupted)
            {
                if(actual==null || state==null || claim==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_NATIVE_SOURCES");
                lock(actual.gate){claim.Check();if(!Object.ReferenceEquals(state.RequireForwardCore(),claim) || actual.state!="verified" || actual.closed || !(actual.backend is NativeInitializationKeyRecoveryBackend) || !(actual.crypto is NativeInitializationKeyCrypto))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_NATIVE_SOURCES");
                    NativeInitializationKeyRecoveryBackend native=(NativeInitializationKeyRecoveryBackend)actual.backend;native.AssertStore(state);actual.Check();if(!interrupted && actual.Inspect().Phase!="initialized")throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_PHASE");return new InitializedSources(actual,state,claim,interrupted);}
            }
        }
        internal InitializedSources CaptureInitialized(NativeGatewayStore state,GatewayCoreLifetimeChannel.NativeClaim claim,bool interrupted)
        {return InitializedSources.Capture(this,state,claim,interrupted);}
        public void Dispose(){lock(gate){if(closed)return;state="closing";backend.Dispose();closed=true;state="closed";}}
    }
    // Both files and their fixed reservation locks are OPEN_EXISTING. Missing
    // history/locks, unknown namespaces or prior incomplete phases stay HOLD.
    internal sealed class NativeInitializationKeyRecoveryBackend : IInitializationKeyRecoveryBackend
    {
        private readonly NativeGatewayStore store;
        private RecoveryFile history,envelope;private bool usedHistory,usedEnvelope,closed;
        internal NativeInitializationKeyRecoveryBackend(NativeGatewayStore state){store=state;}
        internal void AssertStore(NativeGatewayStore actual){if(closed || !Object.ReferenceEquals(store,actual))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_NATIVE_SOURCES");}
        public void AssertIntent(GatewayImportAttemptPlan plan)
        {
            if(closed)throw new OwnerFailure("GW_KEY_RECOVERY_CLOSED");new NativeOwnerPlatform().AssertHelper();GatewayRecord current=store.Read();plan.Assert(current);
            GatewayBuildIdentity build=GatewayBuildIdentity.Current();if(build.Commit!=plan.Commit || build.Tree!=plan.Tree)throw new OwnerFailure("GW_KEY_RECOVERY_BUILD");
            GatewayProvision.AssertOwner(current);new NativeOwnerPlatform().ValidateProfile(current.Profile,current.OwnerSid);if(history!=null)history.Check();if(envelope!=null)envelope.Check();
        }
        public byte[] OpenHistory(GatewayImportAttemptPlan plan)
        {
            if(usedHistory || closed)throw new OwnerFailure("GW_KEY_RECOVERY_USED");usedHistory=true;AssertIntent(plan);
            history=new RecoveryFile(NativeGatewayImportAttemptBackend.Root,".attempt.lock",plan.InstallationId+"."+plan.OperationId+".attempt",GatewayImportAttemptLog.MaximumBytes);
            return history.Open();
        }
        public byte[] OpenEnvelope(GatewayInitializationKeyPlan plan)
        {
            if(!usedHistory || usedEnvelope || closed)throw new OwnerFailure("GW_KEY_RECOVERY_USED");usedEnvelope=true;AssertIntent(plan.Import);
            envelope=new RecoveryFile(NativeInitializationKeyBackend.Root,".key.lock",plan.Import.InstallationId+"."+plan.Generation+".key",GatewayInitializationKeyEnvelope.MaximumBytes);
            return envelope.Open();
        }
        public void VerifyHistory(byte[] expected){if(closed || history==null)throw new OwnerFailure("GW_KEY_RECOVERY_CLOSED");history.Verify(expected);}
        public void VerifyEnvelope(byte[] expected){if(closed || envelope==null)throw new OwnerFailure("GW_KEY_RECOVERY_CLOSED");envelope.Verify(expected);}
        public void Dispose(){if(closed)return;if(envelope!=null)envelope.Dispose();if(history!=null)history.Dispose();closed=true;}
        internal sealed class RecoveryFile : IDisposable
        {
            private readonly string root,lockName,path;private readonly int maximum;
            private GatewayPathCustody parent;private SafeFileHandle directory,reservation,handle;private FileStream file;
            private string directoryId,fileId;private bool used,closed;
            internal RecoveryFile(string directoryPath,string reservationName,string name,int bound)
            {root=directoryPath;lockName=reservationName;path=Path.Combine(root,name);maximum=bound;GatewayPath.AssertAbsolute(path);}
            private static SafeFileHandle Existing(string name,uint access,uint share,bool directory)
            {
                SafeFileHandle result=GatewayStageNative.CreateFileW(name,access,share,IntPtr.Zero,3,directory?0x02200000u:0x08200000u,IntPtr.Zero);
                if(result.IsInvalid){result.Dispose();throw new OwnerFailure("GW_KEY_RECOVERY_OPEN");}return result;
            }
            private static void Acl(string name,bool directory)
            {
                FileSystemSecurity security=directory?(FileSystemSecurity)Directory.GetAccessControl(name,AccessControlSections.Owner|AccessControlSections.Access):File.GetAccessControl(name,AccessControlSections.Owner|AccessControlSections.Access);
                byte[] bytes=security.GetSecurityDescriptorBinaryForm();GatewayPathCustody.AssertPrivate(bytes,directory);
                if((new RawSecurityDescriptor(bytes,0).ControlFlags&ControlFlags.DiscretionaryAclProtected)==0)throw new OwnerFailure("GW_KEY_RECOVERY_ACL");
            }
            internal byte[] Open()
            {
                if(used || closed)throw new OwnerFailure("GW_KEY_RECOVERY_USED");used=true;parent=new GatewayPathCustody(root,true,true);
                directory=Existing(root,0x20080,3,true);directoryId=GatewayStageNative.Identity(directory,true);Acl(root,true);
                reservation=Existing(Path.Combine(root,lockName),0x80020080,0,false);GatewayStageNative.Identity(reservation,false);Acl(Path.Combine(root,lockName),false);
                WorkerNative.FileInformation info;if(!GatewayStageNative.GetFileInformationByHandle(reservation,out info) || info.SizeHigh!=0 || info.SizeLow!=0)throw new OwnerFailure("GW_KEY_RECOVERY_LOCK");
                handle=Existing(path,0x80020080,1,false);fileId=GatewayStageNative.Identity(handle,false);file=new FileStream(handle,FileAccess.Read,4096,false);Check();byte[] bytes=Read(file);Check();return bytes;
            }
            internal void Check()
            {
                if(closed || file==null || GatewayStageNative.Identity(directory,true)!=directoryId || GatewayStageNative.Identity(handle,false)!=fileId)throw new OwnerFailure("GW_KEY_RECOVERY_CUSTODY");
                using(SafeFileHandle fresh=Existing(root,0x20080,3,true))if(GatewayStageNative.Identity(fresh,true)!=directoryId)throw new OwnerFailure("GW_KEY_RECOVERY_DIRECTORY");Acl(root,true);Acl(path,false);
                int count=0;bool found=false,locked=false;
                foreach(string entry in Directory.EnumerateFileSystemEntries(root))
                {if(++count>2)throw new OwnerFailure("GW_KEY_RECOVERY_NAMESPACE");if(entry==path)found=true;else if(entry==Path.Combine(root,lockName))locked=true;else throw new OwnerFailure("GW_KEY_RECOVERY_NAMESPACE");}
                if(!found || !locked || count!=2)throw new OwnerFailure("GW_KEY_RECOVERY_NAMESPACE");
            }
            private byte[] Read(FileStream input)
            {
                if(input.Length<1 || input.Length>maximum)throw new OwnerFailure("GW_KEY_RECOVERY_BOUNDS");byte[] bytes=new byte[(int)input.Length];input.Position=0;int offset=0;
                while(offset<bytes.Length){int count=input.Read(bytes,offset,bytes.Length-offset);if(count==0)throw new OwnerFailure("GW_KEY_RECOVERY_READ");offset+=count;}return bytes;
            }
            internal void Verify(byte[] expected)
            {
                Check();using(SafeFileHandle fresh=Existing(path,0x80020080,1,false))
                {
                    if(GatewayStageNative.Identity(fresh,false)!=fileId)throw new OwnerFailure("GW_KEY_RECOVERY_IDENTITY");
                    using(FileStream input=new FileStream(fresh,FileAccess.Read,4096,false))if(!GatewayImportAttemptLog.Equal(Read(input),expected) || GatewayStageNative.Identity(fresh,false)!=fileId)throw new OwnerFailure("GW_KEY_RECOVERY_READBACK");
                }
                Check();
            }
            public void Dispose(){if(closed)return;if(file!=null)file.Dispose();if(handle!=null)handle.Dispose();if(directory!=null)directory.Dispose();if(parent!=null)parent.Dispose();if(reservation!=null)reservation.Dispose();closed=true;}
        }
    }
}
