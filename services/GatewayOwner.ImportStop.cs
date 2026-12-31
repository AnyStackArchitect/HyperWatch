// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Text;

namespace HyperWatch.GatewayOwner
{
    // The registered candidate is compatibility metadata, not stopped state.
    // It is never written to the main store and cannot authorize a launch.
    internal sealed class GatewayImportStopPlan
    {
        private readonly GatewayRecord original,candidate;
        internal readonly string HistorySha256,EnvelopeSha256,Generation,Digest;
        internal GatewayRecord Original {get{return original.Copy();}}
        internal GatewayRecord Candidate {get{return candidate.Copy();}}
        internal GatewayImportStopPlan(GatewayRecord pending,byte[] initialized):this(pending,initialized,false){}
        // Removal of a build that stopped inside the initialization step. The
        // history then names the exact registration, directory and disk, but not
        // whether Linux finished. Only the removal owner may use this plan: it
        // proves the stop itself and deletes the disk instead of running it.
        internal static GatewayImportStopPlan ForRemoval(GatewayRecord pending,byte[] history){return new GatewayImportStopPlan(pending,history,true);}
        internal static bool RemovablePhase(string phase){return phase=="initialize-intent" || phase=="initialized";}
        private GatewayImportStopPlan(GatewayRecord pending,byte[] initialized,bool removal)
        {
            if(pending==null || initialized==null)throw new OwnerFailure("GW_IMPORT_STOP_ARGUMENT");
            original=new GatewayImportInputPlan(pending).Record;GatewayImportAttemptPlan plan=new GatewayImportAttemptPlan(original);
            if(initialized.Length<1 || initialized.Length>GatewayImportAttemptLog.MaximumBytes)throw new OwnerFailure("GW_IMPORT_STOP_HISTORY");byte[] bytes=(byte[])initialized.Clone();
            GatewayImportAttemptFrame frame=GatewayImportHistory.Inspect(bytes,plan);if(removal?!RemovablePhase(frame.Phase):frame.Phase!="initialized")throw new OwnerFailure("GW_IMPORT_STOP_PHASE");
            HistorySha256=GatewayImportAttemptPlan.Hash(bytes);EnvelopeSha256=frame.KeyEnvelopeSha256;Generation=frame.KeyGeneration;
            candidate=original.Copy();candidate.Phase="stopped";candidate.Pending="";candidate.OperationId="";candidate.PossiblyRunning=false;
            candidate.Registration=frame.Registration;candidate.Storage=Path.Combine(NativeWslOwnership.StorageRoot,original.InstallationId);candidate.StorageIdentity=frame.StorageIdentity;candidate.DiskIdentity=frame.DiskIdentity;candidate.Validate();
            using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s,new UTF8Encoding(false,true)))
            {w.Write("HyperWatch/import-stop/1.3.7/schema9");w.Write(plan.RecordSha256);w.Write(GatewayImportAttemptPlan.Hash(GatewayRecordCodec.Encode(candidate)));w.Write(HistorySha256);w.Write(EnvelopeSha256);w.Write(Generation);w.Flush();Digest=GatewayImportAttemptPlan.Hash(s.ToArray());}
        }
        internal void AssertSame(GatewayImportStopPlan other)
        {if(other==null || other.Digest!=Digest)throw new OwnerFailure("GW_IMPORT_STOP_BINDING");}
    }
    // A private-constructor native session result. Only this hardwired native
    // factory can issue it; fake orchestration tests cannot mint one. It is NOT
    // a direct store-write capability. The separate publication partial may
    // consume it once for fresh proof and an authorized replacement HOLD.
    internal sealed partial class NativeImportStopReceipt
    {
        private readonly OwnerContext context;private readonly Sources sources;private readonly GatewayImportStopPlan plan;private readonly long generation;
        private NativeImportStopReceipt(OwnerContext owner,Sources held,GatewayImportStopPlan stopped,long epoch)
        {context=owner;sources=held;plan=stopped;generation=epoch;}
        private sealed class Sources
        {
            private readonly NativeGatewayStore store;private readonly GatewayImportOrigin origin;private readonly GatewayImportAttempt history;private readonly GatewayInitializationKey key;
            internal NativeGatewayStore Store{get{return store;}}
            internal GatewayImportOrigin Origin{get{return origin;}}
            internal GatewayImportAttempt History{get{return history;}}
            internal GatewayInitializationKey Key{get{return key;}}
            internal Sources(NativeGatewayStore state,GatewayImportOrigin image,GatewayImportAttempt journal,GatewayInitializationKey envelope){store=state;origin=image;history=journal;key=envelope;}
            internal GatewayImportStopPlan Capture()
            {
                GatewayRecord current=store.Read();GatewayImportAttemptPlan expected=new GatewayImportAttemptPlan(current);expected.Assert(origin.ReadOriginal());
                byte[] bytes=history.ReadInitializedRecord(current);expected.Assert(store.Read());return new GatewayImportStopPlan(current,bytes);
            }
            internal void Check(GatewayImportStopPlan expected){expected.AssertSame(Capture());}
            internal void CheckKey(GatewayImportStopPlan expected)
            {Check(expected);if(key.AssertPendingRecord(expected.Original)!=expected.Generation || key.EnvelopeSha256!=expected.EnvelopeSha256)throw new OwnerFailure("GW_IMPORT_STOP_KEY");Check(expected);}
        }
        internal static NativeImportStopReceipt Confirm(NativeGatewayStore store,OwnerContext context,GatewayImportOrigin origin,GatewayImportAttempt history,GatewayInitializationKey key)
        {
            if(store==null || context==null || origin==null || history==null || key==null)throw new OwnerFailure("GW_IMPORT_STOP_ARGUMENT");
            Sources held=new Sources(store,origin,history,key);GatewayImportStopPlan stopped;
            long epoch=context.ConfirmImportStop(held.Capture,held.Check,new NativeOwnedWslFactory(),out stopped);
            context.AssertImportStop(stopped,epoch,delegate{held.CheckKey(stopped);});return new NativeImportStopReceipt(context,held,stopped,epoch);
        }
        internal void AssertRetainedSession()
        {context.AssertImportStop(plan,generation,delegate{sources.CheckKey(plan);GatewayProvision.AssertNoOwnerProcesses(plan.Original.OwnerSid);});}
    }
    public sealed partial class OwnerContext
    {
        private long importStopGeneration;
        private bool importStopScope,importStopConfirmed;
        private GatewayImportStopPlan importStopPlan;
        private void ImportStopOperationChanged()
        {importStopConfirmed=false;retirementStopConfirmed=false;if(importStopGeneration==Int64.MaxValue)throw new OwnerFailure("GW_IMPORT_STOP_GENERATION");importStopGeneration++;}
        internal long ConfirmImportStop(Func<GatewayImportStopPlan> capture,Action<GatewayImportStopPlan> check,IOwnedWslFactory factory,out GatewayImportStopPlan stopped)
        {
            lock(admission)lock(sync)
            {
                stopped=null;
                if(importPublicationClosing)throw new OwnerFailure("GW_PUBLICATION_CLOSING");
                if(retirementStopAttempted){ImportStopOperationChanged();ownedStopRequired=true;retained=this;throw new OwnerFailure("GW_IMPORT_STOP_CONTEXT_BUSY");}
                if(active!=this || token==null || binding==null || (retained!=null && retained!=this) || capture==null || check==null || factory==null)throw new OwnerFailure("GW_IMPORT_STOP_CONTEXT");
                // A fresh empty platform must not conceal another live worker.
                // Known finite-client cleanup is explicit and retained below.
                if(!importStopScope && (worker!=null || ownership!=null || recovery!=null || ownedStopRequired))throw new OwnerFailure("GW_IMPORT_STOP_CONTEXT_BUSY");
                ImportStopOperationChanged();importStopScope=true;ownedStopRequired=true;
                try
                {
                    if(ownedFactory!=null)
                    {
                        if(ownedFactory.GetType()!=factory.GetType())throw new OwnerFailure("GW_IMPORT_STOP_FACTORY_DRIFT");
                        factory=ownedFactory;
                    }
                    if(control!=null){control.StopAndDispose();control=null;}
                    GatewayImportStopPlan plan=capture();if(plan==null)throw new OwnerFailure("GW_IMPORT_STOP_CAPTURE");
                    WslOwnershipPolicy.AssertBinding(binding,plan.Original.Binding());if(!String.Equals(plan.Original.Profile,ProfileDirectory,StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_IMPORT_STOP_PROFILE");
                    if(importStopPlan!=null)importStopPlan.AssertSame(plan);else importStopPlan=plan;
                    StopExactOwnedRecord(plan.Candidate,factory,delegate{check(plan);});ownedStopRequired=false;importStopConfirmed=true;retained=null;stopped=importStopPlan;return importStopGeneration;
                }
                catch{importStopConfirmed=false;ownedStopRequired=true;retained=this;throw new OwnerRecoveryRequired(this);}
            }
        }
        private void StopExactOwnedRecord(GatewayRecord authority,IOwnedWslFactory factory,Action check)
        {
            authority.Validate();WslOwnershipPolicy.AssertBinding(binding,authority.Binding());if(!String.Equals(authority.Profile,ProfileDirectory,StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_IMPORT_STOP_PROFILE");
            ownedRecord=authority.Copy();ownedFactory=factory;custody.Check();check();
            if(ownership==null)ownership=factory.Open(ownedRecord.Copy());
            ownership.AssertBinding(binding);
            if(worker==null)
            {
                if(recovery!=null){recovery.Dispose();recovery=null;}
                IWorkerPlatform platform=factory.Worker(ownership,binding);IRecoveryWorkerPlatform adapter=platform as IRecoveryWorkerPlatform;if(adapter==null)throw new OwnerFailure("GW_RECOVERY_WORKER");
                recovery=new RecoveryControl(binding,token,ownerFacts,custody,ProfileDirectory,Environment.GetFolderPath(Environment.SpecialFolder.System),factory.Controls(ownership),30000);
                worker=new OwnerWorker(platform,30000,true);adapter.BindRecovery(recovery);
            }
            // Never Start/Prepare/Resume the ordinary worker. This uses
            // only the existing shutdown and independent WSL proof path.
            recovery.RecoverClientCleanup();
            worker.StopAndDispose();worker=null;
            if(recovery!=null){recovery.Dispose();recovery=null;}
            NativeWslOwnership nativeOwnership=ownership as NativeWslOwnership;
            if(nativeOwnership!=null)nativeOwnership.RestoreMountAfterStop(delegate{custody.Check();check();GatewayProvision.AssertNoOwnerProcesses(authority.OwnerSid);});
            ownership.Check();custody.Check();check();
        }
        internal void AssertImportStop(GatewayImportStopPlan plan,long generation,Action check)
        {
            lock(admission)lock(sync)
            {
                // Terminal cleanup cannot reopen stop authority after source closure.
                if(importPublicationClosing)throw new OwnerFailure("GW_IMPORT_STOP_PROOF_REJECTED");
                try
                {
                    if(active!=this || retained!=null || token==null || profile==null || !importStopScope || !importStopConfirmed || generation!=importStopGeneration || importStopPlan==null || ownedStopRequired || worker!=null || control!=null || recovery!=null || ownership==null || check==null)throw new OwnerFailure("GW_IMPORT_STOP_PROOF");
                    importStopPlan.AssertSame(plan);custody.Check();ownership.Check();check();custody.Check();ownership.Check();
                }
                catch
                {
                    if(token!=null){ImportStopOperationChanged();ownedStopRequired=true;retained=this;}
                    throw new OwnerFailure("GW_IMPORT_STOP_PROOF_REJECTED");
                }
            }
        }
    }
}
