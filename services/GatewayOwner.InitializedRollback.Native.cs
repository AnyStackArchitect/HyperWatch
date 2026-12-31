// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Diagnostics;
using System.Security;
using System.Security.AccessControl;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    public sealed partial class OwnerContext
    {
        // A third native owner, disjoint from the live import session and an
        // admitted runtime. The HostRuntime retains it before Run opens sources.
        internal sealed class NativeInitializedRollback:IDisposable,IGatewayRemovalTransaction
        {
            private static NativeInitializedRollback current;
            private readonly GatewayCoreLifetimeChannel.NativeClaim core;
            private readonly string bundleDigest;
            private readonly Stopwatch clock=Stopwatch.StartNew();
            private readonly GatewayRemovalTransaction transaction=new GatewayRemovalTransaction();
            private NativeGatewayStore store;private GatewayBundleLease bundle;private GatewayImportOrigin origin;
            private GatewayInitializationKeyRecovery key;private GatewayInitializationKeyRecovery.InitializedSources sources;
            private OwnerContext context;private GatewayRecord original,record;private GatewayImportStopPlan stopPlan;private long stopGeneration;
            private NativeInitializedRollbackJournal journal;private GatewayInitializedRollbackPlan plan;
            private NativeWslRegistration registration;private WslRemovalStorageCustody storage;
            private NativeInitializedRollbackArchive archive;private GatewayImportDeadline deadline;
            private bool stopped,unregistered,ownerRemoved,closed,complete,allowOwnerTeardown,archiveClosing;
            private GatewayBundleEntry[] archiveBundle;
            private GatewayInitializedArchiveReceipt closingArchiveReceipt;
            private bool initialized,continuingAbsentPrefix,continuingOwnerPresentPrefix,continuingArchivePrefix;
            // An administrator's removal also takes a build that stopped inside
            // the initialization step. Core's own startup never does.
            private bool interrupted;
            // Set for a removal that Setup asked for. Only that one may continue
            // a rollback that stopped between deletions.
            private readonly bool removal;
            // Set instead of the key recovery when the build stopped before that
            // step. Nothing is unregistered then: the only registration there
            // can be belongs to the gateway account and goes with its profile.
            private NativeInterruptedImportSources early;private NativeInterruptedImportStorage earlyStorage;
            private NativeInitializedRollbackEvidence retainedEvidence;
            private ProfileRemovalCustody reconciledProfile;
            internal static bool BlocksOrdinaryAdmission{get{return current!=null && !current.allowOwnerTeardown;}}
            private NativeInitializedRollback(GatewayCoreLifetimeChannel.NativeClaim actual,string digest,bool requested){core=actual;bundleDigest=digest;interrupted=requested;removal=requested;}
            internal static NativeInitializedRollback Reserve(GatewayCoreLifetimeChannel.NativeClaim actual,string digest,bool removal=false)
            {
                if(actual==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_NATIVE_CLAIM");actual.Check();GatewayBundleManifest.Digest(digest);
                lock(admission){new NativeOwnerPlatform().AssertHelper();AssertNoOwnerContext();
                    if(current!=null || tearingDown)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_ACTIVE");
                    NativeInitializedRollback owner=new NativeInitializedRollback(actual,digest,removal);current=owner;return owner;}
            }
            private void Fence()
            {
                new NativeOwnerPlatform().AssertHelper();if(closed || !Object.ReferenceEquals(current,this) || clock.ElapsedMilliseconds>=660000 || !clock.IsRunning)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_NATIVE_CLAIM");core.Check();
                GatewayBuildIdentity build=GatewayBuildIdentity.Current();if(original!=null && (original.SourceCommit!=build.Commit || original.SourceTree!=build.Tree || original.MachineSid!=new NativeOwnerPlatform().MachineSid()))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_BUILD");
                if(journal!=null){if(archiveClosing)journal.AssertHoldReservation();else journal.Check();}
                if(store!=null && original!=null){byte[] actual=GatewayRecordCodec.Encode(store.Read());
                    bool same=GatewayImportAttemptLog.Equal(actual,GatewayRecordCodec.Encode(original));
                    if(!same && plan!=null && journal!=null && (int)journal.Phase>=(int)GatewayInitializedRollbackPhase.OwnerRemoved)same=GatewayImportAttemptLog.Equal(actual,GatewayRecordCodec.Encode(plan.RemovedRecord()));
                    if(!same)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_MAIN_DRIFT");}
            }
            private void Sources()
            {
                Fence();if((sources==null && early==null) || origin==null || original==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_NATIVE_SOURCES");
                new GatewayImportAttemptPlan(original).Assert(store.Read());new GatewayImportAttemptPlan(original).Assert(origin.ReadOriginal());if(early!=null)early.Check();else sources.Check();bundle.Check();Fence();
            }
            internal void Run()
            {using(core.Enter())lock(admission){Fence();AssertExclusiveInstalledSource();if(continuingArchivePrefix){RemoveRemainingOwner();archive=new NativeInitializedRollbackArchive(this);archive.Run();complete=true;}else if(continuingAbsentPrefix)ResumeObservedAbsentOwnerPrefix();else if(continuingOwnerPresentPrefix)ResumeOriginalOwnerPrefix();else transaction.Run(this);if(!complete)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_INCOMPLETE");}}
            internal GatewayRecord Original{get{Fence();return original.Copy();}}
            internal GatewayRecord Record{get{Fence();return record.Copy();}}
            internal GatewayCoreLifetimeChannel.NativeClaim Core{get{Fence();return core;}}
            internal GatewayImportDeadline Deadline{get{Fence();if(deadline==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_DEADLINE");return deadline;}}
            internal bool Completed{get{return complete;}}
            internal void AssertMountCandidate(GatewayRecord candidate)
            {Sources();GatewayRunIdentity.Assert(stopPlan.Candidate,candidate);}
            internal void AssertContext(OwnerContext actual,bool finishing)
            {
                Fence();if(context==null || !Object.ReferenceEquals(context,actual) || !stopped || record==null || !System.Threading.Monitor.IsEntered(admission))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_CONTEXT");
                context.AssertCoreClaim(core);
                if(finishing){if(!unregistered || record.Phase!="profile")throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_CONTEXT");}
                else{if(record.Phase!="stopped" || record.Pending!="unregister")throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_CONTEXT");Sources();}
            }
            internal void AssertInterruptedStop(OwnerContext actual)
            {
                Sources();if(early==null || !early.Plan.WslMayHaveRun || stopped || journal!=null || context==null || !Object.ReferenceEquals(context,actual) || !System.Threading.Monitor.IsEntered(admission))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_CONTEXT");
                context.AssertCoreClaim(core);
            }
            // The same proof for a rollback that continues after its unregister
            // was submitted. It never starts Linux and unregisters nothing.
            internal void AssertContinuedStop(OwnerContext actual)
            {
                Sources();if(!removal || !continuingOwnerPresentPrefix || journal==null || !GatewayInitializedRollbackPrefix.StorageMayRemain(journal.Phase) || stopped || context==null || !Object.ReferenceEquals(context,actual) || !System.Threading.Monitor.IsEntered(admission))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_CONTEXT");
                context.AssertCoreClaim(core);
            }
            internal void AssertCleanupContext(OwnerContext actual)
            {new NativeOwnerPlatform().AssertHelper();if(closed || current!=this || context!=actual)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_CONTEXT");}
            internal void AssertRemovalPlan(GatewayRecord candidate)
            {AssertContext(context,false);GatewayRunIdentity.Assert(record,candidate);if(candidate.Pending!="unregister")throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_PROCESS_PLAN");}
            internal void AssertOwnerRemoval(GatewayRecord candidate)
            {
                Fence();if(context!=null || !unregistered || !stopped || ownerRemoved || (journal.Phase!=GatewayInitializedRollbackPhase.OwnerRemovalIntent && journal.Phase!=GatewayInitializedRollbackPhase.ProfileRemoved) || !allowOwnerTeardown || candidate==null || !GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(candidate),GatewayRecordCodec.Encode(record)))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_OWNER_CLAIM");
            }
            internal void AssertProfileRemoval(OwnerBinding owner,string profile,string identity,byte[] acl,string hiveIdentity,byte[] hiveAcl)
            {AssertOwnerRemoval(record);WslOwnershipPolicy.AssertBinding(original.Binding(),owner);if(profile!=original.Profile || identity!=plan.ProfileIdentity || GatewayImportAttemptPlan.Hash(acl)!=plan.ProfileAclSha256 || hiveIdentity!=plan.ProfileHiveIdentity || GatewayImportAttemptPlan.Hash(hiveAcl)!=plan.ProfileHiveAclSha256)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_PROFILE_DRIFT");}
            internal void RecordProfileRemoved(ProfileRemovalCustody originalHolder)
            {
                AssertOwnerRemoval(record);if(journal.Phase!=GatewayInitializedRollbackPhase.OwnerRemovalIntent || originalHolder==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_PROFILE_PROOF");
                originalHolder.AssertInitializedDeleted(this);journal.Publish(GatewayInitializedRollbackPhase.ProfileRemoved);
                // The existing removal path closes its original holder before
                // checking path absence. Close this reconciliation holder at
                // the same proven-deleted boundary: DELETE sharing permits
                // disposition, but an extra open handle can retain the name in
                // delete-pending state until its last close.
                if(reconciledProfile!=null){reconciledProfile.ConfirmDeleted();reconciledProfile.Dispose();reconciledProfile=null;}
            }
            internal void AssertStoreTransition(NativeGatewayStore actual,GatewayRecord before,GatewayRecord after)
            {
                Fence();if(store!=actual || !ownerRemoved || !unregistered || !stopped || context!=null || journal.Phase!=GatewayInitializedRollbackPhase.OwnerRemoved)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_STORE_CLAIM");
                plan.AssertOriginal(before);GatewayInitializedRollbackWritePolicy.Assert(plan,before,after);NativeInitializedRollbackAbsence.RemovedOwner(plan);
            }
            internal void AssertArchiveReady()
            {
                Fence();if(context!=null || store!=null || bundle!=null || origin!=null || key!=null || early!=null || earlyStorage!=null || registration!=null || storage!=null || !ownerRemoved || !unregistered || !stopped || (!archiveClosing && journal.Phase!=GatewayInitializedRollbackPhase.MainRemoved && journal.Phase!=GatewayInitializedRollbackPhase.ArchiveIntent && journal.Phase!=GatewayInitializedRollbackPhase.Archived))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_ARCHIVE_CLAIM");
                NativeInitializedRollbackAbsence.RemovedOwner(plan);
            }
            internal GatewayInitializedRollbackPlan ArchivePlan{get{AssertArchiveReady();return plan;}}
            internal string JournalPath{get{AssertArchiveReady();return journal.DirectoryPath;}}
            internal GatewayBundleEntry[] ArchiveBundle{get{AssertArchiveReady();return (GatewayBundleEntry[])archiveBundle.Clone();}}
            internal bool IsArchiveContinuation{get{AssertArchiveReady();return continuingArchivePrefix;}}
            internal GatewayInitializedArchiveReceipt ArchiveReceipt{get{AssertArchiveReady();return archiveClosing?closingArchiveReceipt:journal.ArchiveReceipt;}}
            internal string ArchiveJournalIdentity{get{AssertArchiveReady();return journal.DirectoryIdentity;}}
            internal bool ArchiveFinalMarkerPresent{get{AssertArchiveReady();return !archiveClosing && journal.Phase==GatewayInitializedRollbackPhase.Archived;}}
            internal void SealArchiveReceipt(GatewayInitializedArchiveReceipt receipt)
            {AssertArchiveReady();if(archive==null || continuingArchivePrefix)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_NATIVE_CLAIM");archive.AssertCapturedInventory(receipt);journal.PrepareArchive(receipt);}
            internal byte[] SealJournalSnapshot(GatewayInitializedArchiveReceipt receipt,byte[] snapshot)
            {AssertArchiveReady();if(receipt.Digest!=ArchiveReceipt.Digest)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");return receipt.SealJournal(snapshot,new NativeImportTransitionCrypto(core));}
            internal void AssertJournalSnapshot(GatewayInitializedArchiveReceipt receipt,byte[] snapshot,byte[] sealedMarker)
            {AssertArchiveReady();if(receipt.Digest!=ArchiveReceipt.Digest)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");receipt.AssertJournal(snapshot,sealedMarker,new NativeImportTransitionCrypto(core));}
            internal void AdmitArchiveMoves()
            {AssertArchiveReady();if(journal.Phase==GatewayInitializedRollbackPhase.MainRemoved){if(!continuingArchivePrefix || !journal.HasArchiveReceipt)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_MISSING_BINDING");journal.Publish(GatewayInitializedRollbackPhase.ArchiveIntent);}if(journal.Phase!=GatewayInitializedRollbackPhase.ArchiveIntent && journal.Phase!=GatewayInitializedRollbackPhase.Archived)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");}
            internal void ConsumeArchiveHold(NativeInitializedRollbackArchive actual)
            {AssertArchiveReady();if(!Object.ReferenceEquals(archive,actual))throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_NATIVE_CLAIM");actual.AssertReadyToConsumeHold();journal.ConsumeArchiveHold(this);}
            internal void AssertArchiveHoldConsumption(NativeInitializedRollbackJournal actual)
            {AssertArchiveReady();if(!archiveClosing || !Object.ReferenceEquals(journal,actual) || archive==null)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_NATIVE_CLAIM");archive.AssertReadyToConsumeHold();}
            internal void BeginFinalJournalMove(out string path,out string hold,out string holdId,out byte[] holdImage)
            {
                AssertArchiveReady();if(journal.Phase==GatewayInitializedRollbackPhase.ArchiveIntent)journal.Publish(GatewayInitializedRollbackPhase.Archived);else if(journal.Phase!=GatewayInitializedRollbackPhase.Archived)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");path=journal.DirectoryPath;hold=journal.HoldPath;holdId=journal.HoldIdentity;holdImage=journal.HoldImage;
                // All active namespaces were independently archived already.
                // The separate pending hold remains until the final move and
                // archive-complete readback; dropping handles is not completion.
                closingArchiveReceipt=journal.ArchiveReceipt;journal.CloseMovingNamespace();archiveClosing=true;
            }
            internal void AssertExclusiveInstalledSource()
            {
                if(initialized){Fence();return;}
                if(NativeInitializedRollbackJournal.ActiveMainAbsent()){
                    journal=NativeInitializedRollbackJournal.OpenArchiveWithoutMain(core,bundleDigest);AcceptArchiveContinuation();initialized=true;return;
                }
                Fence();if(removal){GatewayRemovalAuthority.Assert();NativeInitializedRollbackJournal.DiscardUnfinishedRecord(core,Fence);}
                store=NativeGatewayStore.OpenExisting();store.BindCore(core);original=store.Read();original.Validate();
                if(original.BundleSha256!=bundleDigest)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_BUNDLE");Fence();
                if(NativeInitializedRollbackJournal.HasPending(original.InstallationId) && !(removal && NativeInitializedRollbackJournal.DiscardUnstarted(original,Fence))){
                    // The sealed journal records that this rollback was admitted.
                    journal=NativeInitializedRollbackJournal.OpenExisting(original,core);plan=journal.Plan;original=plan.Original;interrupted=true;
                    if(journal.HasArchiveReceipt){AcceptArchiveContinuation();initialized=true;return;}
                    if(GatewayInitializedRollbackPrefix.OwnerPresent(journal.Phase,removal,delegate{return GatewayProvision.ObserveOwner(plan.Owner)==GatewayInterruptedRemovalPolicy.OwnerStep.RemoveOwner;})){
                        continuingOwnerPresentPrefix=true;OpenOriginalOwnerForReconciliation();initialized=true;return;
                    }
                    continuingAbsentPrefix=true;
                    // This continuation cannot issue unregister. It is admitted
                    // only after the authenticated storage-removal prefix. Core's
                    // own startup also needs the account to be gone already. A
                    // removal deletes what is left of the recorded account.
                    GatewayInitializedRollbackPrefix.AssertContinuation(journal.Phase);NativeInitializedRollbackAbsence.RemovedStorage(plan);
                    if(!removal){NativeInitializedRollbackAbsence.RemovedOwner(plan);ownerRemoved=true;}
                    stopped=true;unregistered=true;
                    bundle=new GatewayBundleLease(new DeferredNativeGatewayImportBundle(bundleDigest),GatewayBuildIdentity.Current(),original);bundle.Verify();bundle.Check();
                    retainedEvidence=new NativeInitializedRollbackEvidence(this);retainedEvidence.Open();initialized=true;return;
                }
                NativeInitializedRollbackJournal.AssertFreshInstallEligible();
                new GatewayImportInputPlan(original);
                bundle=new GatewayBundleLease(new DeferredNativeGatewayImportBundle(bundleDigest),GatewayBuildIdentity.Current(),original);bundle.Verify();bundle.Check();
                // Exclusive original reservation locks must be obtainable. A
                // still-live previous helper retaining them cannot be adopted.
                origin=GatewayImportOrigin.OpenNative(store);origin.RecoverPending();new GatewayImportAttemptPlan(original).Assert(origin.ReadOriginal());
                if(interrupted && GatewayInterruptedImportPlan.RemovablePhase(GatewayInspection.UnfinishedPhase(original)))OpenInterruptedImport();
                else{key=GatewayInitializationKeyRecovery.OpenNative(store);key.Verify();sources=key.CaptureInitialized(store,core,interrupted);stopPlan=sources.Plan;NativeInitializedRollbackArchive.AssertEarlyNamespaces(stopPlan);}
                GatewayProvision.AssertNoOwnerProcesses(original.OwnerSid);Sources();
                using(SecureString password=GatewayCredential.Unprotect(original,Fence)){
                    try{context=OpenCore(original.Binding(),password,new NativeOwnerPlatform(core),core);}
                    catch(OwnerRecoveryRequired held){context=held.RetainedContext;throw;}
                }
                context.AssertCoreClaim(core);Sources();
                initialized=true;
            }
            private void OpenInterruptedImport()
            {early=new NativeInterruptedImportSources(store);early.Open();NativeInitializedRollbackArchive.AssertEarlyNamespaces(original,early.Plan.Generation,early.Plan.EnvelopeSha256);}
            private void AcceptArchiveContinuation()
            {
                plan=journal.Plan;original=plan.Original;GatewayInitializedArchiveReceipt receipt=journal.ArchiveReceipt;
                if(receipt.Plan.Digest!=plan.Digest || (journal.Phase!=GatewayInitializedRollbackPhase.MainRemoved && journal.Phase!=GatewayInitializedRollbackPhase.ArchiveIntent && journal.Phase!=GatewayInitializedRollbackPhase.Archived))throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");
                if(!removal){NativeInitializedRollbackAbsence.RemovedOwner(plan);ownerRemoved=true;}
                if(store!=null){if(!GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(store.Read()),GatewayRecordCodec.Encode(plan.RemovedRecord())))throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");store.Dispose();store=null;}
                stopped=true;unregistered=true;continuingArchivePrefix=true;Fence();
            }
            // Also runs when the journal says that the account is gone. After a
            // power failure Windows can have kept the journal and lost the last
            // changes to its accounts.
            private void RemoveRemainingOwner()
            {
                if(ownerRemoved)return;Fence();if(!removal || context!=null || !unregistered || !stopped || (!continuingAbsentPrefix && !continuingArchivePrefix))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_OWNER_CLAIM");
                GatewayRemovalAuthority.Assert();NativeInterruptedRemovalState.AssertStorageAbsent(original);allowOwnerTeardown=true;try{GatewayProvision.RemoveInterruptedOwner(plan.Owner,Fence);}finally{allowOwnerTeardown=false;}
                NativeInitializedRollbackAbsence.RemovedOwner(plan);ownerRemoved=true;
            }
            private void OpenOriginalOwnerForReconciliation()
            {
                Fence();bool storageRemains=GatewayInitializedRollbackPrefix.StorageMayRemain(journal.Phase);if(!storageRemains)GatewayInitializedRollbackPrefix.AssertOwnerPresentContinuation(journal.Phase);
                // AssertOwner requires EXACT enabled flags, not merely a named
                // account or an already-disabled/partial removal. The original
                // native key reader retains that strict admission throughout.
                GatewayProvision.AssertOwner(original);if(!storageRemains)NativeInitializedRollbackAbsence.RemovedStorage(plan);
                bundle=new GatewayBundleLease(new DeferredNativeGatewayImportBundle(bundleDigest),GatewayBuildIdentity.Current(),original);bundle.Verify();bundle.Check();
                origin=GatewayImportOrigin.OpenNative(store);origin.RecoverPending();new GatewayImportAttemptPlan(original).Assert(origin.ReadOriginal());
                if(plan.Interrupted){OpenInterruptedImport();early.Plan.AssertPlan(plan);}
                else{
                key=GatewayInitializationKeyRecovery.OpenNative(store);key.Verify();sources=key.CaptureInitialized(store,core,interrupted);stopPlan=sources.Plan;
                if(stopPlan.HistorySha256!=plan.HistorySha256 || stopPlan.EnvelopeSha256!=plan.EnvelopeSha256 || stopPlan.Generation!=plan.Generation || stopPlan.Candidate.Registration!=plan.Registration || stopPlan.Candidate.StorageIdentity!=plan.DirectoryIdentity || stopPlan.Candidate.DiskIdentity!=plan.DiskIdentity)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_NATIVE_SOURCES");
                NativeInitializedRollbackArchive.AssertEarlyNamespaces(stopPlan);}
                // Linux of an unregister that was cut off may still run until
                // RemoveRemainingStorage has stopped it.
                if(!storageRemains)GatewayProvision.AssertNoOwnerProcesses(original.OwnerSid);Sources();
                using(SecureString password=GatewayCredential.Unprotect(original,Fence)){
                    try{context=OpenCore(original.Binding(),password,new NativeOwnerPlatform(core),core);}
                    catch(OwnerRecoveryRequired held){context=held.RetainedContext;throw;}
                }
                context.AssertCoreClaim(core);reconciledProfile=new ProfileRemovalCustody(original);reconciledProfile.AssertRollbackBaseline(plan);
                if(!storageRemains)AssertOwnerPresentNamespace();
            }
            // The unregister, or the deletion of the disk after it, may have
            // ended anywhere. Prove that Linux is stopped, then delete exactly
            // the recorded disk and folder. A registration that is left belongs
            // to the gateway account and goes with its profile.
            private void RemoveRemainingStorage()
            {
                Fence();if(!GatewayInitializedRollbackPrefix.StorageMayRemain(journal.Phase))return;GatewayRemovalAuthority.Assert();
                if(!plan.Interrupted || early.Plan.WslMayHaveRun)context.ConfirmContinuedRollbackStop(this);
                GatewayProvision.WaitForNoOwnerProcesses(original.OwnerSid,delegate{Fence();return Math.Max(1,660000-(int)clock.ElapsedMilliseconds);});AssertRemainingRegistration();
                earlyStorage=plan.Interrupted?NativeInterruptedImportStorage.ForRollback(early.Plan,plan):NativeInterruptedImportStorage.ForRemoval(plan.DeletionRecord());earlyStorage.Capture();
                earlyStorage.RetireDisk(Sources);earlyStorage.RetireDirectory(Sources);earlyStorage.Dispose();earlyStorage=null;NativeInitializedRollbackAbsence.RemovedStorage(plan);
                if(journal.Phase==GatewayInitializedRollbackPhase.UnregisterIntent)journal.Publish(GatewayInitializedRollbackPhase.Unregistered);journal.Publish(GatewayInitializedRollbackPhase.StorageRemoved);
            }
            private void AssertRemainingRegistration()
            {
                if(plan.Interrupted){string left=NativeWslRegistration.ReadInterruptedImport(early.Plan);if(left!="" && left!=plan.Registration)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_FOREIGN_REGISTRATION");}
                else NativeWslRegistration.AssertInterruptedRemoval(plan.DeletionRecord());
            }
            private void AssertOwnerPresentNamespace()
            {
                AssertOwnerPresentNamespaceRead();AssertRemainingRegistration();AssertOwnerPresentNamespaceRead();
            }
            private void AssertOwnerPresentNamespaceRead()
            {
                Sources();if(!continuingOwnerPresentPrefix || context==null || reconciledProfile==null || active!=context || retained!=null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_OWNER_PRESENT_CLAIM");
                GatewayInitializedRollbackPrefix.AssertOwnerPresentContinuation(journal.Phase);context.AssertCoreClaim(core);GatewayProvision.AssertOwner(original);
                reconciledProfile.AssertRollbackBaseline(plan);NativeInitializedRollbackAbsence.RemovedStorage(plan);GatewayProvision.AssertNoOwnerProcesses(original.OwnerSid);Sources();
            }
            private void ResumeOriginalOwnerPrefix()
            {
                RemoveRemainingStorage();AssertOwnerPresentNamespace();
                // No runtime/WSL ownership was opened: the fresh context exists
                // solely for actual owner/profile and HKU custody. Close it
                // before handing the intact originals to native owner removal.
                context.Dispose();context=null;Sources();GatewayProvision.AssertOwner(original);reconciledProfile.AssertRollbackBaseline(plan);
                CloseSources();
                stopped=true;unregistered=true;record=original.Copy();record.Phase="profile";record.Pending="";record.OperationId="";record.PossiblyRunning=false;record.Validate();
                if(journal.Phase==GatewayInitializedRollbackPhase.StorageRemoved)PersistOwnerRemovalIntent();
                else{GatewayInitializedRollbackPrefix.AssertOwnerPresentContinuation(journal.Phase);record.Pending="remove-owner";record.OperationId=original.OperationId;record.Validate();}
                // Recheck after unloading and immediately before the existing
                // typed removal path. Disabled, missing or changed originals
                // remain HOLD; this branch never replays unregister.
                GatewayProvision.AssertOwner(original);reconciledProfile.AssertRollbackBaseline(plan);Fence();RemoveExactOwnerAndProfile();
                if(reconciledProfile!=null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_PROFILE_CUSTODY_UNCONSUMED");PersistRemovedTombstone();ArchiveOwnedMetadata();
            }
            internal void AssertEvidenceAdmission()
            {Fence();if(!continuingAbsentPrefix || journal==null || plan==null || context!=null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_NATIVE_SOURCES");GatewayInitializedRollbackPrefix.AssertContinuation(journal.Phase);if(ownerRemoved)NativeInitializedRollbackAbsence.RemovedOwner(plan);NativeInitializedRollbackAbsence.RemovedStorage(plan);}
            internal GatewayInitializedRollbackPlan EvidencePlan{get{AssertEvidenceAdmission();return plan;}}
            private void ResumeObservedAbsentOwnerPrefix()
            {
                AssertEvidenceAdmission();retainedEvidence.Check();bundle.Check();stopped=true;unregistered=true;RemoveRemainingOwner();
                while((int)journal.Phase<(int)GatewayInitializedRollbackPhase.OwnerRemoved)journal.Publish((GatewayInitializedRollbackPhase)((int)journal.Phase+1));
                if(journal.Phase==GatewayInitializedRollbackPhase.OwnerRemoved){
                    GatewayRecord actual=store.Read();
                    if(GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(actual),GatewayRecordCodec.Encode(plan.Original)))store.WriteInitializedRollback(this,plan.RemovedRecord());
                    else if(!GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(actual),GatewayRecordCodec.Encode(plan.RemovedRecord())))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_MAIN_DRIFT");
                    journal.Publish(GatewayInitializedRollbackPhase.MainRemoved);
                }
                retainedEvidence.Check();retainedEvidence.Dispose();retainedEvidence=null;ArchiveOwnedMetadata();
            }
            void IGatewayRemovalTransaction.AssertExclusiveInstalledSource(){AssertExclusiveInstalledSource();}
            private void CloseSources()
            {if(early!=null){early.Dispose();early=null;}if(key!=null){key.Dispose();key=null;}sources=null;if(origin!=null){origin.Dispose();origin=null;}}
            public void ConfirmActualOwnedStop()
            {
                Sources();
                if(early!=null){
                    // Every refusal belongs here, before the journal exists.
                    // After it, only the captured disk and folder are deleted.
                    if(early.Plan.WslMayHaveRun)context.ConfirmInterruptedImportStop(this);GatewayProvision.AssertNoOwnerProcesses(original.OwnerSid);
                    earlyStorage=new NativeInterruptedImportStorage(early.Plan);earlyStorage.Capture();NativeWslRegistration.ReadInterruptedImport(early.Plan);Sources();stopped=true;record=original.Copy();return;
                }
                GatewayImportStopPlan actual;
                stopGeneration=context.ConfirmImportStop(delegate{Sources();return sources.Plan;},delegate(GatewayImportStopPlan expected){Sources();stopPlan.AssertSame(expected);},new NativeOwnedWslFactory(delegate(GatewayRecord candidate){return GatewayVhdMountRecovery.OpenInitialized(this,candidate);}),out actual);
                stopPlan.AssertSame(actual);context.AssertImportStop(stopPlan,stopGeneration,Sources);GatewayProvision.AssertNoOwnerProcesses(original.OwnerSid);stopped=true;record=stopPlan.Candidate;
            }
            public void PersistUnregisterIntent()
            {
                Sources();if(early!=null){if(!stopped)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_CONTEXT");earlyStorage.Check();}else context.AssertImportStop(stopPlan,stopGeneration,Sources);
                string profileId,profileAcl,hiveId,hiveAcl;
                using(ProfileRemovalCustody originalProfile=new ProfileRemovalCustody(original))originalProfile.CaptureRollbackFacts(out profileId,out profileAcl,out hiveId,out hiveAcl);
                using(Process helper=Process.GetCurrentProcess())
                if(early!=null)plan=new GatewayInitializedRollbackPlan(early.Plan,NativeWslRegistration.ReadInterruptedImport(early.Plan),earlyStorage.DiskIdentity,profileId,profileAcl,hiveId,hiveAcl,Guid.NewGuid().ToString("N"),helper.Id,helper.StartTime.ToUniversalTime().Ticks);
                else plan=new GatewayInitializedRollbackPlan(stopPlan,profileId,profileAcl,hiveId,hiveAcl,Guid.NewGuid().ToString("N"),helper.Id,helper.StartTime.ToUniversalTime().Ticks);
                journal=new NativeInitializedRollbackJournal(plan,core);journal.Create();journal.Publish(GatewayInitializedRollbackPhase.UnregisterIntent);
                // Derived record is never written to the main state.
                if(early==null)record=plan.DeletionRecord();Stopwatch unregisterClock=Stopwatch.StartNew();deadline=new GatewayImportDeadline(delegate{return 150000+unregisterClock.ElapsedMilliseconds;});
            }
            public void CaptureDeletionCustody()
            {
                Sources();if(early!=null){earlyStorage.Check();return;}registration=NativeWslRegistration.PrepareRetained(record.Binding(),record.Registration);registration.OpenRetained();
                storage=new WslRemovalStorageCustody(record);storage.Capture();context.AssertInitializedRemovalReady(this);registration.Read();storage.CheckBeforeUnregister();
            }
            // An interrupted import holds no ownership and gets no unregister.
            public void ReleaseOriginalOwnership(){Sources();if(early!=null)return;storage.CheckBeforeUnregister();registration.Read();context.ReleaseInitializedOwnership(this);}
            public void SubmitExactUnregister(){Sources();if(early!=null)return;context.SubmitInitializedRemoval(this);}
            public void CloseWindowsClient(){Fence();if(early==null)context.CloseInitializedRemovalClient(this);GatewayProvision.AssertNoOwnerProcesses(original.OwnerSid);}
            public void ConfirmOriginalRegistrationDeleted(){Fence();if(early==null){registration.AssertRemovalBinding(record);registration.ConfirmOriginalDeleted();}journal.Publish(GatewayInitializedRollbackPhase.Unregistered);}
            private void EarlyFence(){deadline.Remaining();Sources();}
            public void RetireOriginalDisk(){Fence();if(early!=null)earlyStorage.RetireDisk(EarlyFence);else storage.RetireOriginalDisk(registration,deadline,Fence);}
            public void ConfirmOriginalDiskDeleted(){Fence();if(early==null)storage.ConfirmOriginalDiskDeleted();}
            public void RetireExactEmptyStorage(){Fence();if(early!=null){earlyStorage.RetireDirectory(EarlyFence);NativeInitializedRollbackAbsence.RemovedStorage(plan);}else storage.RetireExactEmptyStorage(registration,deadline,Fence);journal.Publish(GatewayInitializedRollbackPhase.StorageRemoved);unregistered=true;}
            public void PersistProfileOnly(){Fence();record=original.Copy();record.Phase="profile";record.Pending="";record.OperationId="";record.PossiblyRunning=false;record.Validate();}
            public void CloseOwnerContext()
            {
                AssertContext(context,true);if(early!=null){earlyStorage.Dispose();earlyStorage=null;context.Dispose();context=null;CloseSources();return;}
                registration.ConfirmOriginalDeleted();storage.Dispose();storage=null;registration.Dispose();registration=null;
                context.CompleteInitializedRemoval(this);context.Dispose();context=null;
                // The native reader intentionally checks the original owner.
                // Its handles close BEFORE deleting that owner; later fences
                // rely on the sealed transaction, not re-admission of a corpse.
                CloseSources();
            }
            public void PersistOwnerRemovalIntent(){Fence();journal.Publish(GatewayInitializedRollbackPhase.OwnerRemovalIntent);record.Pending="remove-owner";record.OperationId=original.OperationId;record.Validate();}
            public void RemoveExactOwnerAndProfile()
            {
                Fence();if(context!=null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_CONTEXT");
                lock(admission){allowOwnerTeardown=true;try{GatewayProvision.RemoveOwner(record,this);}finally{allowOwnerTeardown=false;}}
                NativeInitializedRollbackAbsence.RemovedOwner(plan);journal.Publish(GatewayInitializedRollbackPhase.OwnerRemoved);ownerRemoved=true;
            }
            public void PersistRemovedTombstone()
            {Fence();store.WriteInitializedRollback(this,plan.RemovedRecord());journal.Publish(GatewayInitializedRollbackPhase.MainRemoved);}
            public void ArchiveOwnedMetadata()
            {
                Fence();archiveBundle=bundle.Inventory();bundle.Dispose();bundle=null;store.Dispose();store=null;
                archive=new NativeInitializedRollbackArchive(this);archive.Run();complete=true;
            }
            public void Dispose()
            {
                lock(admission){new NativeOwnerPlatform().AssertHelper();if(closed)return;
                    if(archive!=null)archive.CloseKnownHandles();
                    if(reconciledProfile!=null){reconciledProfile.Dispose();reconciledProfile=null;}
                    // Windows client closure needs Helper identity, not revoked
                    // Core authority. Destructive commands are never retried.
                    if(context!=null){context.CloseInitializedRemovalForCleanup(this);context.Dispose();context=null;}
                    if(earlyStorage!=null){earlyStorage.Dispose();earlyStorage=null;}
                    if(storage!=null){storage.Dispose();storage=null;}if(registration!=null){registration.Dispose();registration=null;}
                    CloseSources();
                    if(retainedEvidence!=null){retainedEvidence.Dispose();retainedEvidence=null;}
                    if(bundle!=null){bundle.Dispose();bundle=null;}if(store!=null){store.Dispose();store=null;}
                    if(journal!=null){journal.Dispose();journal=null;}closed=true;if(current==this)current=null;
                }
            }
        }
        private InitializedRemovalClient initializedRemoval;
        internal void AssertInitializedRemovalReady(NativeInitializedRollback claim)
        {
            lock(admission)lock(sync){claim.AssertContext(this,false);
                if(active!=this || retained!=null || token==null || profile==null || custody==null || worker!=null || control!=null || recovery!=null || ownership==null || ownedStopRequired || initializedRemoval!=null || registeredRemoval!=null || !importStopConfirmed)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_CONTEXT_STATE");
                GatewayRunIdentity.Assert(ownedRecord,claim.Record);custody.Check();ownership.Check();GatewayProvision.AssertNoOwnerProcesses(binding.OwnerSid);
            }
        }
        internal void ReleaseInitializedOwnership(NativeInitializedRollback claim)
        {lock(admission)lock(sync){AssertInitializedRemovalReady(claim);initializedRemoval=new InitializedRemovalClient(this,claim);ownedStopRequired=true;retained=this;ownership.Dispose();ownership=null;}}
        internal void SubmitInitializedRemoval(NativeInitializedRollback claim)
        {lock(admission)lock(sync){claim.AssertContext(this,false);if(active!=this || retained!=this || initializedRemoval==null || ownership!=null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_CONTEXT_STATE");initializedRemoval.Submit(claim);}}
        internal void CloseInitializedRemovalClient(NativeInitializedRollback claim)
        {lock(admission)lock(sync){claim.AssertContext(this,false);if(initializedRemoval==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_CONTEXT_STATE");initializedRemoval.Close(claim);}}
        internal void CompleteInitializedRemoval(NativeInitializedRollback claim)
        {lock(admission)lock(sync){claim.AssertContext(this,true);if(active!=this || retained!=this || initializedRemoval==null || !initializedRemoval.Closed || ownership!=null || worker!=null || control!=null || recovery!=null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_CONTEXT_STATE");GatewayProvision.AssertNoOwnerProcesses(binding.OwnerSid);initializedRemoval=null;ownedStopRequired=false;ownedRecord=null;ownedFactory=null;retained=null;}}
        internal void CloseInitializedRemovalForCleanup(NativeInitializedRollback claim)
        {
            lock(admission)lock(sync){claim.AssertCleanupContext(this);if(initializedRemoval==null)return;initializedRemoval.Close(claim);
                // A submitted unregister is not ordinary stop-only cleanup:
                // registration/disk disappearance may be partial. Preserve the
                // context and journal; never send a second unregister.
                if(initializedRemoval.Submitted)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_UNCERTAIN_NO_REPLAY");
                initializedRemoval=null;
            }
        }
    }

    internal static class GatewayInitializedRollbackWritePolicy
    {
        internal static void Assert(GatewayInitializedRollbackPlan plan,GatewayRecord before,GatewayRecord after)
        {if(plan==null || before==null || after==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_WRITE");plan.AssertOriginal(before);if(!GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(plan.RemovedRecord()),GatewayRecordCodec.Encode(after)))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_WRITE");}
    }
    // Reuses the existing bounded/no-follow/exclusive evidence-file reader.
    // Unlike initial owner admission, this path does not resolve or log on the
    // deliberately deleted owner. Its ONLY caller is the authenticated absent-
    // prefix native claim; no decrypted initialization key is exposed or used.
    internal sealed class NativeInitializedRollbackEvidence:IDisposable
    {
        private readonly OwnerContext.NativeInitializedRollback claim;
        private NativeInitializationKeyRecoveryBackend.RecoveryFile origin,history,envelope;
        private byte[] originBytes,historyBytes,envelopeBytes;private bool used,closed;
        internal NativeInitializedRollbackEvidence(OwnerContext.NativeInitializedRollback owner){if(owner==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_NATIVE_SOURCES");claim=owner;}
        internal void Open()
        {
            if(used || closed)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_NATIVE_SOURCES");used=true;claim.AssertEvidenceAdmission();GatewayInitializedRollbackPlan plan=claim.EvidencePlan;GatewayRecord original=plan.Original;
            origin=new NativeInitializationKeyRecoveryBackend.RecoveryFile(NativeGatewayImportOriginBackend.Root,".origin.lock",original.InstallationId+"."+original.OperationId+".origin",GatewayImportOriginImage.MaximumBytes);originBytes=origin.Open();
            history=new NativeInitializationKeyRecoveryBackend.RecoveryFile(NativeGatewayImportAttemptBackend.Root,".attempt.lock",original.InstallationId+"."+original.OperationId+".attempt",GatewayImportAttemptLog.MaximumBytes);historyBytes=history.Open();
            envelope=new NativeInitializationKeyRecoveryBackend.RecoveryFile(NativeInitializationKeyBackend.Root,".key.lock",original.InstallationId+"."+plan.Generation+".key",GatewayInitializationKeyEnvelope.MaximumBytes);envelopeBytes=envelope.Open();Check();
        }
        internal void Check()
        {
            if(closed || origin==null || history==null || envelope==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_NATIVE_SOURCES");claim.AssertEvidenceAdmission();GatewayInitializedRollbackPlan plan=claim.EvidencePlan;
            plan.AssertOriginal(GatewayImportOriginImage.Decode(originBytes));
            if(plan.Interrupted){new GatewayInterruptedImportPlan(plan.Original,historyBytes,plan.Generation,envelopeBytes).AssertPlan(plan);origin.Verify(originBytes);history.Verify(historyBytes);envelope.Verify(envelopeBytes);claim.AssertEvidenceAdmission();return;}
            GatewayImportStopPlan stop=GatewayImportStopPlan.ForRemoval(plan.Original,historyBytes);
            if(stop.HistorySha256!=plan.HistorySha256 || stop.EnvelopeSha256!=plan.EnvelopeSha256 || stop.Generation!=plan.Generation || stop.Candidate.Registration!=plan.Registration || stop.Candidate.StorageIdentity!=plan.DirectoryIdentity || stop.Candidate.DiskIdentity!=plan.DiskIdentity || GatewayImportAttemptPlan.Hash(envelopeBytes)!=plan.EnvelopeSha256)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_NATIVE_SOURCES");
            GatewayInitializationKeyEnvelope.Decode(new GatewayInitializationKeyPlan(plan.Original,plan.Generation),envelopeBytes);origin.Verify(originBytes);history.Verify(historyBytes);envelope.Verify(envelopeBytes);claim.AssertEvidenceAdmission();
        }
        public void Dispose(){if(closed)return;if(envelope!=null)envelope.Dispose();if(history!=null)history.Dispose();if(origin!=null)origin.Dispose();closed=true;}
    }
    internal sealed partial class NativeGatewayStore
    {
        private string stagedRollback;
        // The ordinary pending-import write prohibition remains intact. This
        // one transition requires the private initialized native rollback claim.
        internal void WriteInitializedRollback(OwnerContext.NativeInitializedRollback claim,GatewayRecord next)
        {
            if(claim==null || next==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_STORE_CLAIM");
            lock(io){AssertOpen();FenceForward();if(runtimeAdmission!=null || installationClaim!=null || removalWrite!=null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_STORE_CLAIM");
                GatewayRecord original=ReadCore();claim.AssertStoreTransition(this,original,next);byte[] expected=GatewayRecordCodec.Encode(next);
                string stage=Path.Combine(StateRoot,Guid.NewGuid().ToString("D")+".pending");bool began=false;
                try{
                    using(new GatewayPathCustody(StateRoot,true,true)){
                        claim.AssertStoreTransition(this,ReadCore(),next);began=true;stagedRollback=Path.GetFileName(stage);
                        using(FileStream file=new FileStream(stage,FileMode.CreateNew,FileSystemRights.Write,FileShare.None,4096,FileOptions.WriteThrough,FileAcl())){
                            FenceForward();file.Write(expected,0,expected.Length);FenceForward();file.Flush(true);
                        }
                        using(new GatewayPathCustody(stage,false,true)){
                            if(!Equal(File.ReadAllBytes(stage),expected))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_STORE_READBACK");
                        }
                        claim.AssertStoreTransition(this,ReadCore(),next);FenceForward();File.Replace(stage,path,null,false);stagedRollback=null;
                        if(!Equal(GatewayRecordCodec.Encode(ReadCore()),expected))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_STORE_READBACK");FenceForward();
                    }
                }catch{if(began)uncertain=true;throw;}finally{stagedRollback=null;}
            }
        }
    }
}
