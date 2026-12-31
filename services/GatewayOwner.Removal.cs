// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    internal static class GatewayRemovalOpening
    {
        internal static void Assert(GatewayRecord actual)
        {
            if(actual==null)throw new OwnerFailure("GW_REMOVAL_INITIAL_STATE");actual.Validate();
            // Established start/stop uncertainty enters the existing native
            // stop-only reconciliation. Import or a prior removal is never
            // replayed through this fresh removal transaction.
            if((actual.Phase!="stopped" && actual.Phase!="imported") ||
                (actual.Pending!="" && actual.Pending!="start" && actual.Pending!="stop"))throw new OwnerFailure("GW_REMOVAL_INITIAL_STATE");
        }
    }
    // A removal needs a Setup that is running now and asked for it. This is
    // checked when the removal opens the gateway, when it is requested, and once
    // more before the first deletion. After that the removal finishes, because
    // stopping there would only leave more behind. A removal that was
    // interrupted needs a running Setup again before it continues.
    internal static class GatewayRemovalAuthority
    {
        internal static void Assert(){Assert(HyperWatch.Lifecycle.NativeLease.GatewayRemovalAuthorized);}
        internal static void Assert(Func<bool> authorized){if(authorized==null || !authorized())throw new OwnerFailure("GW_REMOVAL_NOT_AUTHORIZED");}
    }
    internal sealed partial class NativeGatewayRuntime
    {
        private OwnedRemoval removal;
        // spent: what the request has already used to finish an ended build.
        internal void RemoveOwnedInstallation(long spent=0)
        {
            using(ForwardWork())lock(gate){
                AssertOpen(true);if(removal!=null)throw new OwnerFailure("GW_REMOVAL_TRANSACTION_USED");
                removal=new OwnedRemoval(this,spent);removal.Run();
            }
        }
        // Concrete, retained native authority. No factory accepts caller proof
        // flags or archived records. The only constructor takes this process's
        // actual live Core-owned runtime, before any new removal effect.
        internal sealed class OwnedRemoval:IGatewayRemovalTransaction,IGatewayRemovedArchiveClaim
        {
            private readonly NativeGatewayRuntime owner;private readonly NativeGatewayStore state;
            private readonly GatewayRemovalTransaction transaction=new GatewayRemovalTransaction();
            private GatewayRecord current;private byte[] expected;private bool stopped,unregistered,ownerRemoved,released,cleanupClassified,cleanupAbsent,cleanupConsumed;
            private NativeWslRegistration registration;private WslRemovalStorageCustody storage;
            private readonly System.Diagnostics.Stopwatch age=System.Diagnostics.Stopwatch.StartNew();
            private GatewayImportDeadline unregisterAge;
            private GatewayRuntimeAudit archiveAudit;private GatewayBundleEntry[] archiveBundle;private GatewayRemovedMetadataArchive archive;private GatewayRemovalPlan plan;
            private readonly GatewayStoredDigests archiveDigests=new GatewayStoredDigests();
            private const long LatestDeletionMilliseconds=420000;
            private readonly long spent;
            internal OwnedRemoval(NativeGatewayRuntime actual,long earlier=0)
            {
                if(earlier<0)throw new OwnerFailure("GW_REMOVAL_OWNER");spent=earlier;
                if(actual==null || actual.gate==null || !System.Threading.Monitor.IsEntered(actual.gate) || !Object.ReferenceEquals(active,actual) || actual.removal!=null || actual.closed || actual.core==null || actual.store==null || actual.removalSelection==null)throw new OwnerFailure("GW_REMOVAL_NATIVE_CLAIM");
                new NativeOwnerPlatform().AssertHelper();actual.core.Check();actual.removalSelection.Check(actual.core);owner=actual;state=actual.store;
            }
            internal void Run(){transaction.Run(this);}
            private void Fence()
            {
                if(!System.Threading.Monitor.IsEntered(owner.gate) || !Object.ReferenceEquals(active,owner) || !Object.ReferenceEquals(owner.removal,this) || owner.closed || owner.core==null ||
                    age.ElapsedMilliseconds>=660000 || !age.IsRunning)throw new OwnerFailure("GW_REMOVAL_NATIVE_CLAIM");
                new NativeOwnerPlatform().AssertHelper();owner.core.Check();owner.removalSelection.Check(owner.core);
                if(!released && !Object.ReferenceEquals(owner.store,state))throw new OwnerFailure("GW_REMOVAL_NATIVE_CLAIM");
            }
            internal void FenceStore(NativeGatewayStore actual){Fence();if(released || !Object.ReferenceEquals(state,actual))throw new OwnerFailure("GW_REMOVAL_STORE_CLAIM");}
            internal void AssertWrite(NativeGatewayStore actual,GatewayRecord before,GatewayRecord next)
            {
                FenceStore(actual);if(expected==null || !GatewayImportAttemptLog.Equal(expected,GatewayRecordCodec.Encode(before)))throw new OwnerFailure("GW_REMOVAL_STORE_DRIFT");
                GatewayRemovalWritePolicy.Assert(before,next,stopped,unregistered,ownerRemoved);
            }
            internal void AssertArchive(NativeGatewayStore actual,GatewayRecord removed)
            {
                FenceStore(actual);if(!ownerRemoved || !unregistered || !stopped || removed.Phase!="removed" || removed.Pending!="" ||
                    !GatewayImportAttemptLog.Equal(expected,GatewayRecordCodec.Encode(removed)))throw new OwnerFailure("GW_REMOVAL_STORE_CLAIM");
            }
            internal void AssertContext(OwnerContext actual,bool complete)
            {
                Fence();if(!Object.ReferenceEquals(owner.context,actual) || !stopped || current==null ||
                    (complete?(!unregistered || current.Phase!="profile" || current.Pending!=""):(current.Phase!="stopped" || current.Pending!="unregister")))throw new OwnerFailure("GW_REMOVAL_CONTEXT_CLAIM");
            }
            internal void AssertCleanupContext(OwnerContext actual)
            {
                new NativeOwnerPlatform().AssertHelper();
                if(!System.Threading.Monitor.IsEntered(owner.gate) || !Object.ReferenceEquals(active,owner) || !Object.ReferenceEquals(owner.removal,this) || !Object.ReferenceEquals(owner.context,actual))throw new OwnerFailure("GW_REMOVAL_CONTEXT_CLAIM");
            }
            internal bool ConsumeSafetyClosure(OwnerContext actual)
            {AssertCleanupContext(actual);if(!cleanupClassified || cleanupConsumed)throw new OwnerFailure("GW_REMOVAL_CLEANUP_STATE_UNKNOWN");cleanupConsumed=true;return cleanupAbsent;}
            internal void PrepareSafetyCleanup()
            {
                new NativeOwnerPlatform().AssertHelper();
                if(!System.Threading.Monitor.IsEntered(owner.gate) || !Object.ReferenceEquals(active,owner) || !Object.ReferenceEquals(owner.removal,this))throw new OwnerFailure("GW_REMOVAL_NATIVE_CLAIM");
                if(archive!=null)archive.CloseKnownHandles();
                if(owner.context==null){CloseSources();return;}
                bool attempted=owner.context.CloseRegisteredRemovalForCleanup(this),absent=false;
                if(attempted){
                    if(registration==null || storage==null)throw new OwnerFailure("GW_REMOVAL_CLEANUP_STATE_UNKNOWN");
                    try{registration.ConfirmOriginalDeleted();if(!storage.DiskDeletionObserved)storage.ConfirmOriginalDiskDeleted();absent=true;}
                    catch(Exception deletion){
                        // A definitively intact original registration/VHD may
                        // return to the established stop-only cleanup path.
                        // Partial or unknown removal retains all resources.
                        try{registration.Read();storage.CheckBeforeUnregister();}
                        catch(Exception original){throw new AggregateException("GW_REMOVAL_CLEANUP_STATE_UNKNOWN",deletion,original);}
                    }
                }
                CloseSources();
                if(absent)ProfileRemovalCustody.AssertAbsent(Path.Combine(RecordStorageForCleanup(),"ext4.vhdx"));
                cleanupAbsent=absent;cleanupClassified=true;cleanupConsumed=false;owner.context.AcceptRegisteredRemovalCleanup(this);
            }
            private string RecordStorageForCleanup()
            {if(storagePath==null)throw new OwnerFailure("GW_REMOVAL_CLEANUP_STATE_UNKNOWN");return storagePath;}
            private string storagePath;
            private void CloseSources(){if(storage!=null){storage.Dispose();storage=null;}if(registration!=null){registration.Dispose();registration=null;}}
            public void AssertArchiveReady()
            {
                Fence();if(!released || !stopped || !unregistered || !ownerRemoved || owner.context!=null || owner.controller!=null || owner.store!=null || owner.bundle!=null ||
                    plan==null || current==null || current.Phase!="removed" || current.Pending!="" || current.Credential.Length!=0 || plan.Find(current)!=GatewayRemovalPlan.RemovedStep)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_CLAIM");
            }
            public GatewayRemovalPlan ArchivePlan{get{AssertArchiveReady();return plan;}}
            public GatewayStoredDigests ArchiveDigests{get{AssertArchiveReady();return archiveDigests;}}
            internal GatewayRecord Record{get{Fence();return current.Copy();}}
            internal GatewayCoreLifetimeChannel.NativeClaim Core{get{Fence();return owner.core;}}
            internal void AssertRemovalPlan(GatewayRecord actual)
            {Fence();if(current==null || current.Pending!="unregister" || !GatewayImportAttemptLog.Equal(expected,GatewayRecordCodec.Encode(actual)))throw new OwnerFailure("GW_REMOVAL_PROCESS_PLAN");}
            internal GatewayImportDeadline Deadline{get{Fence();if(unregisterAge==null)throw new OwnerFailure("GW_REMOVAL_NATIVE_CLAIM");return unregisterAge;}}
            private void Refresh(){current=state.Read();expected=GatewayRecordCodec.Encode(current);}
            // Only a record that the plan describes may be stored, because only
            // such a record can be continued after an interruption.
            private void Write(GatewayRecord next)
            {
                Fence();next.Revision=checked(current.Revision+1);if(plan==null || plan.Find(current)<0 || plan.Find(next)!=plan.Find(current)+1)throw new OwnerFailure("GW_REMOVAL_PLAN_STEP");
                state.WriteForRemoval(this,current.Revision,next);Refresh();
            }
            private void Begin(string operation,string id){GatewayRecord next=current.Copy();next.Pending=operation;next.OperationId=id;Write(next);}
            public void AssertExclusiveInstalledSource()
            {
                Fence();Refresh();GatewayBuildIdentity build=GatewayBuildIdentity.Current();
                if(current.SourceCommit!=build.Commit || current.SourceTree!=build.Tree || current.MachineSid!=new NativeOwnerPlatform().MachineSid() ||
                    current.Pending!="" || (current.Phase!="stopped" && current.Phase!="imported"))throw new OwnerFailure("GW_REMOVAL_INITIAL_STATE");
                owner.bundle.Check();owner.capability.CheckCurrent(current);archiveAudit=owner.capability.CaptureForRemoval();archiveBundle=owner.bundle.Inventory();
                GatewayRemovedMetadataArchive.ReadLargeFiles(current,archiveAudit,archiveBundle,archiveDigests,Fence);
                // An interrupted deletion needs another run of Setup, so it
                // begins only with enough time left to finish.
                if(spent+age.ElapsedMilliseconds>=LatestDeletionMilliseconds)throw new OwnerFailure("GW_REMOVAL_SLOW_DISK");
            }
            public void ConfirmActualOwnedStop()
            {
                Fence();owner.controller.Stop();Refresh();owner.capability.CheckCurrent(current);
                if(current.Phase!="stopped" || current.Pending!="" || current.PossiblyRunning)throw new OwnerFailure("GW_REMOVAL_STOP");
                GatewayProvision.AssertNoOwnerProcesses(current.OwnerSid);stopped=true;
                // Ordinary launch/write authority closes before unregister.
                // The separate concrete removal claim is the only next writer.
                owner.capability.RevokeStore(state);
            }
            public void PersistUnregisterIntent()
            {
                Fence();GatewayRemovalAuthority.Assert();
                // The plan is complete on disk before the first deletion, so an
                // interruption at any later point can be continued.
                GatewayRemovalPlan next=NativeGatewayRemovalPlan.Capture(current,archiveAudit,archiveBundle);NativeGatewayRemovalPlan.Write(next,owner.core,Fence);plan=next;
                GatewayRemovalAuthority.Assert();Begin("unregister",plan.UnregisterOperation);
                System.Diagnostics.Stopwatch clock=System.Diagnostics.Stopwatch.StartNew();unregisterAge=new GatewayImportDeadline(delegate{return 150000+clock.ElapsedMilliseconds;});
            }
            public void CaptureDeletionCustody()
            {
                Fence();registration=NativeWslRegistration.PrepareRetained(current.Binding(),current.Registration);registration.OpenRetained();
                storagePath=current.Storage;storage=new WslRemovalStorageCustody(current);storage.Capture();owner.context.AssertRemovalReady(this);storage.CheckBeforeUnregister();registration.Read();
            }
            public void ReleaseOriginalOwnership(){Fence();storage.CheckBeforeUnregister();registration.Read();owner.context.ReleaseRegisteredOwnership(this);}
            public void SubmitExactUnregister(){Fence();owner.context.SubmitRegisteredRemoval(this);}
            public void CloseWindowsClient()
            {
                Fence();owner.context.CloseRegisteredRemovalClient(this);
                GatewayImportDeadline deadline=Deadline;
                // The CLI job can close before service-created WSL owner
                // processes exit. Await only their observed absence inside
                // the existing unregister and forward removal windows.
                GatewayProvision.WaitForNoOwnerProcesses(current.OwnerSid,delegate{
                    Fence();int remaining=660000-(int)age.ElapsedMilliseconds;
                    if(remaining<=0)throw new OwnerFailure("GW_REMOVAL_NATIVE_CLAIM");
                    return Math.Min(remaining,deadline.Remaining());
                });
            }
            public void ConfirmOriginalRegistrationDeleted(){Fence();registration.AssertRemovalBinding(current);registration.ConfirmOriginalDeleted();}
            public void RetireOriginalDisk(){Fence();registration.ConfirmOriginalDeleted();GatewayProvision.AssertNoOwnerProcesses(current.OwnerSid);storage.RetireOriginalDisk(registration,unregisterAge,Fence);}
            public void ConfirmOriginalDiskDeleted(){Fence();storage.ConfirmOriginalDiskDeleted();}
            public void RetireExactEmptyStorage(){Fence();storage.RetireExactEmptyStorage(registration,unregisterAge,Fence);unregistered=true;}
            public void PersistProfileOnly()
            {
                Fence();GatewayRecord next=current.Copy();next.Phase="profile";next.Pending="";next.OperationId="";next.Registration="";next.Storage="";next.StorageIdentity="";next.DiskIdentity="";Write(next);
            }
            public void CloseOwnerContext()
            {
                Fence();AssertContext(owner.context,true);registration.ConfirmOriginalDeleted();storage.Dispose();storage=null;registration.Dispose();registration=null;
                owner.context.CompleteRegisteredRemoval(this);owner.context.Dispose();owner.context=null;owner.cleanupProven=true;
            }
            public void PersistOwnerRemovalIntent(){Fence();Begin("remove-owner",plan.OwnerOperation);}
            public void RemoveExactOwnerAndProfile(){Fence();GatewayProvision.RemoveOwner(current);ownerRemoved=true;}
            public void PersistRemovedTombstone()
            {
                Fence();GatewayRecord next=current.Copy();next.Phase="removed";next.Pending="";next.OperationId="";next.Credential=new byte[0];Write(next);state.ArchiveRemovedForRemoval(this,current);
            }
            public void ArchiveOwnedMetadata()
            {
                Fence();owner.CloseBundle();owner.controller.CloseForReconciliation();owner.controller=null;owner.store=null;released=true;
                archive=new GatewayRemovedMetadataArchive(this);archive.Run();owner.Finish();
            }
        }
    }
    public sealed partial class OwnerContext
    {
        private RegisteredRemovalClient registeredRemoval;
        internal void AssertRemovalReady(NativeGatewayRuntime.OwnedRemoval claim)
        {
            lock(admission)lock(sync){claim.AssertContext(this,false);GatewayRecord actual=claim.Record;
                if(active!=this || retained!=null || token==null || profile==null || custody==null || worker!=null || control!=null || recovery!=null || ownership==null || ownedStopRequired || runtimeAdmissionResources==null || registeredRemoval!=null)throw new OwnerFailure("GW_REMOVAL_CONTEXT_STATE");
                WslOwnershipPolicy.AssertBinding(binding,actual.Binding());GatewayRunIdentity.Assert(ownedRecord,actual);custody.Check();ownership.Check();GatewayProvision.AssertNoOwnerProcesses(binding.OwnerSid);
            }
        }
        internal void ReleaseRegisteredOwnership(NativeGatewayRuntime.OwnedRemoval claim)
        {
            lock(admission)lock(sync){AssertRemovalReady(claim);registeredRemoval=new RegisteredRemovalClient(this,claim);
                // Publish possible cleanup responsibility before the normal
                // no-delete ownership lease can release any native handle.
                ownedStopRequired=true;retained=this;ownership.Dispose();ownership=null;
            }
        }
        internal void SubmitRegisteredRemoval(NativeGatewayRuntime.OwnedRemoval claim)
        {lock(admission)lock(sync){claim.AssertContext(this,false);if(active!=this || retained!=this || registeredRemoval==null || ownership!=null)throw new OwnerFailure("GW_REMOVAL_CONTEXT_STATE");registeredRemoval.Submit(claim);}}
        internal void CloseRegisteredRemovalClient(NativeGatewayRuntime.OwnedRemoval claim)
        {lock(admission)lock(sync){claim.AssertContext(this,false);if(registeredRemoval==null)throw new OwnerFailure("GW_REMOVAL_CONTEXT_STATE");registeredRemoval.Close(claim);}}
        internal void CompleteRegisteredRemoval(NativeGatewayRuntime.OwnedRemoval claim)
        {
            lock(admission)lock(sync){claim.AssertContext(this,true);
                if(active!=this || retained!=this || registeredRemoval==null || !registeredRemoval.Closed || ownership!=null || worker!=null || control!=null || recovery!=null)throw new OwnerFailure("GW_REMOVAL_CONTEXT_STATE");
                GatewayProvision.AssertNoOwnerProcesses(binding.OwnerSid);registeredRemoval=null;ownedStopRequired=false;ownedRecord=null;ownedFactory=null;retained=null;
            }
        }
        internal bool CloseRegisteredRemovalForCleanup(NativeGatewayRuntime.OwnedRemoval claim)
        {
            lock(admission)lock(sync){claim.AssertCleanupContext(this);if(registeredRemoval==null)return false;registeredRemoval.Close(claim);return registeredRemoval.Submitted;}
        }
        internal void AcceptRegisteredRemovalCleanup(NativeGatewayRuntime.OwnedRemoval claim)
        {
            lock(admission)lock(sync){claim.AssertCleanupContext(this);if(registeredRemoval==null)return;
                if(!registeredRemoval.Closed || active!=this || retained!=this || token==null)throw new OwnerFailure("GW_REMOVAL_CLEANUP_STATE_UNKNOWN");
                bool absent=claim.ConsumeSafetyClosure(this);
                if(ownership!=null){ownership.Dispose();ownership=null;}
                if(absent){ownedStopRequired=false;ownedRecord=null;ownedFactory=null;}
                else{if(ownedRecord==null || ownedFactory==null)throw new OwnerFailure("GW_REMOVAL_CLEANUP_STATE_UNKNOWN");ownedStopRequired=true;}
                registeredRemoval=null;
            }
        }
        private sealed class RegisteredRemovalClient
        {
            private readonly OwnerContext context;private readonly NativeGatewayRuntime.OwnedRemoval claim;
            private readonly NativeOwnerProcessKernel kernel=new NativeOwnerProcessKernel();
            private GatewayImportCapture capture;private bool used,submitted,windowsStopped,closed;
            internal bool Closed{get{return closed;}}
            internal bool Submitted{get{return submitted;}}
            internal void CloseKnown(){Close(claim);}
            internal RegisteredRemovalClient(OwnerContext actual,NativeGatewayRuntime.OwnedRemoval owner){context=actual;claim=owner;}
            internal void Submit(NativeGatewayRuntime.OwnedRemoval actual)
            {
                if(!Object.ReferenceEquals(actual,claim) || used || closed)throw new OwnerFailure("GW_REMOVAL_CLIENT_USED");used=true;
                GatewayImportDeadline deadline=claim.Deadline;Exception primary=null;
                try{
                    claim.AssertContext(context,false);context.custody.Check();GatewayRecord record=claim.Record;
                    OwnerProcessPlan plan=OwnerProcessPlan.Removal(claim,record,Environment.GetFolderPath(Environment.SpecialFolder.System));
                    deadline.Remaining();kernel.BindCore(claim.Core);kernel.HoldExecutable(plan);kernel.Prepare(plan);
                    deadline.Remaining();kernel.Create((NativeToken)context.token,plan,delegate{claim.AssertContext(context,false);context.custody.Check();},deadline);
                    TokenFacts child=kernel.MeasureChild();OwnerPolicy.Assert(record.Binding(),record.MachineSid,child,true);
                    if(child.Authentication!=context.ownerFacts.Authentication || child.LogonSid!=context.ownerFacts.LogonSid)throw new OwnerFailure("GW_REMOVAL_CHILD_TOKEN_DRIFT");
                    kernel.AssignJob();kernel.VerifyJob();kernel.CloseChildPipeEnds();
                    GatewayImportSubmission.Run(deadline,delegate{claim.AssertContext(context,false);context.custody.Check();},delegate{
                        submitted=true;
                        if(WorkerNative.ResumeThread(kernel.TakeResumeThread())!=1)throw new OwnerFailure("GW_REMOVAL_RESUME");
                    });
                    capture=new GatewayImportCapture(kernel.Input,kernel.Output,kernel.Error);
                    WslControlResult result=capture.Collect(deadline,
                        delegate(int milliseconds){return WorkerNative.WaitForSingleObject(kernel.ProcessHandle,(uint)milliseconds);},
                        delegate{uint code;OwnerNative.Check(WorkerNative.GetExitCodeProcess(kernel.ProcessHandle,out code),"GW_REMOVAL_CLIENT_EXIT");return code;});
                    deadline.Remaining();claim.AssertContext(context,false);
                    if(result.ExitCode!=0 || result.HasErrorOutput || result.Output==null || result.Output.Length>WslControlOutput.MaximumBytes)throw new OwnerFailure("GW_REMOVAL_CLIENT_RESULT");
                }catch(Exception error){primary=error;throw;}
                finally{try{Close(claim);}catch(Exception cleanup){if(primary!=null)throw new AggregateException("GW_REMOVAL_CLIENT_CLEANUP_UNCONFIRMED",primary,cleanup);throw;}}
            }
            internal void Close(NativeGatewayRuntime.OwnedRemoval actual)
            {
                if(!Object.ReferenceEquals(actual,claim))throw new OwnerFailure("GW_REMOVAL_CONTEXT_CLAIM");
                // Cleanup only: never require a still-live Core or repeat the
                // unregister command to close already created Windows objects.
                new NativeOwnerPlatform().AssertHelper();if(closed)return;
                if(!windowsStopped){kernel.StopWindowsAndConfirm();windowsStopped=true;}
                if(capture!=null){capture.CancelAndJoin();capture=null;}kernel.Close();closed=true;
            }
        }
    }
    internal static class GatewayWslRemovalObservation
    {
        internal static void Registration(int status)
        {if(status!=1018)throw new OwnerFailure("GW_WSL_REMOVAL_ORIGINAL_REGISTRATION");} // ERROR_KEY_DELETED
        internal static void Deleted(byte deletePending,uint links)
        {if(deletePending>1 || (deletePending!=1 && links!=0))throw new OwnerFailure("GW_WSL_REMOVAL_ORIGINAL_FILE");}
        internal static bool NeedsDisposition(byte deletePending,uint links)
        {
            if(deletePending>1)throw new OwnerFailure("GW_WSL_REMOVAL_ORIGINAL_FILE");
            if(deletePending==1 || links==0)return false;
            if(links!=1)throw new OwnerFailure("GW_WSL_REMOVAL_ORIGINAL_FILE");
            return true; // Still live is never proof of deletion.
        }
    }
    // Finite ordering for removal of an installed, registered gateway. These
    // callbacks do not supply native authority. The concrete owner must retain
    // its exclusive source/store/runtime leases and the original native objects
    // across every step. A failed operation is never replayed by this sequence.
    internal interface IGatewayRemovalTransaction
    {
        void AssertExclusiveInstalledSource();
        void ConfirmActualOwnedStop();
        void PersistUnregisterIntent();
        void CaptureDeletionCustody();
        void ReleaseOriginalOwnership();
        void SubmitExactUnregister();
        void CloseWindowsClient();
        void ConfirmOriginalRegistrationDeleted();
        void RetireOriginalDisk();
        void ConfirmOriginalDiskDeleted();
        void RetireExactEmptyStorage();
        void PersistProfileOnly();
        void CloseOwnerContext();
        void PersistOwnerRemovalIntent();
        void RemoveExactOwnerAndProfile();
        void PersistRemovedTombstone();
        void ArchiveOwnedMetadata();
    }
    internal sealed class GatewayRemovalTransaction
    {
        private readonly object gate=new object();private bool used,completed;
        internal bool Completed{get{lock(gate)return completed;}}
        internal void Run(IGatewayRemovalTransaction native)
        {
            lock(gate)
            {
                if(used)throw new OwnerFailure("GW_REMOVAL_TRANSACTION_USED");used=true;
                if(native==null)throw new OwnerFailure("GW_REMOVAL_TRANSACTION_ARGUMENT");
                native.AssertExclusiveInstalledSource();native.ConfirmActualOwnedStop();
                // The intent precedes the handoff from no-delete custody.
                // Capture replacement deletion-sharing handles while the old
                // handles still identify the original registration and VHD.
                native.PersistUnregisterIntent();native.CaptureDeletionCustody();
                native.ReleaseOriginalOwnership();native.SubmitExactUnregister();
                // CLI success alone never permits a journal completion, owner
                // deletion or archive. All original-object proofs precede it.
                native.CloseWindowsClient();native.ConfirmOriginalRegistrationDeleted();
                native.RetireOriginalDisk();
                native.ConfirmOriginalDiskDeleted();native.RetireExactEmptyStorage();
                native.PersistProfileOnly();native.CloseOwnerContext();
                native.PersistOwnerRemovalIntent();native.RemoveExactOwnerAndProfile();
                native.PersistRemovedTombstone();native.ArchiveOwnedMetadata();completed=true;
            }
        }
    }
    // Byte-level transition checking only. Native evidence is supplied by a
    // retained maintenance owner, never by serialized proof booleans. Ordinary
    // runtime admission continues to accept start/stop transitions only.
    internal static class GatewayRemovalWritePolicy
    {
        internal static void Assert(GatewayRecord before,GatewayRecord after,bool stopped,bool unregistered,bool ownerRemoved)
        {
            if(before==null || after==null)throw new OwnerFailure("GW_REMOVAL_WRITE");before.Validate();after.Validate();
            if(after.Revision!=checked(before.Revision+1))throw new OwnerFailure("GW_REMOVAL_WRITE");
            GatewayRecord expected=before.Copy();expected.Revision=after.Revision;
            bool beginStop=before.Pending=="" && (before.Phase=="stopped" || before.Phase=="imported") && after.Pending=="stop";
            bool finishStop=before.Pending=="stop" && after.Pending=="" && stopped;
            bool beginUnregister=before.Phase=="stopped" && before.Pending=="" && !before.PossiblyRunning && after.Pending=="unregister" && stopped;
            bool finishUnregister=before.Phase=="stopped" && before.Pending=="unregister" && after.Pending=="" && stopped && unregistered;
            bool beginOwner=before.Phase=="profile" && before.Pending=="" && after.Pending=="remove-owner" && stopped && unregistered;
            bool finishOwner=before.Phase=="profile" && before.Pending=="remove-owner" && after.Pending=="" && stopped && unregistered && ownerRemoved;
            if(beginStop || beginUnregister || beginOwner){expected.Pending=after.Pending;expected.OperationId=after.OperationId;if(expected.OperationId=="")throw new OwnerFailure("GW_REMOVAL_WRITE");}
            else if(finishStop){expected.Pending="";expected.OperationId="";expected.Phase="stopped";expected.PossiblyRunning=false;}
            else if(finishUnregister){expected.Pending="";expected.OperationId="";expected.Phase="profile";expected.Registration="";expected.Storage="";expected.StorageIdentity="";expected.DiskIdentity="";}
            else if(finishOwner){expected.Pending="";expected.OperationId="";expected.Phase="removed";expected.Credential=new byte[0];}
            else throw new OwnerFailure("GW_REMOVAL_WRITE");
            if(!GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(expected),GatewayRecordCodec.Encode(after)))throw new OwnerFailure("GW_REMOVAL_WRITE");
        }
    }

    // Read-only handoff capture. It opens the original VHD and its directory
    // with DELETE sharing while the caller still holds normal no-delete WSL
    // ownership. This holder does not authorize or invoke unregister/delete.
    internal sealed class WslRemovalStorageCustody:IDisposable
    {
        [StructLayout(LayoutKind.Sequential)] private struct Standard
        {internal long Allocation,Length;internal uint Links;internal byte DeletePending,Directory;}
        [DllImport("kernel32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle,int kind,out Standard information,uint length);
        [DllImport("kernel32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetFileInformationByHandle(SafeFileHandle handle,int kind,ref GatewayRetirementDisposition information,uint length);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] private static extern uint GetFileAttributesW(string path);
        private readonly GatewayRecord original;
        private GatewayPathCustody parent;private SafeFileHandle directory,disk,retiringDirectory;
        private NativeOwnerConfigFile configFile;private OwnerConfigLease config;
        private bool acquired,closed,diskDispositionAttempted,retirementAttempted,retired,diskDeletionObserved;
        internal bool DiskDeletionObserved{get{return diskDeletionObserved;}}
        internal WslRemovalStorageCustody(GatewayRecord actual)
        {
            if(actual==null)throw new OwnerFailure("GW_WSL_REMOVAL_CAPTURE");original=actual.Copy();
            if(original.Phase!="stopped" || original.Pending!="unregister" || original.PossiblyRunning ||
                !String.Equals(original.Storage,Path.Combine(NativeWslOwnership.StorageRoot,original.InstallationId),StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_WSL_REMOVAL_CAPTURE");
        }
        // Lazy opening lets the transaction retain the holder before the first
        // fallible native handle or metadata query.
        internal void Capture()
        {
            if(acquired || closed)throw new OwnerFailure("GW_WSL_REMOVAL_CAPTURE");acquired=true;
            new NativeOwnerPlatform().AssertHelper();GatewayProvision.AssertOwner(original);
            configFile=new NativeOwnerConfigFile(original.Profile,original.OwnerSid);configFile.Acquire(false);
            config=new OwnerConfigLease(configFile,original.OwnerSid);config.Check();
            parent=new GatewayPathCustody();parent.Acquire(NativeWslOwnership.StorageRoot,true,true);
            directory=GatewayStageNative.CreateFileW(original.Storage,0x20080,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
            disk=GatewayStageNative.CreateFileW(Path.Combine(original.Storage,"ext4.vhdx"),0x20080,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
            CheckBeforeUnregister();
        }
        internal void CheckBeforeUnregister()
        {
            if(!acquired || closed || directory==null || disk==null ||
                GatewayStageNative.Identity(directory,true)!=original.StorageIdentity || GatewayStageNative.Identity(disk,false)!=original.DiskIdentity)throw new OwnerFailure("GW_WSL_REMOVAL_CAPTURE");
            new NativeOwnerPlatform().AssertHelper();GatewayProvision.AssertOwner(original);
            if(config==null)throw new OwnerFailure("GW_WSL_REMOVAL_CAPTURE");config.Check();
            using(WslStorageCustody fresh=new WslStorageCustody(original)){
                fresh.Check();if(fresh.DirectoryIdentity!=original.StorageIdentity || fresh.DiskIdentity!=original.DiskIdentity)throw new OwnerFailure("GW_WSL_REMOVAL_CAPTURE");
            }
            string[] names=Directory.GetFileSystemEntries(original.Storage);
            if(names.Length!=1 || !String.Equals(names[0],Path.Combine(original.Storage,"ext4.vhdx"),StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_WSL_REMOVAL_STORAGE_NAMESPACE");
        }
        internal void RetireOriginalDisk(NativeWslRegistration retainedRegistration,GatewayImportDeadline age,Action sourceFence)
        {
            if(diskDispositionAttempted || !acquired || closed || disk==null || disk.IsClosed || disk.IsInvalid || retainedRegistration==null || age==null || sourceFence==null)throw new OwnerFailure("GW_WSL_REMOVAL_DISK_USED");diskDispositionAttempted=true;
            new NativeOwnerPlatform().AssertHelper();age.Remaining();sourceFence();retainedRegistration.AssertRemovalBinding(original);retainedRegistration.ConfirmOriginalDeleted();
            GatewayProvision.AssertNoOwnerProcesses(original.OwnerSid);if(config==null)throw new OwnerFailure("GW_WSL_REMOVAL_CAPTURE");config.Check();
            Standard information;
            if(!GetFileInformationByHandleEx(disk,1,out information,(uint)Marshal.SizeOf(typeof(Standard))) || information.Directory!=0)throw new OwnerFailure("GW_WSL_REMOVAL_ORIGINAL_FILE");
            if(GatewayWslRemovalObservation.NeedsDisposition(information.DeletePending,information.Links))
            {
                // The gateway account cannot delete its protected VHD. A
                // successful unregister may therefore leave this original
                // object behind. Only this concrete stopped/unregistered
                // removal claim can acquire DELETE and mark the exact file.
                if(directory==null || directory.IsInvalid || directory.IsClosed || GatewayStageNative.Identity(directory,true)!=original.StorageIdentity || GatewayStageNative.Identity(disk,false)!=original.DiskIdentity)throw new OwnerFailure("GW_WSL_REMOVAL_CAPTURE");
                using(GatewayPathCustody boundary=new GatewayPathCustody(NativeWslOwnership.StorageRoot,true,true))
                using(SafeFileHandle deleting=GatewayStageNative.CreateFileW(Path.Combine(original.Storage,"ext4.vhdx"),0x30080,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero))
                {
                    if(GatewayStageNative.Identity(deleting,false)!=original.DiskIdentity || GatewayStageNative.Identity(disk,false)!=original.DiskIdentity)throw new OwnerFailure("GW_WSL_REMOVAL_CAPTURE");
                    WslOwnershipPolicy.AssertStorageAcl(Directory.GetAccessControl(original.Storage,AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),original.OwnerSid,true);
                    WslOwnershipPolicy.AssertStorageAcl(File.GetAccessControl(Path.Combine(original.Storage,"ext4.vhdx"),AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),original.OwnerSid,false);
                    config.Check();GatewayProvision.AssertNoOwnerProcesses(original.OwnerSid);retainedRegistration.ConfirmOriginalDeleted();age.Remaining();sourceFence();age.Remaining();
                    GatewayRetirementDisposition disposition=new GatewayRetirementDisposition{Delete=1};
                    if(!SetFileInformationByHandle(deleting,4,ref disposition,(uint)Marshal.SizeOf(typeof(GatewayRetirementDisposition))))throw new OwnerFailure("GW_WSL_REMOVAL_DISK_DISPOSITION");
                }
            }
            ConfirmOriginalDiskDeleted();age.Remaining();sourceFence();
        }
        internal void ConfirmOriginalDiskDeleted()
        {
            if(!acquired || closed || disk==null || disk.IsClosed || disk.IsInvalid)throw new OwnerFailure("GW_WSL_REMOVAL_CAPTURE");
            new NativeOwnerPlatform().AssertHelper();Standard information;
            if(!GetFileInformationByHandleEx(disk,1,out information,(uint)Marshal.SizeOf(typeof(Standard))) || information.Directory!=0)throw new OwnerFailure("GW_WSL_REMOVAL_ORIGINAL_FILE");
            GatewayWslRemovalObservation.Deleted(information.DeletePending,information.Links);
            diskDeletionObserved=true;
        }
        internal void RetireExactEmptyStorage(NativeWslRegistration retainedRegistration,GatewayImportDeadline age,Action sourceFence)
        {
            if(retirementAttempted || retired || retainedRegistration==null || age==null || sourceFence==null)throw new OwnerFailure("GW_WSL_REMOVAL_STORAGE_USED");retirementAttempted=true;
            new NativeOwnerPlatform().AssertHelper();age.Remaining();sourceFence();if(config==null)throw new OwnerFailure("GW_WSL_REMOVAL_CAPTURE");config.Check();retainedRegistration.AssertRemovalBinding(original);retainedRegistration.ConfirmOriginalDeleted();
            ConfirmOriginalDiskDeleted();
            // Closing only an independently deleted original VHD cannot delete
            // another file. A still-open original handle remains on failure.
            disk.Dispose();disk=null;
            Standard facts;
            if(directory==null || directory.IsInvalid || directory.IsClosed || !GetFileInformationByHandleEx(directory,1,out facts,(uint)Marshal.SizeOf(typeof(Standard))) || facts.Directory!=1)throw new OwnerFailure("GW_WSL_REMOVAL_STORAGE");
            if(facts.DeletePending==0 && facts.Links!=0){
                if(GatewayStageNative.Identity(directory,true)!=original.StorageIdentity)throw new OwnerFailure("GW_WSL_REMOVAL_STORAGE");
                // DELETE access is acquired only after the original no-delete
                // ownership lease has released. Read custody bridges this
                // handoff and the new handle must identify the original object.
                retiringDirectory=GatewayStageNative.CreateFileW(original.Storage,0x30080,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
                if(GatewayStageNative.Identity(retiringDirectory,true)!=original.StorageIdentity)throw new OwnerFailure("GW_WSL_REMOVAL_STORAGE");
                using(WslStorageDirectoryObservation fresh=new WslStorageDirectoryObservation(original.Storage,original.StorageIdentity,original.OwnerSid)){
                    AssertNameAbsent(Path.Combine(original.Storage,"ext4.vhdx"));
                    if(Directory.GetFileSystemEntries(original.Storage).Length!=0)throw new OwnerFailure("GW_WSL_REMOVAL_STORAGE_NOT_EMPTY");
                    GatewayProvision.AssertNoOwnerProcesses(original.OwnerSid);retainedRegistration.ConfirmOriginalDeleted();
                    age.Remaining();sourceFence();age.Remaining();
                    GatewayRetirementDisposition disposition=new GatewayRetirementDisposition{Delete=1};
                    if(!SetFileInformationByHandle(retiringDirectory,4,ref disposition,(uint)Marshal.SizeOf(typeof(GatewayRetirementDisposition))))throw new OwnerFailure("GW_WSL_REMOVAL_STORAGE_DISPOSITION");
                }
            }
            if(!GetFileInformationByHandleEx(directory,1,out facts,(uint)Marshal.SizeOf(typeof(Standard))))throw new OwnerFailure("GW_WSL_REMOVAL_STORAGE");
            GatewayWslRemovalObservation.Deleted(facts.DeletePending,facts.Links);
            if(retiringDirectory!=null){retiringDirectory.Dispose();retiringDirectory=null;}directory.Dispose();directory=null;AssertNameAbsent(original.Storage);retainedRegistration.ConfirmOriginalDeleted();age.Remaining();sourceFence();retired=true;
        }
        private static void AssertNameAbsent(string path)
        {
            if(GetFileAttributesW(path)!=UInt32.MaxValue)throw new OwnerFailure("GW_WSL_REMOVAL_STORAGE_NAME");
            int error=Marshal.GetLastWin32Error();if(error!=2 && error!=3)throw new OwnerFailure("GW_WSL_REMOVAL_STORAGE_ABSENCE_UNKNOWN");
        }
        private sealed class WslStorageDirectoryObservation:IDisposable
        {
            private SafeFileHandle handle;
            internal WslStorageDirectoryObservation(string path,string expected,string owner)
            {
                try{
                    handle=GatewayStageNative.CreateFileW(path,0x20080,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
                    if(GatewayStageNative.Identity(handle,true)!=expected)throw new OwnerFailure("GW_WSL_REMOVAL_STORAGE");
                    WslOwnershipPolicy.AssertStorageAcl(Directory.GetAccessControl(path,System.Security.AccessControl.AccessControlSections.Owner|System.Security.AccessControl.AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),owner,true);
                }catch{Dispose();throw;}
            }
            public void Dispose(){if(handle!=null){handle.Dispose();handle=null;}}
        }
        public void Dispose()
        {
            if(closed)return;if(retiringDirectory!=null){retiringDirectory.Dispose();retiringDirectory=null;}if(disk!=null){disk.Dispose();disk=null;}if(directory!=null){directory.Dispose();directory=null;}if(parent!=null){parent.Dispose();parent=null;}if(config!=null){config.Dispose();config=null;}if(configFile!=null){configFile.Dispose();configFile=null;}closed=true;
        }
    }

    // Deletion-specific custody shares DELETE so the native profile manager can
    // remove the exact held objects. Admission is closed and the disabled owner
    // must have no processes before this capability may be used.
    internal sealed class ProfileRemovalCustody : IDisposable
    {
        [StructLayout(LayoutKind.Sequential)] private struct Identity
        {
            internal uint Attributes;
            internal System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
            internal uint Volume, High, Low, Links, IndexHigh, IndexLow;
        }
        [StructLayout(LayoutKind.Sequential)] private struct Standard
        { internal long Allocation, Length; internal uint Links; internal byte DeletePending, Directory; }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out Identity identity);
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int kind, out Standard information, uint length);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern uint GetFileAttributesW(string path);
        private readonly OwnerBinding owner;
        private readonly string profilePath;
        private GatewayPathCustody ancestry;
        private SafeFileHandle directory, hive;
        private Identity directoryIdentity, hiveIdentity;
        private OwnerContext.NativeInitializedRollback initializedClaim;
        internal ProfileRemovalCustody(GatewayRecord state):this(state.Binding(),state.Profile){}
        internal ProfileRemovalCustody(OwnerBinding binding,string profile)
        {
            if(binding==null)throw new OwnerFailure("GW_PROVISION_PROFILE_DRIFT");owner=binding;profilePath=profile;
            StringBuilder profiles = new StringBuilder(32768); uint length = (uint)profiles.Capacity;
            OwnerNative.Check(OwnerNative.GetProfilesDirectoryW(profiles, ref length), "GW_PROVISION_PROFILES");
            if (!String.Equals(Path.Combine(profiles.ToString(),owner.AccountName),profilePath,StringComparison.OrdinalIgnoreCase)) throw new OwnerFailure("GW_PROVISION_PROFILE_DRIFT");
            try
            {
                ancestry = new GatewayPathCustody(profiles.ToString(), true, false);
                directory = Open(profilePath, true, out directoryIdentity);
                hive = Open(Path.Combine(profilePath,"NTUSER.DAT"),false,out hiveIdentity);
                Check();
            }
            catch { Dispose(); throw; }
        }
        private static SafeFileHandle Open(string path, bool directory, out Identity identity)
        {
            SafeFileHandle handle = CreateFileW(path, 0x20080, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
            try
            {
                if (handle.IsInvalid || !GetFileInformationByHandle(handle, out identity) || (identity.Attributes & 0x400) != 0 ||
                    ((identity.Attributes & 0x10) != 0) != directory || (!directory && identity.Links != 1)) throw new OwnerFailure("GW_PROVISION_REMOVE_IDENTITY");
                return handle;
            }
            catch { handle.Dispose(); throw; }
        }
        private static bool Same(Identity left, Identity right)
        { return left.Volume == right.Volume && left.IndexHigh == right.IndexHigh && left.IndexLow == right.IndexLow &&
            left.Created.dwHighDateTime == right.Created.dwHighDateTime && left.Created.dwLowDateTime == right.Created.dwLowDateTime; }
        internal void Check()
        {
            using (RegistryKey mapping=ProfileMapping.Open(owner.OwnerSid))ProfileMapping.Assert(mapping,profilePath);
            new NativeOwnerPlatform().ValidateProfile(profilePath,owner.OwnerSid);
            System.Collections.Generic.HashSet<string> trusted=ProfileAcl.Administrators();trusted.Add(owner.OwnerSid);
            ProfileAcl.Assert(File.GetAccessControl(Path.Combine(profilePath,"NTUSER.DAT"),System.Security.AccessControl.AccessControlSections.Owner|System.Security.AccessControl.AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),trusted,0x500D0116);
            Identity current;
            using(Open(profilePath,true,out current))if(!Same(current,directoryIdentity))throw new OwnerFailure("GW_PROVISION_REMOVE_IDENTITY");
            using(Open(Path.Combine(profilePath,"NTUSER.DAT"),false,out current))if(!Same(current,hiveIdentity))throw new OwnerFailure("GW_PROVISION_REMOVE_IDENTITY");
        }
        internal void ConfirmDeleted()
        {
            foreach (SafeFileHandle handle in new SafeFileHandle[] {directory, hive})
            {
                Standard standard;
                if (!GetFileInformationByHandleEx(handle, 1, out standard, (uint)Marshal.SizeOf(typeof(Standard))) || (standard.DeletePending != 1 && standard.Links != 0))
                    throw new OwnerFailure("GW_PROVISION_PROFILE_REMOVE");
            }
        }
        internal void AssertInitializedRollback(OwnerContext.NativeInitializedRollback claim)
        {
            if(claim==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_NATIVE_CLAIM");Check();
            AssertNotDeleting();claim.AssertProfileRemoval(owner,profilePath,GatewayStageNative.Identity(directory,true),Directory.GetAccessControl(profilePath,AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),GatewayStageNative.Identity(hive,false),File.GetAccessControl(Path.Combine(profilePath,"NTUSER.DAT"),AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm());Check();AssertNotDeleting();
            if(initializedClaim!=null && !Object.ReferenceEquals(initializedClaim,claim))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_PROFILE_PROOF");initializedClaim=claim;
        }
        private void AssertNotDeleting()
        {
            Standard facts;
            if(directory==null || hive==null || !GetFileInformationByHandleEx(directory,1,out facts,(uint)Marshal.SizeOf(typeof(Standard))) || facts.Directory!=1 || facts.DeletePending!=0 || facts.Links==0)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_PROFILE_PARTIAL");
            if(!GetFileInformationByHandleEx(hive,1,out facts,(uint)Marshal.SizeOf(typeof(Standard))) || facts.Directory!=0 || facts.DeletePending!=0 || facts.Links!=1)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_PROFILE_PARTIAL");
        }
        // Native metadata only. The concrete rollback owner supplies all
        // source/liveness/phase authority; these facts cannot authorize deletion.
        internal void CaptureRollbackFacts(out string directoryId,out string directoryAcl,out string hiveId,out string hiveAcl)
        {
            Check();AssertNotDeleting();directoryId=GatewayStageNative.Identity(directory,true);hiveId=GatewayStageNative.Identity(hive,false);
            directoryAcl=GatewayImportAttemptPlan.Hash(Directory.GetAccessControl(profilePath,AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm());
            hiveAcl=GatewayImportAttemptPlan.Hash(File.GetAccessControl(Path.Combine(profilePath,"NTUSER.DAT"),AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm());Check();AssertNotDeleting();
        }
        internal void AssertRollbackBaseline(GatewayInitializedRollbackPlan plan)
        {
            if(plan==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_ARGUMENT");string directoryId,directoryAcl,hiveId,hiveAcl;CaptureRollbackFacts(out directoryId,out directoryAcl,out hiveId,out hiveAcl);
            if(directoryId!=plan.ProfileIdentity || directoryAcl!=plan.ProfileAclSha256 || hiveId!=plan.ProfileHiveIdentity || hiveAcl!=plan.ProfileHiveAclSha256)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_PROFILE_DRIFT");
        }
        internal void AssertInitializedDeleted(OwnerContext.NativeInitializedRollback claim)
        {if(claim==null || !Object.ReferenceEquals(initializedClaim,claim) || directory==null || hive==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_PROFILE_PROOF");ConfirmDeleted();}
        internal static void AssertAbsent(string path)
        {
            if (GetFileAttributesW(path) != UInt32.MaxValue) throw new OwnerFailure("GW_PROVISION_PROFILE_RESIDUAL");
            int error = Marshal.GetLastWin32Error();
            if (error != 2 && error != 3) throw new OwnerFailure("GW_PROVISION_PROFILE_ABSENCE_UNKNOWN");
        }
        public void Dispose()
        { if (hive != null) hive.Dispose(); if (directory != null) directory.Dispose(); if (ancestry != null) ancestry.Dispose(); }
    }
}
