// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Security;
using Microsoft.Win32.SafeHandles;
namespace HyperWatch.GatewayOwner
{
    public sealed partial class OwnerContext
    {
        // Short admission checks only. No native factory or IO runs under this
        // monitor, and Runtime's existing admission -> Owner order is preserved.
        internal static void AssertCompletionAdmission(NativeImportSession.NativeCompletion.Claim claim,bool runtime)
        {lock(admission){NativeImportSession.NativeCompletion.AssertAdmission(claim,runtime);}}
        internal static OwnerContext OpenForCompletion(OwnerBinding binding,SecureString password,NativeImportSession.NativeCompletion.Claim claim)
        {if(claim==null)throw new OwnerFailure("GW_COMPLETION_CLAIM");claim.AssertOwner(binding);return OpenForCore(binding,password,claim.Core,claim);}
        internal sealed partial class NativeImportSession
        {
            private bool publicationSucceeded;private byte[] publicationMain;
            internal static bool CompletionExists{get{return NativeCompletion.Exists;}}
            internal NativeGatewayRuntime CompletePublication()
            {
                using(ForwardWork()){NativeCompletion held=NativeCompletion.Reserve(this);
                try{return held.Run();}catch(Exception failure){held.RecordFailure(failure);GatewayNativeEvidence.WriteFailure("completion",failure);held.Fail();throw new NativeCompletionRecoveryRequired(held);}}
            }
            internal sealed class NativeCompletionRecoveryRequired : Exception
            {internal readonly NativeCompletion RetainedCompletion;internal NativeCompletionRecoveryRequired(NativeCompletion held):base("GW_COMPLETION_RECOVERY_REQUIRED"){RetainedCompletion=held;}}
            internal sealed class NativeCompletion : IDisposable
            {
                private static NativeCompletion activeCompletion;
                internal static bool Exists{get{return activeCompletion!=null;}}
                private readonly GatewayPublicationCompletion pipeline=new GatewayPublicationCompletion();private readonly GatewayBuildIdentity build;private readonly byte[] expectedMain;private readonly GatewayCompletionLifetime<NativeGatewayRuntime> lifetime;
                private readonly GatewayCoreLifetimeChannel.NativeClaim core;private NativeImportSession import;private NativeGatewayStore store;private OwnerContext context;private GatewayRecord completed;
                private GatewayPublicationRecovery publication;private NativePublicationRecoveryStopSession publicationStop;private GatewayRetirementPreparation preparation;
                private NativeRetirementBackend retirementBackend;private GatewayRetirementRecovery retirement;private NativeRetirementStopSession retirementStop;private NativeGatewayRuntime runtime;
                private Claim claim;private string stage="reserved";private bool failed,closed;private int retired;
                // Set for a build that ended in this part and is about to be removed.
                private readonly bool resuming;private int frontier;
                private NativeCompletion(NativeImportSession actual,GatewayBuildIdentity identity){import=actual;core=actual.core;build=identity;expectedMain=(byte[])actual.publicationMain.Clone();lifetime=new GatewayCompletionLifetime<NativeGatewayRuntime>(new LifetimeBackend(this));}
                private NativeCompletion(GatewayCoreLifetimeChannel.NativeClaim actual,GatewayBuildIdentity identity,GatewayRecord record)
                {core=actual;build=identity;expectedMain=GatewayRecordCodec.Encode(record);resuming=true;lifetime=new GatewayCompletionLifetime<NativeGatewayRuntime>(new LifetimeBackend(this));}
                internal sealed class Claim
                {
                    private readonly NativeCompletion issuer;private Claim(NativeCompletion owner){issuer=owner;}
                    internal GatewayCoreLifetimeChannel.NativeClaim Core{get{issuer.CheckCore();return issuer.core;}}
                    internal static Claim Issue(NativeCompletion actual)
                    {if(actual==null || !Object.ReferenceEquals(activeCompletion,actual) || actual.claim!=null)throw new OwnerFailure("GW_COMPLETION_CLAIM");return new Claim(actual);}
                    internal void Assert(NativeCompletion actual,bool forRuntime)
                    {if(!Object.ReferenceEquals(issuer,actual))throw new OwnerFailure("GW_COMPLETION_CLAIM");GatewayCompletionClaimPolicy.Assert(actual.claim,this,true,actual.failed,actual.closed,actual.stage,forRuntime);}
                    internal void AssertOwner(OwnerBinding binding)
                    {OwnerContext.AssertCompletionAdmission(this,false);if(issuer.completed==null || binding==null)throw new OwnerFailure("GW_COMPLETION_CLAIM");WslOwnershipPolicy.AssertBinding(issuer.completed.Binding(),binding);}
                    internal void AssertCurrent(GatewayRecord actual)
                    {OwnerContext.AssertCompletionAdmission(this,true);issuer.Expected(actual,true);}
                }
                internal static void AssertAdmission(Claim allowed,bool forRuntime)
                {
                    if(activeCompletion==null){GatewayCompletionClaimPolicy.Assert(null,allowed,false,false,false,"",forRuntime);return;}
                    GatewayCompletionClaimPolicy.Assert(activeCompletion.claim,allowed,true,activeCompletion.failed,activeCompletion.closed,activeCompletion.stage,forRuntime);allowed.Assert(activeCompletion,forRuntime);
                }
                internal static NativeCompletion Reserve(NativeImportSession actual)
                {
                    lock(admission)
                    {
                        if(activeCompletion!=null || actual==null || !Object.ReferenceEquals(current,actual) || actual.closed || actual.context==null || !actual.publicationSucceeded || actual.publicationMain==null || actual.publicationMain.Length<1 || actual.publicationMain.Length>32768 || tearingDown)throw new OwnerFailure("GW_COMPLETION_SOURCE");
                        actual.CheckCore();NativeCompletion held=new NativeCompletion(actual,GatewayBuildIdentity.Current());activeCompletion=held;held.claim=Claim.Issue(held);return held;
                    }
                }
                // The build that wrote the record is gone, and with it its import
                // session. What it left on disk is enough to finish this part.
                // The Host Helper keeps this owner before anything is changed.
                internal static NativeCompletion ReserveForRemoval(GatewayCoreLifetimeChannel.NativeClaim actual,string bundle)
                {
                    if(actual==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");actual.Check();GatewayBundleManifest.Digest(bundle);new NativeOwnerPlatform().AssertHelper();
                    GatewayRecord record;using(NativeGatewayStore store=NativeGatewayStore.OpenForInspection())record=store.Read();
                    if(record.BundleSha256!=bundle || record.Phase!="stopped" || record.Pending!="" || record.PossiblyRunning)throw new OwnerFailure("GW_COMPLETION_RESUME_STATE");
                    lock(admission)
                    {AssertNoOwnerContext();if(activeCompletion!=null || tearingDown)throw new OwnerFailure("GW_COMPLETION_SOURCE");NativeCompletion held=new NativeCompletion(actual,GatewayBuildIdentity.Current(),record);activeCompletion=held;held.claim=Claim.Issue(held);return held;}
                }
                // Leaves a complete gateway that is stopped. A failure leaves the
                // same files that an ended build leaves, so this can run again.
                internal void FinishForRemoval()
                {
                    CheckCore();using(core.Enter())
                    {
                        if(!resuming || failed || closed || stage!="reserved")throw new OwnerFailure("GW_COMPLETION_USED");
                        try
                        {
                            GatewayRemovalAuthority.Assert();
                            using(NativeGatewayStore held=NativeGatewayStore.OpenForInspection())
                            {
                                GatewayRecord actual=held.Read();Expected(actual,false);NativeUnfinishedCompletion found=NativeUnfinishedCompletion.Inspect(held,actual);found.DiscardCutOffFrame(CheckCore);
                                if(found.Frames>=0){completed=actual.Copy();frontier=found.Frames;retired=found.Frames/2;}Move("reserved",found.Frames<0?"import-closed":"preparation-closed");
                                if(found.Frames<0)frontier=-1;
                            }
                            if(pipeline.Resume(new Backend(this),frontier)!="evidence-retired" || retired!=5)throw new OwnerFailure("GW_COMPLETION_RESULT");
                            lock(admission){if(!Object.ReferenceEquals(activeCompletion,this) || failed || closed || stage!="retirement-closed" || store!=null || context!=null || publication!=null || preparation!=null || retirement!=null || retirementBackend!=null)throw new OwnerFailure("GW_COMPLETION_TRANSFER");CheckCore();closed=true;activeCompletion=null;}
                        }
                        catch(Exception failure){RecordFailure(failure);Fail();throw;}
                    }
                }
                internal void RecordFailure(Exception failure){GatewayNativeEvidence.WriteFailure(stage,failure);}
                internal void Fail(){lock(admission){failed=true;}}
                private void CheckCore(){if(core==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");core.Check();}
                private void Move(string before,string after)
                {CheckCore();lock(admission){if(closed || failed || !Object.ReferenceEquals(activeCompletion,this) || stage!=before)throw new OwnerFailure("GW_COMPLETION_STAGE");CheckCore();stage=after;}}
                private void Expected(GatewayRecord actual,bool exact)
                {
                    CheckCore();GatewayBuildIdentity currentBuild=GatewayBuildIdentity.Current();actual.Validate();
                    if(currentBuild.Commit!=build.Commit || currentBuild.Tree!=build.Tree || currentBuild.SupervisorSha256!=build.SupervisorSha256 || actual.SourceCommit!=build.Commit || actual.SourceTree!=build.Tree)throw new OwnerFailure("GW_COMPLETION_BUILD");
                    if(!GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(actual),expectedMain))throw new OwnerFailure("GW_COMPLETION_ORIGINAL_REPLACEMENT");
                    if(exact && (completed==null || !GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(actual),GatewayRecordCodec.Encode(completed))))throw new OwnerFailure("GW_COMPLETION_CURRENT");
                }
                private void OpenContext(GatewayRecord actual)
                {
                    try{using(SecureString password=GatewayCredential.Unprotect(actual,claim.Core.Check))context=OwnerContext.OpenForCompletion(actual.Binding(),password,claim);}
                    catch(OwnerRecoveryRequired retained){context=retained.RetainedContext;throw;}
                }
                private void CloseContext(){if(context!=null){context.Dispose();context=null;}}
                private void CloseStore(){if(store!=null){store.Dispose();store=null;}}
                internal NativeGatewayRuntime Run(){CheckCore();using(core.Enter())return lifetime.Run();}
                private NativeGatewayRuntime Complete()
                {
                    if(pipeline.Run(new Backend(this))!="runtime-reconciled-not-started" || runtime==null)throw new OwnerFailure("GW_COMPLETION_RESULT");return runtime;
                }
                private void Transfer(NativeGatewayRuntime actual)
                {
                    lock(admission){if(!Object.ReferenceEquals(actual,runtime) || !Object.ReferenceEquals(activeCompletion,this) || failed || closed || stage!="runtime-held" || import!=null || store!=null || context!=null || publication!=null || preparation!=null || retirement!=null || retirementBackend!=null)throw new OwnerFailure("GW_COMPLETION_TRANSFER");CheckCore();runtime=null;closed=true;activeCompletion=null;}
                }
                public void Dispose(){if(resuming && closed)return;lifetime.Dispose();}
                private void Cleanup()
                {
                        GatewayCompletionCleanup.Run(
                            delegate{if(runtime!=null){runtime.RecoverAndClose();runtime=null;}},
                            delegate{if(import!=null){import.Dispose();import=null;}},CloseContext,
                            delegate{if(publication!=null){publication.Dispose();publication=null;}},
                            delegate{if(preparation!=null){preparation.Dispose();preparation=null;}},
                            delegate{if(retirement!=null){retirement.Dispose();retirement=null;}},
                            delegate{if(retirementBackend!=null){retirementBackend.Dispose();retirementBackend=null;}},CloseStore,
                            delegate{lock(admission){if(!Object.ReferenceEquals(activeCompletion,this))throw new OwnerFailure("GW_COMPLETION_CLAIM");closed=true;activeCompletion=null;}});
                }
                private sealed class LifetimeBackend : IGatewayCompletionLifetime<NativeGatewayRuntime>
                {
                    private readonly NativeCompletion owner;internal LifetimeBackend(NativeCompletion actual){owner=actual;}
                    public NativeGatewayRuntime Complete(){return owner.Complete();}public void Transfer(NativeGatewayRuntime actual){owner.Transfer(actual);}public void Poison(){owner.Fail();}public void Cleanup(){owner.Cleanup();}
                }
                private sealed class Backend : IGatewayPublicationCompletion
                {
                    private readonly NativeCompletion owner;internal Backend(NativeCompletion actual){owner=actual;}
                    public void CloseImport(){owner.Move("reserved","closing-import");owner.import.Dispose();owner.import=null;owner.Move("closing-import","import-closed");}
                    public void OpenPublicationRecovery()
                    {
                        owner.Move("import-closed","publication-opening");owner.store=NativeGatewayStore.OpenExisting();owner.store.BindCore(owner.core);GatewayRecord actual=owner.store.Read();owner.Expected(actual,false);
                        owner.publication=GatewayPublicationRecovery.RecoverNative(owner.store);owner.publication.Recover();if(owner.publication.Classification!="replaced-uncommitted-hold")throw new OwnerFailure("GW_COMPLETION_NOT_REPLACED");
                        GatewayPublicationRecoverySnapshot snapshot=owner.publication.NativeStopSource();actual=owner.store.Read();if(!GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(actual),snapshot.Main))throw new OwnerFailure("GW_COMPLETION_CURRENT");owner.Expected(actual,false);owner.completed=actual.Copy();
                        // Everything they were made from is authenticated above.
                        if(owner.resuming)NativeUnfinishedCompletion.DiscardDerived(actual,owner.CheckCore);
                        owner.Move("publication-opening","publication-context");owner.OpenContext(actual);owner.Move("publication-context","publication-stop-ready");
                    }
                    public void ConfirmPublicationStop()
                    {owner.Move("publication-stop-ready","publication-stopping");owner.publicationStop=NativePublicationRecoveryStopSession.Open(owner.context,owner.publication);owner.publicationStop.Confirm();owner.Move("publication-stopping","witness-ready");}
                    public string WriteCommittedWitness()
                    {owner.Move("witness-ready","witness-writing");string result=owner.publicationStop.WriteCommittedWitness();owner.Move("witness-writing","witness-written");return result;}
                    public void ClosePublicationRecovery()
                    {owner.Move("witness-written","publication-closing");owner.CloseContext();owner.publication.Dispose();owner.publication=null;owner.publicationStop=null;owner.CloseStore();owner.Move("publication-closing","publication-closed");}
                    public void PrepareRetirement()
                    {owner.Move("publication-closed","preparation-opening");owner.store=NativeGatewayStore.OpenExisting();owner.store.BindCore(owner.core);owner.Expected(owner.store.Read(),true);owner.preparation=GatewayRetirementPreparation.PrepareNative(owner.store);owner.preparation.Preserve();if(owner.preparation.State!="prepared-retirement-journal-hold")throw new OwnerFailure("GW_COMPLETION_PREPARATION");owner.Move("preparation-opening","preparation-held");}
                    public void CloseRetirementPreparation()
                    {owner.Move("preparation-held","preparation-closing");owner.preparation.Dispose();owner.preparation=null;owner.CloseStore();owner.Move("preparation-closing","preparation-closed");}
                    public void OpenRetirement()
                    {
                        owner.Move("preparation-closed","retirement-opening");owner.store=NativeGatewayStore.OpenExisting();owner.store.BindCore(owner.core);GatewayRecord actual=owner.store.Read();owner.Expected(actual,true);
                        owner.retirementBackend=new NativeRetirementBackend(owner.store,false,owner.resuming);owner.retirement=new GatewayRetirementRecovery(owner.retirementBackend,new NativeImportTransitionCrypto());owner.retirement.Recover();
                        GatewayRetirementSnapshot snapshot=owner.retirementBackend.Capture();GatewayRetirementJournal journal=GatewayRetirementJournal.Read(owner.retirementBackend.ReadJournal(),snapshot.Witness,new NativeImportTransitionCrypto());if(journal.Frames!=Math.Max(0,owner.frontier))throw new OwnerFailure("GW_COMPLETION_RETIREMENT_FRONTIER");
                        owner.Expected(owner.store.Read(),true);owner.Move("retirement-opening","retirement-context");owner.OpenContext(actual);owner.retirementStop=NativeRetirementStopSession.Open(owner.context,owner.retirement);owner.Move("retirement-context","retirement-ready");
                    }
                    public void ConfirmRetirementStop(int slot)
                    {if(slot!=owner.retired)throw new OwnerFailure("GW_COMPLETION_SLOT");owner.Move("retirement-ready","retirement-stopping");owner.retirementStop.Confirm();owner.Move("retirement-stopping","retirement-confirmed");}
                    public void RetireOne(int slot)
                    {if(slot!=owner.retired)throw new OwnerFailure("GW_COMPLETION_SLOT");owner.Move("retirement-confirmed","retirement-mutating");owner.retirementStop.RetireNext(owner.retirementBackend);owner.retired++;owner.Move("retirement-mutating","retirement-ready");}
                    public void AssertRetired()
                    {if(owner.retired!=5)throw new OwnerFailure("GW_COMPLETION_SLOT");owner.Move("retirement-ready","retirement-auditing");owner.retirementStop.AssertCompleted(owner.retirementBackend);owner.Expected(owner.store.Read(),true);owner.Move("retirement-auditing","retirement-audited");}
                    public void CloseRetirement()
                    {owner.Move("retirement-audited","retirement-closing");owner.CloseContext();owner.retirement.Dispose();owner.retirement=null;owner.retirementBackend.Dispose();owner.retirementBackend=null;owner.retirementStop=null;owner.CloseStore();owner.Move("retirement-closing","retirement-closed");}
                    public void OpenRuntime()
                    {owner.Move("retirement-closed","runtime-opening");try{owner.runtime=NativeGatewayRuntime.OpenForCompletion(owner.claim);}catch(GatewayRuntimeRecoveryRequired retained){owner.runtime=retained.RetainedRuntime;throw;}owner.Move("runtime-opening","runtime-held");}
                }
            }
        }
    }
    // A build writes the finished record before it has put its own evidence
    // away. When it ends in between, only that part is missing, but neither a
    // start nor a removal accepts the gateway. This reads what is there.
    internal sealed class NativeUnfinishedCompletion
    {
        internal const string Unfinished="GW_COMPLETION_UNFINISHED";
        private readonly byte[] image;private readonly int length;
        // The complete frames of the retirement journal, or -1 when this part
        // has to start over.
        internal readonly int Frames;
        private NativeUnfinishedCompletion(int frames,byte[] journal,int complete){Frames=frames;image=journal;length=complete;}
        // False for a gateway that passes the audit of a finished build. A
        // failed audit that an ended build does not explain stays a failure.
        // It is reported here, before the gateway account is opened for it.
        internal static bool Find(NativeGatewayStore store,GatewayRecord record)
        {
            if(store==null || record==null)throw new OwnerFailure("GW_COMPLETION_ARGUMENT");
            using(NativeRuntimeAuditReader audit=new NativeRuntimeAuditReader(store))
            {
                try{audit.Capture();return false;}
                catch
                {
                    // Its open files would keep the next reader out.
                    audit.Dispose();bool explained=true;try{Inspect(store,record);}catch{explained=false;}
                    if(!explained)throw;return true;
                }
            }
        }
        internal static NativeUnfinishedCompletion Inspect(NativeGatewayStore store,GatewayRecord record)
        {
            if(store==null || record==null)throw new OwnerFailure("GW_COMPLETION_ARGUMENT");
            if(record.Phase!="stopped" || record.Pending!="" || record.PossiblyRunning)throw new OwnerFailure("GW_COMPLETION_RESUME_STATE");
            int leaves=0,frames=-1,complete=0;for(int slot=0;slot<5;slot++)if(Leaf(NativeRetirementSlot.Folder(slot),NativeRetirementSlot.Lock(slot),record)!=null)leaves++;
            string path=Leaf(NativeRetirementBackend.Root,NativeRetirementSlot.Lock(5),record);byte[] journal=null;
            if(path!=null)
            {
                journal=NativeGatewayRemovalPlan.ReadPrivate(path,GatewayRetirementFormat.MaximumJournal);
                using(NativeCommittedReader witness=new NativeCommittedReader(store))
                {try{frames=GatewayRetirementJournal.ReadPrefix(journal,witness.Capture(),new NativeImportTransitionCrypto(),out complete).Frames;}catch{frames=-1;}}
            }
            return new NativeUnfinishedCompletion(GatewayCompletionFrontier.Assert(frames,leaves),journal,complete);
        }
        // The one file beside the lock, or null.
        private static string Leaf(string root,string held,GatewayRecord record)
        {
            string result=null;bool locked=false;
            using(new GatewayPathCustody(root,true,true))foreach(string entry in Directory.GetFileSystemEntries(root))
            {
                string name=Path.GetFileName(entry);if(name==held){locked=true;continue;}
                if(result!=null || !name.StartsWith(record.InstallationId+".",StringComparison.Ordinal))throw new OwnerFailure("GW_COMPLETION_RESUME_STATE");result=entry;
            }
            if(!locked)throw new OwnerFailure("GW_COMPLETION_RESUME_STATE");return result;
        }
        // The build ended while it added a frame. The leaves fit the complete
        // frames before it, so the rest says nothing and the step runs again.
        internal void DiscardCutOffFrame(Action fence)
        {
            if(fence==null)throw new OwnerFailure("GW_COMPLETION_ARGUMENT");if(Frames<0 || length==image.Length)return;
            string path=null;foreach(string entry in Directory.GetFileSystemEntries(NativeRetirementBackend.Root))if(Path.GetFileName(entry)!=NativeRetirementSlot.Lock(5)){if(path!=null)throw new OwnerFailure("GW_COMPLETION_RESUME_STATE");path=entry;}
            if(path==null)throw new OwnerFailure("GW_COMPLETION_RESUME_STATE");
            using(new GatewayPathCustody(path,false,true)){}fence();
            using(SafeFileHandle handle=GatewayStageNative.CreateFileW(path,0xC0020080,0,IntPtr.Zero,3,0x08200000,IntPtr.Zero))
            {
                GatewayStageNative.Identity(handle,false);
                using(FileStream file=new FileStream(handle,FileAccess.ReadWrite,1,false))
                {if(!GatewayImportAttemptLog.Equal(GatewayPublicationFileWrite.Read(file,GatewayRetirementFormat.MaximumJournal),image))throw new OwnerFailure("GW_RETIRE_DRIFT");fence();file.SetLength(length);file.Flush(true);}
            }
            byte[] kept=new byte[length];Buffer.BlockCopy(image,0,kept,0,length);if(!GatewayImportAttemptLog.Equal(NativeGatewayRemovalPlan.ReadPrivate(path,GatewayRetirementFormat.MaximumJournal),kept))throw new OwnerFailure("GW_RETIRE_STEP_READBACK");
        }
        // The witness and the journal, complete or not. The build derives both
        // from evidence that is still there, so they are simply written again.
        internal static void DiscardDerived(GatewayRecord record,Action fence)
        {
            if(record==null || fence==null)throw new OwnerFailure("GW_COMPLETION_ARGUMENT");
            foreach(string path in new string[]{Leaf(NativeRetirementBackend.Root,NativeRetirementSlot.Lock(5),record),Leaf(NativeCommittedFiles.Root,".committed.lock",record)})if(path!=null)NativeGatewayRemovalPlan.DeletePrivate(path,fence);
        }
    }
    internal sealed partial class GatewayRetirementRecovery
    {
        internal void AssertNativeCompleted(NativeRetirementBackend actual)
        {lock(gate){stopOwner.AssertAccess();if(!Object.ReferenceEquals(backend,actual) || crypto.GetType()!=typeof(NativeImportTransitionCrypto))throw new OwnerFailure("GW_COMPLETION_RETIREMENT_SOURCE");Check();if(GatewayRetirementJournal.Read(journal,snapshot.Witness,crypto).Frames!=10)throw new OwnerFailure("GW_COMPLETION_RETIREMENT_INCOMPLETE");actual.AssertCompletionKey();}}
    }
    internal sealed partial class NativeRetirementBackend
    {internal void AssertCompletionKey(){lock(gate){if(closed)throw new OwnerFailure("GW_RETIRE_NATIVE_CLOSED");CheckRuntimeKeyCopy();}}}
    internal sealed partial class NativeRetirementStopSession
    {internal void AssertCompleted(NativeRetirementBackend actual){lock(gate){attempt.WithEvidence(delegate{attempt.Reader.AssertNativeCompleted(actual);});}}}
}
