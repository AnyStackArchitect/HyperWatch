// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Diagnostics;
using System.Threading;
using System.IO;

namespace HyperWatch.GatewayOwner
{
    public sealed partial class OwnerContext
    {
        internal static void AssertInstallationAdmission(){lock(admission)NativeInstallation.AssertOrdinaryAdmission();}
        private static void AssertNoOwnerContextForInstallation(NativeInstallation.Claim claim)
        {
            claim.AssertOpening();if(active!=null || retained!=null || tearingDown || NativeImportSession.Exists || NativeImportSession.CompletionExists)throw new OwnerFailure("GW_OWNER_CONTEXT_ACTIVE");
        }
        internal sealed partial class NativeImportSession
        {
            private NativeInstallation.Directories installationDirectories;
            internal void AcceptInstallationDirectories(NativeInstallation.Directories owned)
            {if(current!=this || installationDirectories!=null || owned==null)throw new OwnerFailure("GW_INSTALLATION_TRANSFER");installationDirectories=owned;}
        }
        internal sealed partial class NativeInstallation:IDisposable
        {
            private static NativeInstallation current;
            internal static bool Exists{get{return current!=null;}}
            private readonly GatewayBuildIdentity build;private readonly string digest,installation;private readonly Stopwatch age=Stopwatch.StartNew();
            private readonly GatewayInstallationWindow window;
            private readonly GatewayCompletionLifetime<NativeImportSession> lifetime;
            private string phase="reserved";private bool failed,closed,transferred;
            private GatewayCoreLifetimeChannel.NativeClaim core;private Claim claim;private Directories directories;private NativeImportSession candidate,transferredSession;
            private GatewayRecord initial,pending;private byte[] initialBytes,pendingBytes;
            private GatewayBundleLease inbox,bundle;private GatewayBundleStaging staging;private NativeGatewayStore store;private GatewayPreparationOperation effect;
            private GatewayPathCustody freshnessParent;
            private byte[] committedWrite,preparedWrite,measuredCredential;private string measuredOwner,measuredProfile;private long preparedRevision;private int writeThread;private bool writing;
            private NativeInstallation(string manifestDigest,string installationId,GatewayBuildIdentity identity)
            {GatewayBundleManifest.Digest(manifestDigest);GatewayImportAttemptPlan.Uuid(installationId);if(identity==null)throw new OwnerFailure("GW_INSTALLATION_ARGUMENT");digest=manifestDigest;installation=installationId;build=identity;window=new GatewayInstallationWindow(delegate{return age.ElapsedMilliseconds;},delegate{return age.IsRunning;});lifetime=new GatewayCompletionLifetime<NativeImportSession>(new LifetimeBackend(this));}
            internal static NativeInstallation Reserve(string manifestDigest,GatewayCoreLifetimeChannel.NativeClaim captured=null)
            {
                GatewayBundleManifest.Digest(manifestDigest);new NativeOwnerPlatform().AssertHelper();GatewayBuildIdentity build=GatewayBuildIdentity.Current();
                lock(admission)
                {
                    AssertNoOwnerContext();if(tearingDown || current!=null)throw new OwnerFailure("GW_INSTALLATION_ACTIVE");
                    if(captured==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");captured.Check();NativeInstallation owned=new NativeInstallation(manifestDigest,Guid.NewGuid().ToString("D"),build);owned.core=captured;current=owned;
                    try{owned.claim=Claim.Issue(owned);return owned;}catch(Exception failure){owned.failed=true;throw new GatewayInstallationRecoveryRequired(owned,failure);}
                }
            }
            internal NativeImportSession Prepare()
            {
                try{CheckCore();using(core.Enter())return lifetime.Run();}
                catch(Exception failure){GatewayNativeEvidence.WriteFailure("installation-"+phase,failure);if(transferred)throw;throw new GatewayInstallationRecoveryRequired(this,failure);}
            }
            internal static void AssertOrdinaryAdmission(){if(current!=null)throw new OwnerFailure("GW_INSTALLATION_ACTIVE");}
            private void CheckCore(){if(core==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");core.Check();}
            private void AssertBuild()
            {CheckCore();new NativeOwnerPlatform().AssertHelper();GatewayBuildIdentity actual=GatewayBuildIdentity.Current();if(actual.Commit!=build.Commit || actual.Tree!=build.Tree || actual.SupervisorSha256!=build.SupervisorSha256)throw new OwnerFailure("GW_INSTALLATION_SOURCE");}
            private void AssertPhase(string expected)
            {
                lock(admission)GatewayInstallationClaimPolicy.Assert(this,current,failed,closed,false,phase,expected);
                window.Check();AssertBuild();window.Check();
            }
            private void Move(string expected,string next){AssertPhase(expected);phase=next;}
            private void BundleSource(){AssertBuild();if(bundle==null)throw new OwnerFailure("GW_INSTALLATION_BUNDLE");bundle.Check();directories.Check();}
            private void RunEffect(GatewayPreparationKind kind,GatewayRecord result)
            {
                AssertPhase("owner");BundleSource();if(effect!=null)throw new OwnerFailure("GW_INSTALLATION_EFFECT");effect=GatewayProvision.PrepareNativeEffect(kind,store,result,claim);effect.Run();effect.Dispose();effect=null;
                if(kind==GatewayPreparationKind.CreateOwner){measuredOwner=result.OwnerSid;measuredCredential=(byte[])result.Credential.Clone();}else if(kind==GatewayPreparationKind.PrepareProfile)measuredProfile=result.Profile;
                BundleSource();window.Check();
            }
            private void ClosePreparation()
            {
                GatewayInstallationSources.Close(
                    delegate{if(effect!=null){effect.Dispose();effect=null;}},delegate{if(bundle!=null){bundle.Dispose();bundle=null;}},
                    delegate{if(staging!=null){staging.Dispose();staging=null;}},delegate{if(inbox!=null){inbox.Dispose();inbox=null;}},
                    delegate{if(store!=null){store.Dispose();store=null;}},delegate{if(freshnessParent!=null){freshnessParent.Dispose();freshnessParent=null;}});
            }
            private void Poison(){if(!transferred)failed=true;}
            private void Cleanup()
            {
                if(transferred)return;
                // Candidate owns its opened store before the directory transfer.
                // Old root exclusion survives until both owners close fully.
                GatewayInstallationCleanup.Run(delegate{if(candidate!=null){candidate.Dispose();candidate=null;}},ClosePreparation,
                    delegate{if(directories!=null){directories.Dispose();directories=null;}},delegate{lock(admission){closed=true;phase="closed";if(Object.ReferenceEquals(current,this))current=null;}});
            }
            public void Dispose(){lifetime.Dispose();}
            internal sealed class Claim
            {
                private readonly NativeInstallation owner;
                private Claim(NativeInstallation actual){owner=actual;}
                internal GatewayCoreLifetimeChannel.NativeClaim Core{get{owner.CheckCore();return owner.core;}}
                internal static Claim Issue(NativeInstallation actual)
                {if(actual==null || !Monitor.IsEntered(admission) || actual.claim!=null)throw new OwnerFailure("GW_INSTALLATION_CLAIM");actual.AssertPhase("reserved");return new Claim(actual);}
                internal void AssertDirectories(Directories actual,bool importPhase)
                {
                    owner.AssertPhase(importPhase?"roots":"parents");if(!Object.ReferenceEquals(owner.claim,this) || !Object.ReferenceEquals(owner.directories,actual))throw new OwnerFailure("GW_INSTALLATION_CLAIM");
                    if(importPhase && (owner.pendingBytes==null || !GatewayImportAttemptLog.Equal(owner.pendingBytes,GatewayRecordCodec.Encode(owner.store.Read()))))throw new OwnerFailure("GW_INSTALLATION_PENDING_DRIFT");
                    owner.window.Check();
                }
                internal void AssertPreflight(Directories actual){owner.AssertPhase("inbox");if(!Object.ReferenceEquals(owner.claim,this) || !Object.ReferenceEquals(owner.directories,actual))throw new OwnerFailure("GW_INSTALLATION_CLAIM");owner.CheckCore();owner.window.Check();}
                internal void AssertAllocatingStore()
                {owner.AssertPhase("store");if(!Object.ReferenceEquals(owner.claim,this) || owner.store!=null)throw new OwnerFailure("GW_INSTALLATION_CLAIM");owner.BundleSource();owner.CheckCore();owner.window.Check();}
                internal void AssertStore(NativeGatewayStore actual,GatewayRecord record)
                {
                    owner.AssertPhase("store");if(!Object.ReferenceEquals(owner.claim,this) || !Object.ReferenceEquals(owner.store,actual) || !Object.ReferenceEquals(owner.initial,record) || owner.initialBytes==null || !GatewayImportAttemptLog.Equal(owner.initialBytes,GatewayRecordCodec.Encode(record)))throw new OwnerFailure("GW_INSTALLATION_CLAIM");owner.BundleSource();owner.window.Check();
                }
                internal void AssertOwnerEffect(NativeGatewayStore actual)
                {owner.AssertPhase("owner");if(!Object.ReferenceEquals(owner.claim,this) || !Object.ReferenceEquals(owner.store,actual) || owner.effect==null)throw new OwnerFailure("GW_INSTALLATION_CLAIM");owner.BundleSource();owner.CheckCore();owner.window.Check();}
                private void Fence(string phase)
                {if(!Object.ReferenceEquals(current,owner) || !Object.ReferenceEquals(owner.claim,this) || owner.failed || owner.closed || owner.phase!=phase)throw new OwnerFailure("GW_INSTALLATION_CLAIM");owner.CheckCore();owner.window.Check();}
                internal void FenceOwnerEffect(NativeGatewayStore actual){Fence("owner");if(!Object.ReferenceEquals(owner.store,actual) || owner.effect==null)throw new OwnerFailure("GW_INSTALLATION_CLAIM");owner.CheckCore();owner.window.Check();}
                internal void FenceDirectories(Directories actual,bool importPhase){Fence(importPhase?"roots":"parents");if(!Object.ReferenceEquals(owner.directories,actual))throw new OwnerFailure("GW_INSTALLATION_CLAIM");owner.CheckCore();owner.window.Check();}
                internal void FenceCreatingStore(NativeGatewayStore actual){Fence("store");if(!Object.ReferenceEquals(owner.store,actual))throw new OwnerFailure("GW_INSTALLATION_CLAIM");owner.CheckCore();owner.window.Check();}
                internal void AssertStaging(){owner.AssertPhase("staging");if(!Object.ReferenceEquals(owner.claim,this) || owner.inbox==null || owner.directories==null)throw new OwnerFailure("GW_INSTALLATION_CLAIM");owner.inbox.Check();owner.directories.Check();owner.CheckCore();owner.window.Check();}
                internal void FenceStaging(){Fence("staging");}
                internal void PrepareWrite(NativeGatewayStore actual,long revision,GatewayRecord next)
                {
                    string phase=owner.phase;if(phase!="store" && phase!="owner")throw new OwnerFailure("GW_INSTALLATION_WRITE");owner.AssertPhase(phase);
                    if(!Object.ReferenceEquals(owner.claim,this) || !Object.ReferenceEquals(owner.store,actual) || owner.writing)throw new OwnerFailure("GW_INSTALLATION_CLAIM");owner.BundleSource();byte[] bytes=GatewayRecordCodec.Encode(next);
                    if(revision==-1){if(phase!="store" || owner.committedWrite!=null || !GatewayImportAttemptLog.Equal(owner.initialBytes,bytes))throw new OwnerFailure("GW_INSTALLATION_WRITE");}
                    else
                    {
                        if(phase!="owner" || owner.committedWrite==null || !GatewayImportAttemptLog.Equal(owner.committedWrite,GatewayRecordCodec.Encode(actual.Read())))throw new OwnerFailure("GW_INSTALLATION_WRITE");
                        GatewayInstallationWritePolicy.Assert(GatewayRecordCodec.Decode(owner.committedWrite),GatewayRecordCodec.Decode(bytes),revision,owner.measuredOwner,owner.measuredCredential,owner.measuredProfile);
                    }
                    owner.window.Check();owner.preparedWrite=bytes;owner.preparedRevision=revision;owner.writeThread=Thread.CurrentThread.ManagedThreadId;owner.writing=true;
                }
                // Called under store IO: reference/phase/thread/clock only.
                // No Owner admission, store.Read or source-file callback.
                internal void FenceWrite(NativeGatewayStore actual)
                {
                    if(!Object.ReferenceEquals(current,owner) || !Object.ReferenceEquals(owner.claim,this) || !Object.ReferenceEquals(owner.store,actual) || owner.failed || owner.closed || !owner.writing || owner.writeThread!=Thread.CurrentThread.ManagedThreadId || (owner.phase!="store" && owner.phase!="owner"))throw new OwnerFailure("GW_INSTALLATION_WRITE");owner.CheckCore();owner.window.Check();
                }
                internal void AssertWriteImage(NativeGatewayStore actual,long revision,byte[] image)
                {FenceWrite(actual);if(revision!=owner.preparedRevision || owner.preparedWrite==null || !GatewayImportAttemptLog.Equal(owner.preparedWrite,image))throw new OwnerFailure("GW_INSTALLATION_WRITE");}
                internal void CommitWrite(NativeGatewayStore actual,byte[] image)
                {FenceWrite(actual);if(!GatewayImportAttemptLog.Equal(owner.preparedWrite,image))throw new OwnerFailure("GW_INSTALLATION_WRITE");owner.committedWrite=owner.preparedWrite;owner.preparedWrite=null;owner.writing=false;}
                internal void AssertOpening()
                {
                    if(!Monitor.IsEntered(admission))throw new OwnerFailure("GW_INSTALLATION_CLAIM");owner.AssertPhase("opening");if(!Object.ReferenceEquals(owner.claim,this) || owner.effect!=null || owner.inbox!=null || owner.staging!=null || owner.bundle!=null || owner.store!=null || owner.freshnessParent!=null || owner.directories==null || owner.pendingBytes==null)throw new OwnerFailure("GW_INSTALLATION_CLAIM");owner.directories.AssertComplete();owner.window.Check();
                }
                internal void ReserveCandidate(NativeImportSession actual)
                {AssertOpening();if(actual==null || owner.candidate!=null)throw new OwnerFailure("GW_INSTALLATION_TRANSFER");owner.candidate=actual;}
                internal void Accept(NativeImportSession actual,GatewayRecord reopened)
                {
                    // Called only after actual OPEN_EXISTING and checked before
                    // origin/key/input/credential effects. Both roots still
                    // exclude ordinary admission during this exact comparison.
                    GatewayInstallationHandoff.Run(owner.window,delegate{
                        AssertOpening();if(!Object.ReferenceEquals(owner.candidate,actual) || reopened==null || !GatewayImportAttemptLog.Equal(owner.pendingBytes,GatewayRecordCodec.Encode(reopened)))throw new OwnerFailure("GW_INSTALLATION_PENDING_DRIFT");new GatewayImportInputPlan(reopened);owner.directories.AssertComplete();
                    },delegate{actual.AcceptInstallationDirectories(owner.directories);},delegate{
                        owner.transferredSession=actual;owner.directories=null;owner.candidate=null;owner.transferred=true;owner.closed=true;owner.phase="transferred";current=null;
                    });
                }
            }
            private sealed class LifetimeBackend:IGatewayCompletionLifetime<NativeImportSession>
            {
                private readonly NativeInstallation owner;internal LifetimeBackend(NativeInstallation actual){owner=actual;}
                public NativeImportSession Complete(){return new GatewayInstallationSequence<NativeImportSession>().Run(new Steps(owner));}
                public void Transfer(NativeImportSession actual){if(!owner.transferred || actual==null || !Object.ReferenceEquals(actual,owner.transferredSession) || !owner.closed || owner.directories!=null || owner.candidate!=null)throw new OwnerFailure("GW_INSTALLATION_TRANSFER");}
                public void Poison(){owner.Poison();}public void Cleanup(){owner.Cleanup();}
            }
            private sealed class Steps:IGatewayFreshInstallation<NativeImportSession>
            {
                private readonly NativeInstallation owner;internal Steps(NativeInstallation actual){owner=actual;}
                public void VerifyInbox()
                {
                    GatewayNativeEvidence.Write(GatewayNativeStage.BundleVerificationBeginning);
                    owner.Move("reserved","inbox");owner.initial=new GatewayRecord{InstallationId=owner.installation,MachineSid=new NativeOwnerPlatform().MachineSid(),SourceCommit=owner.build.Commit,SourceTree=owner.build.Tree,BundleSha256=owner.digest};owner.initialBytes=GatewayRecordCodec.Encode(owner.initial);
                    owner.freshnessParent=new GatewayPathCustody();owner.freshnessParent.Acquire(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"HyperWatch-HostHelper"),true,true);GatewayPublicationHold.AssertAbsent();owner.directories=new Directories(owner.build);owner.directories.Preflight(owner.claim);
                    owner.inbox=new GatewayBundleLease(new NativeGatewayStageInbox(owner.digest),owner.build,owner.initial);owner.inbox.Verify();owner.inbox.Check();
                    GatewayNativeEvidence.Write(GatewayNativeStage.BundleVerified);
                }
                public void PrepareStageParents(){owner.Move("inbox","parents");owner.directories.CreateStageParents(owner.claim);}
                public void StageBundle()
                {owner.Move("parents","staging");GatewayStagePlan plan=new GatewayStagePlan(owner.initial,Guid.NewGuid().ToString("D"));owner.staging=new GatewayBundleStaging(owner.inbox,owner.initial,owner.build,plan,new NativeGatewayStageBackend(plan,owner.claim));owner.staging.Run();}
                public void OpenPublishedBundle(){owner.Move("staging","published");owner.bundle=new GatewayBundleLease(new DeferredNativeGatewayImportBundle(owner.digest),owner.build,owner.initial);owner.bundle.Verify();owner.BundleSource();}
                public void CreateReservedStore(){owner.Move("published","store");owner.store=NativeGatewayStore.AllocateForInstallation(owner.claim);owner.store.CreateForInstallation(owner.claim,owner.initial);}
                public void PrepareOwnerAndImportIntent()
                {owner.Move("store","owner");owner.pending=new GatewayLifecycle(owner.store,new Effects(owner)).PrepareImport();owner.pendingBytes=GatewayRecordCodec.Encode(owner.pending);owner.BundleSource();}
                public void PrepareImportRoots(){owner.Move("owner","roots");owner.directories.CreateImportRoots(owner.claim);}
                public void CapturePending()
                {owner.Move("roots","captured");owner.BundleSource();new GatewayImportInputPlan(owner.pending).Assert(owner.store.Read());owner.directories.AssertComplete();if(!GatewayImportAttemptLog.Equal(owner.pendingBytes,GatewayRecordCodec.Encode(owner.store.Read())))throw new OwnerFailure("GW_INSTALLATION_PENDING_DRIFT");}
                public void ClosePreparationSources(){owner.Move("captured","closing");owner.ClosePreparation();owner.Move("closing","opening");}
                public NativeImportSession OpenImport(){owner.AssertPhase("opening");return NativeImportSession.PrepareForInstallation(owner.claim);}
            }
            private sealed class Effects:IGatewayEffects
            {
                private readonly NativeInstallation owner;internal Effects(NativeInstallation actual){owner=actual;}
                public void VerifyPackageAndBundle(GatewayRecord record){owner.BundleSource();owner.bundle.AssertBinding(record);}
                public void AssertOwnership(GatewayRecord record){owner.BundleSource();GatewayProvision.AssertOwner(record);}
                public void CreateOwner(GatewayRecord result){owner.RunEffect(GatewayPreparationKind.CreateOwner,result);}
                public void EnableOwner(GatewayRecord result){owner.RunEffect(GatewayPreparationKind.EnableOwner,result);}
                public void PrepareProfile(GatewayRecord result){owner.RunEffect(GatewayPreparationKind.PrepareProfile,result);}
                public void Import(GatewayRecord record){throw new OwnerFailure("GW_INSTALLATION_LEGACY_IMPORT");}
                public void Start(GatewayRecord record){throw new OwnerFailure("GW_INSTALLATION_OPERATION");}public void StopAndConfirm(GatewayRecord record){throw new OwnerFailure("GW_INSTALLATION_OPERATION");}
                public void UnregisterAndConfirm(GatewayRecord record){throw new OwnerFailure("GW_INSTALLATION_OPERATION");}public void RemoveOwnerAndConfirm(GatewayRecord record){throw new OwnerFailure("GW_INSTALLATION_OPERATION");}
            }
        }
    }
    internal sealed class GatewayInstallationRecoveryRequired:Exception
    {internal readonly OwnerContext.NativeInstallation RetainedInstallation;internal GatewayInstallationRecoveryRequired(OwnerContext.NativeInstallation actual,Exception inner=null):base("GW_INSTALLATION_RECONCILIATION_REQUIRED",inner){RetainedInstallation=actual;}}
}
