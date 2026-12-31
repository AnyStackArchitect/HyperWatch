// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Security;

namespace HyperWatch.GatewayOwner
{
    internal static class GatewayRuntimeOpening
    {internal static void Run(GatewayRecord actual,GatewayBuildIdentity build,Action reconcile,Action launch,Action attach)
        {if(actual==null || build==null || actual.SourceCommit!=build.Commit || actual.SourceTree!=build.Tree)throw new OwnerFailure("GW_RUNTIME_BUILD_BINDING");actual.Validate();reconcile();launch();attach();}
        internal static void CompleteOrdinaryOpening(GatewayRecord actual,Action stopTransaction)
        {
            if(actual==null || stopTransaction==null)throw new OwnerFailure("GW_RUNTIME_ADMISSION_ARGUMENT");actual.Validate();
            if((actual.Phase!="stopped" && actual.Phase!="imported") || (actual.Pending!="" && actual.Pending!="start" && actual.Pending!="stop"))throw new OwnerFailure("GW_RUNTIME_PROJECTION");
            // Safety reconciliation alone does not rewrite the durable record.
            // Use the fully admitted controller's existing intent/stop/commit
            // transaction before a subsequent start can be accepted.
            if(actual.Phase!="stopped" || actual.Pending!="" || actual.PossiblyRunning)stopTransaction();
        }
    }
    // Concrete composition retained by the sealed HostHelper facade. Explicit
    // private lifecycle requests do not establish installed qualification.
    internal sealed partial class NativeGatewayRuntime : IDisposable
    {
        private static readonly object admission=new object();private static NativeGatewayRuntime active;
        private readonly object gate=new object();private GatewayCoreLifetimeChannel.NativeClaim core;private NativeGatewayStore store;private GatewayBundleLease bundle;private OwnerContext context;private NativeRuntimeAdmission capability;private GatewayRunController controller;private bool closed,cleanupProven;
        private NativeGatewayRuntime(){}
        private GatewayInstalledPackageCustody.RemovalSelection removalSelection;
        internal static NativeGatewayRuntime Open(){return OpenClaimed(null);}
        internal static NativeGatewayRuntime OpenForCompletion(OwnerContext.NativeImportSession.NativeCompletion.Claim claim){if(claim==null)throw new OwnerFailure("GW_COMPLETION_CLAIM");return OpenClaimed(claim,claim.Core);}
        internal static NativeGatewayRuntime OpenForCore(GatewayCoreLifetimeChannel.NativeClaim core,string expectedBundle=null)
        {if(core==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");core.Check();GatewayBundleManifest.Digest(expectedBundle);return OpenClaimed(null,core,expectedBundle);}
        internal static NativeGatewayRuntime OpenForRemoval(GatewayCoreLifetimeChannel.NativeClaim core,GatewayInstalledPackageCustody.RemovalSelection selection)
        {if(core==null || selection==null)throw new OwnerFailure("GW_INSTALLED_REMOVAL_SELECTION");selection.Check(core);return OpenClaimed(null,core,selection.Bundle,selection);}
        private static NativeGatewayRuntime OpenClaimed(OwnerContext.NativeImportSession.NativeCompletion.Claim claim,GatewayCoreLifetimeChannel.NativeClaim core=null,string expectedBundle=null,GatewayInstalledPackageCustody.RemovalSelection removalSelection=null)
        {
            lock(admission)
            {
                OwnerContext.AssertInstallationAdmission();
                OwnerContext.AssertCompletionAdmission(claim,true);
                if(active!=null)throw new OwnerFailure("GW_RUNTIME_ALREADY_ACTIVE");if(core==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");core.Check();if(removalSelection!=null)removalSelection.Check(core);NativeGatewayRuntime owned=new NativeGatewayRuntime();owned.core=core;owned.removalSelection=removalSelection;active=owned;
                try
                {using(core.Enter()){
                    owned.store=NativeGatewayStore.OpenExisting();owned.store.BindCore(core);GatewayRecord actual=owned.store.Read();if(claim!=null)claim.AssertCurrent(actual);
                    if(removalSelection!=null)GatewayRemovalOpening.Assert(actual);
                    if(expectedBundle!=null && actual.BundleSha256!=expectedBundle)throw new OwnerFailure("GW_INSTALLED_SELECTION");GatewayBuildIdentity build=GatewayBuildIdentity.Current();
                    // Only the audit admits a gateway, and its failure behind the
                    // account's logon would keep everything open. So it comes
                    // first, and an ended build is named for what it is.
                    if(claim==null && actual.SourceCommit==build.Commit && actual.SourceTree==build.Tree && NativeUnfinishedCompletion.Find(owned.store,actual))throw new OwnerFailure(NativeUnfinishedCompletion.Unfinished);
                    GatewayRuntimeOpening.Run(actual,build,delegate{
                        try{core.Check();using(SecureString password=GatewayCredential.Unprotect(actual,core.Check)){core.Check();owned.context=OwnerContext.OpenForCore(actual.Binding(),password,core,claim);}}
                        catch(OwnerRecoveryRequired held){owned.context=held.RetainedContext;throw;}
                        owned.capability=NativeRuntimeAdmission.ReconcileForCore(owned.context,owned.store,actual,core);
                    },delegate{
                        // Launch inputs follow independent safety reconciliation.
                        owned.bundle=new GatewayBundleLease(new NativeGatewayBundleSource(actual.BundleSha256),build,actual);owned.bundle.Verify();
                    },delegate{owned.store.AttachRuntimeAdmission(owned.capability);owned.controller=new GatewayRunController(owned.store,actual.Binding(),delegate(GatewayRecord current){owned.bundle.Check();owned.capability.CheckCurrent(current);},new Runs(owned));
                        // Removal admits the same retained start/stop uncertainty.
                        // Complete its existing native stop/commit transaction too,
                        // before the removal source guard requires empty Pending.
                        GatewayRuntimeOpening.CompleteOrdinaryOpening(actual,delegate{owned.controller.Stop();});
                    });core.Check();return owned;}
                }
                catch(Exception primary)
                {
                    try{owned.RecoverAndClose();}catch(Exception cleanup){throw new GatewayRuntimeRecoveryRequired(owned,new AggregateException(primary,cleanup));}throw;
                }
            }
        }
        private void AssertOpen(bool removing=false){if(closed || controller==null || cleanupProven || removal!=null || (removalSelection!=null)!=removing)throw new OwnerFailure("GW_RUNTIME_CLOSED");if(core==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");core.Check();if(removalSelection!=null)removalSelection.Check(core);}
        private IDisposable ForwardWork(){if(core==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");return core.Enter();}
        internal WorkerStartupReceipt Start(){using(ForwardWork())lock(gate){AssertOpen();return controller.Start();}}
        internal void Stop(){using(ForwardWork())lock(gate){AssertOpen();controller.Stop();}}
        internal GatewayInspectionResult Status(){using(ForwardWork())lock(gate){AssertOpen();return controller.Status();}}
        public void Dispose()
        {
            lock(gate)
            {
                if(closed)return;if(controller==null)throw new OwnerFailure("GW_RUNTIME_RECOVERY_REQUIRED");GatewayInspectionResult state=controller.Status();
                if(state.PendingOperation!="" || state.PossiblyRunning || state.State!="stopped")throw new OwnerFailure("GW_RUNTIME_STOP_REQUIRED");
                CloseContext();controller.Dispose();controller=null;store=null;CloseBundle();Finish();
            }
        }
        // Explicit safety cleanup preserves durable state. It never retries a
        // start/write or normalizes a failed journal. Exact handles stay owned
        // until confirmed closed, including cleanup after failed construction.
        internal void RecoverAndClose()
        {
            lock(gate)
            {
                if(closed)return;if(removal!=null)removal.PrepareSafetyCleanup();CloseContext();
                if(controller!=null)
                {
                    try{controller.RecoverHeldRun();}catch(OwnerFailure e){if(e.Message!="GW_CONTROLLER_NO_RETAINED_RUN")throw;}
                    controller.CloseForReconciliation();controller=null;store=null;
                }
                if(store!=null){store.Dispose();store=null;}CloseBundle();Finish();
            }
        }
        private void CloseContext(){if(context!=null){context.Dispose();context=null;}cleanupProven=true;}
        private void CloseBundle(){if(bundle!=null){bundle.Dispose();bundle=null;}}
        private void Finish(){closed=true;lock(admission){if(Object.ReferenceEquals(active,this))active=null;}}
        private sealed class Runs : IGatewayOwnedRunFactory,IGatewayRecoveryRunFactory
        {
            private readonly NativeGatewayRuntime owner;internal Runs(NativeGatewayRuntime runtime){owner=runtime;}
            public IGatewayOwnedRun Create(){return new Run(owner,null);}
            public IGatewayOwnedRun Recover(GatewayRecord actual){return new Run(owner,actual);}
        }
        private sealed class Run : IGatewayOwnedRun
        {
            private readonly NativeGatewayRuntime owner;private GatewayRecord record;private bool used;
            internal Run(NativeGatewayRuntime runtime,GatewayRecord actual){owner=runtime;if(actual!=null){record=actual.Copy();used=true;}}
            public void Start(GatewayRecord actual)
            {
                if(used)throw new OwnerFailure("GW_CONTROLLER_RUN_USED");used=true;record=actual.Copy();owner.bundle.Check();owner.capability.CheckCurrent(actual);
                owner.context.StartOwnedWorker(actual,new RuntimeFactory(owner.capability));
            }
            public WorkerStartupReceipt WaitForStartup(int milliseconds){owner.bundle.Check();WorkerStartupReceipt receipt=owner.context.WaitForWorkerStartup(milliseconds);owner.bundle.Check();return receipt;}
            public void StopAndConfirm(GatewayRecord actual)
            {
                GatewayRunIdentity.Assert(record,actual);if(owner.cleanupProven)return;
                owner.context.StopRuntimeRecord(actual,new NativeOwnedWslFactory(),delegate{owner.capability.CheckCurrent(actual);GatewayProvision.AssertNoOwnerProcesses(actual.OwnerSid);});
            }
        }
        private sealed class RuntimeFactory : IOwnedWslFactory
        {
            private readonly NativeRuntimeAdmission capability;internal RuntimeFactory(NativeRuntimeAdmission actual){capability=actual;}
            public IWslOwnershipAuthority Open(GatewayRecord record){capability.CheckCurrent(record);return new NativeWslOwnership(record);}
            public IWorkerPlatform Worker(IWslOwnershipAuthority authority,OwnerBinding binding){return new NativeWorkerPlatform(authority,binding,capability);}
            public IFiniteWslFactory Controls(IWslOwnershipAuthority authority){return new NativeWslControlFactory(authority);}
        }
    }
    internal sealed class GatewayRuntimeRecoveryRequired : Exception
    {internal readonly NativeGatewayRuntime RetainedRuntime;internal GatewayRuntimeRecoveryRequired(NativeGatewayRuntime actual,Exception inner=null):base("GW_RUNTIME_CLEANUP_UNCONFIRMED",inner){RetainedRuntime=actual;}}
}
