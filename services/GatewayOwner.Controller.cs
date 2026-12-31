// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Security;

namespace HyperWatch.GatewayOwner
{
    internal interface IGatewayOwnedRun
    {
        void Start(GatewayRecord intent);
        WorkerStartupReceipt WaitForStartup(int milliseconds);
        void StopAndConfirm(GatewayRecord intent);
    }
    internal interface IGatewayOwnedRunFactory { IGatewayOwnedRun Create(); }
    internal interface IGatewayRecoveryRunFactory{IGatewayOwnedRun Recover(GatewayRecord actual);}

    // Native effects are dormant until an installed caller provides verified
    // package/bundle admission and a protected journal. No IPC exposes this.
    internal sealed class NativeGatewayOwnedRunFactory : IGatewayOwnedRunFactory
    { public IGatewayOwnedRun Create() { return new NativeGatewayOwnedRun(); } }
    internal sealed class NativeGatewayOwnedRun : IGatewayOwnedRun
    {
        private OwnerContext context;
        private GatewayBundleLease bundle;
        private GatewayRecord record;
        private bool used,cleanupProven;
        public void Start(GatewayRecord intent)
        {
            if(used) throw new OwnerFailure("GW_CONTROLLER_RUN_USED"); used=true;
            intent.Validate();
            if(intent.Phase!="stopped" || intent.Pending!="start" || !intent.PossiblyRunning) throw new OwnerFailure("GW_WSL_START_INTENT");
            record=intent.Copy(); GatewayProvision.AssertOwner(record);
            try
            {
                GatewayBuildIdentity build=GatewayBuildIdentity.Current();
                if(build.Commit!=record.SourceCommit || build.Tree!=record.SourceTree)throw new OwnerFailure("GW_BUNDLE_SOURCE");
                IGatewayBundleSource source=new NativeGatewayBundleSource(record.BundleSha256);
                // Capture custody before verifying any bytes. All five files
                // remain read-only and held through worker shutdown/recovery.
                bundle=new GatewayBundleLease(source,build,record);bundle.Verify();
                using(SecureString password=GatewayCredential.Unprotect(record)) context=OwnerContext.Open(record.Binding(),password);
                bundle.Check();
                context.StartOwnedWorker(record);
            }
            catch(OwnerRecoveryRequired failure) { context=failure.RetainedContext; throw; }
        }
        public WorkerStartupReceipt WaitForStartup(int milliseconds)
        { if(context==null || bundle==null) throw new OwnerFailure("GW_STARTUP_INACTIVE");bundle.Check();WorkerStartupReceipt receipt=context.WaitForWorkerStartup(milliseconds);bundle.Check();return receipt; }
        public void StopAndConfirm(GatewayRecord intent)
        {
            GatewayRunIdentity.Assert(record,intent);
            if(context==null && !cleanupProven) throw new OwnerFailure("GW_CONTROLLER_CRASH_RECONCILIATION_REQUIRED");
            // Dispose retains its context on any uncertain worker/Linux/profile
            // cleanup. Clear our reference only after every proof succeeds.
            if(context!=null){context.Dispose();context=null;cleanupProven=true;}
            if(bundle!=null){bundle.Dispose();bundle=null;}
        }
    }

    internal static class GatewayRunIdentity
    {
        internal static void Assert(GatewayRecord expected,GatewayRecord actual)
        {
            if(expected==null || actual==null) throw new OwnerFailure("GW_CONTROLLER_IDENTITY");
            GatewayRecord first=expected.Copy(),second=actual.Copy();
            Normalize(first);Normalize(second);
            byte[] a=GatewayRecordCodec.Encode(first),b=GatewayRecordCodec.Encode(second);
            if(a.Length!=b.Length) throw new OwnerFailure("GW_CONTROLLER_IDENTITY");
            for(int i=0;i<a.Length;i++) if(a[i]!=b[i]) throw new OwnerFailure("GW_CONTROLLER_IDENTITY");
        }
        private static void Normalize(GatewayRecord record)
        {
            // Only lifecycle transaction fields may change during one run.
            record.Phase="stopped";record.Pending="";record.OperationId="";
            record.PossiblyRunning=false;record.Revision=0;
        }
    }

    // One retained process-wide controller owns the exclusive journal. Startup
    // completion requires an exact-session ACK; it is never gateway readiness.
    // Interrupted effects without retained handles remain explicit HOLDs.
    internal sealed class GatewayRunController : IDisposable
    {
        private static readonly object admission=new object();
        private static GatewayRunController active;
        private readonly object gate=new object();
        private readonly IGatewayStore store;
        private readonly GatewayRecord identity;
        private readonly GatewayLifecycle lifecycle;
        private readonly IGatewayOwnedRunFactory factory;
        private readonly Action<GatewayRecord> verify;
        private IGatewayOwnedRun run;
        private GatewayRecord heldIntent;
        private WorkerStartupReceipt receipt;
        private bool closed,reconciliation;

        internal GatewayRunController(IGatewayStore state,OwnerBinding expected,Action<GatewayRecord> verifier,IGatewayOwnedRunFactory runs)
        {
            if(state==null || expected==null || verifier==null || runs==null) throw new OwnerFailure("GW_CONTROLLER_ARGUMENT");
            lock(admission)
            {
                if(active!=null) throw new OwnerFailure("GW_CONTROLLER_ACTIVE");
                GatewayRecord record=state.Read();record.Validate();
                if(record.Phase!="stopped" && record.Phase!="imported") throw new OwnerFailure("GW_CONTROLLER_PHASE");
                WslOwnershipPolicy.AssertBinding(expected,record.Binding());
                store=state;identity=record.Copy();factory=runs;verify=verifier;
                lifecycle=new GatewayLifecycle(store,new RunEffects(this));active=this;
            }
        }
        private void AssertOpen() { if(closed) throw new OwnerFailure("GW_CONTROLLER_CLOSED"); }
        private void Verify(GatewayRecord record)
        { GatewayRunIdentity.Assert(identity,record);verify(record.Copy()); }
        internal GatewayInspectionResult Status()
        { lock(gate) { AssertOpen();GatewayRecord record=store.Read();GatewayRunIdentity.Assert(identity,record);return GatewayInspection.Describe(record); } }
        internal WorkerStartupReceipt Start()
        {
            lock(gate)
            {
                AssertOpen();if(run!=null || reconciliation) throw new OwnerFailure("GW_CONTROLLER_RECONCILIATION_REQUIRED");
                receipt=null;
                try { lifecycle.Start();if(receipt==null)throw new OwnerFailure("GW_STARTUP_UNCONFIRMED");return receipt; }
                catch {reconciliation=true;receipt=null;throw;}
            }
        }
        internal void Stop()
        {
            lock(gate)
            {
                AssertOpen();receipt=null;
                GatewayRecord before=store.Read();GatewayRunIdentity.Assert(identity,before);
                if(!reconciliation && run==null && before.Phase=="stopped" && before.Pending=="" && !before.PossiblyRunning)return;
                try { lifecycle.Stop();reconciliation=false; }
                catch {reconciliation=true;throw;}
            }
        }
        internal void CloseForReconciliation()
        {
            lock(gate)
            {
                if(closed)return;
                if(run!=null)throw new OwnerFailure("GW_CONTROLLER_RETAINED_RUN");
                // No held native run is abandoned. The unmodified durable
                // pending/possibly-running state remains mandatory on reopen.
                store.Dispose();closed=true;
                lock(admission) {if(active==this)active=null;}
            }
        }
        // Explicit stop-only recovery of a retained run also works when a
        // journal write poisoned lifecycle admission. It does NOT clear or
        // rewrite that journal; reopening/reconciliation is a separate step.
        internal void RecoverHeldRun()
        {
            lock(gate)
            {
                AssertOpen();receipt=null;reconciliation=true;
                if(run==null || heldIntent==null) throw new OwnerFailure("GW_CONTROLLER_NO_RETAINED_RUN");
                run.StopAndConfirm(heldIntent.Copy());run=null;
            }
        }
        public void Dispose()
        {
            lock(gate)
            {
                if(closed)return;
                if(run!=null || reconciliation) throw new OwnerFailure("GW_CONTROLLER_RECONCILIATION_REQUIRED");
                GatewayRecord record=store.Read();GatewayRunIdentity.Assert(identity,record);
                if(record.Pending!="" || record.PossiblyRunning || record.Phase!="stopped") throw new OwnerFailure("GW_CONTROLLER_STOP_REQUIRED");
                store.Dispose();closed=true;
                lock(admission) {if(active==this)active=null;}
            }
        }
        private sealed class RunEffects : IGatewayEffects
        {
            private readonly GatewayRunController owner;
            internal RunEffects(GatewayRunController value) {owner=value;}
            public void VerifyPackageAndBundle(GatewayRecord record) {owner.Verify(record);}
            public void AssertOwnership(GatewayRecord record)
            {
                // The native run rechecks actual retained ownership before
                // effects. Recovery must not require a usable launch package
                // or renew an expired former launch admission.
                GatewayRunIdentity.Assert(owner.identity,record);
            }
            public void Start(GatewayRecord record)
            {
                GatewayRunIdentity.Assert(owner.identity,record);
                if(owner.run!=null)throw new OwnerFailure("GW_CONTROLLER_RUN_USED");
                owner.heldIntent=record.Copy();
                owner.run=owner.factory.Create();
                if(owner.run==null)throw new OwnerFailure("GW_CONTROLLER_RUN_FACTORY");
                owner.run.Start(record.Copy());
                WorkerStartupReceipt result=owner.run.WaitForStartup(WorkerProtocol.StartupMilliseconds);
                if(result==null)throw new OwnerFailure("GW_STARTUP_UNCONFIRMED");
                WslOwnershipPolicy.AssertBinding(record.Binding(),result.Binding);owner.receipt=result;
            }
            public void StopAndConfirm(GatewayRecord record)
            {
                GatewayRunIdentity.Assert(owner.identity,record);
                if(owner.run==null)
                {
                    IGatewayRecoveryRunFactory recovery=owner.factory as IGatewayRecoveryRunFactory;
                    if(recovery==null)throw new OwnerFailure("GW_CONTROLLER_CRASH_RECONCILIATION_REQUIRED");
                    owner.heldIntent=record.Copy();owner.run=recovery.Recover(record.Copy());if(owner.run==null)throw new OwnerFailure("GW_CONTROLLER_RUN_FACTORY");
                }
                owner.run.StopAndConfirm(record.Copy());owner.run=null;
            }
            public void CreateOwner(GatewayRecord record) {throw new OwnerFailure("GW_CONTROLLER_OPERATION");}
            public void EnableOwner(GatewayRecord record) {throw new OwnerFailure("GW_CONTROLLER_OPERATION");}
            public void PrepareProfile(GatewayRecord record) {throw new OwnerFailure("GW_CONTROLLER_OPERATION");}
            public void Import(GatewayRecord record) {throw new OwnerFailure("GW_CONTROLLER_OPERATION");}
            public void UnregisterAndConfirm(GatewayRecord record) {throw new OwnerFailure("GW_CONTROLLER_OPERATION");}
            public void RemoveOwnerAndConfirm(GatewayRecord record) {throw new OwnerFailure("GW_CONTROLLER_OPERATION");}
        }
    }
}
