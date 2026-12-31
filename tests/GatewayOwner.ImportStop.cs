// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Reflection;
using System.Threading;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private sealed class ImportStopFactory : IOwnedWslFactory
    {
        private readonly FakePlatform owner;internal readonly RecoveryFactory ControlsFactory;internal OwnershipBackend Backend;internal RecoveryWorker WorkerInstance;
        internal string Fault="";internal int Opens;
        internal ImportStopFactory(FakePlatform platform){owner=platform;ControlsFactory=new RecoveryFactory(owner);Running();}
        internal void Running(){ControlsFactory.Results.Clear();ControlsFactory.Results.Enqueue(Inventory(Binding().DistributionName+"\r\n"));ControlsFactory.Results.Enqueue(Inventory(""));ControlsFactory.Results.Enqueue(Inventory(""));}
        public IWslOwnershipAuthority Open(GatewayRecord record)
        {
            Opens++;if(Fault=="open")throw new OwnerFailure("GW_TEST_STOP_OPEN");Backend=new OwnershipBackend(record);
            Backend.OriginalDrift=delegate(WslRegistrationFacts f){f.State=2;};Backend.FreshDrift=Backend.OriginalDrift;return new WslOwnershipLease(record,NativeWslOwnership.StorageRoot,Backend);
        }
        public IWorkerPlatform Worker(IWslOwnershipAuthority authority,OwnerBinding binding)
        {
            if(Fault=="worker")throw new OwnerFailure("GW_TEST_STOP_WORKER");authority.AssertBinding(binding);WorkerInstance=new RecoveryWorker(owner);
            if(Fault=="windows")WorkerInstance.Inner.StopFailures=1;if(Fault=="close")WorkerInstance.Inner.CloseFailures=1;return WorkerInstance;
        }
        public IFiniteWslFactory Controls(IWslOwnershipAuthority authority){if(Fault=="controls")throw new OwnerFailure("GW_TEST_STOP_CONTROLS");return ControlsFactory;}
    }
    private sealed class ForeignImportStopFactory : IOwnedWslFactory
    {
        public IWslOwnershipAuthority Open(GatewayRecord r){throw new Exception("FOREIGN_STOP_FACTORY_USED");}
        public IWorkerPlatform Worker(IWslOwnershipAuthority a,OwnerBinding b){throw new Exception("FOREIGN_STOP_FACTORY_USED");}
        public IFiniteWslFactory Controls(IWslOwnershipAuthority a){throw new Exception("FOREIGN_STOP_FACTORY_USED");}
    }
    private static byte[] InitializedStopHistory(GatewayRecord record)
    {
        ImportAttemptBackend backend=new ImportAttemptBackend {Current=record.Copy()};GatewayImportAttempt attempt=new GatewayImportAttempt(record,backend);ImportAttemptRun(attempt);byte[] bytes=attempt.ReadInitializedRecord(record);attempt.Dispose();return bytes;
    }
    private static GatewayImportStopPlan StopPlan(){GatewayRecord r=InitializationRecord();return new GatewayImportStopPlan(r,InitializedStopHistory(r));}
    private static void ImportStopCases()
    {
        GatewayRecord original=InitializationRecord();byte[] history=InitializedStopHistory(original);GatewayImportStopPlan plan=new GatewayImportStopPlan(original,history);GatewayRecord candidate=plan.Candidate;
        Check(candidate.Phase=="stopped" && candidate.Pending=="" && !candidate.PossiblyRunning && candidate.Registration==ImportRegistration && candidate.StorageIdentity==ImportDirectoryId && candidate.DiskIdentity==ImportDiskId && candidate.Revision==original.Revision);
        Check(plan.EnvelopeSha256==new string('e',64) && plan.Generation==InitializationGeneration && plan.HistorySha256==GatewayImportAttemptPlan.Hash(history));
        history[0]^=1;original.Credential[0]^=1;candidate.Credential[0]^=1;plan.AssertSame(StopPlan());checks++;Check(plan.Original.Credential[0]==1 && plan.Candidate.Credential[0]==1);
        foreach(string phase in new string[]{"registered","initialize-intent"}){KeyRecoveryEffects early=RecoveryFixture(phase);Reject("GW_IMPORT_STOP_PHASE",delegate{new GatewayImportStopPlan(InitializationRecord(),early.History);});}
        foreach(byte[] invalid in new byte[][]{new byte[0],new byte[16385]})Reject("GW_IMPORT_STOP_HISTORY",delegate{GatewayImportStopPlan.ForRemoval(InitializationRecord(),invalid);});
        foreach(byte[] invalid in new byte[][]{new byte[0],new byte[16385]})Reject("GW_IMPORT_STOP_HISTORY",delegate{new GatewayImportStopPlan(InitializationRecord(),invalid);});
        Reject("GW_IMPORT_STOP_ARGUMENT",delegate{new GatewayImportStopPlan(null,new byte[0]);});Reject("GW_IMPORT_STOP_BINDING",delegate{plan.AssertSame(null);});
        GatewayRecord changed=InitializationRecord();changed.Revision++;Reject("GW_IMPORT_ATTEMPT_BINDING",delegate{new GatewayImportStopPlan(changed,InitializedStopHistory(InitializationRecord()));});
        ConstructorInfo[] constructors=typeof(NativeImportStopReceipt).GetConstructors(BindingFlags.Instance|BindingFlags.Public|BindingFlags.NonPublic);Check(constructors.Length==1 && constructors[0].IsPrivate);
        Reject("GW_IMPORT_STOP_ARGUMENT",delegate{NativeImportStopReceipt.Confirm(null,null,null,null,null);});
        using(System.Security.SecureString password=FixturePassword())
        {
            foreach(string fault in new string[]{"","capture","before","after","open","worker","controls","windows","collect","close"})
            {
                FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);ImportStopFactory factory=new ImportStopFactory(owner){Fault=fault};int checksMade=0;bool broken=fault!="";
                if(fault=="collect")factory.ControlsFactory.Configure=delegate(FinitePlatform f){f.CollectBad=true;};
                Func<GatewayImportStopPlan> capture=delegate{if(broken && fault=="capture")throw new OwnerFailure("GW_TEST_CAPTURE");return plan;};
                Action<GatewayImportStopPlan> check=delegate(GatewayImportStopPlan p){p.AssertSame(plan);checksMade++;if(broken && ((fault=="before" && checksMade==1) || (fault=="after" && checksMade==2)))throw new OwnerFailure("GW_TEST_SOURCE");};
                GatewayImportStopPlan stopped;long epoch=0;
                if(broken)
                {
                    try{context.ConfirmImportStop(capture,check,factory,out stopped);throw new Exception("EXPECTED_STOP_RETENTION_"+fault);}catch(OwnerRecoveryRequired){Check(!owner.Profile.Unloaded && !owner.Reduced.Closed && !owner.Custody.Closed);}
                    Check(factory.WorkerInstance==null || !factory.WorkerInstance.Inner.Resumed);broken=false;factory.Fault="";factory.ControlsFactory.Configure=null;factory.Running();
                }
                epoch=context.ConfirmImportStop(capture,check,factory,out stopped);stopped.AssertSame(plan);context.AssertImportStop(plan,epoch,delegate{});checks++;
                Check(!factory.WorkerInstance.Inner.Resumed && factory.WorkerInstance.Inner.WindowsStopped && factory.WorkerInstance.Inner.Closed && !factory.Backend.Closed && !owner.Profile.Unloaded && !owner.Reduced.Closed);
                Check(factory.ControlsFactory.Clients.Count>=3 && factory.ControlsFactory.Clients.TrueForAll(delegate(FinitePlatform f){return f.Inner.Closed;}));
                Check(!owner.Events.Contains("worker-supervise"));context.Dispose();Check(owner.Profile.Unloaded && owner.Reduced.Closed && factory.Backend.Closed);
                Reject("GW_IMPORT_STOP_PROOF_REJECTED",delegate{context.AssertImportStop(plan,epoch,delegate{});});
            }
            // A recovery inventory client can itself retain Windows handles.
            // Explicit retry cleans that exact client before issuing inventory.
            foreach(bool stopFailure in new bool[]{true,false})
            {
                FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);ImportStopFactory factory=new ImportStopFactory(owner);int configured=0;
                factory.ControlsFactory.Configure=delegate(FinitePlatform f){if(configured++==0){if(stopFailure)f.Inner.StopFailures=2;else f.Inner.CloseFailures=2;}};
                GatewayImportStopPlan stopped;
                for(int attempt=0;attempt<2;attempt++)
                {
                    try{context.ConfirmImportStop(delegate{return plan;},delegate{},factory,out stopped);throw new Exception("EXPECTED_RECOVERY_CLIENT_RETENTION");}
                    catch(OwnerRecoveryRequired){Check(!owner.Profile.Unloaded && !owner.Reduced.Closed && !owner.Custody.Closed);}
                    Check(factory.ControlsFactory.Clients.Count==1 && !factory.ControlsFactory.Clients[0].Inner.Closed && !factory.WorkerInstance.Inner.Resumed);
                }
                factory.Running();factory.ControlsFactory.Configure=null;long epoch=context.ConfirmImportStop(delegate{Check(!owner.Profile.Unloaded);return plan;},delegate{},factory,out stopped);
                Check(factory.ControlsFactory.Clients[0].Inner.Closed && factory.ControlsFactory.Clients.Count>=4);context.AssertImportStop(plan,epoch,delegate{});context.Dispose();Check(owner.Profile.Unloaded && owner.Reduced.Closed);
            }
            foreach(string invalidate in new string[]{"source","ownership","start","control","generation","factory"})
            {
                FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);ImportStopFactory factory=new ImportStopFactory(owner);GatewayImportStopPlan stopped;
                long epoch=context.ConfirmImportStop(delegate{return plan;},delegate(GatewayImportStopPlan p){p.AssertSame(plan);},factory,out stopped);
                if(invalidate=="source")Reject("GW_IMPORT_STOP_PROOF_REJECTED",delegate{context.AssertImportStop(plan,epoch,delegate{throw new OwnerFailure("GW_TEST_SOURCE_DRIFT");});});
                if(invalidate=="ownership"){factory.Backend.Fail="owner";Reject("GW_IMPORT_STOP_PROOF_REJECTED",delegate{context.AssertImportStop(plan,epoch,delegate{});});factory.Backend.Fail="";}
                if(invalidate=="start")Reject("GW_IMPORT_STOP_LAUNCH_CLOSED",delegate{context.StartWorker(new FakeWorker(owner),@"C:\Windows\System32");});
                if(invalidate=="control")Reject("GW_IMPORT_STOP_LAUNCH_CLOSED",delegate{context.RunControl(new FinitePlatform(owner),WslControlOperation.ListRunning,@"C:\Windows\System32");});
                if(invalidate=="factory")try{context.ConfirmImportStop(delegate{return plan;},delegate{},new ForeignImportStopFactory(),out stopped);throw new Exception("EXPECTED_FACTORY_DRIFT");}catch(OwnerRecoveryRequired){Check(!owner.Profile.Unloaded);}
                if(invalidate=="generation"){factory.Running();context.ConfirmImportStop(delegate{return plan;},delegate{},factory,out stopped);}
                Reject("GW_IMPORT_STOP_PROOF_REJECTED",delegate{context.AssertImportStop(plan,epoch,delegate{});});Check(!owner.Profile.Unloaded && !owner.Reduced.Closed);factory.Running();context.Dispose();Check(owner.Profile.Unloaded && owner.Reduced.Closed);
            }
            // An earlier incomplete Windows client must be drained, never hidden
            // behind a newly constructed empty stop platform.
            FakePlatform earlier=new FakePlatform();OwnerContext held=OwnerContext.Open(Binding(),password,earlier);FinitePlatform client=new FinitePlatform(earlier){CollectBad=true};client.Inner.CloseFailures=2;
            try{held.RunControl(client,WslControlOperation.ListRunning,@"C:\Windows\System32");throw new Exception("EXPECTED_RETAINED_CLIENT");}catch(OwnerRecoveryRequired){Check(!earlier.Profile.Unloaded);}
            ImportStopFactory cleanup=new ImportStopFactory(earlier);GatewayImportStopPlan result;
            try{held.ConfirmImportStop(delegate{return plan;},delegate{},cleanup,out result);throw new Exception("EXPECTED_CLIENT_CLEANUP_FAILURE");}catch(OwnerRecoveryRequired){Check(cleanup.Opens==0 && !client.Inner.Closed && !earlier.Profile.Unloaded);}
            long complete=held.ConfirmImportStop(delegate{Check(client.Inner.Closed);return plan;},delegate{},cleanup,out result);held.AssertImportStop(plan,complete,delegate{});held.Dispose();Check(earlier.Profile.Unloaded);
            FakePlatform concurrent=new FakePlatform();OwnerContext shared=OwnerContext.Open(Binding(),password,concurrent);ImportStopFactory concurrentFactory=new ImportStopFactory(concurrent);long returned=0;List<Exception> errors=new List<Exception>();
            using(ManualResetEvent entered=new ManualResetEvent(false))using(ManualResetEvent release=new ManualResetEvent(false))
            {
                bool first=true;Thread stop=new Thread(delegate(){try{GatewayImportStopPlan r;returned=shared.ConfirmImportStop(delegate{return plan;},delegate{if(first){first=false;entered.Set();if(!release.WaitOne(5000))throw new Exception("STOP_TEST_TIMEOUT");}},concurrentFactory,out r);}catch(Exception e){lock(errors)errors.Add(e);}});
                stop.Start();Check(entered.WaitOne(5000));Thread dispose=new Thread(delegate(){try{shared.Dispose();}catch(Exception e){lock(errors)errors.Add(e);}});dispose.Start();release.Set();Check(stop.Join(5000) && dispose.Join(5000));
            }
            Check(errors.Count==0 && concurrent.Profile.Unloaded && concurrent.Reduced.Closed);Reject("GW_IMPORT_STOP_PROOF_REJECTED",delegate{shared.AssertImportStop(plan,returned,delegate{});});
            FakePlatform busy=new FakePlatform();OwnerContext occupied=OwnerContext.Open(Binding(),password,busy);FakeWorker ordinary=new FakeWorker(busy);occupied.StartWorker(ordinary,@"C:\Windows\System32");
            Reject("GW_IMPORT_STOP_CONTEXT_BUSY",delegate{occupied.ConfirmImportStop(delegate{throw new Exception("BUSY_CAPTURE_CALLED");},delegate{},new ImportStopFactory(busy),out result);});occupied.Dispose();Check(busy.Profile.Unloaded);
        }
        KeyEffects keyEffects=new KeyEffects();GatewayInitializationKey key=new GatewayInitializationKey(InitializationRecord(),InitializationGeneration,keyEffects,keyEffects);key.Prepare();Check(key.AssertPendingRecord(InitializationRecord())==InitializationGeneration);
        GatewayRecord stale=InitializationRecord();stale.Revision++;Reject("GW_KEY_REJECTED",delegate{key.AssertPendingRecord(stale);});key.Dispose();keyEffects.Cleared();
    }
}
