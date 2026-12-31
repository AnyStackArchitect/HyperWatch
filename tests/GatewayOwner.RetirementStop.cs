// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Reflection;
using System.Diagnostics;
using System.Threading;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private sealed class RetirementStopAttempt : IRetirementStopAttempt
    {
        internal readonly GatewayRetirementRecovery Reader;
        internal readonly RetirementBackend Backend;
        internal readonly GatewayRetirementStopPlan Safety;
        private readonly object claim=new object();
        internal string Fault="";internal int Fresh,OwnerChecks;internal bool Closed;internal ManualResetEvent Entered,Release;
        internal RetirementStopAttempt(RetirementFixture f,int frames)
        {
            byte[] journal=GatewayRetirementJournal.Begin(f.Plan,f.Witness,f.Crypto);
            for(int i=0;i<frames;i++)journal=GatewayRetirementJournal.Advance(journal,f.Witness,f.Crypto);
            Backend=new RetirementBackend(f.Snapshot((1<<(frames/2))-1),journal);
            Reader=new GatewayRetirementRecovery(Backend,f.Crypto);Reader.Recover();Safety=Reader.HistoricalStopPlan();
        }
        public GatewayRetirementStopPlan Capture(){if(Fault=="capture")throw new OwnerFailure("GW_TEST_CAPTURE");return Safety;}
        public void WithEvidence(Action action){Reader.WithStop(claim,delegate{if(Entered!=null){Entered.Set();if(!Release.WaitOne(5000))throw new Exception("RETIRE_STOP_TIMEOUT");}action();});}
        public void CheckSafety(GatewayRetirementStopPlan expected){expected.AssertSame(Safety);}
        public void CheckFresh(GatewayRetirementStopPlan expected){Fresh++;CheckSafety(expected);if(Fault=="fresh")throw new OwnerFailure("GW_TEST_FRESH");Reader.CheckStop(expected);}
        public void AssertOwnerStopped(){OwnerChecks++;if(Fault=="owner")throw new OwnerFailure("GW_TEST_OWNER");}
        public void Dispose(){Reader.CloseStop(claim);Closed=true;}
    }
    private static void RetirementStopCases()
    {
        RetirementFixture f=new RetirementFixture();
        ConstructorInfo[] constructors=typeof(NativeRetirementStopSession).GetConstructors(BindingFlags.Instance|BindingFlags.Public|BindingFlags.NonPublic);
        Check(constructors.Length==1 && constructors[0].IsPrivate);
        Reject("GW_RETIRE_STOP_ARGUMENT",delegate{NativeRetirementStopSession.Open(null,null);});
        Reject("GW_RETIRE_STOP_ARGUMENT",delegate{new GatewayRetirementStopPlan(null,f.Plan);});
        using(System.Security.SecureString password=FixturePassword())
        {
            // Every authenticated journal frontier uses the actual completed
            // record, including all-five-retired. Never synthesize old history.
            for(int frames=0;frames<=10;frames++)
            {
                RetirementStopAttempt attempt=new RetirementStopAttempt(f,frames);
                Check(attempt.Safety.Current.Revision==f.Witness.Current.Revision);
                Check(attempt.Safety.Current.Pending=="" && attempt.Safety.Current.OperationId=="");
                FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);ImportStopFactory factory=new ImportStopFactory(owner);GatewayRetirementStopPlan stopped;
                long epoch=context.ConfirmRetirementStop(attempt,factory,out stopped);stopped.AssertSame(attempt.Safety);checks++;
                context.AssertRetirementStop(attempt,stopped,epoch);checks++;
                Check(attempt.Fresh==3 && attempt.OwnerChecks==3 && factory.Opens==1);
                Check(!factory.WorkerInstance.Inner.Resumed && factory.WorkerInstance.Inner.WindowsStopped && factory.WorkerInstance.Inner.Closed);
                Check(!owner.Profile.Unloaded && !owner.Reduced.Closed && !attempt.Closed);
                Reject("GW_PUBLICATION_SOURCE_RESERVED",delegate{string ignored=attempt.Reader.Classification;});
                Reject("GW_PUBLICATION_SOURCE_RESERVED",attempt.Reader.Dispose);
                // Foreign access rejection must not poison the owner claim.
                context.AssertRetirementStop(attempt,stopped,epoch);checks++;
                context.Dispose();Check(attempt.Closed && attempt.Backend.Closed && owner.Profile.Unloaded && owner.Reduced.Closed);
                Reject("GW_RETIRE_STOP_PROOF_REJECTED",delegate{context.AssertRetirementStop(attempt,stopped,epoch);});
            }
            foreach(string fault in new string[]{"fresh","owner","open","worker","controls","windows","close"})
            {
                RetirementStopAttempt attempt=new RetirementStopAttempt(f,10);FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);ImportStopFactory factory=new ImportStopFactory(owner);
                if(fault=="fresh" || fault=="owner")attempt.Fault=fault;else factory.Fault=fault;
                GatewayRetirementStopPlan stopped;
                try{context.ConfirmRetirementStop(attempt,factory,out stopped);throw new Exception("EXPECTED_RETIREMENT_STOP_HOLD_"+fault);}catch(OwnerRecoveryRequired){Check(!owner.Profile.Unloaded && !owner.Reduced.Closed);}
                if(fault=="fresh" || fault=="owner")Check(factory.WorkerInstance.Inner.WindowsStopped && !factory.WorkerInstance.Inner.Resumed);
                attempt.Fault="";factory.Fault="";factory.Running();long epoch=context.ConfirmRetirementStop(attempt,factory,out stopped);
                context.AssertRetirementStop(attempt,stopped,epoch);checks++;context.Dispose();Check(attempt.Closed && owner.Profile.Unloaded);
            }
            // Evidence closes between factory construction and pin acquisition.
            // The context must still hold enough authority to stop independently.
            {
                RetirementStopAttempt attempt=new RetirementStopAttempt(f,10);attempt.Reader.Dispose();FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);ImportStopFactory factory=new ImportStopFactory(owner);GatewayRetirementStopPlan stopped;
                try{context.ConfirmRetirementStop(attempt,factory,out stopped);throw new Exception("EXPECTED_PREPIN_HOLD");}catch(OwnerRecoveryRequired){Check(factory.Opens==0 && !owner.Profile.Unloaded);}
                context.Dispose();Check(factory.WorkerInstance.Inner.WindowsStopped && !factory.WorkerInstance.Inner.Resumed && owner.Profile.Unloaded);
            }
            // Journal loss defeats proof, never stop-only cleanup.
            {
                RetirementStopAttempt attempt=new RetirementStopAttempt(f,10);FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);ImportStopFactory factory=new ImportStopFactory(owner);GatewayRetirementStopPlan stopped;
                attempt.Backend.Journal[0]^=1;
                try{context.ConfirmRetirementStop(attempt,factory,out stopped);throw new Exception("EXPECTED_JOURNAL_HOLD");}catch(OwnerRecoveryRequired){Check(factory.WorkerInstance.Inner.WindowsStopped && !owner.Profile.Unloaded);}
                factory.Running();context.Dispose();Check(owner.Profile.Unloaded && attempt.Closed);
            }
            foreach(string invalidation in new string[]{"start","control","epoch","clock","import-role"})
            {
                RetirementStopAttempt attempt=new RetirementStopAttempt(f,10);FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);ImportStopFactory factory=new ImportStopFactory(owner);GatewayRetirementStopPlan stopped;
                long epoch=context.ConfirmRetirementStop(attempt,factory,out stopped);
                if(invalidation=="start")Reject("GW_IMPORT_STOP_LAUNCH_CLOSED",delegate{context.StartWorker(new FakeWorker(owner),@"C:\Windows\System32");});
                if(invalidation=="control")Reject("GW_IMPORT_STOP_LAUNCH_CLOSED",delegate{context.RunControl(new FinitePlatform(owner),WslControlOperation.ListRunning,@"C:\Windows\System32");});
                if(invalidation=="epoch"){factory.Running();GatewayRetirementStopPlan ignored;context.ConfirmRetirementStop(attempt,factory,out ignored);}
                if(invalidation=="clock")((Stopwatch)typeof(OwnerContext).GetField("retirementStopAge",BindingFlags.NonPublic|BindingFlags.Instance).GetValue(context)).Stop();
                if(invalidation=="import-role"){GatewayImportStopPlan ignored;Reject("GW_IMPORT_STOP_CONTEXT_BUSY",delegate{context.ConfirmImportStop(StopPlan,delegate{},factory,out ignored);});}
                Reject(invalidation=="clock"?"GW_PUBLICATION_PROOF_EXPIRED":"GW_RETIRE_STOP_PROOF_REJECTED",delegate{context.AssertRetirementStop(attempt,stopped,epoch);});
                factory.Running();context.Dispose();Check(owner.Profile.Unloaded && attempt.Closed);
            }
            foreach(bool failed in new bool[]{false,true})
            {
                RetirementStopAttempt attempt=new RetirementStopAttempt(f,0);FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);ImportStopFactory factory=new ImportStopFactory(owner);GatewayRetirementStopPlan stopped;
                long epoch=context.ConfirmRetirementStop(attempt,factory,out stopped);bool acted=false;
                bool rejected=RetireFails(delegate{context.WithRetirementStep(attempt,stopped,epoch,delegate(Stopwatch age,Action authority){authority();acted=true;if(failed)throw new Exception("EFFECT-UNCERTAIN");});});
                Check(rejected==failed && acted);Reject("GW_RETIRE_STOP_PROOF_REJECTED",delegate{context.AssertRetirementStop(attempt,stopped,epoch);});
                factory.Running();long next=context.ConfirmRetirementStop(attempt,factory,out stopped);Check(next>epoch);context.AssertRetirementStop(attempt,stopped,next);context.Dispose();Check(owner.Profile.Unloaded);
            }
            foreach(bool after in new bool[]{false,true})
            {
                RetirementStopAttempt attempt=new RetirementStopAttempt(f,10);FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);ImportStopFactory factory=new ImportStopFactory(owner);GatewayRetirementStopPlan stopped;context.ConfirmRetirementStop(attempt,factory,out stopped);
                if(after)attempt.Backend.CloseAfterFailures=1;else attempt.Backend.CloseFailures=1;
                try{context.Dispose();throw new Exception("EXPECTED_SOURCE_CLOSE_HOLD");}catch(OwnerRecoveryRequired){Check(!owner.Profile.Unloaded && !owner.Reduced.Closed);}
                int clients=factory.ControlsFactory.Clients.Count;factory.Running();context.Dispose();Check(factory.ControlsFactory.Clients.Count>clients && owner.Profile.Unloaded && attempt.Closed);
            }
            foreach(string late in new string[]{"ownership-before","ownership-after","profile-before","profile-after","custody-after"})
            {
                RetirementStopAttempt attempt=new RetirementStopAttempt(f,10);FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);ImportStopFactory factory=new ImportStopFactory(owner);GatewayRetirementStopPlan stopped;long epoch=context.ConfirmRetirementStop(attempt,factory,out stopped);
                if(late=="ownership-before")factory.Backend.DisposeFailures=1;if(late=="ownership-after")factory.Backend.DisposeAfterFailures=1;if(late=="profile-before")owner.UnloadFailures=1;if(late=="profile-after")owner.UnloadAfterFailures=1;if(late=="custody-after")owner.CustodyCloseAfterFailures=1;
                try{context.Dispose();throw new Exception("EXPECTED_TERMINAL_CLOSE_HOLD");}catch(OwnerRecoveryRequired){Check(!owner.Reduced.Closed && attempt.Closed);}
                int clients=factory.ControlsFactory.Clients.Count;Reject("GW_RETIRE_STOP_PROOF_REJECTED",delegate{context.AssertRetirementStop(attempt,stopped,epoch);});Reject("GW_PUBLICATION_CLOSING",delegate{context.ConfirmRetirementStop(attempt,factory,out stopped);});
                context.Dispose();Check(factory.ControlsFactory.Clients.Count==clients && owner.Profile.Unloaded && owner.Reduced.Closed);
            }
            foreach(bool stopFailure in new bool[]{false,true})
            {
                RetirementStopAttempt attempt=new RetirementStopAttempt(f,0);FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);ImportStopFactory factory=new ImportStopFactory(owner);int configured=0;
                factory.ControlsFactory.Configure=delegate(FinitePlatform client){if(configured++==0){if(stopFailure)client.Inner.StopFailures=2;else client.Inner.CloseFailures=2;}};GatewayRetirementStopPlan stopped;
                for(int retry=0;retry<2;retry++){try{context.ConfirmRetirementStop(attempt,factory,out stopped);throw new Exception("EXPECTED_CLIENT_HOLD");}catch(OwnerRecoveryRequired){Check(factory.ControlsFactory.Clients.Count==1 && !factory.ControlsFactory.Clients[0].Inner.Closed && !owner.Profile.Unloaded);}}
                factory.ControlsFactory.Configure=null;factory.Running();context.ConfirmRetirementStop(attempt,factory,out stopped);Check(factory.ControlsFactory.Clients[0].Inner.Closed && factory.ControlsFactory.Clients.Count>=4);context.Dispose();Check(owner.Profile.Unloaded);
            }
            using(ManualResetEvent entered=new ManualResetEvent(false))using(ManualResetEvent release=new ManualResetEvent(false))using(ManualResetEvent done=new ManualResetEvent(false))
            {
                RetirementStopAttempt attempt=new RetirementStopAttempt(f,10){Entered=entered,Release=release};FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);ImportStopFactory factory=new ImportStopFactory(owner);Exception error=null;
                Thread stop=new Thread(delegate(){try{GatewayRetirementStopPlan stopped;context.ConfirmRetirementStop(attempt,factory,out stopped);}catch(Exception e){error=e;}});stop.Start();Check(entered.WaitOne(5000));
                Thread close=new Thread(delegate(){try{context.Dispose();}catch(Exception e){error=e;}finally{done.Set();}});close.Start();Check(!done.WaitOne(20));release.Set();Check(stop.Join(5000) && close.Join(5000) && error==null && owner.Profile.Unloaded && attempt.Closed);
            }
        }
        f.Crypto.Cleared();
    }
}
