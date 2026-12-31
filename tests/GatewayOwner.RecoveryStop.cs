// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Reflection;
using System.Threading;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private sealed class RecoveryStopAttempt : IPublicationRecoveryStopAttempt
    {
        internal readonly PublicationRecoveryBackend Backend;internal readonly GatewayPublicationRecovery Reader;internal readonly object Claim=new object();
        private readonly GatewayPublicationRecoverySnapshot snapshot;internal string Fault="";internal int Checks,ClosedAttempts;internal ManualResetEvent Entered,Release;
        internal RecoveryStopAttempt(bool replaced)
        {Backend=new PublicationRecoveryBackend(replaced);Reader=new GatewayPublicationRecovery(Backend,Backend.Crypto);Reader.Recover();snapshot=Reader.HistoricalStopSnapshot();}
        public void WithEvidence(Action action)
        {Reader.UseStop(Claim,delegate{if(Entered!=null){Entered.Set();if(!Release.WaitOne(5000))throw new Exception("RECOVERY_STOP_TIMEOUT");}action();});}
        public GatewayImportStopPlan Capture()
        {if(Fault=="capture")throw new OwnerFailure("GW_TEST_RECOVERY_CAPTURE");return snapshot.Plan.StopPlan;}
        public void CheckSafety(GatewayImportStopPlan plan){plan.AssertSame(Capture());}
        public void CheckFresh(GatewayImportStopPlan plan){Checks++;CheckSafety(plan);if(Fault=="fresh")throw new OwnerFailure("GW_TEST_RECOVERY_FRESH");snapshot.AssertSame(Reader.StopSnapshot());}
        public void AssertOwnerStopped(){if(Fault=="owner")throw new OwnerFailure("GW_TEST_OWNER_PROCESS");}
        public void Dispose(){ClosedAttempts++;Reader.CloseStop(Claim);}
    }
    private static void RecoveryStopCases()
    {
        ConstructorInfo[] constructors=typeof(NativePublicationRecoveryStopSession).GetConstructors(BindingFlags.Instance|BindingFlags.Public|BindingFlags.NonPublic);Check(constructors.Length==1 && constructors[0].IsPrivate);
        Reject("GW_RECOVERY_STOP_ARGUMENT",delegate{NativePublicationRecoveryStopSession.Open(null,null);});
        using(System.Security.SecureString password=FixturePassword())
        {
            foreach(bool closed in new bool[]{false,true})
            {
                FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);
                // Pure native adapter construction: no store/capture/native IO.
                GatewayPublicationRecovery unread=new GatewayPublicationRecovery(new NativePublicationRecoveryBackend(null),new NativeImportTransitionCrypto());if(closed)unread.Dispose();
                Reject("GW_RECOVERY_STOP_NO_HISTORY",delegate{NativePublicationRecoveryStopSession.Open(context,unread);});context.Dispose();Check(owner.Profile.Unloaded && owner.Reduced.Closed);unread.Dispose();
            }
            foreach(bool replaced in new bool[]{false,true})
            {
                FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);RecoveryStopAttempt attempt=new RecoveryStopAttempt(replaced);ImportStopFactory factory=new ImportStopFactory(owner);
                int before=attempt.Backend.Captures;Reject("GW_RECOVERY_STOP_NATIVE_SOURCE",delegate{NativePublicationRecoveryStopSession.Open(context,attempt.Reader);});Check(attempt.Backend.Captures==before && factory.Opens==0);
                GatewayImportStopPlan stopped;long epoch=context.ConfirmPublicationRecoveryStop(attempt,factory,out stopped);Check(factory.ControlsFactory.Clients.Count>=3 && !factory.WorkerInstance.Inner.Resumed && !owner.Profile.Unloaded && !owner.Reduced.Closed);
                context.AssertPublicationRecoveryStop(attempt,stopped,epoch);checks++;
                Reject("GW_PUBLICATION_SOURCE_RESERVED",attempt.Reader.Dispose);Reject("GW_PUBLICATION_SOURCE_RESERVED",delegate{string ignored=attempt.Reader.Classification;});
                Reject("GW_IMPORT_STOP_LAUNCH_CLOSED",delegate{context.StartWorker(new FakeWorker(owner),@"C:\Windows\System32");});
                Reject("GW_RECOVERY_STOP_PROOF_REJECTED",delegate{context.AssertPublicationRecoveryStop(attempt,stopped,epoch);});factory.Running();long fresh=context.ConfirmPublicationRecoveryStop(attempt,factory,out stopped);Check(fresh>epoch);context.AssertPublicationRecoveryStop(attempt,stopped,fresh);
                context.Dispose();Check(attempt.Backend.Closed && owner.Profile.Unloaded && owner.Reduced.Closed);attempt.Backend.Crypto.Cleared();
                Reject("GW_RECOVERY_STOP_PROOF_REJECTED",delegate{context.AssertPublicationRecoveryStop(attempt,stopped,fresh);});
            }
            // Deterministic close after factory history capture, before the
            // context can pin the reader: no proof, but cleanup is not stranded.
            foreach(bool close in new bool[]{true,false})
            {
                FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);RecoveryStopAttempt attempt=new RecoveryStopAttempt(true);ImportStopFactory factory=new ImportStopFactory(owner);
                if(close)attempt.Reader.Dispose();else{attempt.Backend.Wal[0]^=1;Reject("GW_PUBLICATION_RECOVERY_BLOCKED",delegate{string ignored=attempt.Reader.Classification;});}
                GatewayImportStopPlan ignoredPlan;try{context.ConfirmPublicationRecoveryStop(attempt,factory,out ignoredPlan);throw new Exception("EXPECTED_PREPIN_HOLD");}catch(OwnerRecoveryRequired){Check(!owner.Profile.Unloaded && !owner.Reduced.Closed);}
                factory.Running();context.Dispose();Check(owner.Profile.Unloaded && owner.Reduced.Closed && attempt.Backend.Closed && factory.ControlsFactory.Clients.Count>=3);attempt.Backend.Crypto.Cleared();
            }
            // Current key/evidence loss cannot obstruct safety stop through the
            // previously authenticated immutable registration, but grants no proof.
            foreach(string drift in new string[]{"key","main","wal","root"})
            {
                FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);RecoveryStopAttempt attempt=new RecoveryStopAttempt(true);ImportStopFactory factory=new ImportStopFactory(owner);
                if(drift=="key")attempt.Backend.Crypto.Fault="throw";if(drift=="main")attempt.Backend.Main[0]^=1;if(drift=="wal")attempt.Backend.Wal[0]^=1;if(drift=="root")attempt.Backend.DirectoryId=PublicationRecoveryBackend.MainDirectory;
                GatewayImportStopPlan ignored;try{context.ConfirmPublicationRecoveryStop(attempt,factory,out ignored);throw new Exception("EXPECTED_EVIDENCE_HOLD");}catch(OwnerRecoveryRequired){Check(factory.ControlsFactory.Clients.Count>=3 && !factory.WorkerInstance.Inner.Resumed && !owner.Profile.Unloaded && !owner.Reduced.Closed);}
                factory.Running();context.Dispose();Check(attempt.Backend.Closed && owner.Profile.Unloaded && owner.Reduced.Closed);attempt.Backend.Crypto.Cleared();
            }
            foreach(string fault in new string[]{"capture","fresh","owner","open","worker","controls","windows","collect","close"})
            {
                FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);RecoveryStopAttempt attempt=new RecoveryStopAttempt(false){Fault=fault};ImportStopFactory factory=new ImportStopFactory(owner){Fault=fault};if(fault=="collect")factory.ControlsFactory.Configure=delegate(FinitePlatform f){f.CollectBad=true;};GatewayImportStopPlan stopped;
                try{context.ConfirmPublicationRecoveryStop(attempt,factory,out stopped);throw new Exception("EXPECTED_RECOVERY_STOP_HOLD_"+fault);}catch(OwnerRecoveryRequired){Check(!owner.Profile.Unloaded && !owner.Reduced.Closed && !attempt.Backend.Closed);}
                attempt.Fault="";factory.Fault="";factory.ControlsFactory.Configure=null;factory.Running();long epoch=context.ConfirmPublicationRecoveryStop(attempt,factory,out stopped);context.AssertPublicationRecoveryStop(attempt,stopped,epoch);context.Dispose();Check(owner.Profile.Unloaded && owner.Reduced.Closed && attempt.Backend.Closed);attempt.Backend.Crypto.Cleared();
            }
            foreach(bool after in new bool[]{false,true})
            {
                FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);RecoveryStopAttempt attempt=new RecoveryStopAttempt(true);ImportStopFactory factory=new ImportStopFactory(owner);GatewayImportStopPlan stopped;long epoch=context.ConfirmPublicationRecoveryStop(attempt,factory,out stopped);
                if(after)attempt.Backend.CloseAfterFailures=1;else attempt.Backend.CloseFailures=1;try{context.Dispose();throw new Exception("EXPECTED_READER_CLOSE_HOLD");}catch(OwnerRecoveryRequired){Check(!owner.Profile.Unloaded && !owner.Reduced.Closed);}
                int clients=factory.ControlsFactory.Clients.Count;factory.Running();context.Dispose();Check(factory.ControlsFactory.Clients.Count>clients && owner.Profile.Unloaded && attempt.Backend.Closed);attempt.Backend.Crypto.Cleared();
            }
            foreach(string late in new string[]{"ownership-before","ownership-after","profile-before","profile-after","custody-after"})
            {
                FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);RecoveryStopAttempt attempt=new RecoveryStopAttempt(false);ImportStopFactory factory=new ImportStopFactory(owner);GatewayImportStopPlan stopped;long epoch=context.ConfirmPublicationRecoveryStop(attempt,factory,out stopped);
                if(late=="ownership-before")factory.Backend.DisposeFailures=1;if(late=="ownership-after")factory.Backend.DisposeAfterFailures=1;if(late=="profile-before")owner.UnloadFailures=1;if(late=="profile-after")owner.UnloadAfterFailures=1;if(late=="custody-after")owner.CustodyCloseAfterFailures=1;
                try{context.Dispose();throw new Exception("EXPECTED_TERMINAL_CLOSE_HOLD");}catch(OwnerRecoveryRequired){Check(!owner.Reduced.Closed && attempt.Backend.Closed);}
                int clients=factory.ControlsFactory.Clients.Count;Reject("GW_RECOVERY_STOP_PROOF_REJECTED",delegate{context.AssertPublicationRecoveryStop(attempt,stopped,epoch);});Reject("GW_PUBLICATION_CLOSING",delegate{context.ConfirmPublicationRecoveryStop(attempt,factory,out stopped);});Reject("GW_IMPORT_STOP_PROOF_REJECTED",delegate{context.AssertImportStop(stopped,epoch,delegate{});});
                context.Dispose();Check(factory.ControlsFactory.Clients.Count==clients && owner.Profile.Unloaded && owner.Reduced.Closed);attempt.Backend.Crypto.Cleared();
            }
            // A stopped monotonic clock cannot authorize retained proof; no
            // caller-supplied timestamp/bool can extend the native window.
            FakePlatform expiredOwner=new FakePlatform();OwnerContext expired=OwnerContext.Open(Binding(),password,expiredOwner);RecoveryStopAttempt expiredAttempt=new RecoveryStopAttempt(true);ImportStopFactory expiredFactory=new ImportStopFactory(expiredOwner);GatewayImportStopPlan expiredPlan;long expiredEpoch=expired.ConfirmPublicationRecoveryStop(expiredAttempt,expiredFactory,out expiredPlan);
            ((System.Diagnostics.Stopwatch)typeof(OwnerContext).GetField("recoveryStopAge",BindingFlags.NonPublic|BindingFlags.Instance).GetValue(expired)).Stop();Reject("GW_RECOVERY_STOP_PROOF_REJECTED",delegate{expired.AssertPublicationRecoveryStop(expiredAttempt,expiredPlan,expiredEpoch);});expiredFactory.Running();expired.Dispose();Check(expiredOwner.Profile.Unloaded);expiredAttempt.Backend.Crypto.Cleared();
            foreach(bool stopFailure in new bool[]{false,true})
            {
                FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);RecoveryStopAttempt attempt=new RecoveryStopAttempt(true);ImportStopFactory factory=new ImportStopFactory(owner);int configured=0;
                factory.ControlsFactory.Configure=delegate(FinitePlatform f){if(configured++==0){if(stopFailure)f.Inner.StopFailures=2;else f.Inner.CloseFailures=2;}};GatewayImportStopPlan stopped;
                for(int retry=0;retry<2;retry++){try{context.ConfirmPublicationRecoveryStop(attempt,factory,out stopped);throw new Exception("EXPECTED_RETAINED_FINITE_CLIENT");}catch(OwnerRecoveryRequired){Check(factory.ControlsFactory.Clients.Count==1 && !factory.ControlsFactory.Clients[0].Inner.Closed && !owner.Profile.Unloaded);}}
                factory.ControlsFactory.Configure=null;factory.Running();long epoch=context.ConfirmPublicationRecoveryStop(attempt,factory,out stopped);Check(factory.ControlsFactory.Clients[0].Inner.Closed && factory.ControlsFactory.Clients.Count>=4);context.AssertPublicationRecoveryStop(attempt,stopped,epoch);context.Dispose();Check(owner.Profile.Unloaded);attempt.Backend.Crypto.Cleared();
            }
            FakePlatform sourceOwner=new FakePlatform();OwnerContext sourceContext=OwnerContext.Open(Binding(),password,sourceOwner);RecoveryStopAttempt original=new RecoveryStopAttempt(false),foreign=new RecoveryStopAttempt(false);ImportStopFactory sourceFactory=new ImportStopFactory(sourceOwner);GatewayImportStopPlan sourcePlan;long sourceEpoch=sourceContext.ConfirmPublicationRecoveryStop(original,sourceFactory,out sourcePlan);
            Reject("GW_RECOVERY_STOP_ATTEMPT_DRIFT",delegate{GatewayImportStopPlan ignored;sourceContext.ConfirmPublicationRecoveryStop(foreign,sourceFactory,out ignored);});sourceContext.AssertPublicationRecoveryStop(original,sourcePlan,sourceEpoch);foreign.Reader.Dispose();sourceContext.Dispose();Check(sourceOwner.Profile.Unloaded);original.Backend.Crypto.Cleared();foreign.Backend.Crypto.Cleared();
            using(ManualResetEvent entered=new ManualResetEvent(false))using(ManualResetEvent release=new ManualResetEvent(false))using(ManualResetEvent done=new ManualResetEvent(false))
            {
                FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);RecoveryStopAttempt attempt=new RecoveryStopAttempt(true){Entered=entered,Release=release};ImportStopFactory factory=new ImportStopFactory(owner);List<Exception> errors=new List<Exception>();
                Thread stop=new Thread(delegate(){try{GatewayImportStopPlan result;context.ConfirmPublicationRecoveryStop(attempt,factory,out result);}catch(Exception e){lock(errors)errors.Add(e);}});stop.Start();Check(entered.WaitOne(5000));
                Thread close=new Thread(delegate(){try{context.Dispose();}catch(Exception e){lock(errors)errors.Add(e);}finally{done.Set();}});close.Start();Check(!done.WaitOne(20));release.Set();Check(stop.Join(5000) && close.Join(5000) && errors.Count==0 && owner.Profile.Unloaded && owner.Reduced.Closed && attempt.Backend.Closed);attempt.Backend.Crypto.Cleared();
            }
        }
    }
}
