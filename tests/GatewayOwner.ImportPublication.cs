// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Reflection;
using System.Threading;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private sealed class PublicationFixture : IImportPublicationAttempt
    {
        internal readonly GatewayRecord Original=InitializationRecord();internal readonly OriginBackend OriginEffects=new OriginBackend(null);internal readonly KeyEffects KeyEffects=new KeyEffects();
        internal readonly GatewayImportOrigin Origin;internal readonly GatewayInitializationKey Key;internal readonly GatewayImportAttempt History;internal readonly ImportAttemptBackend HistoryEffects;
        internal readonly FakePlatform Owner=new FakePlatform();internal readonly ImportStopFactory Factory;internal readonly OwnerContext Context;internal readonly GatewayImportStopPlan Plan;internal readonly long Epoch;
        internal readonly object Claim=new object();internal readonly List<string> Calls=new List<string>();internal GatewayImportTransition Transition;internal TransitionBackend TransitionEffects;
        internal int FaultAt,CloseFailures;internal bool Replaced,Closed,CorruptSource;internal ManualResetEvent Entered,Release;
        internal PublicationFixture(System.Security.SecureString password)
        {
            Origin=new GatewayImportOrigin(Original,OriginEffects);Origin.Preserve();Key=new GatewayInitializationKey(Original,InitializationGeneration,KeyEffects,KeyEffects);Key.Prepare();History=RegisteredKeyHistory(Original,out HistoryEffects);
            using(GatewayInitializationExchange exchange=Key.CreateExchange(History,new string('d',64))){byte[] packet=exchange.Start();Array.Clear(packet,0,packet.Length);History.RecordInitialization(exchange.Accept(InitializationAck(),0,false));}
            Plan=new GatewayImportStopPlan(Original,History.ReadInitializedRecord(Original));Context=OwnerContext.Open(Binding(),password,Owner);Factory=new ImportStopFactory(Owner);GatewayImportStopPlan ignored;
            Epoch=Context.ConfirmImportStop(delegate{return Plan;},delegate{CheckSources();},Factory,out ignored);
        }
        private void Step(string name){Calls.Add(name);if(FaultAt==Calls.Count)throw new OwnerFailure("GW_TEST_PUBLICATION_FAULT");}
        internal void CheckSources()
        {new GatewayImportAttemptPlan(Original).Assert(Origin.ReadOriginal());Check(Plan.HistorySha256==GatewayImportAttemptPlan.Hash(History.ReadInitializedRecord(Original)));Check(Key.AssertPendingRecord(Original)==Plan.Generation && Key.EnvelopeSha256==Plan.EnvelopeSha256);}
        public void WithSources(Action action)
        {Step("pin-before");Key.PinPublication(Claim,Original,delegate{History.PinPublication(Claim,Original,delegate{Origin.PinPublication(Claim,Original,delegate{Step("pin-after");action();});});});}
        public void Prepare()
        {
            Step("prepare-before");TransitionEffects=new TransitionBackend(null);Transition=new GatewayImportTransition(TransitionEffects,new TransitionCrypto());Transition.Preserve();Step("prepare-after");Factory.Running();
            if(Entered!=null){Entered.Set();if(!Release.WaitOne(5000))throw new Exception("PUBLICATION_TEST_TIMEOUT");}
            if(CorruptSource)KeyEffects.VerifyBad=true;
        }
        public void Replace(long generation,Stopwatch freshness)
        {
            Check(generation>Epoch && freshness.IsRunning && !Owner.Profile.Unloaded);Step("effect-before");
            Transition.PinPublication(Claim,delegate{
                Step("permit-before");GatewayPublicationHold.AssertFresh(freshness.ElapsedMilliseconds,freshness.IsRunning);Step("replace-before");
                GatewayRecord after=CompletedImportRecord(Original,HistoryEffects.File.ToArray());OriginEffects.Current=after.Copy();KeyEffects.Current=after.Copy();HistoryEffects.Current=after.Copy();TransitionEffects.CurrentRecord=after.Copy();Replaced=true;
                Step("replace-after");Step("readback-before");Check(TransitionEffects.CurrentRecord.Revision==Original.Revision+1);Step("readback-after");
            });
        }
        internal string Run(){return Context.AttemptImportReplacement(Plan,Epoch,CheckSources,this);}
        public void Dispose()
        {
            if(Closed)return;Step("close-before");if(CloseFailures-->0)throw new OwnerFailure("GW_TEST_PUBLICATION_CLOSE");
            if(Transition!=null)Transition.DisposePublication(Claim);Key.DisposePublication(Claim);History.DisposePublication(Claim);Origin.DisposePublication(Claim);Closed=true;Step("close-after");
        }
        internal void Cleanup(){FaultAt=0;Factory.Running();Context.Dispose();Check(Closed && Owner.Profile.Unloaded && Owner.Reduced.Closed);KeyEffects.Cleared();}
    }
    private static int PublicationCallOffset(Type type,string name,MethodInfo target)
    {
        MethodInfo method=type.GetMethod(name,BindingFlags.Public|BindingFlags.NonPublic|BindingFlags.Instance|BindingFlags.Static);byte[] il=method.GetMethodBody().GetILAsByteArray();
        Dictionary<ushort,System.Reflection.Emit.OpCode> codes=new Dictionary<ushort,System.Reflection.Emit.OpCode>();foreach(FieldInfo f in typeof(System.Reflection.Emit.OpCodes).GetFields(BindingFlags.Public|BindingFlags.Static)){System.Reflection.Emit.OpCode c=(System.Reflection.Emit.OpCode)f.GetValue(null);codes[unchecked((ushort)c.Value)]=c;}
        for(int p=0;p<il.Length;)
        {
            int offset=p;ushort value=il[p++];if(value==0xfe)value=(ushort)(0xfe00|il[p++]);System.Reflection.Emit.OpCode code=codes[value];
            if(code.OperandType==System.Reflection.Emit.OperandType.InlineMethod && (code==System.Reflection.Emit.OpCodes.Call || code==System.Reflection.Emit.OpCodes.Callvirt))
            {MethodBase called=method.Module.ResolveMethod(BitConverter.ToInt32(il,p));if(called.Module==target.Module && called.MetadataToken==target.MetadataToken)return offset;}
            switch(code.OperandType)
            {
                case System.Reflection.Emit.OperandType.InlineNone:break;
                case System.Reflection.Emit.OperandType.ShortInlineBrTarget:case System.Reflection.Emit.OperandType.ShortInlineI:case System.Reflection.Emit.OperandType.ShortInlineVar:p++;break;
                case System.Reflection.Emit.OperandType.InlineVar:p+=2;break;
                case System.Reflection.Emit.OperandType.InlineI8:case System.Reflection.Emit.OperandType.InlineR:p+=8;break;
                case System.Reflection.Emit.OperandType.InlineSwitch:int count=BitConverter.ToInt32(il,p);p+=4+count*4;break;
                default:p+=4;break;
            }
        }
        return -1;
    }
    private static void PublicationGuard(Type type,string method,Type effectType,string effect)
    {
        BindingFlags flags=BindingFlags.Public|BindingFlags.NonPublic|BindingFlags.Static|BindingFlags.Instance;
        int guard=PublicationCallOffset(type,method,typeof(GatewayPublicationHold).GetMethod("AssertAbsent",flags)),operation=PublicationCallOffset(type,method,effectType.GetMethod(effect,flags));Check(guard>=0 && operation>guard);
    }
    private static void ImportPublicationCases()
    {
        PublicationGuard(typeof(NativeGatewayStore),"Create",typeof(NativeGatewayStore),"CreateDirectoryW");
        PublicationGuard(typeof(NativeGatewayStore),"WriteCore",typeof(GatewayOrdinaryStoreWrite),"AssertCurrent");
        PublicationGuard(typeof(NativeGatewayStore),"ArchiveRemovedCore",typeof(NativeGatewayStore),"Read");
        PublicationGuard(typeof(NativeWorkerPlatform),"Prepare",typeof(NativeWorkerPlatform),"HoldExecutable");
        PublicationGuard(typeof(NativeWorkerPlatform),"CreateSuspendedCore",typeof(IWslOwnershipAuthority),"AssertBinding");
        PublicationGuard(typeof(NativeWorkerPlatform),"Resume",typeof(WorkerNative),"ResumeThread");
        foreach(int error in new int[]{2,3}){GatewayPublicationHold.AssertFacts(UInt32.MaxValue,error);checks++;}
        foreach(uint attrs in new uint[]{0,16,0x400,0x410})Reject("GW_PUBLICATION_RECONCILIATION_REQUIRED",delegate{GatewayPublicationHold.AssertFacts(attrs,0);});
        foreach(int error in new int[]{0,5,32,87})Reject("GW_PUBLICATION_RECONCILIATION_REQUIRED",delegate{GatewayPublicationHold.AssertFacts(UInt32.MaxValue,error);});
        foreach(long age in new long[]{-1,30000,30001,Int64.MaxValue})Reject("GW_PUBLICATION_PROOF_EXPIRED",delegate{GatewayPublicationHold.AssertFresh(age,true);});
        Reject("GW_PUBLICATION_PROOF_EXPIRED",delegate{GatewayPublicationHold.AssertFresh(0,false);});GatewayPublicationHold.AssertFresh(29999,true);checks++;
        string staged="12345678:0000000000000001:0123456789abcdef",old="12345678:0000000000000002:1123456789abcdef",published="12345678:0000000000000001:1123456789abcdef";
        GatewayPublicationHold.AssertReplacementIdentity(staged,old,published);checks++;Reject("GW_PUBLICATION_IDENTITY",delegate{GatewayPublicationHold.AssertReplacementIdentity(staged,old,staged);});
        Reject("GW_PUBLICATION_IDENTITY",delegate{GatewayPublicationHold.AssertReplacementIdentity(staged,old,old);});Reject("GW_PUBLICATION_IDENTITY",delegate{GatewayPublicationHold.AssertReplacementIdentity(staged,old,"87654321:0000000000000001:1123456789abcdef");});
        ConstructorInfo[] constructors=typeof(NativeImportStopReceipt.PublicationPermit).GetConstructors(BindingFlags.Instance|BindingFlags.Public|BindingFlags.NonPublic);Check(constructors.Length==1 && constructors[0].IsPrivate);
        Reject("GW_PUBLICATION_PERMIT",delegate{NativeImportStopReceipt.PublicationPermit.Issue(new object(),Stopwatch.StartNew());});
        byte[] payload=GatewayRecordCodec.Encode(CompletedImportRecord(InitializationRecord(),InitializedStopHistory(InitializationRecord())));
        Check(ContainsBytes(payload,InitializationRecord().Credential));
        foreach(string fault in new string[]{"","write-before","write-partial","write-after","flush-before","flush-after","read-before","read-zero","read-after","read-tamper"})
        {
            using(ImportJournalStream output=new ImportJournalStream())
            {
                output.Fault=fault;Action flush=delegate{if(fault.StartsWith("flush",StringComparison.Ordinal))throw new System.IO.IOException("SYNTHETIC-FLUSH");};bool failed=false;
                try{GatewayPublicationFileWrite.Write(output,payload,32768,flush);}catch(Exception){failed=true;}
                Check(failed==(fault!=""));if(fault=="")Check(GatewayImportAttemptLog.Equal(output.ToArray(),payload));
            }
        }
        foreach(byte[] bad in new byte[][]{null,new byte[0],new byte[32769]})using(ImportJournalStream output=new ImportJournalStream())Reject("GW_PUBLICATION_BOUNDS",delegate{GatewayPublicationFileWrite.Write(output,bad,32768,delegate{});});
        using(ImportJournalStream existing=new ImportJournalStream()){existing.Write(payload,0,payload.Length);Reject("GW_PUBLICATION_BOUNDS",delegate{GatewayPublicationFileWrite.Write(existing,payload,32768,delegate{});});}
        GatewayPublicationPermitUse valid=new GatewayPublicationPermitUse();Reject("GW_PUBLICATION_PERMIT",valid.BeginReplace);valid.BeginConsume();Reject("GW_PUBLICATION_PERMIT",valid.BeginConsume);Reject("GW_PUBLICATION_PERMIT",valid.BeginReplace);valid.Accept();valid.BeginReplace();valid.AssertEffect();checks++;Reject("GW_PUBLICATION_PERMIT",valid.BeginReplace);
        GatewayPublicationPermitUse failedPermit=new GatewayPublicationPermitUse();failedPermit.BeginConsume();Reject("GW_PUBLICATION_PERMIT",failedPermit.BeginReplace);Reject("GW_PUBLICATION_PERMIT",failedPermit.AssertEffect);
        byte[] knownEntropy=GatewayPublicationAuthorization.Entropy(new string('a',64));Check(BitConverter.ToString(knownEntropy).Replace("-","").ToLowerInvariant()=="6ae69595771e7e78bd816067a3e38a4562abadafbc1e84f41dc3c4d677148e91");knownEntropy[0]^=1;Check(knownEntropy[0]!=GatewayPublicationAuthorization.Entropy(new string('a',64))[0]);Check(!GatewayImportAttemptLog.Equal(GatewayPublicationAuthorization.Entropy(new string('a',64)),GatewayPublicationAuthorization.Entropy(new string('b',64))));Reject("GW_PUBLICATION_AUTHORIZATION",delegate{GatewayPublicationAuthorization.Entropy(InitializationGeneration);});
        // Reservation outlives monitor scopes; a different cleanup thread may
        // close only with the original claim. Ordinary facades remain closed.
        GatewayPublicationReservation reservation=new GatewayPublicationReservation();object gate=new object(),claim=new object();int closes=0;
        reservation.Pin(gate,claim,delegate{},delegate{reservation.AssertAccess();checks++;Reject("GW_PUBLICATION_SOURCE_RESERVED",reservation.AssertOrdinaryClose);});
        Reject("GW_PUBLICATION_SOURCE_RESERVED",reservation.AssertAccess);Reject("GW_PUBLICATION_SOURCE_RESERVED",delegate{reservation.Pin(gate,claim,delegate{},delegate{});});Reject("GW_PUBLICATION_SOURCE_RESERVED",delegate{reservation.Close(gate,new object(),delegate{});});
        Exception closeError=null;Thread cleanup=new Thread(delegate(){try{reservation.Close(gate,claim,delegate{closes++;});}catch(Exception e){closeError=e;}});cleanup.Start();Check(cleanup.Join(5000) && closeError==null && closes==1);
        using(System.Security.SecureString password=FixturePassword())
        {
            PublicationFixture positive=new PublicationFixture(password);Check(positive.Run()=="replaced-uncommitted-hold" && positive.Replaced && !positive.Owner.Profile.Unloaded && !positive.Owner.Reduced.Closed);
            Check(!positive.Factory.WorkerInstance.Inner.Resumed);Reject("GW_PUBLICATION_ALREADY_ATTEMPTED",delegate{positive.Run();});Reject("GW_PUBLICATION_SOURCE_RESERVED",positive.Key.Dispose);Reject("GW_PUBLICATION_SOURCE_RESERVED",positive.Origin.Dispose);Reject("GW_PUBLICATION_SOURCE_RESERVED",positive.History.Dispose);Reject("GW_PUBLICATION_SOURCE_RESERVED",positive.Transition.Dispose);
            Reject("GW_PUBLICATION_SOURCE_RESERVED",delegate{positive.CheckSources();});int boundaries=positive.Calls.Count;positive.Cleanup();
            for(int fault=1;fault<=boundaries;fault++)
            {
                PublicationFixture f=new PublicationFixture(password){FaultAt=fault};try{f.Run();throw new Exception("EXPECTED_PUBLICATION_HOLD_"+fault);}catch(OwnerRecoveryRequired){Check(!f.Owner.Profile.Unloaded && !f.Owner.Reduced.Closed);}
                Reject("GW_PUBLICATION_ALREADY_ATTEMPTED",delegate{f.Run();});f.Cleanup();
            }
            PublicationFixture stale=new PublicationFixture(password){CorruptSource=true};try{stale.Run();throw new Exception("EXPECTED_SOURCE_HOLD");}catch(OwnerRecoveryRequired){Check(!stale.Replaced && !stale.Owner.Profile.Unloaded);}stale.KeyEffects.VerifyBad=false;stale.Cleanup();
            PublicationFixture close=new PublicationFixture(password);close.Run();close.CloseFailures=1;close.Factory.Running();int beforeClients=close.Factory.ControlsFactory.Clients.Count;
            try{close.Context.Dispose();throw new Exception("EXPECTED_SOURCE_CLOSE_HOLD");}catch(OwnerRecoveryRequired){Check(!close.Owner.Profile.Unloaded && !close.Owner.Reduced.Closed);}
            Check(close.Factory.ControlsFactory.Clients.Count>beforeClients);int afterClients=close.Factory.ControlsFactory.Clients.Count;close.Cleanup();Check(close.Factory.ControlsFactory.Clients.Count>afterClients);
            PublicationFixture afterClose=new PublicationFixture(password);afterClose.Run();afterClose.FaultAt=afterClose.Calls.Count+2;afterClose.Factory.Running();try{afterClose.Context.Dispose();throw new Exception("EXPECTED_AFTER_CLOSE_HOLD");}catch(OwnerRecoveryRequired){Check(afterClose.Closed && !afterClose.Owner.Profile.Unloaded);}afterClose.Cleanup();
            foreach(string late in new string[]{"ownership-before","ownership-after","profile-before","profile-after","custody-after"})
            {
                PublicationFixture f=new PublicationFixture(password);f.Run();
                if(late=="ownership-before")f.Factory.Backend.DisposeFailures=1;if(late=="ownership-after")f.Factory.Backend.DisposeAfterFailures=1;if(late=="profile-before")f.Owner.UnloadFailures=1;if(late=="profile-after")f.Owner.UnloadAfterFailures=1;if(late=="custody-after")f.Owner.CustodyCloseAfterFailures=1;
                f.Factory.Running();try{f.Context.Dispose();throw new Exception("EXPECTED_LATE_CLOSE_HOLD");}catch(OwnerRecoveryRequired){Check(!f.Owner.Reduced.Closed);}
                int prior=f.Factory.ControlsFactory.Clients.Count;if(late=="profile-after" || late=="custody-after")Check(f.Owner.Profile.Unloaded);
                Reject("GW_IMPORT_STOP_PROOF_REJECTED",delegate{f.Context.AssertImportStop(f.Plan,f.Epoch,f.CheckSources);});
                Reject("GW_PUBLICATION_CLOSING",delegate{GatewayImportStopPlan ignored;f.Context.ConfirmImportStop(delegate{throw new Exception("TERMINAL_CAPTURE_MUST_NOT_RUN");},delegate{throw new Exception("TERMINAL_CHECK_MUST_NOT_RUN");},f.Factory,out ignored);});
                Check(f.Factory.ControlsFactory.Clients.Count==prior);
                f.Context.Dispose();Check(f.Factory.ControlsFactory.Clients.Count==prior && f.Owner.Profile.Unloaded && f.Owner.Reduced.Closed && f.Closed);f.KeyEffects.Cleared();
            }
            // Two consumers cannot publish twice, even when both saw an old
            // valid stop generation before acquiring the context gate.
            PublicationFixture race=new PublicationFixture(password);int successes=0,rejected=0;List<Exception> failures=new List<Exception>();
            using(ManualResetEvent start=new ManualResetEvent(false))
            {
                ThreadStart run=delegate{start.WaitOne();try{race.Run();Interlocked.Increment(ref successes);}catch(OwnerFailure e){if(e.Message=="GW_PUBLICATION_ALREADY_ATTEMPTED")Interlocked.Increment(ref rejected);else lock(failures)failures.Add(e);}catch(Exception e){lock(failures)failures.Add(e);}};
                Thread a=new Thread(run),b=new Thread(run);a.Start();b.Start();start.Set();Check(a.Join(5000) && b.Join(5000));
            }
            Check(successes==1 && rejected==1 && failures.Count==0);race.Cleanup();
            // Concurrent source Dispose waits for active pins then rejects;
            // it cannot close the publication owner's transferred handles.
            using(ManualResetEvent entered=new ManualResetEvent(false))using(ManualResetEvent release=new ManualResetEvent(false))using(ManualResetEvent done=new ManualResetEvent(false))
            {
                PublicationFixture held=new PublicationFixture(password){Entered=entered,Release=release};Exception publicationError=null,disposeError=null;
                Thread run=new Thread(delegate(){try{held.Run();}catch(Exception e){publicationError=e;}});run.Start();Check(entered.WaitOne(5000));
                Thread dispose=new Thread(delegate(){try{held.Key.Dispose();}catch(Exception e){disposeError=e;}finally{done.Set();}});dispose.Start();Check(!done.WaitOne(20));release.Set();Check(run.Join(5000) && dispose.Join(5000));
                Check(publicationError==null && disposeError is OwnerFailure && disposeError.Message=="GW_PUBLICATION_SOURCE_RESERVED" && !held.KeyEffects.Closed);held.Cleanup();
            }
        }
    }
}
