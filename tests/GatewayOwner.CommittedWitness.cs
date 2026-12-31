// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Diagnostics;
using System.Threading;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private const string CommitRootId="12345678:0000000000000040:0123456789abcdef",CommitFileId="12345678:0000000000000050:0123456789abcdef";
    private static GatewayCommittedRecord WitnessRecord(PublicationRecoveryBackend b)
    {return new GatewayCommittedPlan(b.Capture(),b.Record()).Record(CommitRootId,CommitFileId,7,"0000000000123456","S-1-5-5-0-1193046");}
    private sealed class CommittedBackend : ICommittedRecoveryBackend
    {
        // Reuse only immutable pristine evidence; every current/cipher/crypto and
        // corruption case below remains separately allocated and exercised.
        private static readonly PublicationRecoveryBackend Pristine=new PublicationRecoveryBackend(true);
        internal readonly PublicationRecoveryBackend Source=Pristine;internal readonly PublicationRecoveryCrypto Crypto=new PublicationRecoveryCrypto();
        internal string Case="unlabeled";internal GatewayRecord Current;internal string MainRoot=PublicationRecoveryBackend.MainDirectory,MainId=PublicationRecoveryBackend.After,Root=CommitRootId,File=CommitFileId,Name;internal GatewayBuildIdentity Build;internal byte[] Cipher;internal int Calls,FaultAt,CloseFailures,CloseAfterFailures,DriftAt,Captures;internal bool Closed;internal Action Drift;
        internal CommittedBackend(){Current=Source.Plan.Completed;Build=Source.Evidence.Build;GatewayCommittedRecord r=WitnessRecord(Source);Name=r.Installation+"."+r.Operation+".committed";Cipher=Crypto.Protect(r.Encode(),GatewayCommittedRecord.Entropy(Current));}
        internal void Step(){if(++Calls==FaultAt)throw new Exception("SYNTHETIC-COMMITTED");}
        public GatewayCommittedSnapshot Capture(){if(Closed)throw new Exception("CLOSED");Step();if(++Captures==DriftAt && Drift!=null)Drift();GatewayCommittedSnapshot s=new GatewayCommittedSnapshot(Current,MainRoot,MainId,Root,File,Name,Cipher,Build);Step();return s;}
        public void Dispose(){if(Closed)return;Step();if(CloseFailures-->0)throw new Exception("CLOSE");Closed=true;if(CloseAfterFailures-->0)throw new Exception("CLOSE-AFTER");Step();}
    }
    private static void CommittedBlocked(CommittedBackend b)
    {GatewayCommittedRecovery r=new GatewayCommittedRecovery(b,b.Crypto);int protectedCount=b.Crypto.Protects;try{Reject("GW_COMMITTED_BLOCKED",r.Recover);}catch(Exception e){throw new Exception("COMMITTED_NEGATIVE_"+b.Case+":"+e.Message,e);}Check(b.Crypto.Protects==protectedCount);b.FaultAt=0;r.Dispose();b.Crypto.Cleared();}
    private sealed class WitnessAttempt : ICommittedWitnessAttempt
    {
        internal readonly RecoveryStopAttempt Source;internal readonly ImportStopFactory Factory;internal readonly PublicationRecoveryCrypto Crypto=new PublicationRecoveryCrypto();internal readonly ImportJournalStream Stream=new ImportJournalStream();
        internal string Fault="";internal GatewayCommittedPlan Plan;internal bool Closed;internal int CloseFailures,CloseAfterFailures;internal ManualResetEvent Entered,Release;
        internal WitnessAttempt(RecoveryStopAttempt source,ImportStopFactory factory){Source=source;Factory=factory;}
        public void Prepare()
        {
            if(Fault=="prepare")throw new OwnerFailure("GW_TEST_WITNESS_PREPARE");Plan=new GatewayCommittedPlan(Source.Backend.Capture(),Source.Backend.Record());Factory.Running();
            if(Entered!=null){Entered.Set();if(!Release.WaitOne(5000))throw new Exception("WITNESS_TIMEOUT");}
        }
        public void Write(long generation,Stopwatch age,string authentication,string logon)
        {
            if(Fault=="expired")age.Stop();GatewayPublicationHold.AssertFresh(age.ElapsedMilliseconds,age.IsRunning);GatewayCommittedRecord r=Plan.Record(CommitRootId,CommitFileId,generation,authentication,logon);byte[] cipher=Crypto.Protect(r.Encode(),GatewayCommittedRecord.Entropy(Plan.Current));
            Stream.Fault=Fault;GatewayPublicationFileWrite.Write(Stream,cipher,16320,delegate{GatewayPublicationHold.AssertFresh(age.ElapsedMilliseconds,age.IsRunning);if(Fault.StartsWith("flush",StringComparison.Ordinal))throw new IOException("FLUSH");},delegate{GatewayPublicationHold.AssertFresh(age.ElapsedMilliseconds,age.IsRunning);});
            GatewayCommittedSnapshot s=new GatewayCommittedSnapshot(Plan.Current,Source.Backend.MainDirectoryId,Source.Backend.MainId,CommitRootId,CommitFileId,Plan.RecordName(),Stream.ToArray(),Source.Backend.Evidence.Build);GatewayCommittedRecovery.Authenticate(s,Crypto);if(Fault=="source-after")Source.Backend.Wal[0]^=1;
        }
        public void Dispose(){if(Closed)return;if(CloseFailures-->0)throw new IOException("CLOSE");Closed=true;Stream.Dispose();if(CloseAfterFailures-->0)throw new IOException("CLOSE-AFTER");}
    }
    private sealed class LateWitnessStream : MemoryStream
    {
        internal bool Expired;internal int Writes;
        public override long Length { get { Expired=true;return base.Length; } }
        public override void Write(byte[] buffer,int offset,int count){Writes++;base.Write(buffer,offset,count);}
    }
    private static void WitnessFenceCases()
    {
        GatewayCommittedPermitUse failed=new GatewayCommittedPermitUse();failed.BeginConsume();
        Reject("GW_COMMITTED_PERMIT",failed.AdmitCreate);Reject("GW_COMMITTED_PERMIT",failed.BeginSeal);Reject("GW_COMMITTED_PERMIT",failed.AssertSealed);Reject("GW_COMMITTED_PERMIT",failed.BeginConsume);
        GatewayCommittedPermitUse valid=new GatewayCommittedPermitUse();valid.BeginConsume();valid.Accept();valid.AdmitCreate();valid.BeginSeal();valid.CompleteSeal();valid.AssertSealed();Check(true);
        Reject("GW_COMMITTED_PERMIT",valid.BeginConsume);Reject("GW_COMMITTED_PERMIT",valid.AdmitCreate);Reject("GW_COMMITTED_PERMIT",valid.BeginSeal);
        int effects=0;bool expired=false;
        Reject("GW_PUBLICATION_PROOF_EXPIRED",delegate{GatewayCommittedEffectFence.Create(delegate{expired=true;},delegate{GatewayPublicationHold.AssertFresh(expired?30000:0,true);},delegate{effects++;return 1;});});Check(effects==0);
        Check(GatewayCommittedEffectFence.Create(delegate{expired=false;},delegate{GatewayPublicationHold.AssertFresh(expired?30000:0,true);},delegate{effects++;return 1;})==1 && effects==1);
        using(LateWitnessStream stream=new LateWitnessStream())
        {Reject("GW_PUBLICATION_PROOF_EXPIRED",delegate{GatewayPublicationFileWrite.Write(stream,new byte[]{1,2,3},16320,delegate{},delegate{GatewayPublicationHold.AssertFresh(stream.Expired?30000:0,true);});});Check(stream.Expired && stream.Writes==0);}
        using(MemoryStream stream=new MemoryStream())
        {int fences=0;GatewayPublicationFileWrite.Write(stream,new byte[]{1,2,3},16320,delegate{},delegate{fences++;});Check(fences==1 && stream.ToArray().Length==3);}
    }
    private static void CommittedWitnessCases()
    {
        WitnessFenceCases();ConstructorInfo[] constructors=typeof(NativePublicationRecoveryStopSession.CommittedPermit).GetConstructors(BindingFlags.Instance|BindingFlags.Public|BindingFlags.NonPublic);Check(constructors.Length==1 && constructors[0].IsPrivate);Reject("GW_COMMITTED_PERMIT",delegate{NativePublicationRecoveryStopSession.CommittedPermit.Issue(new object());});
        CommittedBackend fixture=new CommittedBackend();GatewayCommittedRecord record=WitnessRecord(fixture.Source);byte[] encoded=record.Encode();Check(GatewayImportAttemptLog.Equal(encoded,GatewayCommittedRecord.Decode(encoded).Encode()));Check(!ContainsBytes(encoded,fixture.Current.Credential) && !ContainsBytes(encoded,InitializationKey()));
        string[] fields=record.Fields();fields[0]="bad";Check(record.Fields()[0]!="bad");byte[] entropy=GatewayCommittedRecord.Entropy(fixture.Current);entropy[0]^=1;Check(entropy[0]!=GatewayCommittedRecord.Entropy(fixture.Current)[0]);
        for(int n=0;n<encoded.Length;n++){bool failed=false;try{GatewayCommittedRecord.Decode(encoded.Take(n).ToArray());}catch{failed=true;}Check(failed);}
        foreach(byte[] bytes in new byte[][]{null,new byte[4097],Join(encoded,new byte[]{0}),new byte[]{255,255,255,255,127}}){bool failed=false;try{GatewayCommittedRecord.Decode(bytes);}catch{failed=true;}Check(failed);}
        foreach(int index in new int[]{0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25})
        {string[] bad=record.Fields();bad[index]="bad";bool failed=false;try{new GatewayCommittedRecord(bad,record.Revision,record.Generation);}catch{failed=true;}Check(failed);}
        foreach(long revision in new long[]{-1,0,Int64.MaxValue}){bool failed=false;try{new GatewayCommittedRecord(record.Fields(),revision,1);}catch{failed=true;}Check(failed);}
        foreach(long generation in new long[]{-1,0}){bool failed=false;try{new GatewayCommittedRecord(record.Fields(),1,generation);}catch{failed=true;}Check(failed);}
        for(int i=0;i<fixture.Cipher.Length;i++){CommittedBackend b=new CommittedBackend(){Case="byte-"+i};b.Cipher[i]^=1;CommittedBlocked(b);}
        for(int n=0;n<fixture.Cipher.Length;n++){CommittedBackend b=new CommittedBackend(){Case="prefix-"+n};b.Cipher=b.Cipher.Take(n).ToArray();CommittedBlocked(b);}
        CommittedBackend good=new CommittedBackend();GatewayCommittedRecovery reader=new GatewayCommittedRecovery(good,good.Crypto);reader.Recover();Check(reader.Classification=="authenticated-commit-witness-hold");int boundaries=good.Calls;Reject("GW_COMMITTED_USED",reader.Recover);reader.Dispose();good.Crypto.Cleared();
        for(int fault=1;fault<=boundaries;fault++){CommittedBackend b=new CommittedBackend(){FaultAt=fault};GatewayCommittedRecovery r=new GatewayCommittedRecovery(b,b.Crypto);bool failed=false;try{r.Recover();string ignored=r.Classification;}catch(OwnerFailure){failed=true;}Check(failed);b.FaultAt=0;r.Dispose();b.Crypto.Cleared();}
        foreach(string field in new string[]{"main","revision","source","supervisor","root","main-root","main-id","file","name","crypto"})
        {
            CommittedBackend b=new CommittedBackend(){Case=field};if(field=="main")b.Current.Credential[0]^=1;if(field=="revision")b.Current.Revision++;if(field=="source")b.Current.SourceCommit=new string('d',40);if(field=="supervisor")b.Build=new GatewayBuildIdentity(b.Current.SourceCommit,b.Current.SourceTree,new string('d',64));if(field=="root")b.Root=PublicationRecoveryBackend.Directory;if(field=="main-root")b.MainRoot=PublicationRecoveryBackend.Directory;if(field=="main-id")b.MainId=PublicationRecoveryBackend.Before;if(field=="file")b.File=PublicationRecoveryBackend.Before;if(field=="name")b.Name=b.Current.InstallationId+".77777777-7777-4777-8777-777777777777.committed";if(field=="crypto")b.Crypto.Fault="wrong";CommittedBlocked(b);
        }
        foreach(int at in new int[]{2,3,4,5}){CommittedBackend b=new CommittedBackend(){DriftAt=at};b.Drift=delegate{b.Cipher[0]^=1;};GatewayCommittedRecovery r=new GatewayCommittedRecovery(b,b.Crypto);bool failed=false;try{r.Recover();string ignored=r.Classification;}catch(OwnerFailure){failed=true;}Check(failed);r.Dispose();b.Crypto.Cleared();}
        CommittedBackend close=new CommittedBackend();GatewayCommittedRecovery closeReader=new GatewayCommittedRecovery(close,close.Crypto);closeReader.Recover();close.CloseFailures=1;bool closeFailed=false;try{closeReader.Dispose();}catch{closeFailed=true;}Check(closeFailed);Reject("GW_COMMITTED_BLOCKED",delegate{string ignored=closeReader.Classification;});closeReader.Dispose();close.Crypto.Cleared();
        CommittedBackend closedAfter=new CommittedBackend();GatewayCommittedRecovery closedAfterReader=new GatewayCommittedRecovery(closedAfter,closedAfter.Crypto);closedAfterReader.Recover();closedAfter.CloseAfterFailures=1;bool closedAfterFailed=false;try{closedAfterReader.Dispose();}catch{closedAfterFailed=true;}Check(closedAfterFailed && closedAfter.Closed);Reject("GW_COMMITTED_BLOCKED",delegate{string ignored=closedAfterReader.Classification;});closedAfterReader.Dispose();closedAfter.Crypto.Cleared();
        using(System.Security.SecureString password=FixturePassword())
        {
            foreach(string fault in new string[]{"","prepare","write-before","write-partial","write-after","flush-before","flush-after","read-before","read-zero","read-after","read-tamper","expired","source-after"})
            {
                FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);RecoveryStopAttempt source=new RecoveryStopAttempt(true);ImportStopFactory factory=new ImportStopFactory(owner);GatewayImportStopPlan stopped;long epoch=context.ConfirmPublicationRecoveryStop(source,factory,out stopped);WitnessAttempt witness=new WitnessAttempt(source,factory){Fault=fault};
                if(fault=="")Check(context.AttemptCommittedWitness(source,stopped,epoch,witness)=="authenticated-commit-witness-hold");else try{context.AttemptCommittedWitness(source,stopped,epoch,witness);throw new Exception("EXPECTED_WITNESS_HOLD");}catch(OwnerRecoveryRequired){Check(!owner.Profile.Unloaded && !owner.Reduced.Closed);}
                Reject("GW_COMMITTED_ALREADY_ATTEMPTED",delegate{context.AttemptCommittedWitness(source,stopped,epoch,witness);});Reject("GW_RECOVERY_STOP_PROOF_REJECTED",delegate{context.AssertPublicationRecoveryStop(source,stopped,epoch);});factory.Running();context.Dispose();Check(witness.Closed && source.Backend.Closed && owner.Profile.Unloaded && owner.Reduced.Closed);source.Backend.Crypto.Cleared();witness.Crypto.Cleared();
            }
            FakePlatform pendingOwner=new FakePlatform();OwnerContext pendingContext=OwnerContext.Open(Binding(),password,pendingOwner);RecoveryStopAttempt pendingSource=new RecoveryStopAttempt(false);ImportStopFactory pendingFactory=new ImportStopFactory(pendingOwner);GatewayImportStopPlan pendingPlan;long pendingEpoch=pendingContext.ConfirmPublicationRecoveryStop(pendingSource,pendingFactory,out pendingPlan);WitnessAttempt pendingWitness=new WitnessAttempt(pendingSource,pendingFactory);try{pendingContext.AttemptCommittedWitness(pendingSource,pendingPlan,pendingEpoch,pendingWitness);throw new Exception("EXPECTED_PENDING_HOLD");}catch(OwnerRecoveryRequired){Check(pendingWitness.Stream.Length==0);}pendingFactory.Running();pendingContext.Dispose();pendingSource.Backend.Crypto.Cleared();
            foreach(bool after in new bool[]{false,true})
            {
                FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);RecoveryStopAttempt source=new RecoveryStopAttempt(true);ImportStopFactory factory=new ImportStopFactory(owner);GatewayImportStopPlan stopped;long epoch=context.ConfirmPublicationRecoveryStop(source,factory,out stopped);WitnessAttempt witness=new WitnessAttempt(source,factory);context.AttemptCommittedWitness(source,stopped,epoch,witness);if(after)witness.CloseAfterFailures=1;else witness.CloseFailures=1;factory.Running();try{context.Dispose();throw new Exception("EXPECTED_WITNESS_CLOSE_HOLD");}catch(OwnerRecoveryRequired){Check(!source.Backend.Closed && !owner.Profile.Unloaded);}factory.Running();context.Dispose();Check(owner.Profile.Unloaded && witness.Closed && source.Backend.Closed);source.Backend.Crypto.Cleared();witness.Crypto.Cleared();
            }
            foreach(string late in new string[]{"ownership-before","ownership-after","profile-before","profile-after","custody-after"})
            {
                FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);RecoveryStopAttempt source=new RecoveryStopAttempt(true);ImportStopFactory factory=new ImportStopFactory(owner);GatewayImportStopPlan stopped;long epoch=context.ConfirmPublicationRecoveryStop(source,factory,out stopped);WitnessAttempt witness=new WitnessAttempt(source,factory);context.AttemptCommittedWitness(source,stopped,epoch,witness);
                if(late=="ownership-before")factory.Backend.DisposeFailures=1;if(late=="ownership-after")factory.Backend.DisposeAfterFailures=1;if(late=="profile-before")owner.UnloadFailures=1;if(late=="profile-after")owner.UnloadAfterFailures=1;if(late=="custody-after")owner.CustodyCloseAfterFailures=1;
                try{context.Dispose();throw new Exception("EXPECTED_WITNESS_TERMINAL_HOLD");}catch(OwnerRecoveryRequired){Check(witness.Closed && source.Backend.Closed && !owner.Reduced.Closed);}
                int clients=factory.ControlsFactory.Clients.Count;Reject("GW_RECOVERY_STOP_PROOF_REJECTED",delegate{context.AssertPublicationRecoveryStop(source,stopped,epoch);});Reject("GW_PUBLICATION_CLOSING",delegate{context.ConfirmPublicationRecoveryStop(source,factory,out stopped);});
                context.Dispose();Check(factory.ControlsFactory.Clients.Count==clients && owner.Profile.Unloaded && owner.Reduced.Closed);source.Backend.Crypto.Cleared();witness.Crypto.Cleared();
            }
            using(ManualResetEvent entered=new ManualResetEvent(false))using(ManualResetEvent release=new ManualResetEvent(false))using(ManualResetEvent done=new ManualResetEvent(false))
            {
                FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);RecoveryStopAttempt source=new RecoveryStopAttempt(true);ImportStopFactory factory=new ImportStopFactory(owner);GatewayImportStopPlan stopped;long epoch=context.ConfirmPublicationRecoveryStop(source,factory,out stopped);WitnessAttempt witness=new WitnessAttempt(source,factory){Entered=entered,Release=release};Exception error=null;
                Thread commit=new Thread(delegate(){try{context.AttemptCommittedWitness(source,stopped,epoch,witness);}catch(Exception e){error=e;}});commit.Start();Check(entered.WaitOne(5000));Thread dispose=new Thread(delegate(){try{context.Dispose();}catch(Exception e){error=e;}finally{done.Set();}});dispose.Start();Check(!done.WaitOne(20));release.Set();Check(commit.Join(5000) && dispose.Join(5000) && error==null && owner.Profile.Unloaded && witness.Closed && source.Backend.Closed);source.Backend.Crypto.Cleared();witness.Crypto.Cleared();
            }
        }
    }
}
