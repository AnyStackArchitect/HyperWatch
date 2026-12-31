// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private sealed class TransitionCrypto : IImportTransitionCrypto
    {
        internal string Fault="";internal readonly List<byte[]> ClearCopies=new List<byte[]>();internal int Protects,Unprotects;
        public byte[] Protect(byte[] bytes,byte[] entropy)
        {Protects++;if(Fault=="protect")throw new Exception("SYNTHETIC-SEAL");if(Fault=="empty")return new byte[0];if(Fault=="big")return new byte[16385];return Join(entropy,bytes);}
        public byte[] Unprotect(byte[] bytes,byte[] entropy)
        {
            Unprotects++;if(Fault=="unprotect")throw new Exception("SYNTHETIC-UNSEAL");
            if(bytes.Length<32)throw new Exception("SYNTHETIC-AUTH");for(int i=0;i<32;i++)if(bytes[i]!=entropy[i])throw new Exception("SYNTHETIC-AUTH");
            byte[] clear=new byte[Fault=="oversize"?4097:bytes.Length-32];if(clear.Length==bytes.Length-32)Buffer.BlockCopy(bytes,32,clear,0,clear.Length);
            if(Fault=="wrong" && clear.Length>0)clear[0]^=1;ClearCopies.Add(clear);return clear;
        }
        internal void Cleared(){foreach(byte[] bytes in ClearCopies)Check(Array.TrueForAll(bytes,delegate(byte b){return b==0;}));}
    }
    private sealed class TransitionBackend : IImportTransitionBackend
    {
        private static readonly KeyRecoveryEffects Pristine=RecoveryFixture("initialized");
        internal GatewayRecord Pending=InitializationRecord(),CurrentRecord;
        internal byte[] History,Envelope;internal GatewayBuildIdentity Build;
        internal readonly ImportJournalStream File=new ImportJournalStream();internal readonly List<string> Calls=new List<string>();
        internal bool Created,Closed,VerifyBad;internal int FaultAt,Reservation,CloseFailures,CurrentCalls,DriftAt;internal Action Drift;
        internal bool? RequiredPreparation;public bool? Preparation{get{return RequiredPreparation;}}
        internal TransitionBackend(byte[] existing)
        {
            History=(byte[])Pristine.History.Clone();Envelope=(byte[])Pristine.Envelope.Clone();Build=new GatewayBuildIdentity(Pending.SourceCommit,Pending.SourceTree,new string('f',64));CurrentRecord=Pending.Copy();
            if(existing!=null){File.Write(existing,0,existing.Length);File.Position=0;}
        }
        private void Step(string value){lock(Calls){Calls.Add(value);if(Calls.Count==FaultAt)throw new Exception("SYNTHETIC-TRANSITION-FAULT");}}
        public GatewayImportTransitionPlan Capture(){Step("capture-before");GatewayImportTransitionPlan p=new GatewayImportTransitionPlan(Pending,History,Envelope,Build);Step("capture-after");return p;}
        public GatewayRecord Current(){Step("current-before");if(++CurrentCalls==DriftAt && Drift!=null)Drift();GatewayRecord r=CurrentRecord.Copy();Step("current-after");return r;}
        private void Reserve(){if(Interlocked.CompareExchange(ref Reservation,1,0)!=0)throw new Exception("SYNTHETIC-RESERVED");}
        public Stream CreateNew(GatewayImportTransitionPlan p){Step("create-before");Reserve();if(File.Length!=0)throw new Exception("SYNTHETIC-COLLISION");Created=true;Step("create-after");return File;}
        public byte[] OpenExisting(GatewayImportTransitionPlan p){Step("open-before");Reserve();byte[] bytes=GatewayImportOriginImage.Read(File);Step("open-after");return bytes;}
        public void Flush(){Step("flush-before");Step("flush-after");}
        public void Verify(byte[] bytes){Step("verify-before");if(VerifyBad || !GatewayImportAttemptLog.Equal(File.ToArray(),bytes))throw new Exception("SYNTHETIC-READBACK");Step("verify-after");}
        public void Dispose(){if(Closed)return;Step("close-before");if(CloseFailures-->0)throw new Exception("SYNTHETIC-CLOSE");File.Dispose();Closed=true;Step("close-after");}
    }
    private static byte[] TransitionImage()
    {TransitionBackend b=new TransitionBackend(null);TransitionCrypto c=new TransitionCrypto();GatewayImportTransition t=new GatewayImportTransition(b,c);t.Preserve();byte[] bytes=b.File.ToArray();t.Dispose();c.Cleared();return bytes;}
    private static void ImportTransitionCases()
    {
        byte[] image=TransitionImage();
        foreach(bool prepare in new bool[]{false,true})
        {
            TransitionBackend b=new TransitionBackend(prepare?null:image){RequiredPreparation=prepare};TransitionCrypto c=new TransitionCrypto();GatewayImportTransition t=new GatewayImportTransition(b,c);
            Reject("GW_TRANSITION_BLOCKED",delegate{if(prepare)t.Recover();else t.Preserve();});Check(b.Calls.Count==0 && c.Protects==0 && c.Unprotects==0 && !b.Created && t.State=="blocked");t.Dispose();
            TransitionBackend allowed=new TransitionBackend(prepare?null:image){RequiredPreparation=prepare};GatewayImportTransition ok=new GatewayImportTransition(allowed,new TransitionCrypto());if(prepare)ok.Preserve();else ok.Recover();Check(ok.Classification=="pending");ok.Dispose();
        }
        foreach(bool recover in new bool[]{false,true})foreach(bool completed in new bool[]{false,true})
        {
            TransitionBackend b=new TransitionBackend(recover?image:null);if(completed)b.CurrentRecord=CompletedImportRecord(b.Pending,b.History);TransitionCrypto crypto=new TransitionCrypto();GatewayImportTransition t=new GatewayImportTransition(b,crypto);
            if(!recover && completed){Reject("GW_TRANSITION_BLOCKED",t.Preserve);Check(!b.Created && crypto.Protects==0);t.Dispose();continue;}
            if(recover)t.Recover();else t.Preserve();Check(t.State==(recover?"recovered-intent":"prepared-intent") && t.Classification==(completed?"completed":"pending"));Check(b.Created!=recover && !b.Closed);
            if(recover)
            {
                string recoveredHash;GatewayImportTransitionPlan recovered=t.RecoveredPlan(out recoveredHash);Check(recovered.Digest==b.Capture().Digest && recovered.StopDigest==new GatewayImportStopPlan(b.Pending,b.History).Digest && recoveredHash==GatewayImportAttemptPlan.Hash(image));
                GatewayRecord recoveredCopy=recovered.Original;recoveredCopy.Credential[0]^=1;Check(!GatewayImportAttemptLog.Equal(recoveredCopy.Credential,recovered.Original.Credential));
            }
            else Reject("GW_TRANSITION_MODE",delegate{string ignored;t.RecoveredPlan(out ignored);});
            int calls=b.Calls.Count;Reject("GW_TRANSITION_USED",t.Preserve);Reject("GW_TRANSITION_USED",t.Recover);Check(b.Calls.Count==calls);t.Dispose();Check(b.Closed);crypto.Cleared();Reject("GW_TRANSITION_REJECTED",delegate{string ignored=t.Classification;});
        }
        TransitionBackend fixture=new TransitionBackend(null);GatewayImportTransitionPlan plan=fixture.Capture();byte[] canonical=plan.Encode(),entropy=plan.Entropy();
        Check(!ContainsBytes(canonical,fixture.Pending.Credential) && !ContainsBytes(canonical,InitializationKey()));
        canonical[0]^=1;entropy[0]^=1;Check(plan.Encode()[0]!=canonical[0] && plan.Entropy()[0]!=entropy[0]);plan.AssertSame(fixture.Capture());checks++;
        GatewayRecord later=CompletedImportRecord(fixture.Pending,fixture.History);later.Revision++;Reject("GW_TRANSITION_CURRENT",delegate{plan.Classify(later);});
        Reject("GW_TRANSITION_ARGUMENT",delegate{new GatewayImportTransitionPlan(null,fixture.History,fixture.Envelope,fixture.Build);});
        foreach(string field in new string[]{"history","envelope","build","pending","phase"})
        {
            TransitionBackend b=new TransitionBackend(image);
            if(field=="history")b.History[0]^=1;if(field=="envelope")b.Envelope[0]^=1;if(field=="build")b.Build=new GatewayBuildIdentity(new string('e',40),b.Pending.SourceTree,new string('f',64));if(field=="pending")b.Pending.Revision++;if(field=="phase")b.CurrentRecord=CompletedImportRecord(b.Pending,b.History);
            GatewayImportTransition t=new GatewayImportTransition(b,new TransitionCrypto());if(field=="phase")b.CurrentRecord.Credential[0]^=1;Reject("GW_TRANSITION_BLOCKED",t.Recover);Check(!b.Created);t.Dispose();
        }
        foreach(string field in new string[]{"supervisor","history","envelope","record"})
        {
            TransitionBackend b=new TransitionBackend(null);TransitionCrypto c=new TransitionCrypto();GatewayImportTransition t=new GatewayImportTransition(b,c);t.Preserve();
            if(field=="supervisor")b.Build=new GatewayBuildIdentity(b.Pending.SourceCommit,b.Pending.SourceTree,new string('e',64));if(field=="history")b.History[0]^=1;if(field=="envelope")b.Envelope[0]^=1;if(field=="record")b.CurrentRecord.Revision++;
            Reject("GW_TRANSITION_REJECTED",delegate{string ignored=t.Classification;});Check(t.State=="blocked");t.Dispose();c.Cleared();
        }
        foreach(bool recover in new bool[]{false,true})
        {
            TransitionBackend good=new TransitionBackend(recover?image:null);GatewayImportTransition lease=new GatewayImportTransition(good,new TransitionCrypto());if(recover)lease.Recover();else lease.Preserve();string mode=lease.Classification;int count=good.Calls.Count;lease.Dispose();
            for(int fault=1;fault<=count;fault++)
            {
                TransitionBackend b=new TransitionBackend(recover?image:null){FaultAt=fault};TransitionCrypto crypto=new TransitionCrypto();GatewayImportTransition t=new GatewayImportTransition(b,crypto);bool failed=false;
                try{if(recover)t.Recover();else t.Preserve();mode=t.Classification;}catch(OwnerFailure error){Check(error.Message.StartsWith("GW_TRANSITION_",StringComparison.Ordinal));failed=true;}
                Check(failed && t.State=="blocked");b.FaultAt=0;Reject("GW_TRANSITION_USED",t.Recover);Reject("GW_TRANSITION_USED",t.Preserve);t.Dispose();crypto.Cleared();
            }
        }
        foreach(string fault in new string[]{"protect","empty","big","unprotect","wrong","oversize"})
        {TransitionBackend b=new TransitionBackend(null);TransitionCrypto c=new TransitionCrypto {Fault=fault};GatewayImportTransition t=new GatewayImportTransition(b,c);Reject("GW_TRANSITION_BLOCKED",t.Preserve);Check(!b.Created);c.Cleared();t.Dispose();}
        foreach(string fault in new string[]{"write-before","write-partial","write-after","read-before","read-zero","read-after","read-tamper","verify"})
        {
            foreach(bool recover in new bool[]{false,true})
            {
                if(recover && fault.StartsWith("write",StringComparison.Ordinal))continue;if(!recover && fault.StartsWith("read",StringComparison.Ordinal))continue;
                TransitionBackend b=new TransitionBackend(recover?image:null);b.VerifyBad=fault=="verify";if(!b.VerifyBad)b.File.Fault=fault;TransitionCrypto c=new TransitionCrypto();GatewayImportTransition t=new GatewayImportTransition(b,c);
                Reject("GW_TRANSITION_BLOCKED",delegate{if(recover)t.Recover();else t.Preserve();});b.File.Fault="";t.Dispose();c.Cleared();Check(!recover || !b.Created);
            }
        }
        // Every torn prefix / modified byte stays closed; recovery never writes.
        for(int size=0;size<image.Length;size++)
        {byte[] cut=new byte[size];Buffer.BlockCopy(image,0,cut,0,size);TransitionBackend b=new TransitionBackend(cut);GatewayImportTransition t=new GatewayImportTransition(b,new TransitionCrypto());Reject("GW_TRANSITION_BLOCKED",t.Recover);Check(!b.Created);t.Dispose();}
        for(int offset=0;offset<image.Length;offset++)
        {byte[] bad=(byte[])image.Clone();bad[offset]^=128;TransitionBackend b=new TransitionBackend(bad);GatewayImportTransition t=new GatewayImportTransition(b,new TransitionCrypto());Reject("GW_TRANSITION_BLOCKED",t.Recover);Check(!b.Created);t.Dispose();}
        foreach(byte[] missing in new byte[][]{null,new byte[0],new byte[16385],Join(image,new byte[]{0})})
        {TransitionBackend b=new TransitionBackend(missing);b.CurrentRecord=CompletedImportRecord(b.Pending,b.History);GatewayImportTransition t=new GatewayImportTransition(b,new TransitionCrypto());Reject("GW_TRANSITION_BLOCKED",t.Recover);Check(!b.Created);t.Dispose();}
        for(int read=2;read<=5;read++)foreach(bool create in new bool[]{false,true})
        {
            TransitionBackend b=new TransitionBackend(create?null:image){DriftAt=read};b.Drift=delegate{b.CurrentRecord=CompletedImportRecord(b.Pending,b.History);};GatewayImportTransition t=new GatewayImportTransition(b,new TransitionCrypto());
            // Drift beyond an operation's final read is tested by Classification.
            Reject("GW_TRANSITION_",delegate{if(create)t.Preserve();else t.Recover();string ignored=t.Classification;});t.Dispose();
        }
        foreach(bool after in new bool[]{false,true})
        {
            TransitionBackend b=new TransitionBackend(null);GatewayImportTransition t=new GatewayImportTransition(b,new TransitionCrypto());t.Preserve();if(after)b.FaultAt=b.Calls.Count+2;else b.CloseFailures=1;
            try{t.Dispose();throw new Exception("EXPECTED_TRANSITION_CLOSE");}catch(Exception e){Check(e.Message==(after?"SYNTHETIC-TRANSITION-FAULT":"SYNTHETIC-CLOSE"));}
            Check(t.State=="closing" && b.Closed==after);Reject("GW_TRANSITION_REJECTED",delegate{string ignored=t.Classification;});b.FaultAt=0;t.Dispose();Check(b.Closed);
        }
        TransitionBackend shared=new TransitionBackend(null);GatewayImportTransition a=new GatewayImportTransition(shared,new TransitionCrypto()),second=new GatewayImportTransition(shared,new TransitionCrypto());int successes=0,failures=0;
        using(ManualResetEvent start=new ManualResetEvent(false))
        {
            ThreadStart runA=delegate{start.WaitOne();try{a.Preserve();Interlocked.Increment(ref successes);}catch(OwnerFailure){Interlocked.Increment(ref failures);}};
            ThreadStart runB=delegate{start.WaitOne();try{second.Preserve();Interlocked.Increment(ref successes);}catch(OwnerFailure){Interlocked.Increment(ref failures);}};
            Thread one=new Thread(runA),two=new Thread(runB);one.Start();two.Start();start.Set();Check(one.Join(5000) && two.Join(5000));
        }
        Check(successes==1 && failures==1);a.Dispose();second.Dispose();
        KeyEffects encrypted=new KeyEffects();GatewayInitializationKey key=new GatewayInitializationKey(InitializationRecord(),InitializationGeneration,encrypted,encrypted);key.Prepare();byte[] copy=key.ReadEncryptedTransitionEnvelope(InitializationRecord());copy[0]^=1;Check(copy[0]!=key.ReadEncryptedTransitionEnvelope(InitializationRecord())[0]);key.Dispose();encrypted.Cleared();
        Reject("GW_TRANSITION_ARGUMENT",delegate{GatewayImportTransition.RecoverNative(null);});Reject("GW_TRANSITION_ARGUMENT",delegate{GatewayImportTransition.PrepareNative(null,null,null,null);});
        Reject("GW_STATE_IMPORT_PUBLICATION_REQUIRED",delegate{GatewayOrdinaryStoreWrite.AssertCurrent(InitializationRecord(),InitializationRecord().Revision);});
    }
}
