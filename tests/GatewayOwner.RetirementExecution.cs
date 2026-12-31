// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Reflection;
using System.IO;
using System.Runtime.InteropServices;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private sealed class RetirementStepEffects : IRetirementStepEffects
    {
        internal readonly RetirementFixture Fixture;internal byte[] Journal;internal int Mask,Calls,FaultAt,Deletes,Writes;internal bool Expired,ActorBad;
        internal readonly List<string> Events=new List<string>();
        internal RetirementStepEffects(RetirementFixture f,int frames)
        {Fixture=f;Journal=GatewayRetirementJournal.Begin(f.Plan,f.Witness,f.Crypto);for(int i=0;i<frames;i++)Journal=GatewayRetirementJournal.Advance(Journal,f.Witness,f.Crypto);Mask=(1<<(frames/2))-1;}
        private void Step(string name){Events.Add(name);if(++Calls==FaultAt)throw new Exception("SYNTHETIC-STEP-FAULT");}
        public void Check(GatewayRetirementSnapshot expected,byte[] journal){Step("check");expected.AssertSame(Fixture.Snapshot(Mask));if(!GatewayImportAttemptLog.Equal(journal,Journal))throw new Exception("JOURNAL-DRIFT");}
        public void Persist(byte[] prior,byte[] next){Step("write-before");Check(Fixture.Snapshot(Mask),prior);Writes++;Journal=(byte[])next.Clone();Step("write-after");Step("flush-before");Step("flush-after");if(!GatewayImportAttemptLog.Equal(next,Journal))throw new Exception("READBACK");Step("readback");}
        public void Delete(int slot,GatewayRetirementEntry expected)
        {Step("handoff-before");expected.AssertSame(Fixture.Snapshot(Mask).Slot(slot).Entry);Step("handoff-after");Fence();Step("delete-before");Deletes++;Mask|=1<<slot;Step("delete-after");Step("close-before");Step("close-after");}
        public GatewayRetirementSnapshot Capture(){Step("capture");return Fixture.Snapshot(Mask);}
        public void Fence(){Step("fence");if(Expired || ActorBad)throw new Exception("FENCE");}
    }
    private static void RetirementExecutionCases()
    {
        Check(Marshal.SizeOf(typeof(GatewayRetirementDisposition))==1);
        byte[] prior={1,2,3},next={1,2,3,4,5};
        foreach(string fault in new string[]{"","write-before","write-partial","write-after","read-before","read-zero","read-after","read-tamper","flush","check","fence"})
        {
            ImportJournalStream file=new ImportJournalStream();file.Write(prior,0,prior.Length);file.Fault=fault;int writes=0,flushes=0;
            bool failed=RetireFails(delegate{GatewayRetirementAppend.Write(file,prior,next,delegate{if(fault=="check")throw new IOException("CHECK");},delegate{if(fault=="fence")throw new IOException("FENCE");writes++;},delegate{flushes++;if(fault=="flush")throw new IOException("FLUSH");});});
            Check(failed==(fault!=""));if(!failed)Check(GatewayImportAttemptLog.Equal(file.ToArray(),next) && flushes==1 && writes>0);file.Dispose();
        }
        for(int fault=0;fault<=11;fault++)
        {
            GatewayRetirementDeletion use=new GatewayRetirementDeletion();int calls=0,deletes=0;bool closed=false,absent=false;
            Action step=delegate{if(++calls==fault)throw new IOException("BOUNDARY");};
            Action close=delegate{step();closed=true;step();};
            bool failed=RetireFails(delegate{use.Run(delegate{step();},delegate{step();},step,delegate{step();deletes++;step();},close,delegate{step();Check(closed);absent=true;step();});});
            Check(failed==(fault>0));Check(deletes<=1);
            int before=deletes;Reject("GW_RETIRE_DELETE_USED",delegate{use.Run(delegate{},delegate{},delegate{},delegate{deletes++;},delegate{},delegate{});});Check(before==deletes);
            // Cleanup closes exact custody only; it cannot replay disposition.
            if(failed){closed=true;Check(deletes==before);}else Check(closed && absent && deletes==1);
        }
        RetirementFixture f=new RetirementFixture();
        ConstructorInfo[] ctors=typeof(NativeRetirementStopSession.NativeEffect).GetConstructors(BindingFlags.Instance|BindingFlags.Public|BindingFlags.NonPublic);Check(ctors.Length==1 && ctors[0].IsPrivate);
        // No generic epoch, fake backend or caller-supplied clock can obtain
        // the native capability. Rejection occurs before any native capture.
        RetirementStopAttempt fake=new RetirementStopAttempt(f,0);
        Reject("GW_RETIRE_STEP_NATIVE_SOURCE",delegate{fake.Reader.NativeRetireNext(null,null);});fake.Dispose();
        for(int frames=0;frames<=8;frames+=2)
        {
            RetirementStepEffects good=new RetirementStepEffects(f,frames);byte[] completed;
            GatewayRetirementSnapshot actual=GatewayRetirementStep.Run(good,f.Snapshot(good.Mask),(byte[])good.Journal.Clone(),f.Crypto,out completed);
            Check(good.Deletes==1 && good.Writes==2 && actual.Slot(frames/2).Entry==null);
            Check(GatewayRetirementJournal.Read(completed,f.Witness,f.Crypto).Frames==frames+2);
            Check(good.Events.IndexOf("flush-after")<good.Events.IndexOf("delete-before"));
            Check(good.Events.LastIndexOf("flush-after")>good.Events.IndexOf("close-after"));
            int calls=good.Calls;
            for(int fault=1;fault<=calls;fault++)
            {
                RetirementStepEffects bad=new RetirementStepEffects(f,frames){FaultAt=fault};byte[] original=(byte[])bad.Journal.Clone();GatewayRetirementSnapshot source=f.Snapshot(bad.Mask);byte[] ignored;
                Check(RetireFails(delegate{GatewayRetirementStep.Run(bad,source,original,f.Crypto,out ignored);}));
                Check(bad.Calls==fault && bad.Deletes<=1 && bad.Writes<=2);
                GatewayRetirementJournal prefix=GatewayRetirementJournal.Read(bad.Journal,f.Witness,f.Crypto);
                Check(prefix.Frames>=frames && prefix.Frames<=frames+2);
                // Every completed synthetic effect prefix is recoverable only
                // as historical HOLD, including uncertain close/disposition.
                Check(prefix.Plan.Classify(f.Snapshot(bad.Mask),prefix.Frames,f.Crypto)=="authenticated-evidence-prefix-hold");
            }
            foreach(string drift in new string[]{"clock","actor","journal","source"})
            {
                RetirementStepEffects bad=new RetirementStepEffects(f,frames);byte[] original=(byte[])bad.Journal.Clone();GatewayRetirementSnapshot source=f.Snapshot(bad.Mask);
                if(drift=="clock")bad.Expired=true;if(drift=="actor")bad.ActorBad=true;if(drift=="journal")bad.Journal[0]^=1;if(drift=="source")bad.Mask|=1<<(frames/2);byte[] ignored;
                Check(RetireFails(delegate{GatewayRetirementStep.Run(bad,source,original,f.Crypto,out ignored);}));Check(bad.Deletes==0 && bad.Writes==0);
            }
        }
        // An interrupted BEFORE is never a fresh deletion request. An all-
        // AFTER journal remains HOLD and cannot delete roots/locks/witness.
        foreach(int frontier in new int[]{1,3,5,7,9,10})
        {
            RetirementStepEffects bad=new RetirementStepEffects(f,frontier);byte[] ignored;
            Reject("GW_RETIRE_STEP_FRONTIER",delegate{GatewayRetirementStep.Run(bad,f.Snapshot(bad.Mask),bad.Journal,f.Crypto,out ignored);});Check(bad.Deletes==0 && bad.Writes==0);
        }
        f.Crypto.Cleared();
    }
    private static void RetirementResumeCases()
    {
        // The removal of a gateway whose build ended in this step goes on from
        // it, whether the leaf is still there or already gone.
        RetirementFixture f=new RetirementFixture();
        for(int frames=1;frames<=9;frames+=2)foreach(bool gone in new bool[]{false,true})
        {
            RetirementStepEffects go=new RetirementStepEffects(f,frames);if(gone)go.Mask|=1<<(frames/2);byte[] completed;
            GatewayRetirementSnapshot actual=GatewayRetirementStep.Run(go,f.Snapshot(go.Mask),(byte[])go.Journal.Clone(),f.Crypto,out completed,true);
            Check(go.Deletes==(gone?0:1) && go.Writes==1 && actual.Slot(frames/2).Entry==null && GatewayRetirementJournal.Read(completed,f.Witness,f.Crypto).Frames==frames+1);
            // A leaf of the next step that is missing too has another cause.
            if(frames<9){RetirementStepEffects bad=new RetirementStepEffects(f,frames);bad.Mask|=1<<(frames/2+1);byte[] ignored;Check(RetireFails(delegate{GatewayRetirementStep.Run(bad,f.Snapshot(bad.Mask),bad.Journal,f.Crypto,out ignored,true);}));Check(bad.Deletes==0 && bad.Writes==0);}
        }
        {RetirementStepEffects bad=new RetirementStepEffects(f,10);byte[] ignored;Reject("GW_RETIRE_STEP_FRONTIER",delegate{GatewayRetirementStep.Run(bad,f.Snapshot(bad.Mask),bad.Journal,f.Crypto,out ignored,true);});Check(bad.Deletes==0 && bad.Writes==0);}
        // Cut off at every single effect, then again at every effect of the
        // continuation: the next one always finishes the same step.
        for(int frames=0;frames<=9;frames++)
        {
            int goal=frames/2*2+2;byte[] ignored;RetirementStepEffects probe=new RetirementStepEffects(f,frames);GatewayRetirementStep.Run(probe,f.Snapshot(probe.Mask),(byte[])probe.Journal.Clone(),f.Crypto,out ignored,true);int calls=probe.Calls;
            for(int fault=1;fault<=calls;fault++)
            {
                RetirementStepEffects cut=new RetirementStepEffects(f,frames){FaultAt=fault};Check(RetireFails(delegate{GatewayRetirementStep.Run(cut,f.Snapshot(cut.Mask),(byte[])cut.Journal.Clone(),f.Crypto,out ignored,true);}));
                for(int again=fault%7+1;;again+=7)
                {
                    GatewayRetirementJournal left=GatewayRetirementJournal.Read(cut.Journal,f.Witness,f.Crypto);GatewayCompletionFrontier.Assert(Math.Min(9,left.Frames),left.Frames==10?1:Leaves(cut.Mask));if(left.Frames==goal)break;
                    cut.Calls=0;cut.FaultAt=again;RetireFails(delegate{GatewayRetirementStep.Run(cut,f.Snapshot(cut.Mask),(byte[])cut.Journal.Clone(),f.Crypto,out ignored,true);});
                }
                Check(cut.Deletes<=1 && cut.Mask==(1<<(goal/2))-1 && f.Plan.Classify(f.Snapshot(cut.Mask),goal,f.Crypto)=="authenticated-evidence-prefix-hold");
            }
        }
        // A journal whose last write was cut off counts for its whole frames.
        byte[][] journals=new byte[11][];journals[0]=GatewayRetirementJournal.Begin(f.Plan,f.Witness,f.Crypto);for(int i=1;i<=10;i++)journals[i]=GatewayRetirementJournal.Advance(journals[i-1],f.Witness,f.Crypto);
        SortedSet<int> cuts=new SortedSet<int>();for(int i=0;i<=journals[10].Length;i+=11)cuts.Add(i);for(int i=0;i<=10;i++)foreach(int near in new int[]{-1,0,1,2,3,4,5})if(journals[i].Length+near<=journals[10].Length)cuts.Add(journals[i].Length+near);
        foreach(int cut in cuts)
        {
            byte[] part=new byte[cut];Buffer.BlockCopy(journals[10],0,part,0,cut);int whole=-1,length=-1;while(whole<10 && journals[whole+1].Length<=cut)whole++;
            if(whole<0){Check(RetireFails(delegate{GatewayRetirementJournal.ReadPrefix(part,f.Witness,f.Crypto,out length);}));continue;}
            GatewayRetirementJournal read=GatewayRetirementJournal.ReadPrefix(part,f.Witness,f.Crypto,out length);Check(read.Frames==whole && length==journals[whole].Length && read.Plan.Digest==f.Plan.Digest);
            Check(RetireFails(delegate{GatewayRetirementJournal.Read(part,f.Witness,f.Crypto);})==(cut!=journals[whole].Length));
        }
        for(int i=0;i<10;i++)
        {
            int length;byte[] zeros=new byte[journals[i+1].Length];Buffer.BlockCopy(journals[i],0,zeros,0,journals[i].Length);Check(GatewayRetirementJournal.ReadPrefix(zeros,f.Witness,f.Crypto,out length).Frames==i && length==journals[i].Length);
            byte[] torn=(byte[])journals[i+1].Clone();torn[torn.Length-1]^=1;Check(GatewayRetirementJournal.ReadPrefix(torn,f.Witness,f.Crypto,out length).Frames==i && length==journals[i].Length);
            byte[] foreign=(byte[])journals[i+1].Clone();foreign[8]^=1;Check(RetireFails(delegate{int none;GatewayRetirementJournal.ReadPrefix(foreign,f.Witness,f.Crypto,out none);}));
        }
        Reject("GW_RETIRE_ARGUMENT",delegate{int none;GatewayRetirementJournal.ReadPrefix(journals[0],null,f.Crypto,out none);});
        f.Crypto.Cleared();
    }
    private static int Leaves(int mask){int left=0;for(int i=0;i<5;i++)if((mask&(1<<i))==0)left++;return left;}
}
