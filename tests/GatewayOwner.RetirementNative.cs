// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Linq;
using System.Diagnostics;
using System.Collections.Generic;
using System.Threading;
using System.Runtime.Serialization;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private sealed class RetirementPreparationBackend : IRetirementPreparationBackend
    {
        internal readonly RetirementFixture Fixture;internal readonly ImportJournalStream File=new ImportJournalStream();internal GatewayRetirementSnapshot Snapshot;
        internal readonly List<string> Events=new List<string>();internal int FaultAt,Creates,Flushes,CloseFailures,CloseAfterFailures,Captures,DriftAt;internal bool Closed,VerifyBad,ReadBad,Preparing=true;internal Action Drift;internal ManualResetEvent Entered,Release;
        internal RetirementPreparationBackend(RetirementFixture fixture){Fixture=fixture;Snapshot=fixture.Snapshot(0);}
        public bool Preparation{get{return Preparing;}}
        private void Step(string name){Events.Add(name);if(Events.Count==FaultAt)throw new IOException("SYNTHETIC-PREP-"+name);}
        public GatewayRetirementSnapshot Capture(){if(Closed)throw new IOException("CLOSED");Step("capture-before");if(++Captures==DriftAt && Drift!=null)Drift();Step("capture-after");return Snapshot;}
        public Stream CreateInitial(GatewayRetirementPlan plan,byte[] image)
        {Step("create-before");if(!Preparing || File.Length!=0)throw new OwnerFailure("GW_TEST_COLLISION");Check(plan.Digest==Fixture.Plan.Digest);Creates++;Step("create-after");if(Entered!=null){Entered.Set();if(!Release.WaitOne(5000))throw new Exception("PREP_TIMEOUT");}return File;}
        public void FlushInitial(){Step("flush-before");Flushes++;Step("flush-after");}
        public void VerifyInitial(byte[] expected){Step("verify-before");if(VerifyBad || !GatewayImportAttemptLog.Equal(expected,File.ToArray()))throw new IOException("READBACK");Step("verify-after");}
        public byte[] ReadJournal(){Step("read-before");byte[] bytes=File.ToArray();if(ReadBad && bytes.Length>0)bytes[0]^=1;Step("read-after");return bytes;}
        public void Dispose(){if(Closed)return;Step("close-before");if(CloseFailures-->0)throw new IOException("CLOSE");File.Dispose();Closed=true;if(CloseAfterFailures-->0)throw new IOException("CLOSE-AFTER");Step("close-after");}
    }
    private static void RetirementStreamCases()
    {
        byte[] expected={1,2,3},input={0,1,2,3,0};byte[] copy=GatewayRetirementInitialUse.Copy(expected,input,1,3);input[1]=9;Check(copy[0]==1);
        foreach(int offset in new int[]{-1,4,Int32.MaxValue})Reject("GW_RETIRE_NATIVE_BYTES",delegate{GatewayRetirementInitialUse.Copy(expected,input,offset,3);});
        Reject("GW_RETIRE_NATIVE_BYTES",delegate{GatewayRetirementInitialUse.Copy(expected,null,0,3);});Reject("GW_RETIRE_NATIVE_BYTES",delegate{GatewayRetirementInitialUse.Copy(expected,expected,0,2);});
        for(int fail=0;fail<6;fail++)
        {GatewayRetirementInitialUse use=new GatewayRetirementInitialUse();Action[] steps={use.Create,use.Write,use.CompleteWrite,use.Flush,use.CompleteFlush};for(int i=0;i<Math.Min(fail,5);i++)steps[i]();Check(use.Flushed==(fail==5));if(fail<5){for(int i=fail+1;i<5;i++)Reject("GW_RETIRE_NATIVE_USED",steps[i]);}if(fail>0)Reject("GW_RETIRE_NATIVE_USED",steps[0]);}
        object gate=new object();bool closed=false;GatewayRetirementInitialUse state=new GatewayRetirementInitialUse();state.Create();MemoryStream file=new MemoryStream();int writes=0;
        GatewayRetirementGuardedStream stream=new GatewayRetirementGuardedStream(gate,file,delegate(byte[] b,int o,int n){byte[] bytes=GatewayRetirementInitialUse.Copy(expected,b,o,n);state.Write();writes++;file.Write(bytes,0,bytes.Length);state.CompleteWrite();},delegate{state.Flush();state.CompleteFlush();},delegate{closed=true;file.Dispose();},delegate{return closed;},delegate{return state.Flushed;},delegate{return state.Writable;});
        foreach(long n in new long[]{-1,1,1000000000}){Reject("GW_RETIRE_NATIVE_POSITION",delegate{stream.Position=n;});Reject("GW_RETIRE_NATIVE_POSITION",delegate{stream.Seek(n,SeekOrigin.Begin);});}Check(writes==0 && file.Length==0);
        file.Position=100;Reject("GW_RETIRE_NATIVE_POSITION",delegate{stream.Write(expected,0,expected.Length);});Check(writes==0 && file.Length==0);file.Position=0;
        file.SetLength(1);Reject("GW_RETIRE_NATIVE_POSITION",delegate{stream.Write(expected,0,expected.Length);});Check(writes==0);file.SetLength(0);
        Reject("GW_RETIRE_NATIVE_UNFLUSHED",delegate{stream.Read(new byte[1],0,1);});Reject("GW_RETIRE_NATIVE_READONLY",delegate{stream.SetLength(1);});
        stream.Write(expected,0,3);Check(writes==1);Reject("GW_RETIRE_NATIVE_USED",delegate{stream.Write(expected,0,3);});stream.Flush();stream.Position=0;byte[] result=new byte[3];Check(stream.Read(result,0,3)==3 && GatewayImportAttemptLog.Equal(expected,result));
        Reject("GW_RETIRE_NATIVE_POSITION",delegate{stream.Seek(1,SeekOrigin.End);});stream.Dispose();Reject("GW_RETIRE_NATIVE_CLOSED",delegate{stream.Flush();});stream.Dispose();
        foreach(bool streamClose in new bool[]{false,true})using(ManualResetEvent entered=new ManualResetEvent(false))using(ManualResetEvent release=new ManualResetEvent(false))using(ManualResetEvent done=new ManualResetEvent(false))
        {
            object mutex=new object();MemoryStream output=new MemoryStream();bool disposed=false;Exception error=null;
            GatewayRetirementGuardedStream guarded=new GatewayRetirementGuardedStream(mutex,output,delegate(byte[] b,int o,int n){entered.Set();if(!release.WaitOne(5000))throw new Exception("WRITE_TIMEOUT");Check(!disposed);output.Write(b,o,n);},delegate{},delegate{disposed=true;output.Dispose();},delegate{return disposed;},delegate{return false;},delegate{return true;});
            Thread write=new Thread(delegate(){try{guarded.Write(expected,0,3);}catch(Exception e){error=e;}});write.Start();Check(entered.WaitOne(5000));
            Thread close=new Thread(delegate(){try{if(streamClose)guarded.Dispose();else lock(mutex){disposed=true;output.Dispose();}}catch(Exception e){error=e;}finally{done.Set();}});close.Start();Check(!done.WaitOne(20));release.Set();Check(write.Join(5000) && close.Join(5000) && error==null && disposed);Reject("GW_RETIRE_NATIVE_CLOSED",delegate{guarded.Write(expected,0,3);});
        }
        Stopwatch age=Stopwatch.StartNew();int effects=0;GatewayRetirementEffect.Fence(delegate{effects++;},age);Check(effects==1);
        Reject("GW_TEST_ACTOR",delegate{GatewayRetirementEffect.Fence(delegate{throw new OwnerFailure("GW_TEST_ACTOR");},age);});
        Reject("GW_PUBLICATION_PROOF_EXPIRED",delegate{GatewayRetirementEffect.Fence(delegate{age.Stop();},age);});
    }
    private static void RetirementNativeCases()
    {
        RetirementStreamCases();string acl=new string('a',64);GatewayRetirementFileBinding.Assert(RetireId(100),RetireId(100),acl,acl);Check(true);Reject("GW_RETIRE_NATIVE_DRIFT",delegate{GatewayRetirementFileBinding.Assert(RetireId(100),RetireId(101),acl,acl);});Reject("GW_RETIRE_NATIVE_DRIFT",delegate{GatewayRetirementFileBinding.Assert(RetireId(100),RetireId(100),acl,new string('b',64));});
        for(int failure=-1;failure<7;failure++)foreach(bool after in new bool[]{false,true})
        {
            List<int> order=new List<int>();bool[] owned=new bool[7],opened=new bool[7];Action<int> acquire=delegate(int i){owned[i]=true;order.Add(i);if(i==failure && !after)throw new IOException("BEFORE");opened[i]=true;if(i==failure && after)throw new IOException("AFTER");};
            bool failed=RetireFails(delegate{GatewayRetirementAcquisition.Acquire(delegate{acquire(0);},delegate(int i){acquire(i+1);},delegate{acquire(6);});});Check(failed==(failure>=0));int count=failure<0?7:failure+1;Check(order.SequenceEqual(Enumerable.Range(0,count)));
            for(int i=0;i<7;i++){Check(owned[i]==(i<count));Check(opened[i]==(i<count && !(i==failure && !after)));}for(int i=6;i>=0;i--)if(owned[i])owned[i]=false;Check(owned.All(x=>!x));
        }
        GatewayRetirementNativeFacts.File(0,1,0,0,true);GatewayRetirementNativeFacts.File(0,1,3,3,false);Check(true);
        foreach(uint attributes in new uint[]{0x10,0x400,0x410})Reject("GW_RETIRE_NATIVE_FILE",delegate{GatewayRetirementNativeFacts.File(attributes,1,1,4,false);});
        foreach(uint links in new uint[]{0,2,UInt32.MaxValue})Reject("GW_RETIRE_NATIVE_FILE",delegate{GatewayRetirementNativeFacts.File(0,links,1,4,false);});
        foreach(long length in new long[]{-1,0,5,Int64.MaxValue})Reject("GW_RETIRE_NATIVE_FILE",delegate{GatewayRetirementNativeFacts.File(0,1,length,4,false);});Reject("GW_RETIRE_NATIVE_FILE",delegate{GatewayRetirementNativeFacts.File(0,1,1,4,true);});
        foreach(int error in new int[]{0,3,5,32})Reject("GW_RETIRE_NATIVE_ABSENCE",delegate{GatewayRetirementNativeFacts.Missing(error);});Check(GatewayRetirementNativeFacts.Missing(2));
        // Pure constructor/mode guard only: never call this synthetic store's
        // Read/Dispose or a native capture; no handle or platform effect exists.
        NativeGatewayStore synthetic=(NativeGatewayStore)FormatterServices.GetUninitializedObject(typeof(NativeGatewayStore));NativeRetirementBackend readonlyBackend=new NativeRetirementBackend(synthetic,false);
        Reject("GW_RETIRE_NATIVE_READONLY",delegate{readonlyBackend.CreateInitial(null,null);});readonlyBackend.Dispose();
        RetirementFixture fixture=new RetirementFixture();RetirementPreparationBackend good=new RetirementPreparationBackend(fixture);GatewayRetirementPreparation preparation=new GatewayRetirementPreparation(good,fixture.Crypto);preparation.Preserve();Check(preparation.State=="prepared-retirement-journal-hold" && good.Creates==1 && good.Flushes==1);int boundaries=good.Events.Count;Reject("GW_RETIRE_PREP_USED",preparation.Preserve);preparation.Dispose();Check(good.Closed);
        for(int fault=1;fault<=boundaries;fault++){RetirementPreparationBackend backend=new RetirementPreparationBackend(fixture){FaultAt=fault};GatewayRetirementPreparation p=new GatewayRetirementPreparation(backend,fixture.Crypto);Reject("GW_RETIRE_PREP_BLOCKED",p.Preserve);Check(!backend.Closed);Reject("GW_RETIRE_PREP_USED",p.Preserve);backend.FaultAt=0;p.Dispose();Check(backend.Closed);}
        foreach(string fault in new string[]{"write-before","write-partial","write-after","read-before","read-zero","read-after","read-tamper","verify","readback"})
        {RetirementPreparationBackend backend=new RetirementPreparationBackend(fixture){VerifyBad=fault=="verify",ReadBad=fault=="readback"};backend.File.Fault=fault;GatewayRetirementPreparation p=new GatewayRetirementPreparation(backend,fixture.Crypto);Reject("GW_RETIRE_PREP_BLOCKED",p.Preserve);Check(!backend.Closed);p.Dispose();Check(backend.Closed);}
        foreach(bool after in new bool[]{false,true}){RetirementPreparationBackend backend=new RetirementPreparationBackend(fixture);GatewayRetirementPreparation p=new GatewayRetirementPreparation(backend,fixture.Crypto);p.Preserve();if(after)backend.CloseAfterFailures=1;else backend.CloseFailures=1;Check(RetireFails(p.Dispose));Reject("GW_RETIRE_PREP_BLOCKED",delegate{string ignored=p.State;});p.Dispose();Check(backend.Closed);}
        RetirementPreparationBackend collision=new RetirementPreparationBackend(fixture);collision.File.Write(new byte[]{1},0,1);GatewayRetirementPreparation collisionPrep=new GatewayRetirementPreparation(collision,fixture.Crypto);Reject("GW_RETIRE_PREP_BLOCKED",collisionPrep.Preserve);Check(collision.Creates==0 && collision.File.ToArray().Length==1);collisionPrep.Dispose();
        RetirementPreparationBackend wrongMode=new RetirementPreparationBackend(fixture){Preparing=false};int protects=fixture.Crypto.Protects;GatewayRetirementPreparation wrong=new GatewayRetirementPreparation(wrongMode,fixture.Crypto);Reject("GW_RETIRE_PREP_BLOCKED",wrong.Preserve);Check(wrongMode.Events.Count==0 && fixture.Crypto.Protects==protects && wrongMode.Creates==0);wrong.Dispose();
        for(int missing=0;missing<5;missing++){RetirementPreparationBackend backend=new RetirementPreparationBackend(fixture){Snapshot=fixture.Snapshot(1<<missing)};GatewayRetirementPreparation p=new GatewayRetirementPreparation(backend,fixture.Crypto);Reject("GW_RETIRE_PREP_BLOCKED",p.Preserve);Check(backend.Creates==0);p.Dispose();}
        for(int at=2;at<=good.Captures;at++){RetirementPreparationBackend backend=new RetirementPreparationBackend(fixture){DriftAt=at};backend.Drift=delegate{backend.Snapshot=fixture.Snapshot(1);};GatewayRetirementPreparation p=new GatewayRetirementPreparation(backend,fixture.Crypto);Reject("GW_RETIRE_PREP_BLOCKED",p.Preserve);p.Dispose();Check(backend.Closed);}
        using(ManualResetEvent entered=new ManualResetEvent(false))using(ManualResetEvent release=new ManualResetEvent(false))using(ManualResetEvent done=new ManualResetEvent(false))
        {
            RetirementPreparationBackend backend=new RetirementPreparationBackend(fixture){Entered=entered,Release=release};GatewayRetirementPreparation p=new GatewayRetirementPreparation(backend,fixture.Crypto);Exception error=null;
            Thread write=new Thread(delegate(){try{p.Preserve();}catch(Exception e){error=e;}});write.Start();Check(entered.WaitOne(5000));Thread close=new Thread(delegate(){try{p.Dispose();}catch(Exception e){error=e;}finally{done.Set();}});close.Start();Check(!done.WaitOne(20));release.Set();Check(write.Join(5000) && close.Join(5000) && error==null && backend.Closed);
        }
        fixture.Crypto.Cleared();
    }
}
