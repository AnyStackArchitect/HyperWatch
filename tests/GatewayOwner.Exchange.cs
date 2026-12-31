// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Reflection;
using System.Threading;
using HyperWatch.GatewayOwner;
internal static class GatewayExchangeOffline
{
    private static int checks;
    private static void Check(bool value){checks++;if(!value)throw new Exception("CHECK_"+checks);}
    private static bool Fails(Action action){try{action();return false;}catch(OwnerFailure){return true;}}
    private sealed class Request : IPipeRequest
    {
        internal bool Complete=true;internal int Count;internal bool EndBad;internal byte[] Buffer;
        public bool Ready(int timeout){return Complete;}
        public int End(){if(!Complete || EndBad)throw new OwnerFailure("TEST_END");return Count;}
        public void Cancel(){}
        public void Dispose(){if(!Complete)throw new OwnerFailure("TEST_PENDING");}
    }
    private sealed class Driver : IPipeDriver
    {
        internal readonly Queue<byte[]> Data=new Queue<byte[]>();internal byte[] Written;internal bool Closed,BeginBad,EndBad;internal int CloseFaults;internal Request Next;private byte[] remainder;
        public IPipeRequest Begin(bool write,byte[] buffer,int count)
        {
            if(BeginBad)throw new OwnerFailure("TEST_BEGIN");if(Next!=null){Request result=Next;Next=null;result.Buffer=buffer;return result;}
            if(write){Written=new byte[count];Buffer.BlockCopy(buffer,0,Written,0,count);return new Request{Count=count,EndBad=EndBad};}
            if(remainder==null && Data.Count==0)return new Request{Count=0,EndBad=EndBad};
            byte[] value=remainder??Data.Dequeue();int length=Math.Min(count,value.Length);Buffer.BlockCopy(value,0,buffer,0,length);
            remainder=length==value.Length?null:new byte[value.Length-length];if(remainder!=null)Buffer.BlockCopy(value,length,remainder,0,remainder.Length);return new Request{Count=length,EndBad=EndBad};
        }
        public void Close(){if(CloseFaults-->0)throw new OwnerFailure("TEST_CLOSE");Closed=true;}
    }
    private static byte[] Held(GatewayExchangeCapture value){return (byte[])typeof(GatewayExchangeCapture).GetField("request",BindingFlags.NonPublic|BindingFlags.Instance).GetValue(value);}
    internal static int Run()
    {
        int roots=BoundedPipe.RetainedCount;checks=0;

        foreach(bool expired in new bool[]{false,true}){
            long clock=0;int effects=0;Action run=delegate{GatewayExchangeSubmission.Run(new GatewayExchangeDeadline(delegate{return clock;},5000),delegate{},delegate{clock=expired?5000:4999;return new IntPtr(42);},delegate(IntPtr handle){Check(handle==new IntPtr(42));effects++;});};
            if(expired)Check(Fails(run));else run();Check(effects==(expired?0:1));
            clock=0;effects=0;run=delegate{GatewayImportSubmission.Run(new GatewayImportDeadline(delegate{return clock;}),delegate{},delegate{clock=expired?180000:179999;return new IntPtr(42);},delegate(IntPtr handle){Check(handle==new IntPtr(42));effects++;});};
            if(expired)Check(Fails(run));else run();Check(effects==(expired?0:1));
        }
        // Captured forward denial before or after packet IO can never return
        // an ACK. Actual pipe drivers/drains are fakes; no native owner starts.
        for(int deny=1;deny<=6;deny++){
            int calls=0,at=deny;Driver stdin=new Driver(),stdout=new Driver(),stderr=new Driver();stdout.Data.Enqueue(new byte[]{1});
            GatewayExchangeCapture guarded=new GatewayExchangeCapture(new BoundedPipe(stdin),new BoundedPipe(stdout),new BoundedPipe(stderr),new byte[]{9},1024,delegate(Thread thread){thread.Start();},delegate{if(++calls>=at)throw new OwnerFailure("SYNTHETIC_CORE_LOSS");});
            Check(Fails(delegate{guarded.Collect(new GatewayExchangeDeadline(delegate{return 0;},5000),delegate(int ms){return 0;},delegate{return 0;});}));
            Check((stdin.Written!=null)==(deny>3));guarded.CancelAndJoin();Check(stdin.Closed && stdout.Closed && stderr.Closed);
        }
        foreach(bool expire in new bool[]{false,true})using(ManualResetEvent admitted=new ManualResetEvent(false)){
            Driver stdin=new Driver(),stdout=new Driver(),stderr=new Driver();BoundedPipe input=new BoundedPipe(stdin);long now=0;int calls=0;bool dead=false;Exception failure=null;
            GatewayExchangeCapture guarded=new GatewayExchangeCapture(input,new BoundedPipe(stdout),new BoundedPipe(stderr),new byte[]{9},1024,delegate(Thread thread){thread.Start();},delegate{if(++calls==2)admitted.Set();if(dead)throw new OwnerFailure("SYNTHETIC_CORE_LOSS");});
            object gate=typeof(BoundedPipe).GetField("gate",BindingFlags.Instance|BindingFlags.NonPublic).GetValue(input);
            Thread queued=new Thread(delegate(){try{guarded.Collect(new GatewayExchangeDeadline(delegate{return now;},5000),delegate(int ms){return 0;},delegate{return 0;});}catch(Exception error){failure=error;}});
            Monitor.Enter(gate);try{queued.Start();Check(admitted.WaitOne(3000));Thread.Sleep(100);if(expire)now=5000;else dead=true;}finally{Monitor.Exit(gate);}
            Check(queued.Join(3000) && failure is OwnerFailure && stdin.Written==null);guarded.CancelAndJoin();
        }

        foreach(int maximum in new int[]{5000,10000})
        {
            long now=0;GatewayExchangeDeadline age=new GatewayExchangeDeadline(delegate{return now;},maximum);Check(age.Remaining()==maximum);Check(age.TransferRemaining()==Math.Min(maximum,8500));now=maximum-1;Check(age.Remaining()==1);now=maximum;Check(Fails(delegate{age.Remaining();}));now=0;Check(Fails(delegate{age.Remaining();}));
        }
        Check(Fails(delegate{new GatewayExchangeDeadline(delegate{return 0;},6000);}));Check(Fails(delegate{new GatewayExchangeDeadline(delegate{return -1;},5000);}));Check(Fails(delegate{new GatewayExchangeDeadline(delegate{return 10000;},10000);}));
        foreach(int bound in new int[]{1024,4097})foreach(string mode in new string[]{"pass","empty","max","overflow","stderr","exit","wait","late-wait","backwards","late-exit","write-begin","write-end","read-end","close-fault"})
        {
            long now=0;Driver input=new Driver(),output=new Driver(),error=new Driver();
            int size=mode=="empty"?0:mode=="max"?bound:mode=="overflow"?bound+1:15;if(size>0)output.Data.Enqueue(new byte[size]);if(mode=="stderr")error.Data.Enqueue(new byte[]{99});
            input.BeginBad=mode=="write-begin";input.EndBad=mode=="write-end";output.EndBad=mode=="read-end";input.CloseFaults=mode=="close-fault"?1:0;
            byte[] original=new byte[]{5,6,7};GatewayExchangeCapture capture=new GatewayExchangeCapture(new BoundedPipe(input),new BoundedPipe(output),new BoundedPipe(error),original,bound);byte[] retained=Held(capture);original[0]=99;byte[] received=null;
            bool failed=Fails(delegate{received=capture.Collect(new GatewayExchangeDeadline(delegate{return now;},5000),delegate(int wait){if(mode=="late-wait")now=5000;if(mode=="backwards")now=-1;return mode=="wait"?258u:0u;},delegate{if(mode=="late-exit")now=5000;return mode=="exit"?1u:0u;});});
            Check(failed!=(mode=="pass" || mode=="empty" || mode=="max"));if(!failed)Check(received.Length==size);
            Check(retained[0]==5);capture.CancelAndJoin();Check(input.Closed && output.Closed && error.Closed);Check(Held(capture)==null);foreach(byte b in retained)Check(b==0);capture.CancelAndJoin();
            Check(Fails(delegate{capture.Collect(new GatewayExchangeDeadline(delegate{return 0;},5000),delegate(int ms){return 0;},delegate{return 0;});}));
        }
        // A failed Linux initialization names its reason. No other output is recorded.
        foreach(string[] item in new string[][]{
            new string[]{"{\"state\":\"initialization-blocked\",\"reason\":\"startup-deadline\"}\n","GW_EXCHANGE_EXIT_00000002_STARTUP_DEADLINE"},
            new string[]{"{\"state\":\"initialization-blocked\",\"reason\":\""+new String('a',64)+"\"}\n","GW_EXCHANGE_EXIT_00000002_"+new String('A',64)},
            new string[]{"{\"state\":\"initialization-blocked\",\"reason\":\""+new String('a',65)+"\"}\n","GW_EXCHANGE_EXIT_00000002"},
            new string[]{"{\"state\":\"initialization-blocked\",\"reason\":\"Private value\"}\n","GW_EXCHANGE_EXIT_00000002"},
            new string[]{"{\"state\":\"initialization-blocked\",\"reason\":\"late\"}\nmore\n","GW_EXCHANGE_EXIT_00000002"},
            new string[]{"","GW_EXCHANGE_EXIT_00000002"}})
        {
            Driver reasonIn=new Driver(),reasonOut=new Driver(),reasonErr=new Driver();if(item[0].Length>0)reasonOut.Data.Enqueue(System.Text.Encoding.ASCII.GetBytes(item[0]));
            GatewayExchangeCapture blocked=new GatewayExchangeCapture(new BoundedPipe(reasonIn),new BoundedPipe(reasonOut),new BoundedPipe(reasonErr),new byte[]{9},1024);string recorded=null;
            try{blocked.Collect(new GatewayExchangeDeadline(delegate{return 0;},5000),delegate(int wait){return 0u;},delegate{return 2u;});}catch(OwnerFailure failure){recorded=GatewayNativeEvidence.FailureCode(failure);}
            Check(recorded==item[1]);blocked.CancelAndJoin();
        }
        // A timed-out input still owns the exact private request. Neither a
        // failed cancellation nor an attempted cleanup may erase it early.
        Driver heldInput=new Driver();Request pending=new Request{Complete=false};heldInput.Next=pending;
        Driver heldOutput=new Driver(),heldError=new Driver();GatewayExchangeCapture held=new GatewayExchangeCapture(new BoundedPipe(heldInput),new BoundedPipe(heldOutput),new BoundedPipe(heldError),new byte[]{42},1024);byte[] packet=Held(held);
        long elapsed=4999;Check(Fails(delegate{held.Collect(new GatewayExchangeDeadline(delegate{return elapsed;},5000),delegate(int ms){return 0;},delegate{return 0;});}));
        Check(Fails(delegate{held.CancelAndJoin();}));Check(packet[0]==42 && Object.ReferenceEquals(packet,pending.Buffer) && Held(held)!=null);pending.Complete=true;held.CancelAndJoin();Check(packet[0]==0 && Held(held)==null);Check(BoundedPipe.RetainedCount==roots);
        foreach(int failAt in new int[]{1,2})foreach(bool after in new bool[]{false,true})
        {
            int starts=0;Driver stdin=new Driver(),stdout=new Driver(),stderr=new Driver();GatewayExchangeCapture capture=new GatewayExchangeCapture(new BoundedPipe(stdin),new BoundedPipe(stdout),new BoundedPipe(stderr),new byte[]{77},1024,delegate(Thread thread){starts++;if(starts==failAt && !after)throw new Exception("START");thread.Start();if(starts==failAt)throw new Exception("START_AFTER");});byte[] owned=Held(capture);
            Check(Fails(delegate{capture.Collect(new GatewayExchangeDeadline(delegate{return 0;},5000),delegate(int ms){return 0;},delegate{return 0;});}));Check(stdin.Written==null);capture.CancelAndJoin();Check(Held(capture)==null && owned[0]==0 && stdin.Closed && stdout.Closed && stderr.Closed);capture.CancelAndJoin();
        }
        int reads=0;Driver finalIn=new Driver(),finalOut=new Driver(),finalErr=new Driver();finalOut.Data.Enqueue(new byte[]{1});GatewayExchangeCapture final=new GatewayExchangeCapture(new BoundedPipe(finalIn),new BoundedPipe(finalOut),new BoundedPipe(finalErr),new byte[]{1},1024);
        final.Collect(new GatewayExchangeDeadline(delegate{reads++;return 0;},5000),delegate(int ms){return 0;},delegate{return 0;});final.CancelAndJoin();
        int seen=0;Driver lateIn=new Driver(),lateOut=new Driver(),lateErr=new Driver();lateOut.Data.Enqueue(new byte[]{1});GatewayExchangeCapture late=new GatewayExchangeCapture(new BoundedPipe(lateIn),new BoundedPipe(lateOut),new BoundedPipe(lateErr),new byte[]{1},1024);
        Check(Fails(delegate{late.Collect(new GatewayExchangeDeadline(delegate{return ++seen==reads?5000:0;},5000),delegate(int ms){return 0;},delegate{return 0;});}));late.CancelAndJoin();Check(BoundedPipe.RetainedCount==roots);
        return checks;
    }
}
