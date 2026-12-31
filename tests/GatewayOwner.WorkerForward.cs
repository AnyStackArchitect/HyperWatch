// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Text;
using System.Threading;
using HyperWatch.GatewayOwner;
internal static class GatewayWorkerForwardOffline
{
    private static int checks;
    private static void Check(bool value){checks++;if(!value)throw new Exception("OFFLINE_FORWARD_ASSERT_"+checks);}
    private static void Reject(Action effect){try{effect();}catch(OwnerFailure){checks++;return;}throw new Exception("OFFLINE_FORWARD_EXPECTED_DENIAL");}
    private static readonly string Nonce=new string('d',64),Sid="S-1-5-21-1001-2002-3003-1004";
    private static OwnerBinding Binding(){return new OwnerBinding("22222222-2222-4222-8222-222222222222",Sid,new string('a',40),new string('b',40),new string('c',64));}
    private static byte[] Status(string state,int control,int sequence){OwnerBinding b=Binding();return Encoding.UTF8.GetBytes("{\"bundleSha256\":\""+b.BundleSha256+"\",\"controlSequence\":"+control+",\"gatewayVerified\":false,\"guestSessionVerified\":false,\"installationId\":\""+b.InstallationId+"\",\"kind\":\"managed-gateway-supervisor\",\"packageVersion\":\"1.3.7\",\"schemaVersion\":9,\"session\":\""+Nonce+"\",\"sourceCommit\":\""+b.SourceCommit+"\",\"sourceTree\":\""+b.SourceTree+"\",\"state\":\""+state+"\",\"statusSequence\":"+sequence+",\"webCertificateSha256\":\""+new string('f',64)+"\",\"windowsOwnerSid\":\""+Sid+"\"}\n");}
    private sealed class Request:IPipeRequest {internal int Count;public bool Ready(int milliseconds){return true;}public int End(){return Count;}public void Cancel(){}public void Dispose(){}}
    private sealed class Driver:IPipeDriver
    {
        internal readonly Queue<byte[]> Data=new Queue<byte[]>();internal int Writes,Reads;private byte[] held;internal bool Closed;
        public IPipeRequest Begin(bool write,byte[] buffer,int count){
            if(write){Writes++;return new Request{Count=count};}
            Reads++;if(held==null){if(Data.Count==0)return new Request{Count=0};held=Data.Dequeue();}
            int size=Math.Min(count,held.Length);Buffer.BlockCopy(held,0,buffer,0,size);byte[] next=new byte[held.Length-size];Buffer.BlockCopy(held,size,next,0,next.Length);held=next.Length==0?null:next;return new Request{Count=size};
        }
        public void Close(){Closed=true;}
    }
    private sealed class Fixture:IDisposable
    {
        internal readonly Driver Input=new Driver(),Output=new Driver();internal readonly BoundedPipe Stdin,Stdout;internal readonly WorkerProtocol Protocol;internal readonly WorkerConversation Conversation;
        internal Fixture(Action fence){Stdin=new BoundedPipe(Input);Stdout=new BoundedPipe(Output);Protocol=new WorkerProtocol(Binding(),Nonce);Conversation=new WorkerConversation(Protocol,Stdin,Stdout,delegate{return 0;},fence);Output.Data.Enqueue(Status("running-unverified",0,1));}
        public void Dispose(){Stdin.CancelAndClose();Stdout.CancelAndClose();Check(Input.Closed && Output.Closed);}
    }
    public static int Main(string[] args)
    {
        if(args.Length!=1 || args[0]!="--offline")return 2;
        try{
            int roots=BoundedPipe.RetainedCount;
            for(int stage=1;stage<=5;stage++){
                int calls=0,denyAt=stage;
                using(Fixture f=new Fixture(delegate{if(++calls>=denyAt)throw new OwnerFailure("SYNTHETIC_DEAD_CAPTURED_ADMISSION");})){
                    Reject(delegate{f.Conversation.Exchange("start");});Check(f.Protocol.State=="faulted");Check(f.Input.Writes==(stage<=2?0:1));
                    Reject(delegate{f.Conversation.StartupReceipt();});Check(calls>=denyAt);
                }
            }
            for(int stage=6;stage<=7;stage++){
                int calls=0,denyAt=stage;using(Fixture f=new Fixture(delegate{if(++calls>=denyAt)throw new OwnerFailure("SYNTHETIC_DEAD_CAPTURED_ADMISSION");})){
                    f.Conversation.Exchange("start");Check(f.Input.Writes==1);Reject(delegate{f.Conversation.StartupReceipt();});Check(f.Input.Writes==1);
                }
            }
            using(ManualResetEvent beforeWrite=new ManualResetEvent(false))using(ManualResetEvent proceed=new ManualResetEvent(false)){
                int calls=0;bool dead=false;Exception failure=null;
                using(Fixture f=new Fixture(delegate{if(++calls==7){beforeWrite.Set();proceed.WaitOne();}if(dead)throw new OwnerFailure("SYNTHETIC_REVOKED");})){
                    f.Conversation.Exchange("start");Check(f.Protocol.State=="running");calls=5;
                    Thread heartbeat=new Thread(delegate(){try{f.Conversation.Exchange("heartbeat");}catch(Exception error){failure=error;}});heartbeat.Start();
                    try{Check(beforeWrite.WaitOne(3000));dead=true;}finally{proceed.Set();}
                    Check(heartbeat.Join(3000) && failure is OwnerFailure && f.Input.Writes==1 && f.Protocol.State=="faulted");
                }
            }
            bool revoked=false;using(Fixture f=new Fixture(delegate{if(revoked)throw new OwnerFailure("SYNTHETIC_REVOKED");})){
                f.Conversation.Exchange("start");revoked=true;f.Output.Data.Enqueue(Status("stopped",1,2));f.Conversation.Exchange("stop");
                Check(f.Input.Writes==2 && f.Protocol.State=="stopped" && !f.Protocol.LinuxStopProven);
            }
            int delayed=0;using(Fixture f=new Fixture(delegate{if(++delayed==2)Thread.Sleep(1100);})){
                Reject(delegate{f.Conversation.Exchange("start");});Check(f.Input.Writes==0 && f.Protocol.State=="faulted");
            }
            foreach(bool expire in new bool[]{false,true})using(ManualResetEvent admitted=new ManualResetEvent(false)){
                int calls=0;bool dead=false;Exception failure=null;
                using(Fixture f=new Fixture(delegate{if(Interlocked.Increment(ref calls)==1)admitted.Set();if(dead)throw new OwnerFailure("SYNTHETIC_REVOKED");})){
                    object gate=typeof(BoundedPipe).GetField("gate",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic).GetValue(f.Stdin);
                    Thread queued=new Thread(delegate(){try{f.Conversation.Exchange("start");}catch(Exception error){failure=error;}});
                    Monitor.Enter(gate);try{queued.Start();Check(admitted.WaitOne(3000));Thread.Sleep(expire?1100:100);dead=true;}finally{Monitor.Exit(gate);}
                    Check(queued.Join(3000) && failure is OwnerFailure && f.Input.Writes==0 && f.Protocol.State=="faulted");
                }
            }
            Fixture reentrant=null;int closeCalls=0;
            using(reentrant=new Fixture(delegate{if(++closeCalls==2)reentrant.Stdin.CancelAndClose();})){
                Reject(delegate{reentrant.Conversation.Exchange("start");});Check(reentrant.Input.Closed && reentrant.Input.Writes==0 && reentrant.Protocol.State=="faulted");
            }
            Check(BoundedPipe.RetainedCount==roots);
            Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_WORKER_FORWARD_FENCE_ONLY\",\"checks\":"+checks+",\"actualNamedPipeOpened\":false,\"nativeOwnerOpened\":false,\"platformChanged\":false}");return 0;
        }catch(Exception error){Console.Error.WriteLine(error);return 2;}
    }
}
