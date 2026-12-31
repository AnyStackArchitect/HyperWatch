// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Threading;
using HyperWatch.GatewayOwner;
internal static class GatewayChildLaunchOffline
{
    private static int checks;
    private static void Check(bool value){checks++;if(!value)throw new Exception("OFFLINE_LAUNCH_ASSERTION");}
    private static void Reject(Action action){try{action();}catch(OwnerFailure){checks++;return;}throw new Exception("OFFLINE_LAUNCH_EXPECTED_REJECTION");}
    public static int Main(string[] args)
    {
        if(args.Length>0 && args[0]=="--quote"){
            Console.WriteLine(args.Length-1);for(int i=1;i<args.Length;i++)Console.WriteLine(Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(args[i])));return 0;
        }
        if(args.Length!=1 || args[0]!="--offline")return 2;
        try{
            GatewayLaunchGate gate=new GatewayLaunchGate();
            using(GatewayChildLaunch first=gate.Enter()){Check(Monitor.IsEntered(gate.Sync));using(GatewayChildLaunch second=gate.Enter())Check(Monitor.IsEntered(gate.Sync));Check(Monitor.IsEntered(gate.Sync));}
            Check(!Monitor.IsEntered(gate.Sync));
            foreach(bool fault in new bool[]{false,true}){
                using(ManualResetEvent attempted=new ManualResetEvent(false))using(ManualResetEvent acquired=new ManualResetEvent(false)){
                    bool failed=false;Thread child;
                    lock(gate.Sync){
                        child=new Thread(delegate(){attempted.Set();try{using(GatewayChildLaunch lease=gate.Enter())acquired.Set();}catch{failed=true;}});child.IsBackground=true;child.Start();
                        Check(attempted.WaitOne(5000));Check(!acquired.WaitOne(100));if(fault)gate.Poison();
                    }
                    Check(child.Join(5000));Check(failed==fault);Check(acquired.WaitOne(0)!=fault);
                }
            }
            Reject(delegate{gate.Enter();});
            GatewayLaunchGate other=new GatewayLaunchGate();GatewayChildLaunch held=other.Enter();bool wrongFailed=false;
            Thread wrong=new Thread(delegate(){try{held.Dispose();}catch{wrongFailed=true;}});wrong.IsBackground=true;wrong.Start();Check(wrong.Join(5000));Check(wrongFailed);Check(Monitor.IsEntered(other.Sync));held.Dispose();held.Dispose();Check(!Monitor.IsEntered(other.Sync));
            for(int at=0;at<3;at++)foreach(bool after in new bool[]{false,true}){
                GatewayLaunchGate boundary=new GatewayLaunchGate();int[] calls=new int[3],effects=new int[3];Action[] close=new Action[3];
                for(int i=0;i<3;i++){int index=i;close[i]=delegate{calls[index]++;if(index==at && !after)throw new Exception("SYNTHETIC_BEFORE_CLOSE");effects[index]++;if(index==at && after)throw new Exception("SYNTHETIC_AFTER_CLOSE");};}
                lock(boundary.Sync){Reject(delegate{boundary.CloseTemporaryHandles(close[0],close[1],close[2]);});}
                for(int i=0;i<3;i++){Check(calls[i]==1);Check(effects[i]==(i==at && !after?0:1));}
                Reject(delegate{boundary.Enter();});Reject(boundary.Check);
                // Explicit retained handle cleanup stays possible, but cannot
                // clear the permanent process launch uncertainty latch.
                boundary.CloseTemporaryHandles(delegate{},delegate{},delegate{});Reject(boundary.Check);
            }
            Check(Object.ReferenceEquals(OwnerProcessLaunch.Gate,OwnerProcessLaunch.Boundary.Sync));
            using(GatewayChildLaunch actual=GatewayChildLaunch.Enter())Check(Monitor.IsEntered(OwnerProcessLaunch.Gate));
            Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_SHARED_LAUNCH_GATE_ONLY\",\"checks\":"+checks+",\"nativeProcessCreated\":false,\"handlesDuplicated\":false,\"platformChanged\":false}");return 0;
        }catch{Console.Error.WriteLine("OFFLINE_LAUNCH_REJECTED");return 2;}
    }
}
