// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Reflection;
using System.Runtime.Serialization;
using System.Threading;
using HyperWatch.GatewayOwner;
internal static class GatewayHostRootOffline
{
    private static int checks;private static readonly BindingFlags access=BindingFlags.Public|BindingFlags.NonPublic|BindingFlags.Instance|BindingFlags.Static;
    private static void Check(bool ok){if(!ok)throw new Exception("ROOT_ASSERT_"+checks);checks++;}
    private static void Reject(Action action){try{action();}catch(OwnerFailure){checks++;return;}throw new Exception("ROOT_EXPECTED_REJECTION");}
    private static void Set(object owner,string name,object value){owner.GetType().GetField(name,access).SetValue(owner,value);}
    private static object Get(object owner,string name){return owner.GetType().GetField(name,access).GetValue(owner);}
    private static GatewayHostRequestBudget Budget(string operation="GatewayRuntimeRecover",int milliseconds=4500){return GatewayHostRequestBudget.Create(operation,DateTimeOffset.UtcNow.AddMilliseconds(milliseconds).ToString("yyyy-MM-ddTHH:mm:ss.fffZ",System.Globalization.CultureInfo.InvariantCulture));}
    private static GatewayHostOwnerIdentity Identity(char core='c',char helper='d'){return new GatewayHostOwnerIdentity(new string(core,64),new string(helper,64),new string('a',40),new string('b',40));}
    private static GatewayHostRoot Shell(GatewayHostOwnerIdentity identity){GatewayHostRoot root=(GatewayHostRoot)FormatterServices.GetUninitializedObject(typeof(GatewayHostRoot));Set(root,"identity",identity);Set(root,"loss",new NativeCoreLifetimeLoss());Set(root,"effects",new object());Set(root,"calls",new List<GatewayHostCall>());Set(root,"initialBudget",Budget());return root;}
    private sealed class CloseDriver:IPipeDriver
    {
        internal int Attempts,Failures=1;internal bool Closed;
        public IPipeRequest Begin(bool write,byte[] buffer,int count){throw new Exception("NO_TEST_IO");}
        public void Close(){Attempts++;if(Failures-->0)throw new System.IO.IOException("FAKE_CLOSE_UNKNOWN");Closed=true;}
    }
    private static void Reset(FieldInfo current,IDictionary<string,GatewayHostOwnerIdentity> closed,Queue<string> order){current.SetValue(null,null);closed.Clear();order.Clear();}
    private static GatewayHostRoot Select(GatewayHostOwnerIdentity identity,bool allowClosed,bool onlyDead){
        try{return (GatewayHostRoot)typeof(GatewayHostRoot).GetMethod("SelectExact",access).Invoke(null,new object[]{identity,allowClosed,onlyDead});}
        catch(TargetInvocationException error){if(error.InnerException is OwnerFailure)throw error.InnerException;throw;}
    }
    private static int Offset(Type type,string name,MethodBase target)
    {
        MethodInfo method=type.GetMethod(name,BindingFlags.Public|BindingFlags.NonPublic|BindingFlags.Instance|BindingFlags.Static);byte[] il=method.GetMethodBody().GetILAsByteArray();
        Dictionary<ushort,System.Reflection.Emit.OpCode> codes=new Dictionary<ushort,System.Reflection.Emit.OpCode>();foreach(FieldInfo f in typeof(System.Reflection.Emit.OpCodes).GetFields(BindingFlags.Public|BindingFlags.Static)){System.Reflection.Emit.OpCode c=(System.Reflection.Emit.OpCode)f.GetValue(null);codes[unchecked((ushort)c.Value)]=c;}
        for(int p=0;p<il.Length;)
        {
            int offset=p;ushort value=il[p++];if(value==0xfe)value=(ushort)(0xfe00|il[p++]);System.Reflection.Emit.OpCode code=codes[value];
            if(code.OperandType==System.Reflection.Emit.OperandType.InlineMethod && (code==System.Reflection.Emit.OpCodes.Call || code==System.Reflection.Emit.OpCodes.Callvirt || code==System.Reflection.Emit.OpCodes.Newobj))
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

    public static int Main(string[] args)
    {
        if(args.Length!=1 || args[0]!="--offline")return 2;
        FieldInfo current=typeof(GatewayHostRoot).GetField("current",access);object admission=typeof(GatewayHostRoot).GetField("admission",access).GetValue(null);
        IDictionary<string,GatewayHostOwnerIdentity> closed=(IDictionary<string,GatewayHostOwnerIdentity>)typeof(GatewayHostRoot).GetField("closed",access).GetValue(null);
        Queue<string> order=(Queue<string>)typeof(GatewayHostRoot).GetField("closedOrder",access).GetValue(null);
        try{
            Check(current.GetValue(null)==null && closed.Count==0);Check(!typeof(GatewayHostRoot).IsPublic);
            foreach(ConstructorInfo ctor in typeof(GatewayHostRequest).GetConstructors(access))Check(ctor.IsPrivate);
            foreach(ConstructorInfo ctor in typeof(GatewayHostRequestDeadline).GetConstructors(access))Check(ctor.IsPrivate);
            GatewayHostRequestDeadline envelope=GatewayHostRequestDeadline.Begin("GatewayRuntimeOpen",DateTimeOffset.UtcNow.AddMilliseconds(4500).ToString("yyyy-MM-ddTHH:mm:ss.fffZ"));
            Reject(delegate{envelope.Consume("GatewayRuntimeStart");});GatewayHostRequestBudget original=envelope.Consume("GatewayRuntimeOpen");Check(original.Operation=="GatewayRuntimeOpen");Reject(delegate{envelope.Consume("GatewayRuntimeOpen");});
            GatewayHostRequestDeadline invalidPipe=GatewayHostRequestDeadline.Begin("GatewayRuntimeOpen",DateTimeOffset.UtcNow.AddMilliseconds(4500).ToString("yyyy-MM-ddTHH:mm:ss.fffZ"));
            Reject(delegate{GatewayHostRequest.PrepareOpen(new string('c',64),new string('a',40),new string('b',40),invalidPipe,null);});Check(current.GetValue(null)==null);
            GatewayHostOwnerIdentity aId=Identity(),bId=Identity('e','f');GatewayHostRoot a=Shell(aId),b=Shell(bId);current.SetValue(null,a);
            Check(Object.ReferenceEquals(GatewayHostRoot.Describe(null),aId) && Object.ReferenceEquals(GatewayHostRoot.Describe(aId.CoreNonce),aId));Reject(delegate{GatewayHostRoot.Describe(bId.CoreNonce);});
            lock(admission){Reject(delegate{Select(aId,true,true);});Check(Object.ReferenceEquals(Select(aId,false,false),a));}
            a.Deny();Check(a.Dead && Object.ReferenceEquals(GatewayHostRoot.Describe(null),aId));lock(admission)Check(Object.ReferenceEquals(Select(aId,true,true),a));
            current.SetValue(null,b);closed.Add(aId.Key,aId);lock(admission){Check(Select(aId,true,true)==null);Reject(delegate{Select(aId,false,false);});}Check(!b.Dead && Object.ReferenceEquals(GatewayHostRoot.Describe(null),bId));
            closed.Remove(aId.Key);lock(admission)Reject(delegate{Select(aId,true,true);});Check(!b.Dead);Reject(GatewayHostRoot.AssertAbsent);current.SetValue(null,null);GatewayHostRoot.AssertAbsent();Check(true);
            // Native fields are ALL null in these metadata shells. Invoke actual
            // quiescence/cleanup bookkeeping, never native actor/pipe factories.
            a=Shell(aId);current.SetValue(null,a);Set(a,"work",1);Reject(delegate{a.Recover(Budget(milliseconds:150));});Check(!a.NativeClosed && Object.ReferenceEquals(current.GetValue(null),a));Set(a,"work",0);a.Recover(Budget());Check(a.NativeClosed);
            GatewayHostCall pending=GatewayHostCall.Create(a,Budget(),null,"GatewayRuntimeRecover",null,aId);((List<GatewayHostCall>)Get(a,"calls")).Add(pending);Reject(delegate{a.Detach(pending);});Check(Object.ReferenceEquals(current.GetValue(null),a));pending.Dispose();Check(current.GetValue(null)==null && closed.ContainsKey(aId.Key));
            closed.Clear();order.Clear();a=Shell(aId);current.SetValue(null,a);GatewayHostCall ack=GatewayHostCall.Create(a,Budget("GatewayRuntimeClose"),null,"GatewayRuntimeClose",null,aId);((List<GatewayHostCall>)Get(a,"calls")).Add(ack);Set(a,"forward",ack);Set(ack,"executing",1);
            a.Recover(ack.Budget,ack);Check(a.NativeClosed && !ack.Quiescent && Object.ReferenceEquals(current.GetValue(null),a));Reject(delegate{a.Detach(ack);});Set(ack,"executing",0);ack.Dispose();Check(current.GetValue(null)==null);
            // Only test-owned managed threads run below. The production Watch,
            // native factories, real pipes and keys are never invoked.
            Reset(current,closed,order);a=Shell(aId);current.SetValue(null,a);int unexpectedStart=0;
            Thread neverStarted=new Thread(delegate(){Interlocked.Increment(ref unexpectedStart);});Set(a,"coordinatorStarted",1);Set(a,"coordinator",neverStarted);Set(a,"work",1);
            Reject(delegate{a.Recover(Budget(milliseconds:100));});Check(!a.NativeClosed && unexpectedStart==0);
            Set(a,"work",0);a.Recover(Budget());Check(a.NativeClosed && unexpectedStart==0 && (neverStarted.ThreadState&ThreadState.Unstarted)!=0);
            Reset(current,closed,order);a=Shell(aId);current.SetValue(null,a);Set(a,"coordinatorStarted",1);a.Recover(Budget());Check(a.NativeClosed); // constructor failed before assignment
            Reset(current,closed,order);a=Shell(aId);current.SetValue(null,a);GatewayHostRoot owned=a;
            using(ManualResetEvent entered=new ManualResetEvent(false))using(ManualResetEvent release=new ManualResetEvent(false)){
                Thread testThread=new Thread(delegate(){entered.Set();release.WaitOne();Set(owned,"coordinatorFinished",1);});testThread.IsBackground=true;
                Set(a,"coordinatorStarted",1);Set(a,"coordinator",testThread);testThread.Start();
                try{Check(entered.WaitOne(1000));Reject(delegate{owned.Recover(Budget(milliseconds:100));});Check(!owned.NativeClosed && Object.ReferenceEquals(current.GetValue(null),owned));}
                finally{release.Set();if(!testThread.Join(2000))throw new Exception("FAKE_THREAD_NOT_QUIESCENT");}
                a.Recover(Budget());Check(a.NativeClosed);
            }
            // Even a stopped accepted thread is not completion proof when its
            // owner's finished publication is absent.
            Reset(current,closed,order);a=Shell(aId);current.SetValue(null,a);Thread stopped=new Thread(delegate(){});stopped.Start();Check(stopped.Join(1000));Set(a,"coordinatorStarted",1);Set(a,"coordinator",stopped);
            Reject(delegate{a.Recover(Budget());});Check(!a.NativeClosed);Set(a,"coordinatorFinished",1);a.Recover(Budget());Check(a.NativeClosed);
            // Inert roots exercise the idle finalizer's refusal boundaries.
            // They do not represent native Core death or WSL shutdown proof.
            Reset(current,closed,order);a=Shell(aId);current.SetValue(null,a);
            Set(a,"coordinator",stopped);Set(a,"coordinatorFinished",1);Set(a,"resourcesClosed",1);
            GatewayHostRoot.ObserveCompletedCleanup();Check(Object.ReferenceEquals(current.GetValue(null),a)); // healthy owner
            a.Deny();Set(a,"work",1);GatewayHostRoot.ObserveCompletedCleanup();Check(Object.ReferenceEquals(current.GetValue(null),a));
            Set(a,"work",0);Set(a,"resourcesClosed",0);GatewayHostRoot.ObserveCompletedCleanup();Check(Object.ReferenceEquals(current.GetValue(null),a));
            Set(a,"resourcesClosed",1);Set(a,"coordinatorFinished",0);GatewayHostRoot.ObserveCompletedCleanup();Check(Object.ReferenceEquals(current.GetValue(null),a));
            Set(a,"coordinatorFinished",1);
            GatewayHostCall retained=GatewayHostCall.Create(a,Budget(),null,"GatewayRuntimeRecover",null,aId);
            ((List<GatewayHostCall>)Get(a,"calls")).Add(retained);
            GatewayHostRoot.ObserveCompletedCleanup();Check(a.NativeClosed && Object.ReferenceEquals(current.GetValue(null),a));
            retained.Dispose();Check(current.GetValue(null)==null && closed.ContainsKey(aId.Key));
            Reset(current,closed,order);a=Shell(aId);current.SetValue(null,a);a.Deny();Set(a,"coordinator",stopped);Set(a,"coordinatorFinished",1);Set(a,"resourcesClosed",1);
            GatewayHostRoot.ObserveCompletedCleanup();Check(current.GetValue(null)==null && closed.ContainsKey(aId.Key));
            GatewayHostRoot.ObserveCompletedCleanup();Check(current.GetValue(null)==null);
            foreach(string operation in new string[]{"GatewayRuntimeClose","GatewayRuntimeRecover","GatewayRuntimeReconcile"}){
                Reset(current,closed,order);a=Shell(aId);current.SetValue(null,a);GatewayHostCall abandoned=GatewayHostCall.Create(a,Budget(operation),null,operation,null,aId);
                ((List<GatewayHostCall>)Get(a,"calls")).Add(abandoned);if(operation=="GatewayRuntimeClose")Set(a,"forward",abandoned);
                CloseDriver driver=new CloseDriver();Set(abandoned,"cleanupReply",new GatewayHostReplyTransfer(driver,delegate{}));abandoned.Fail();
                GatewayHostCall recovery=GatewayHostCall.Create(a,Budget(),null,"GatewayRuntimeRecover",null,aId);((List<GatewayHostCall>)Get(a,"calls")).Add(recovery);
                Reject(delegate{a.Recover(recovery.Budget,recovery);});Check(!abandoned.Quiescent && driver.Attempts==1 && Object.ReferenceEquals(current.GetValue(null),a));
                a.Recover(recovery.Budget,recovery);Check(driver.Closed && driver.Attempts==2 && abandoned.Quiescent && !recovery.Quiescent && ((List<GatewayHostCall>)Get(a,"calls")).Count==1);
                recovery.Dispose();Check(current.GetValue(null)==null);
            }
            foreach(string state in new string[]{"closing","expired","completed","live"}){
                Reset(current,closed,order);a=Shell(aId);current.SetValue(null,a);GatewayHostRequestBudget age=Budget(milliseconds:state=="expired"?100:4500);
                GatewayHostCall previous=GatewayHostCall.Create(a,age,null,"GatewayRuntimeRecover",null,aId);((List<GatewayHostCall>)Get(a,"calls")).Add(previous);
                CloseDriver driver=new CloseDriver{Failures=0};Set(previous,"cleanupReply",new GatewayHostReplyTransfer(driver,delegate{}));
                if(state=="closing")Set(previous,"closing",1);else if(state=="expired")Thread.Sleep(120);else if(state=="completed")age.Complete();
                GatewayHostCall recovery=GatewayHostCall.Create(a,Budget(),null,"GatewayRuntimeRecover",null,aId);((List<GatewayHostCall>)Get(a,"calls")).Add(recovery);
                if(state=="live"){
                    Reject(delegate{a.Recover(recovery.Budget,recovery);});Check(driver.Attempts==0 && !previous.Quiescent && Object.ReferenceEquals(current.GetValue(null),a));
                    previous.Fail();
                }
                a.Recover(recovery.Budget,recovery);Check(driver.Closed && driver.Attempts==1 && previous.Quiescent && !recovery.Quiescent);recovery.Dispose();Check(current.GetValue(null)==null);
            }
            closed.Clear();order.Clear();a=Shell(aId);current.SetValue(null,a);GatewayHostRequestBudget done=Budget("GatewayRuntimeInspect");GatewayHostCall old=GatewayHostCall.Create(a,done,null,"GatewayRuntimeInspect",null,aId);((List<GatewayHostCall>)Get(a,"calls")).Add(old);Set(a,"forward",old);done.Complete();Set(old,"complete",1);old.Dispose();
            GatewayHostCall next=GatewayHostCall.Create(a,Budget("GatewayRuntimeInspect"),null,"GatewayRuntimeInspect",null,aId);((List<GatewayHostCall>)Get(a,"calls")).Add(next);Set(a,"forward",next);old.Fail();Check(!a.Dead && Object.ReferenceEquals(Get(a,"forward"),next));next.Dispose();a.Recover(Budget());GatewayHostCall finish=GatewayHostCall.Create(a,Budget(),null,"GatewayRuntimeRecover",null,aId);((List<GatewayHostCall>)Get(a,"calls")).Add(finish);finish.Dispose();Check(current.GetValue(null)==null);
            Check(typeof(GatewayCoreLifetimeChannel).GetMethod("StartNative",access).GetParameters()[0].ParameterType==typeof(GatewayHostRoot));
            int actor=Offset(typeof(GatewayHostRoot),"ReserveOpening",typeof(NativeOwnerPlatform).GetMethod("AssertHelper",access));int create=Offset(typeof(GatewayHostRoot),"ReserveOpening",typeof(GatewayHostRoot).GetConstructors(access)[0]);Check(actor>=0 && create>actor);
            int native=Offset(typeof(GatewayHostRoot),"CleanupResourcesFor",typeof(GatewayHostRuntime).GetMethod("RecoverAndClose",access));int response=Offset(typeof(GatewayHostRoot),"CleanupResourcesFor",typeof(GatewayHostCall).GetMethod("CloseIo",access));Check(native>=0 && response>native);
            Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_HOST_ROOT_METADATA_ONLY\",\"checks\":"+checks+",\"actualPipeOpened\":false,\"nativeClaimIssued\":false,\"coordinatorStarted\":false,\"realKeyRead\":false,\"platformChanged\":false}");return 0;
        }catch(Exception error){Console.Error.WriteLine(error);return 2;}
        finally{current.SetValue(null,null);closed.Clear();order.Clear();}
    }
}
