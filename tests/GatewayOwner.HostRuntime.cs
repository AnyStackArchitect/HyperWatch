// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Reflection;
using System.Collections.Generic;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private sealed class HostCloseResource
    {
        internal bool Closed;internal int Before,After,Calls,Effects;
        internal void Close(){Calls++;if(Before-- >0)throw new OwnerFailure("GW_HOST_TEST_CLOSE");if(!Closed){Closed=true;Effects++;}if(After-- >0)throw new OwnerFailure("GW_HOST_TEST_CLOSE_AFTER");}
    }
    private static int HostCallOffset(Type type,string name,MethodBase target)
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
    private static void HostRegistryNegativePrefixes()
    {
        BindingFlags access=BindingFlags.Public|BindingFlags.NonPublic|BindingFlags.Instance|BindingFlags.Static;
        FieldInfo current=typeof(GatewayHostRuntime).GetField("current",access);Check(current.GetValue(null)==null);
        GatewayHostRuntime owner=(GatewayHostRuntime)Activator.CreateInstance(typeof(GatewayHostRuntime),true);
        NativeGatewayRuntime closedNative=(NativeGatewayRuntime)Activator.CreateInstance(typeof(NativeGatewayRuntime),true);
        typeof(GatewayHostRuntime).GetField("runtime",access).SetValue(owner,closedNative);
        System.Collections.IDictionary map=(System.Collections.IDictionary)typeof(GatewayHostRuntime).GetField("grants",access).GetValue(owner);
        GatewayTransportContext context=new GatewayTransportContext(Binding(),"33333333-3333-4333-8333-333333333333",new WorkerStartupReceipt(Binding(),new string('d',64),new string('e',64)));
        GatewayTransportGrant metadata=new GatewayTransportGrant(context,new string('f',64),"SYNTHETIC-ENCRYPTED-TOKEN-NOT-AUTHORITY");
        Type entryType=typeof(GatewayHostRuntime).GetNestedType("RetainedGrant",access);
        ConstructorInfo constructor=entryType.GetConstructors(access)[0];
        // Reflection is test-only and installs metadata prefixes with a CLOSED
        // native receiver. No factory, valid native capability or OS call runs.
        current.SetValue(null,owner);
        try {
            Reject("GW_HOST_GRANT_EXPIRED",delegate{owner.ValidateTransport("66666666-6666-4666-8666-666666666666");});
            object held=constructor.Invoke(new object[]{metadata,System.Diagnostics.Stopwatch.StartNew(),120});
            map.Add("55555555-5555-4555-8555-555555555555",held);
            Reject("GW_RUNTIME_CLOSED",delegate{owner.ValidateTransport("55555555-5555-4555-8555-555555555555");});
            map.Clear();System.Diagnostics.Stopwatch stopped=new System.Diagnostics.Stopwatch();
            map.Add("55555555-5555-4555-8555-555555555555",constructor.Invoke(new object[]{metadata,stopped,30}));
            Reject("GW_HOST_GRANT_EXPIRED",delegate{owner.ValidateTransport("55555555-5555-4555-8555-555555555555");});
            typeof(GatewayHostRuntime).GetMethod("PruneExpired",access).Invoke(owner,null);Check(map.Count==0);
            Check(typeof(NativeGatewayRuntime).GetField("context",access).GetValue(closedNative)==null);
            for(int i=0;i<256;i++)map.Add("55555555-5555-4555-8555-"+i.ToString("x12"),held);
            Reject("GW_HOST_GRANT_CAPACITY",delegate{owner.IssueTransport("TEST\\user","cluster","vm","10.20.30.40",TokenCertificate,30,false,false,false,false,false,false);});
            Check(map.Count==256);Check(typeof(NativeGatewayRuntime).GetField("context",access).GetValue(closedNative)==null);
            int added=HostCallOffset(typeof(GatewayHostRuntime),"IssueTransport",map.GetType().GetMethod("Add"));
            int response=HostCallOffset(typeof(GatewayHostRuntime),"IssueTransport",typeof(GatewayHostGrantReceipt).GetConstructors(access)[0]);
            int validated=HostCallOffset(typeof(GatewayHostRuntime),"IssueTransport",typeof(NativeGatewayRuntime).GetMethod("ValidateGatewayTransportWithin",access));
            Check(added>=0 && response>added && validated>response);
        }finally{current.SetValue(null,null);}
        Check(current.GetValue(null)==null);
    }
    private static void CoreLifetimeProtocolCases()
    {
        GatewayBuildIdentity build=new GatewayBuildIdentity(new string('a',40),new string('b',40),new string('c',64));
        string core=new string('d',64),epoch=new string('e',64);
        Func<bool> active=delegate{return true;};
        string pulse=new string('f',64);Func<string> fresh=delegate{return pulse;};
        string prefix="HWGCL1|1.3.7|9|"+build.Commit+"|"+build.Tree+"|"+core+"|"+epoch+"|";
        Func<long,byte[]> ack=delegate(long sequence){return System.Text.Encoding.ASCII.GetBytes(prefix+pulse+"|"+sequence.ToString(System.Globalization.CultureInfo.InvariantCulture)+"|ACK");};
        foreach(string malformed in new string[]{null,"",new string('A',64),new string('f',63),new string('f',65),new string('f',64)+"\n"}){
            Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{new GatewayCoreProtocol(build,malformed,epoch,delegate{return 0;},active,fresh);});
            Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{new GatewayCoreProtocol(build,core,malformed,delegate{return 0;},active,fresh);});
        }
        Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{new GatewayCoreProtocol(null,core,epoch,delegate{return 0;},active,fresh);});
        Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{new GatewayCoreProtocol(build,core,epoch,null,active,fresh);});
        Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{new GatewayCoreProtocol(build,core,epoch,delegate{return 0;},null,fresh);});
        Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{new GatewayCoreProtocol(build,core,epoch,delegate{return 0;},active,null);});
        long now=0;
        GatewayCoreProtocol good=new GatewayCoreProtocol(build,core,epoch,delegate{return now;},active,fresh);
        Check(System.Text.Encoding.ASCII.GetString(good.Challenge())==prefix+pulse+"|0|CHALLENGE");good.ConfirmSent();good.Accept(ack(0));good.AssertLive();
        now=2000;pulse=new string('1',64);Check(System.Text.Encoding.ASCII.GetString(good.Challenge())==prefix+pulse+"|1|CHALLENGE");
        good.ConfirmSent();now=5000;good.AssertLive();good.Accept(ack(1));now=11999;good.AssertLive();
        now=12000;Reject("GW_CORE_LIFETIME_PROTOCOL",good.AssertLive);Check(good.Revoked);
        now=5001;Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{good.Accept(ack(1));});Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{good.Challenge();});

        foreach(long received in new long[]{0,9999,10000,10001}){
            now=0;GatewayCoreProtocol delayed=new GatewayCoreProtocol(build,core,epoch,delegate{return now;},active,fresh);delayed.Challenge();delayed.ConfirmSent();now=received;
            if(received<10000){delayed.Accept(ack(0));delayed.AssertLive();now=10000;Reject("GW_CORE_LIFETIME_PROTOCOL",delayed.AssertLive);}
            else{Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{delayed.Accept(ack(0));});Check(delayed.Revoked);}
        }
        foreach(string fault in new string[]{"unstarted","before-ack","duplicate-challenge","duplicate-ack","too-early","pending-expired","backward","negative","overflow","clock-error","already-revoked"}){
            now=0;bool clockThrows=false;GatewayCoreProtocol value=new GatewayCoreProtocol(build,core,epoch,delegate{if(clockThrows)throw new Exception("SYNTHETIC_PRIVATE_CLOCK");return now;},active,fresh);
            if(fault=="unstarted")Reject("GW_CORE_LIFETIME_PROTOCOL",value.AssertLive);
            else {
                value.Challenge();
                if(fault=="before-ack")Reject("GW_CORE_LIFETIME_PROTOCOL",value.AssertLive);
                else if(fault=="duplicate-challenge")Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{value.Challenge();});
                else {
                    value.ConfirmSent();value.Accept(ack(0));
                    if(fault=="duplicate-ack")Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{value.Accept(ack(0));});
                    else if(fault=="too-early"){now=1999;Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{value.Challenge();});}
                    else if(fault=="pending-expired"){now=2000;pulse=new string(pulse[0]=='2'?'3':'2',64);value.Challenge();value.ConfirmSent();now=10000;Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{value.Accept(ack(1));});}
                    else if(fault=="backward"){now=1;value.AssertLive();now=0;Reject("GW_CORE_LIFETIME_PROTOCOL",value.AssertLive);}
                    else if(fault=="negative"){now=-1;Reject("GW_CORE_LIFETIME_PROTOCOL",value.AssertLive);}
                    else if(fault=="overflow"){now=Int64.MaxValue;Reject("GW_CORE_LIFETIME_PROTOCOL",value.AssertLive);}
                    else if(fault=="clock-error"){clockThrows=true;Reject("GW_CORE_LIFETIME_PROTOCOL",value.AssertLive);clockThrows=false;}
                    else {Check(value.Revoke());Check(!value.Revoke());Reject("GW_CORE_LIFETIME_PROTOCOL",value.AssertLive);}
                }
            }
            Check(value.Revoked);now=0;Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{value.Accept(ack(0));});Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{value.Challenge();});
        }
        List<byte[]> invalid=new List<byte[]>();byte[] canonical=ack(0);
        invalid.Add(null);invalid.Add(new byte[0]);invalid.Add(new byte[513]);invalid.Add(ack(1));
        foreach(string ending in new string[]{"\n","\r","|extra"," "})invalid.Add(System.Text.Encoding.ASCII.GetBytes(prefix+pulse+"|0|ACK"+ending));
        invalid.Add(System.Text.Encoding.ASCII.GetBytes(prefix+pulse+"|00|ACK"));
        for(int i=0;i<canonical.Length;i++){byte[] changed=(byte[])canonical.Clone();changed[i]^=1;invalid.Add(changed);}
        foreach(byte[] bad in invalid){
            GatewayCoreProtocol value=new GatewayCoreProtocol(build,core,epoch,delegate{return 0;},active,fresh);value.Challenge();value.ConfirmSent();
            Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{value.Accept(bad);});Check(value.Revoked);Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{value.Accept(canonical);});
        }
        bool running=true;
        GatewayCoreProtocol stoppedClock=new GatewayCoreProtocol(build,core,epoch,delegate{return 0;},delegate{return running;},fresh);
        stoppedClock.Challenge();stoppedClock.ConfirmSent();stoppedClock.Accept(ack(0));running=false;Reject("GW_CORE_LIFETIME_PROTOCOL",stoppedClock.AssertLive);
        running=true;Reject("GW_CORE_LIFETIME_PROTOCOL",stoppedClock.AssertLive);
        now=0;GatewayCoreProtocol exhausted=new GatewayCoreProtocol(build,core,epoch,delegate{return now;},active,fresh);
        exhausted.Challenge();exhausted.ConfirmSent();exhausted.Accept(ack(0));now=2000;
        BindingFlags fields=BindingFlags.Instance|BindingFlags.NonPublic;
        typeof(GatewayCoreProtocol).GetField("sent",fields).SetValue(exhausted,GatewayCoreProtocol.MaximumSequence-1);
        typeof(GatewayCoreProtocol).GetField("acknowledged",fields).SetValue(exhausted,GatewayCoreProtocol.MaximumSequence-1);
        Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{exhausted.Challenge();});Check(exhausted.Revoked);
        Check(!typeof(GatewayCoreProtocol).IsPublic);
        Check(typeof(GatewayCoreProtocol).GetConstructors(BindingFlags.Public|BindingFlags.Instance).Length==0);
        foreach(string fault in new string[]{"before-confirm","duplicate-confirm","late-confirm","expired-random","repeated-random","prequeued-future-ack","bad-random","random-error"}){
            now=0;string selected=new string('4',64);bool nonceThrows=false;
            GatewayCoreProtocol value=new GatewayCoreProtocol(build,core,epoch,delegate{return now;},active,delegate{if(nonceThrows)throw new Exception("SYNTHETIC_PRIVATE_NONCE");if(fault=="expired-random")now=10000;return selected;});
            if(fault=="expired-random"){Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{value.Challenge();});Check(value.Revoked);continue;}
            if(fault=="bad-random")selected="short";
            if(fault=="random-error")nonceThrows=true;
            if(fault=="bad-random" || fault=="random-error"){Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{value.Challenge();});Check(value.Revoked);continue;}
            value.Challenge();byte[] answer=System.Text.Encoding.ASCII.GetBytes(prefix+selected+"|0|ACK");
            if(fault=="before-confirm")Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{value.Accept(answer);});
            else if(fault=="late-confirm"){now=10000;Reject("GW_CORE_LIFETIME_PROTOCOL",value.ConfirmSent);}
            else {
                value.ConfirmSent();
                if(fault=="duplicate-confirm")Reject("GW_CORE_LIFETIME_PROTOCOL",value.ConfirmSent);
                else {
                    value.Accept(answer);now=2000;
                    if(fault=="repeated-random")Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{value.Challenge();});
                    else {
                        byte[] prefed=System.Text.Encoding.ASCII.GetBytes(prefix+selected+"|1|ACK");selected=new string('5',64);
                        value.Challenge();value.ConfirmSent();Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{value.Accept(prefed);});
                    }
                }
            }
            Check(value.Revoked);Reject("GW_CORE_LIFETIME_PROTOCOL",value.AssertLive);
        }
        foreach(string operation in new string[]{"Accept","ConfirmSent","AssertLive"}){
            long tick=0;bool delay=false;
            GatewayCoreProtocol value=new GatewayCoreProtocol(build,core,epoch,delegate{return tick;},delegate{if(delay)tick=10000;return true;},fresh);
            value.Challenge();if(operation!="ConfirmSent")value.ConfirmSent();if(operation=="AssertLive")value.Accept(ack(0));
            delay=true;
            if(operation=="Accept")Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{value.Accept(ack(0));});
            else if(operation=="ConfirmSent")Reject("GW_CORE_LIFETIME_PROTOCOL",value.ConfirmSent);
            else Reject("GW_CORE_LIFETIME_PROTOCOL",value.AssertLive);
            Check(value.Revoked);delay=false;tick=0;Reject("GW_CORE_LIFETIME_PROTOCOL",value.AssertLive);
        }
        foreach(string operation in new string[]{"Accept","ConfirmSent","AssertLive"}){
            bool late=false;int samples=0;
            GatewayCoreProtocol value=new GatewayCoreProtocol(build,core,epoch,delegate{return late && ++samples>=2?10000:0;},active,fresh);
            value.Challenge();if(operation!="ConfirmSent")value.ConfirmSent();if(operation=="AssertLive")value.Accept(ack(0));late=true;
            if(operation=="Accept")Reject("GW_CORE_LIFETIME_PROTOCOL",delegate{value.Accept(ack(0));});
            else if(operation=="ConfirmSent")Reject("GW_CORE_LIFETIME_PROTOCOL",value.ConfirmSent);
            else Reject("GW_CORE_LIFETIME_PROTOCOL",value.AssertLive);
            Check(value.Revoked);
        }
        // The immediate death latch must not wait for a held protocol lock or
        // fake blocked clock. No native object/factory/IPC endpoint is used.
        using(System.Threading.ManualResetEvent entered=new System.Threading.ManualResetEvent(false))
        using(System.Threading.ManualResetEvent release=new System.Threading.ManualResetEvent(false)){
            bool block=false,failed=false;GatewayCoreProtocol value=new GatewayCoreProtocol(build,core,epoch,delegate{if(block){entered.Set();release.WaitOne();}return 0;},active,fresh);
            value.Challenge();value.ConfirmSent();value.Accept(ack(0));block=true;
            List<System.Threading.Thread> callers=new List<System.Threading.Thread>();
            System.Threading.Thread thread=new System.Threading.Thread(delegate(){try{value.AssertLive();}catch(OwnerFailure){failed=true;}});thread.Start();
            try{
                Check(entered.WaitOne(5000));Check(value.Revoke());Check(value.Revoked);
                foreach(string operation in new string[]{"Challenge","ConfirmSent","Accept"}){
                    bool rejected=false;System.Threading.Thread caller=new System.Threading.Thread(delegate(){try{
                        if(operation=="Challenge")value.Challenge();else if(operation=="ConfirmSent")value.ConfirmSent();else value.Accept(ack(0));
                    }catch(OwnerFailure){rejected=true;}});callers.Add(caller);caller.Start();Check(caller.Join(1000));Check(rejected);
                }
            }
            finally{release.Set();foreach(System.Threading.Thread caller in callers)Check(caller.Join(5000));Check(thread.Join(5000));}
            Check(failed);Reject("GW_CORE_LIFETIME_PROTOCOL",value.AssertLive);
        }
    }
    private static void CoreLifetimeAuthenticationAndEpochCases()
    {
        GatewayBuildIdentity build=new GatewayBuildIdentity(new string('a',40),new string('b',40),new string('c',64));
        string core=new string('d',64),helper=new string('e',64),pulse=new string('f',64);
        byte[] key=new byte[32];for(int i=0;i<key.Length;i++)key[i]=7;
        byte[] hello=System.Text.Encoding.ASCII.GetBytes("HWGCLAUTH1|1.3.7|9|"+build.Commit+"|"+build.Tree+"|"+core);
        GatewayCoreAuthentication auth=new GatewayCoreAuthentication(build,helper);byte[] proof=auth.Accept(hello,key);
        Check(auth.CoreNonce==core);Check(System.Text.Encoding.ASCII.GetString(proof).StartsWith("HWGCLAUTH1|"+helper+"|",StringComparison.Ordinal));
        using(System.Security.Cryptography.HMACSHA256 mac=new System.Security.Cryptography.HMACSHA256(key)){
            string expected="HWGCLAUTH1|"+helper+"|"+Convert.ToBase64String(mac.ComputeHash(System.Text.Encoding.ASCII.GetBytes(
                "HyperWatch-Gateway-CoreLifetime-auth-v1|1.3.7|9|"+build.Commit+"|"+build.Tree+"|"+core+"|"+helper)));
            Check(System.Text.Encoding.ASCII.GetString(proof)==expected);
        }
        Reject("GW_CORE_LIFETIME_AUTH",delegate{auth.Accept(hello,key);});
        List<byte[]> bad=new List<byte[]> {null,new byte[0],new byte[513]};
        for(int i=0;i<hello.Length;i++){byte[] changed=(byte[])hello.Clone();changed[i]=0x80;bad.Add(changed);}
        foreach(string suffix in new string[]{"\n","\r","|extra"," "})bad.Add(System.Text.Encoding.ASCII.GetBytes(System.Text.Encoding.ASCII.GetString(hello)+suffix));
        bad.Add(System.Text.Encoding.ASCII.GetBytes(System.Text.Encoding.ASCII.GetString(hello).Replace(build.Commit,new string('c',40))));
        foreach(byte[] frame in bad){GatewayCoreAuthentication invalid=new GatewayCoreAuthentication(build,helper);Reject("GW_CORE_LIFETIME_AUTH",delegate{invalid.Accept(frame,key);});Check(invalid.CoreNonce==null);Reject("GW_CORE_LIFETIME_AUTH",delegate{invalid.Accept(hello,key);});}
        foreach(byte[] invalid in new byte[][]{null,new byte[31],new byte[33]})Reject("GW_CORE_LIFETIME_AUTH",delegate{new GatewayCoreAuthentication(build,helper).Accept(hello,invalid);});
        foreach(string invalid in new string[]{null,"",new string('E',64),helper+"\n"})Reject("GW_CORE_LIFETIME_AUTH",delegate{new GatewayCoreAuthentication(build,invalid);});
        Reject("GW_CORE_LIFETIME_AUTH",delegate{new GatewayCoreAuthentication(null,helper);});
        Func<byte[]> ack=delegate{return System.Text.Encoding.ASCII.GetBytes("HWGCL1|1.3.7|9|"+build.Commit+"|"+build.Tree+"|"+core+"|"+helper+"|"+pulse+"|0|ACK");};
        foreach(string fault in new string[]{"early-forward","startup-expiry","late-first-ack","live-expiry","clock-backward","revoked","confirm-twice"}){
            long now=0;GatewayCoreProtocol protocol=new GatewayCoreProtocol(build,core,helper,delegate{return now;},delegate{return true;},delegate{return pulse;});
            GatewayCoreEpoch epoch=new GatewayCoreEpoch(protocol,delegate{return now;});epoch.Watch();
            if(fault=="early-forward")Reject("GW_CORE_LIFETIME_EPOCH",epoch.AssertLive);
            else if(fault=="startup-expiry"){now=5000;Reject("GW_CORE_LIFETIME_EPOCH",epoch.Watch);}
            else {
                protocol.Challenge();protocol.ConfirmSent();protocol.Accept(ack());
                if(fault=="late-first-ack"){now=5000;Reject("GW_CORE_LIFETIME_EPOCH",epoch.ConfirmInitial);}
                else {
                    epoch.ConfirmInitial();epoch.AssertLive();
                    if(fault=="live-expiry"){now=10000;Reject("GW_CORE_LIFETIME_EPOCH",epoch.Watch);}
                    else if(fault=="clock-backward"){now=1;epoch.Watch();now=0;Reject("GW_CORE_LIFETIME_EPOCH",epoch.AssertLive);}
                    else if(fault=="confirm-twice")Reject("GW_CORE_LIFETIME_EPOCH",epoch.ConfirmInitial);
                    else {epoch.Revoke();Reject("GW_CORE_LIFETIME_EPOCH",epoch.Watch);}
                }
            }
            Check(epoch.Revoked);now=0;Reject("GW_CORE_LIFETIME_EPOCH",epoch.Watch);Reject("GW_CORE_LIFETIME_PROTOCOL",protocol.AssertLive);
        }
        GatewayCoreProtocol publication=new GatewayCoreProtocol(build,core,helper,delegate{return 0;},delegate{return true;},delegate{return pulse;});
        publication.Challenge();publication.ConfirmSent();publication.Accept(ack());
        GatewayCoreEpoch publishing=null;int samples=0;bool premature=false;
        publishing=new GatewayCoreEpoch(publication,delegate{
            if(++samples==4){try{publishing.AssertLive();premature=true;}catch{}return 5000;}return 0;
        });
        Reject("GW_CORE_LIFETIME_EPOCH",publishing.ConfirmInitial);Check(!premature);Check(publishing.Revoked);
        // Hold the actual protocol monitor on another managed test thread.
        // The watchdog's epoch observation must expire without acquiring it.
        long tick=0;GatewayCoreProtocol held=new GatewayCoreProtocol(build,core,helper,delegate{return tick;},delegate{return true;},delegate{return pulse;});
        GatewayCoreEpoch watched=new GatewayCoreEpoch(held,delegate{return tick;});held.Challenge();held.ConfirmSent();held.Accept(ack());watched.ConfirmInitial();
        object gate=typeof(GatewayCoreProtocol).GetField("gate",BindingFlags.NonPublic|BindingFlags.Instance).GetValue(held);
        using(System.Threading.ManualResetEvent entered=new System.Threading.ManualResetEvent(false))using(System.Threading.ManualResetEvent release=new System.Threading.ManualResetEvent(false)){
            System.Threading.Thread thread=new System.Threading.Thread(delegate(){lock(gate){entered.Set();release.WaitOne();}});thread.IsBackground=true;thread.Start();
            try{Check(entered.WaitOne(5000));tick=10000;Reject("GW_CORE_LIFETIME_EPOCH",watched.Watch);Check(held.Revoked);}
            finally{release.Set();Check(thread.Join(5000));}
        }
    }
    private static GatewayCoreLifetimePipe FakeCorePipe(FakePipe driver)
    {
        GatewayCoreLifetimePipe pipe=new GatewayCoreLifetimePipe();
        typeof(GatewayCoreLifetimePipe).GetField("traffic",BindingFlags.Instance|BindingFlags.NonPublic).SetValue(pipe,new BoundedPipe(driver));return pipe;
    }
    private static void CoreLifetimePipeFakeCases()
    {
        foreach(int size in new int[]{1,2,7,128,512}){
            FakePipe driver=new FakePipe();string first=new string('a',512),second="next";byte[] input=System.Text.Encoding.ASCII.GetBytes(first+"\n"+second+"\n");
            for(int offset=0;offset<input.Length;offset+=size){byte[] part=new byte[Math.Min(size,input.Length-offset)];Array.Copy(input,offset,part,0,part.Length);driver.Data.Enqueue(part);}
            GatewayCoreLifetimePipe pipe=FakeCorePipe(driver);
            Check(System.Text.Encoding.ASCII.GetString(pipe.ReadFrame(5000))==first);Check(System.Text.Encoding.ASCII.GetString(pipe.ReadFrame(5000))==second);
            pipe.WriteFrame(System.Text.Encoding.ASCII.GetBytes("reply"),5000);Check(driver.Writes.Count==1 && System.Text.Encoding.ASCII.GetString(driver.Writes[0])=="reply\n");pipe.Dispose();Check(driver.Closed);
        }
        foreach(string malformed in new string[]{"","\n","bad\r\n",new string('a',513)+"\n",new string('b',1027)}){
            FakePipe driver=new FakePipe();driver.Data.Enqueue(System.Text.Encoding.ASCII.GetBytes(malformed));GatewayCoreLifetimePipe pipe=FakeCorePipe(driver);
            bool rejected=false;try{pipe.ReadFrame(5000);}catch(OwnerFailure){rejected=true;}Check(rejected);
            Reject("GW_CORE_LIFETIME_PIPE",delegate{pipe.WriteFrame(new byte[]{65},5000);});pipe.Dispose();Check(driver.Closed);
        }
        foreach(int invalid in new int[]{0,-1,8001,Int32.MaxValue}){
            FakePipe driver=new FakePipe();GatewayCoreLifetimePipe pipe=FakeCorePipe(driver);bool rejected=false;
            try{pipe.ReadFrame(invalid);}catch(OwnerFailure){rejected=true;}Check(rejected);pipe.Dispose();Check(driver.Closed);
        }
        FakePipe failure=new FakePipe {CloseFailures=1};GatewayCoreLifetimePipe held=FakeCorePipe(failure);
        Reject("GW_CORE_LIFETIME_PIPE_CLEANUP",held.Dispose);Check(!failure.Closed);
        Check(typeof(GatewayCoreLifetimePipe).GetField("traffic",BindingFlags.Instance|BindingFlags.NonPublic).GetValue(held)!=null);
        Reject("GW_CORE_LIFETIME_PIPE",delegate{held.ReadFrame(5000);});held.Dispose();Check(failure.Closed);
    }
    private sealed class CoreCloseRequest:IPipeRequest
    {
        internal Action Ending;internal int Count,Ends;
        public bool Ready(int milliseconds){return true;}
        public int End(){Ends++;Ending();return Count;}
        public void Cancel(){}public void Dispose(){}
    }
    private sealed class CoreCloseDriver:IPipeDriver
    {
        internal Action Ending;internal bool Closed;internal CoreCloseRequest Request;
        public IPipeRequest Begin(bool write,byte[] buffer,int count){if(!write){buffer[0]=65;buffer[1]=10;}Request=new CoreCloseRequest {Ending=Ending,Count=write?count:2};return Request;}
        public void Close(){Closed=true;}
    }
    private static void CoreLifetimePipeClosingCases()
    {
        Check((GatewayCoreLifetimePipe.CoreAccess & (0x120089|0x120116))==(0x120089|0x120116));
        Check((GatewayCoreLifetimePipe.CoreAccess & (0x10000|0x40000|0x80000))==0);
        Check((GatewayCoreLifetimePipe.ServerAccess & 0x40080000u)==0x40080000u && GatewayCoreLifetimePipe.ServerMode==8 && GatewayCoreLifetimePipe.ServerInstances==1);
        foreach(bool write in new bool[]{false,true})foreach(bool reentrant in new bool[]{false,true}){
            GatewayCoreLifetimePipe pipe=new GatewayCoreLifetimePipe();CoreCloseDriver driver=new CoreCloseDriver();
            typeof(GatewayCoreLifetimePipe).GetField("traffic",BindingFlags.Instance|BindingFlags.NonPublic).SetValue(pipe,new BoundedPipe(driver));
            System.Threading.Thread closer=null;bool closeFailed=false,completed=false;
            driver.Ending=delegate{
                if(reentrant){try{pipe.Dispose();}catch(OwnerFailure){closeFailed=true;}return;}
                closer=new System.Threading.Thread(delegate(){try{pipe.Dispose();completed=true;}catch{closeFailed=true;}});closer.IsBackground=true;closer.Start();
                FieldInfo latch=typeof(GatewayCoreLifetimePipe).GetField("closing",BindingFlags.Instance|BindingFlags.NonPublic);
                Check(System.Threading.SpinWait.SpinUntil(delegate{return (int)latch.GetValue(pipe)==1;},2000));Check(!driver.Closed);
            };
            bool operationSucceeded=false;try{if(write)pipe.WriteFrame(new byte[]{65},5000);else pipe.ReadFrame(5000);operationSucceeded=true;}catch(OwnerFailure){}
            Check(!operationSucceeded);Check(driver.Request.Ends==1);
            if(reentrant){Check(closeFailed && !driver.Closed);pipe.Dispose();Check(driver.Closed);}
            else {Check(closer.Join(5000));Check(completed && !closeFailed && driver.Closed);}
            Reject("GW_CORE_LIFETIME_PIPE",delegate{pipe.ReadFrame(5000);});pipe.Dispose();
        }
    }
    private static void CoreLifetimePipeNegativeCases()
    {
        BindingFlags fields=BindingFlags.Instance|BindingFlags.NonPublic;
        GatewayCoreLifetimePipe unused=new GatewayCoreLifetimePipe();
        foreach(string name in new string[]{"handle","server","connection","traffic"})Check(typeof(GatewayCoreLifetimePipe).GetField(name,fields).GetValue(unused)==null);
        unused.Dispose();unused.Dispose();Reject("GW_CORE_LIFETIME_PIPE",unused.Open);
        // This executable deliberately has NO source-binding assembly metadata.
        // Even on SYSTEM, the compiled-metadata check must reject BEFORE pipe
        // creation. No positive native pipe or client connection is attempted.
        GatewayCoreLifetimePipe denied=new GatewayCoreLifetimePipe();bool failed=false;
        try{denied.Open();}catch(OwnerFailure){failed=true;}Check(failed);
        foreach(string name in new string[]{"handle","server","connection","traffic"})Check(typeof(GatewayCoreLifetimePipe).GetField(name,fields).GetValue(denied)==null);
        denied.Dispose();
        BindingFlags access=BindingFlags.Static|BindingFlags.Instance|BindingFlags.Public|BindingFlags.NonPublic;
        int actor=HostCallOffset(typeof(GatewayCoreLifetimePipe),"OpenCore",typeof(NativeOwnerPlatform).GetMethod("AssertHelper",access));
        int build=HostCallOffset(typeof(GatewayCoreLifetimePipe),"OpenCore",typeof(GatewayBuildIdentity).GetMethod("Current",access));
        int effect=HostCallOffset(typeof(GatewayCoreLifetimePipe),"OpenCore",typeof(PipeNative).GetMethod("CreateNamedPipeW",access));
        Check(actor>=0 && build>actor && effect>build);
        Check(!typeof(GatewayCoreLifetimePipe).IsPublic);Check(typeof(GatewayCoreLifetimePipe).GetConstructors(BindingFlags.Public|BindingFlags.Instance).Length==0);
    }
    private static void HostHelperKeyCases()
    {
        string core="S-1-5-80-1-2-3-4-5",collector="S-1-5-80-6-7-8-9-10";
        Func<string,byte[]> security=delegate(string sddl){System.Security.AccessControl.RawSecurityDescriptor acl=new System.Security.AccessControl.RawSecurityDescriptor(sddl);byte[] bytes=new byte[acl.BinaryLength];acl.GetBinaryForm(bytes,0);return bytes;};
        string file="O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;"+core+")",directory=file+"(A;;FR;;;"+collector+")";
        GatewayHostKeyPolicy.Object(security(file),false,core,collector);Check(true);GatewayHostKeyPolicy.Object(security(directory),true,core,collector);Check(true);
        foreach(string bad in new string[]{directory,file+"(A;;FR;;;BU)",file+"(A;;FW;;;"+core+")",file+"(A;;GA;;;"+core+")",file+"(D;;GR;;;NU)",file.Replace("D:P","D:"),file.Replace("O:SY","O:BU")}){try{Reject("GW_HOST_HELPER_KEY_TRUST",delegate{GatewayHostKeyPolicy.Object(security(bad),false,core,collector);});}catch(Exception error){throw new Exception("SYNTHETIC_KEY_OBJECT_CASE:"+bad,error);}}
        Reject("GW_HOST_HELPER_KEY_TRUST",delegate{GatewayHostKeyPolicy.Object(null,false,core,collector);});
        Reject("GW_HOST_HELPER_KEY_TRUST",delegate{GatewayHostKeyPolicy.Object(security(file),false,"S-1-5-18",collector);});
        Reject("GW_HOST_HELPER_KEY_TRUST",delegate{GatewayHostKeyPolicy.Object(security(file),false,core,core);});
        GatewayHostKeyPolicy.Ancestor(security("O:SYG:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)"));Check(true);
        foreach(string right in new string[]{"SD","0x00000040","WD","WO","GA"}){try{Reject("GW_HOST_HELPER_KEY_TRUST",delegate{GatewayHostKeyPolicy.Ancestor(security("O:SYG:SYD:(A;;"+right+";;;BU)"));});}catch(Exception error){throw new Exception("SYNTHETIC_KEY_ANCESTOR_CASE:"+right,error);}}
        Reject("GW_HOST_HELPER_KEY_TRUST",delegate{GatewayHostKeyPolicy.Ancestor(security("O:BUG:SYD:(A;;FA;;;SY)"));});
        Reject("GW_HOST_HELPER_KEY_TRUST",delegate{GatewayHostKeyPolicy.Ancestor(null);});
        Reject("GW_HOST_HELPER_KEY",delegate{NativeGatewayHelperKey.Read(null);});
        GatewayHostRequestBudget stopped=GatewayHostRequestBudget.Create("GatewayRuntimeOpen",DateTimeOffset.UtcNow.AddMilliseconds(4500).ToString("yyyy-MM-ddTHH:mm:ss.fffZ",System.Globalization.CultureInfo.InvariantCulture));
        ((System.Diagnostics.Stopwatch)typeof(GatewayHostRequestBudget).GetField("age",BindingFlags.NonPublic|BindingFlags.Instance).GetValue(stopped)).Stop();
        Reject("GW_HOST_REQUEST_DEADLINE",delegate{NativeGatewayHelperKey.Read(stopped);});
        BindingFlags access=BindingFlags.Public|BindingFlags.NonPublic|BindingFlags.Instance|BindingFlags.Static;
        int request=HostCallOffset(typeof(NativeGatewayHelperKey),"Read",typeof(GatewayHostRequestBudget).GetMethod("Remaining",access));
        int actor=HostCallOffset(typeof(NativeGatewayHelperKey),"Read",typeof(NativeOwnerPlatform).GetMethod("AssertHelper",access));
        int build=HostCallOffset(typeof(NativeGatewayHelperKey),"Read",typeof(GatewayBuildIdentity).GetMethod("Current",access));
        int read=HostCallOffset(typeof(NativeGatewayHelperKey),"Read",typeof(System.IO.Stream).GetMethod("Read",new Type[]{typeof(byte[]),typeof(int),typeof(int)}));
        if(!(request>=0 && actor>request && build>actor && read>build))throw new Exception("SYNTHETIC_KEY_ORDER:"+request+","+actor+","+build+","+read);Check(true);Check(!typeof(NativeGatewayHelperKey).IsPublic);
    }
    private static int HostRuntimeCases()
    {
        int start=checks;
        HostHelperKeyCases();CoreLifetimeProtocolCases();CoreLifetimeAuthenticationAndEpochCases();CoreLifetimePipeNegativeCases();CoreLifetimePipeFakeCases();CoreLifetimePipeClosingCases();
        GatewayBuildIdentity compiledFixture=new GatewayBuildIdentity(new string('a',40),new string('b',40),new string('c',64));
        GatewayHostBuildPolicy.Assert(compiledFixture.Commit,compiledFixture.Tree,compiledFixture);Check(true);
        Reject("GW_HOST_EXPECTED_BUILD",delegate{GatewayHostBuildPolicy.Assert(new string('d',40),compiledFixture.Tree,compiledFixture);});
        Reject("GW_HOST_EXPECTED_BUILD",delegate{GatewayHostBuildPolicy.Assert(compiledFixture.Commit,new string('d',40),compiledFixture);});
        Reject("GW_HOST_EXPECTED_BUILD",delegate{GatewayHostBuildPolicy.Assert(compiledFixture.Commit,compiledFixture.Tree,null);});
        foreach(string malformed in new string[]{null,"",new string('a',39),new string('a',41),new string('A',40),new string('a',40)+"\n"})
        {
            Reject("GW_HOST_EXPECTED_BUILD",delegate{GatewayHostRuntime.AssertExpectedBuild(malformed,compiledFixture.Tree);});
            Reject("GW_HOST_EXPECTED_BUILD",delegate{GatewayHostRuntime.AssertExpectedBuild(compiledFixture.Commit,malformed);});
        }
        BindingFlags metadataAccess=BindingFlags.Public|BindingFlags.NonPublic|BindingFlags.Instance|BindingFlags.Static;
        int actualBuild=PublicationCallOffset(typeof(GatewayHostRuntime),"AssertExpectedBuild",typeof(GatewayBuildIdentity).GetMethod("Current",metadataAccess));
        Check(actualBuild>=0 && PublicationCallOffset(typeof(GatewayHostRuntime),"AssertExpectedBuild",typeof(GatewayHostBuildPolicy).GetMethod("Assert",metadataAccess))>actualBuild);
        // IPC may shorten the original request budget but cannot renew or
        // enlarge the native thirty-second maximum. No native factory is used.
        foreach(int invalidBudget in new int[]{Int32.MinValue,-1,0,30001,Int32.MaxValue})
        {
            Reject("GW_TOKEN_DEADLINE",delegate{new GatewayTokenDeadline(invalidBudget);});
            GatewayHostRuntime absent=(GatewayHostRuntime)Activator.CreateInstance(typeof(GatewayHostRuntime),true);
            Reject("GW_TOKEN_DEADLINE",delegate{absent.ValidateTransport("33333333-3333-4333-8333-333333333333",invalidBudget);});
            Reject("GW_TOKEN_DEADLINE",delegate{absent.IssueTransport("TEST\\user","cluster","vm","10.20.30.40",TokenCertificate,30,false,false,false,false,false,false,invalidBudget);});
        }
        GatewayTokenDeadline shortAge=new GatewayTokenDeadline(20);System.Threading.Thread.Sleep(30);
        Reject("GW_TOKEN_DEADLINE",shortAge.Check);
        Reject("GW_TOKEN_DEADLINE",delegate{shortAge.Enter(new object());});
        foreach(int valid in new int[]{1,100,5000,30000}){GatewayTokenDeadline accepted=new GatewayTokenDeadline(valid);Check(accepted!=null);}
        object waitingGate=new object();using(System.Threading.ManualResetEvent locked=new System.Threading.ManualResetEvent(false))
        using(System.Threading.ManualResetEvent release=new System.Threading.ManualResetEvent(false))
        {
            System.Threading.Thread holder=new System.Threading.Thread(delegate(){lock(waitingGate){locked.Set();release.WaitOne();}});holder.Start();
            try{Check(locked.WaitOne(5000));GatewayTokenDeadline shortWait=new GatewayTokenDeadline(20);Reject("GW_TOKEN_DEADLINE",delegate{shortWait.Enter(waitingGate);});}
            finally{release.Set();Check(holder.Join(5000));}
        }
        foreach(bool setupFault in new bool[]{false,true})foreach(bool after in new bool[]{false,true})
        {
            GatewayHostLifetime life=new GatewayHostLifetime();HostCloseResource r=new HostCloseResource(),s=new HostCloseResource();
            HostCloseResource heldR=r,heldS=s,bad=setupFault?s:r;if(after)bad.After=2;else bad.Before=2;
            Action closeR=delegate{if(heldR!=null){heldR.Close();heldR=null;}};
            Action closeS=delegate{if(heldS!=null){heldS.Close();heldS=null;}};
            for(int attempt=0;attempt<2;attempt++)
            {
                Reject("GW_HOST_TEST_CLOSE",delegate{life.Recover(closeR,closeS);});Check(!life.Closed);Check(bad.Closed==after);Check(bad.Effects==(after?1:0));
                if(setupFault){Check(heldR==null && Object.ReferenceEquals(heldS,s));}else{Check(Object.ReferenceEquals(heldR,r) && Object.ReferenceEquals(heldS,s));Check(s.Calls==0);}
                int forwards=0;Reject("GW_HOST_RUNTIME_CLOSED",delegate{life.AssertOpen();forwards++;});Check(forwards==0);
            }
            life.Recover(closeR,closeS);Check(life.Closed && heldR==null && heldS==null);Check(r.Effects==1 && s.Effects==1);
            int calls=r.Calls+s.Calls;life.Recover(closeR,closeS);Check(r.Calls+s.Calls==calls);
            Reject("GW_HOST_RUNTIME_CLOSED",life.AssertOpen);
        }
        GatewayHostLifetime disposed=new GatewayHostLifetime();int disposedCalls=0;disposed.DisposeStopped(delegate{disposedCalls++;});Check(disposed.Closed && disposedCalls==1);
        disposed.Recover(delegate{disposedCalls++;},delegate{disposedCalls++;});Check(disposedCalls==1);
        GatewayHostLifetime denied=new GatewayHostLifetime();Reject("GW_HOST_TEST_CLOSE",delegate{denied.DisposeStopped(delegate{throw new OwnerFailure("GW_HOST_TEST_CLOSE");});});Reject("GW_HOST_RUNTIME_CLOSED",denied.AssertOpen);
        denied.Recover(delegate{},delegate{});Check(denied.Closed);
        GatewayHostLifetime invalid=new GatewayHostLifetime();Reject("GW_HOST_CLEANUP_ARGUMENT",delegate{invalid.Recover(null,delegate{});});Reject("GW_HOST_RUNTIME_CLOSED",invalid.AssertOpen);
        for(int ttl=10;ttl<=120;ttl++)
        {
            Check(!GatewayHostGrantAge.Expired(true,0,ttl));Check(!GatewayHostGrantAge.Expired(true,ttl*1000L-1,ttl));
            Check(GatewayHostGrantAge.Expired(true,ttl*1000L,ttl));Check(GatewayHostGrantAge.Expired(false,0,ttl));
            Check(GatewayHostGrantAge.Expired(true,-1,ttl));Check(GatewayHostGrantAge.Expired(true,Int64.MaxValue,ttl));
        }
        foreach(int ttl in new int[]{Int32.MinValue,-1,0,9,121,Int32.MaxValue})Check(GatewayHostGrantAge.Expired(true,0,ttl));
        BindingFlags access=BindingFlags.Public|BindingFlags.NonPublic|BindingFlags.Instance|BindingFlags.Static;
        foreach(ConstructorInfo ctor in typeof(GatewayHostRuntime).GetConstructors(access))Check(ctor.IsPrivate);
        Check(typeof(GatewayHostGrantReceipt).GetConstructors(BindingFlags.Public|BindingFlags.Instance).Length==0);
        foreach(PropertyInfo property in typeof(GatewayHostGrantReceipt).GetProperties())Check(property.GetSetMethod()==null);
        MethodInfo openClaimed=typeof(GatewayHostRuntime).GetMethod("OpenClaimed",access),installClaimed=typeof(GatewayHostRuntime).GetMethod("InstallClaimed",access);
        Check(PublicationCallOffset(typeof(GatewayHostRuntime),"OpenExisting",openClaimed)>=0 && PublicationCallOffset(typeof(GatewayHostRuntime),"OpenForCore",openClaimed)>=0);
        Check(PublicationCallOffset(typeof(GatewayHostRuntime),"InstallPackaged",installClaimed)>=0 && PublicationCallOffset(typeof(GatewayHostRuntime),"InstallForCore",installClaimed)>=0);
        int guard=PublicationCallOffset(typeof(GatewayHostRuntime),"OpenClaimed",typeof(NativeOwnerPlatform).GetMethod("AssertHelper",access));
        Check(guard>=0 && PublicationCallOffset(typeof(GatewayHostRuntime),"OpenClaimed",typeof(NativeGatewayRuntime).GetMethod("OpenForCore",access))>guard);
        guard=PublicationCallOffset(typeof(GatewayHostRuntime),"InstallClaimed",typeof(NativeOwnerPlatform).GetMethod("AssertHelper",access));
        // The sealed package selection chooses existing/open or fresh/reserve.
        // Native entry still follows the helper identity guard; independent
        // routing cases verify failed open never falls through to fresh import.
        Check(guard>=0 && PublicationCallOffset(typeof(GatewayHostRuntime),"InstallClaimed",typeof(GatewayInstalledPackageCustody).GetMethod("RunInstallationRequest",access,null,new Type[]{typeof(string),typeof(Action),typeof(Action),typeof(Action)},null))>guard);
        Check(PublicationCallOffset(typeof(GatewayHostRuntime),"OpenClaimed",typeof(GatewayCoreLifetimeChannel.NativeClaim).GetMethod("Enter",access))>=0);
        Check(PublicationCallOffset(typeof(GatewayHostRuntime),"InstallClaimed",typeof(GatewayCoreLifetimeChannel.NativeClaim).GetMethod("Enter",access))>=0);
        Reject("GW_CORE_LIFETIME_NATIVE_CLAIM",delegate{GatewayHostRuntime.OpenExisting();});
        Reject("GW_CORE_LIFETIME_NATIVE_CLAIM",delegate{GatewayHostRuntime.InstallPackaged(new string('c',64));});
        Check(PublicationCallOffset(typeof(GatewayHostRuntime),"AssertOwned",typeof(GatewayHostLifetime).GetMethod("AssertOpen",access))>=0);
        Check(PublicationCallOffset(typeof(GatewayHostRuntime),"RecoverAndClose",typeof(GatewayHostLifetime).GetMethod("Recover",access))>=0);
        Check(PublicationCallOffset(typeof(GatewayHostRuntime),"Dispose",typeof(GatewayHostLifetime).GetMethod("DisposeStopped",access))>=0);
        Check(PublicationCallOffset(typeof(GatewayHostRuntime),"IssueTransport",typeof(NativeGatewayRuntime).GetMethod("IssueGatewayTransportWithin",access))>=0);
        Check(PublicationCallOffset(typeof(GatewayHostRuntime),"ValidateTransport",typeof(NativeGatewayRuntime).GetMethod("ValidateGatewayTransportWithin",access))>=0);
        GatewayHostRuntime empty=(GatewayHostRuntime)Activator.CreateInstance(typeof(GatewayHostRuntime),true);
        Reject("GW_HOST_RUNTIME_CLOSED",delegate{empty.Status();});Reject("GW_HOST_RUNTIME_CLOSED",empty.Start);Reject("GW_HOST_RUNTIME_CLOSED",empty.Stop);
        Reject("GW_HOST_RUNTIME_CLOSED",delegate{empty.IssueTransport("TEST\\user","cluster","vm","10.20.30.40",TokenCertificate,30,false,false,false,false,false,false);});
        Reject("GW_HOST_RUNTIME_CLOSED",delegate{empty.ValidateTransport("33333333-3333-4333-8333-333333333333");});
        foreach(string id in new string[]{null,"","33333333333343338333333333333333","33333333-3333-4333-8333-333333333333\n","33333333-3333-1333-8333-333333333333"})Reject("GW_HOST_GRANT_ID",delegate{empty.ValidateTransport(id);});
        Reject("GW_HOST_RUNTIME_CLOSED",empty.Dispose);Reject("GW_HOST_RUNTIME_CLOSED",empty.RecoverAndClose);
        GatewayHostLifetime emptyLife=(GatewayHostLifetime)typeof(GatewayHostRuntime).GetField("lifetime",access).GetValue(empty);
        emptyLife.Recover(delegate{},delegate{});empty.Dispose();empty.Dispose();empty.RecoverAndClose();Check(emptyLife.Closed);
        NativeGatewayRuntime native=(NativeGatewayRuntime)Activator.CreateInstance(typeof(NativeGatewayRuntime),true);
        // The diagnostic wrapper retains the exact cleanup objects; it does not
        // reopen a closed lifetime or create a native forward capability.
        GatewayRuntimeRecoveryRequired retainedNative=new GatewayRuntimeRecoveryRequired(native);
        GatewayHostRecoveryRequired hostFailure=new GatewayHostRecoveryRequired(empty,retainedNative);
        Check(Object.ReferenceEquals(hostFailure.RetainedRuntime,empty) && Object.ReferenceEquals(hostFailure.InnerException,retainedNative));
        Check(Object.ReferenceEquals(((GatewayRuntimeRecoveryRequired)hostFailure.InnerException).RetainedRuntime,native) && emptyLife.Closed);
        Check(hostFailure.Message=="GW_HOST_RUNTIME_CLEANUP_UNCONFIRMED");
        GatewayHostRecoveryRequired legacyHostFailure=new GatewayHostRecoveryRequired(empty);
        Check(Object.ReferenceEquals(legacyHostFailure.RetainedRuntime,empty) && legacyHostFailure.InnerException==null);
        // Exact cleanup retention is independent from diagnostic primary/secondary data.
        Exception deepPrimary=new System.IO.IOException("password=PRIVATE; C:\\secret\\state",new OwnerFailure("GW_WSL_STORAGE_ACL"));
        Exception deepCleanup=new OwnerFailure("GW_SECONDARY_CLEANUP_MUST_NOT_OVERRIDE");
        AggregateException deepBoth=new AggregateException(deepPrimary,deepCleanup);
        GatewayRuntimeRecoveryRequired deepRuntime=new GatewayRuntimeRecoveryRequired(native,deepBoth);
        GatewayHostRecoveryRequired deepHost=new GatewayHostRecoveryRequired(empty,deepRuntime);
        Check(Object.ReferenceEquals(deepRuntime.RetainedRuntime,native) && Object.ReferenceEquals(deepRuntime.InnerException,deepBoth));
        Check(deepBoth.InnerExceptions.Count==2 && Object.ReferenceEquals(deepBoth.InnerExceptions[0],deepPrimary) && Object.ReferenceEquals(deepBoth.InnerExceptions[1],deepCleanup));
        Check(Object.ReferenceEquals(deepBoth.InnerException,deepPrimary) && Object.ReferenceEquals(deepHost.InnerException,deepRuntime) && Object.ReferenceEquals(deepHost.RetainedRuntime,empty));
        Check(deepRuntime.Message=="GW_RUNTIME_CLEANUP_UNCONFIRMED" && GatewayNativeEvidence.FailureCode(deepHost)=="GW_WSL_STORAGE_ACL" && emptyLife.Closed);
        Check(Object.ReferenceEquals(retainedNative.RetainedRuntime,native) && retainedNative.InnerException==null);
        Reject("GW_HOST_RUNTIME_CLOSED",empty.Start);
        Reject("GW_TRANSPORT_ARGUMENT",delegate{native.IssueGatewayTransportWithin(TokenPlan(),null);});
        Reject("GW_RUNTIME_CLOSED",delegate{native.IssueGatewayTransportWithin(TokenPlan(),new GatewayTokenDeadline());});
        GatewayTransportContext context=new GatewayTransportContext(Binding(),"33333333-3333-4333-8333-333333333333",new WorkerStartupReceipt(Binding(),new string('d',64),new string('e',64)));
        Reject("GW_TRANSPORT_ARGUMENT",delegate{native.ValidateGatewayTransportWithin(context,null);});
        Reject("GW_RUNTIME_CLOSED",delegate{native.ValidateGatewayTransportWithin(context,new GatewayTokenDeadline());});
        HostRegistryNegativePrefixes();
        return checks-start;
    }
}
