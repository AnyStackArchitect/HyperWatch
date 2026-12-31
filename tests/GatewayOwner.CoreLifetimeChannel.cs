// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Text;
using System.Threading;
using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using HyperWatch.GatewayOwner;
internal static class GatewayCoreLifetimeChannelOffline
{
    private static int checks;
    private static readonly string Commit=new string('a',40),Tree=new string('b',40),Core=new string('d',64),Helper=new string('e',64);
    private static void Check(bool value){Interlocked.Increment(ref checks);if(!value)throw new Exception("OFFLINE_CHANNEL_ASSERTION_"+checks);}
    private static void Reject(Action action){try{action();}catch(OwnerFailure){Interlocked.Increment(ref checks);return;}throw new Exception("OFFLINE_CHANNEL_EXPECTED_REJECTION_"+checks);}
    private static void Await(Func<bool> ready){Check(SpinWait.SpinUntil(ready,3000));}
    private static void AwaitDenialSettled(GatewayCoreLifetimeChannel owner)
    {
        // The fake callback counter is incremented inside the callback, before
        // the real channel publishes its finally/notification completion. It
        // cannot stand in for completed callback and event-signal custody.
        FieldInfo notification=typeof(GatewayCoreLifetimeChannel).GetField("notification",BindingFlags.Instance|BindingFlags.NonPublic);
        FieldInfo signals=typeof(GatewayCoreLifetimeChannel).GetField("signals",BindingFlags.Instance|BindingFlags.NonPublic);
        Await(delegate{return (int)notification.GetValue(owner)==2 && (int)signals.GetValue(owner)==2;});
    }
    private sealed class Link:IGatewayCoreLifetimeLink
    {
        internal volatile bool Active=true;internal long Time;internal int Opens,Connects,Pulses,Closes,CloseEffects,Losses;
        internal bool WrongHello,BadAck,BadProofKey,HoldPulse,CloseBefore,CloseAfter,Closed,ThrowClock;
        internal int OpenDelay,CloseDelay;private int reads;private byte[] ack;
        internal readonly ManualResetEvent Reading=new ManualResetEvent(false),Release=new ManualResetEvent(false);
        public void Open(){Interlocked.Increment(ref Opens);Interlocked.Add(ref Time,OpenDelay);}
        public void Connect(int milliseconds){Check(milliseconds>0 && milliseconds<=5000);Interlocked.Increment(ref Connects);}
        public byte[] ReadFrame(int milliseconds){
            Check(milliseconds>0 && milliseconds<=GatewayCoreLifetimePipe.MaximumMilliseconds);
            if(reads++==0)return Encoding.ASCII.GetBytes("HWGCLAUTH1|1.3.7|9|"+Commit+"|"+Tree+"|"+(WrongHello?new string('1',64):Core));
            if(HoldPulse && Volatile.Read(ref Pulses)>=2){Reading.Set();Release.WaitOne();}
            byte[] frame=ack;if(frame==null)throw new Exception("SYNTHETIC_NO_PENDING_ACK");ack=null;
            if(BadAck)frame[0]^=1;return frame;
        }
        public void WriteFrame(byte[] frame,int milliseconds){
            Check(milliseconds>0 && milliseconds<=GatewayCoreLifetimePipe.MaximumMilliseconds);string text=Encoding.ASCII.GetString(frame);
            if(text.StartsWith("HWGCLAUTH1|",StringComparison.Ordinal)){
                byte[] raw=new byte[32];for(int i=0;i<raw.Length;i++)raw[i]=(byte)(BadProofKey?8:7);
                using(HMACSHA256 mac=new HMACSHA256(raw))Check(text=="HWGCLAUTH1|"+Helper+"|"+Convert.ToBase64String(mac.ComputeHash(Encoding.ASCII.GetBytes("HyperWatch-Gateway-CoreLifetime-auth-v1|1.3.7|9|"+Commit+"|"+Tree+"|"+Core+"|"+Helper))));
                return;
            }
            Check(text.StartsWith("HWGCL1|1.3.7|9|"+Commit+"|"+Tree+"|"+Core+"|"+Helper+"|",StringComparison.Ordinal));Check(text.EndsWith("|CHALLENGE",StringComparison.Ordinal));
            ack=Encoding.ASCII.GetBytes(text.Substring(0,text.Length-9)+"ACK");Interlocked.Increment(ref Pulses);
        }
        public void Dispose(){
            Interlocked.Increment(ref Closes);if(CloseBefore){CloseBefore=false;throw new Exception("SYNTHETIC_BEFORE_CLOSE");}
            if(!Closed){if(CloseDelay>0)Thread.Sleep(CloseDelay);Closed=true;CloseEffects++;Reading.Dispose();Release.Dispose();}
            if(CloseAfter){CloseAfter=false;throw new Exception("SYNTHETIC_AFTER_CLOSE");}
        }
    }
    private static GatewayCoreLifetimeChannel New(Link link,Action loss=null,Func<long> clock=null,Action<Thread> starter=null)
    {
        byte[] key=new byte[32];for(int i=0;i<key.Length;i++)key[i]=7;
        GatewayCoreLifetimeChannel owner=new GatewayCoreLifetimeChannel(new GatewayBuildIdentity(Commit,Tree,new string('c',64)),Core,Helper,key,link,
            clock??delegate{if(link.ThrowClock)throw new Exception("SYNTHETIC_CLOCK");return Interlocked.Read(ref link.Time);},delegate{return link.Active;},loss??delegate{Interlocked.Increment(ref link.Losses);},starter);
        Array.Clear(key,0,key.Length);return owner;
    }
    public static int Main(string[] args)
    {
        if(args.Length!=1 || args[0]!="--offline")return 2;
        try{
            NativeCoreLifetimeLoss atomicLoss=new NativeCoreLifetimeLoss();Check(!atomicLoss.Denied);atomicLoss.Deny();Check(atomicLoss.Denied);atomicLoss.Deny();Check(atomicLoss.Denied);
            Check(typeof(NativeCoreLifetimeLoss).IsSealed);
            ParameterInfo[] nativeArguments=typeof(GatewayCoreLifetimeChannel).GetMethod("StartNative",BindingFlags.NonPublic|BindingFlags.Static).GetParameters();
            Check(nativeArguments.Length==4 && nativeArguments[0].ParameterType==typeof(GatewayHostRoot) && nativeArguments[2].ParameterType==typeof(NativeCoreLifetimeLoss) && nativeArguments[3].ParameterType==typeof(GatewayHostRequestBudget));
            foreach(FieldInfo field in typeof(NativeCoreLifetimeLoss).GetFields(BindingFlags.Instance|BindingFlags.NonPublic))Check(field.FieldType==typeof(int));
            int baseline=GatewayCoreLifetimeChannel.RetainedCount;Link link=new Link();GatewayCoreLifetimeChannel channel=New(link);
            Check(link.Opens==0 && link.Connects==0 && link.Pulses==0 && GatewayCoreLifetimeChannel.RetainedCount==baseline);
            foreach(string field in new string[]{"stop","initial","exchange","watchdog"})Check(typeof(GatewayCoreLifetimeChannel).GetField(field,BindingFlags.Instance|BindingFlags.NonPublic).GetValue(channel)==null);
            channel.Start();Check(channel.State=="live");Reject(delegate{channel.CaptureNativeClaim();});channel.Epoch.AssertLive();Check(link.Opens==1 && link.Connects==1 && link.Pulses==1);
            Check(typeof(GatewayCoreLifetimeChannel).GetField("key",BindingFlags.Instance|BindingFlags.NonPublic).GetValue(channel)==null);
            Interlocked.Exchange(ref link.Time,2000);Await(delegate{return Volatile.Read(ref link.Pulses)==2;});channel.Epoch.AssertLive();
            Interlocked.Exchange(ref link.Time,12000);Await(delegate{return Volatile.Read(ref link.Losses)==1;});Reject(delegate{channel.Epoch.AssertLive();});
            AwaitDenialSettled(channel);channel.Dispose();Check(channel.State=="closed" && link.Closed && link.CloseEffects==1 && GatewayCoreLifetimeChannel.RetainedCount==baseline);channel.Dispose();Check(link.Closes==1);
            foreach(string fault in new string[]{"wrong-hello","bad-ack","bad-proof","late-open","clock"}){
                Link bad=new Link {WrongHello=fault=="wrong-hello",BadAck=fault=="bad-ack",BadProofKey=fault=="bad-proof",OpenDelay=fault=="late-open"?5000:0,ThrowClock=fault=="clock"};GatewayCoreLifetimeChannel owner=New(bad);
                Reject(owner.Start);Check(owner.State=="hold");Reject(delegate{owner.Epoch.AssertLive();});Check(bad.Losses==1);AwaitDenialSettled(owner);owner.Dispose();Check(bad.Closed && GatewayCoreLifetimeChannel.RetainedCount==baseline);
                if(fault=="late-open")Check(bad.Connects==0);
            }
            // Deterministically reproduce the counter/completion distinction:
            // production Dispose must retain an in-flight loss callback even
            // though the callback's fake Losses counter already reads one.
            using(ManualResetEvent callbackEntered=new ManualResetEvent(false))using(ManualResetEvent callbackRelease=new ManualResetEvent(false)){
                Link callbackLink=new Link();GatewayCoreLifetimeChannel callbackOwner=New(callbackLink,delegate{Interlocked.Increment(ref callbackLink.Losses);callbackEntered.Set();callbackRelease.WaitOne();});callbackOwner.Start();
                Thread callbackThread=new Thread(callbackOwner.Deny);callbackThread.Start();
                try{
                    Check(callbackEntered.WaitOne(3000) && callbackLink.Losses==1);Reject(callbackOwner.Dispose);
                    Check(callbackOwner.State=="hold" && !callbackLink.Closed && GatewayCoreLifetimeChannel.RetainedCount==baseline+1);
                }finally{callbackRelease.Set();Check(callbackThread.Join(3000));}
                AwaitDenialSettled(callbackOwner);callbackOwner.Dispose();Check(callbackOwner.State=="closed" && callbackLink.Closed && GatewayCoreLifetimeChannel.RetainedCount==baseline);
            }
            foreach(bool after in new bool[]{false,true}){
                Link bad=new Link {CloseBefore=!after,CloseAfter=after};GatewayCoreLifetimeChannel owner=New(bad);owner.Start();Reject(owner.Dispose);
                Check(owner.State=="hold" && GatewayCoreLifetimeChannel.RetainedCount==baseline+1);owner.Dispose();Check(owner.State=="closed" && bad.CloseEffects==1 && bad.Closes==2 && GatewayCoreLifetimeChannel.RetainedCount==baseline);
            }
            Link unknown=new Link {HoldPulse=true};GatewayCoreLifetimeChannel retained=New(unknown);retained.Start();Interlocked.Exchange(ref unknown.Time,2000);Check(unknown.Reading.WaitOne(3000));
            try{
                unknown.Active=false;Await(delegate{return unknown.Losses==1;});Reject(delegate{retained.Epoch.AssertLive();});
                Reject(retained.Dispose);Check(retained.State=="hold" && !unknown.Closed && GatewayCoreLifetimeChannel.RetainedCount==baseline+1);
            }finally{unknown.Release.Set();}
            retained.Dispose();Check(unknown.Closed && retained.State=="closed" && GatewayCoreLifetimeChannel.RetainedCount==baseline);
            Link late=new Link {CloseDelay=5000};GatewayCoreLifetimeChannel overdue=New(late);overdue.Start();Reject(overdue.Dispose);
            Check(overdue.State=="hold" && late.Closed && GatewayCoreLifetimeChannel.RetainedCount==baseline+1);late.CloseDelay=0;overdue.Dispose();Check(late.CloseEffects==1 && GatewayCoreLifetimeChannel.RetainedCount==baseline);
            Link nested=new Link();GatewayCoreLifetimeChannel reentrant=null;bool refused=false;
            reentrant=New(nested,delegate{try{reentrant.Dispose();}catch(OwnerFailure){refused=true;}});reentrant.Start();reentrant.Dispose();Check(refused && reentrant.State=="closed" && GatewayCoreLifetimeChannel.RetainedCount==baseline);
            Link starting=new Link();GatewayCoreLifetimeChannel duringStart=null;bool closeRejected=false;
            duringStart=New(starting,null,delegate{try{duringStart.Dispose();}catch(OwnerFailure){closeRejected=true;}return 0;});
            Reject(duringStart.Start);Check(closeRejected && duringStart.State=="hold" && starting.Opens==0 && GatewayCoreLifetimeChannel.RetainedCount==baseline+1);
            AwaitDenialSettled(duringStart);duringStart.Dispose();Check(duringStart.State=="closed" && GatewayCoreLifetimeChannel.RetainedCount==baseline);
            foreach(int at in new int[]{1,2})foreach(bool after in new bool[]{false,true}){
                Link startFailure=new Link();int starts=0;List<Thread> attempted=new List<Thread>();
                GatewayCoreLifetimeChannel owner=New(startFailure,null,null,delegate(Thread thread){
                    attempted.Add(thread);if(++starts==at){if(after)thread.Start();throw new Exception("SYNTHETIC_THREAD_START");}thread.Start();
                });
                Reject(owner.Start);Check(owner.State=="hold" && GatewayCoreLifetimeChannel.RetainedCount==baseline+1);AwaitDenialSettled(owner);owner.Dispose();
                foreach(Thread thread in attempted)Check(!thread.IsAlive);Check(startFailure.Closed && GatewayCoreLifetimeChannel.RetainedCount==baseline);
            }
            Link finalAge=new Link();int main=Thread.CurrentThread.ManagedThreadId,samples=0;
            GatewayCoreLifetimeChannel final=null;bool earlyEpoch=false;
            final=New(finalAge,null,delegate{if(Thread.CurrentThread.ManagedThreadId==main && ++samples==12){try{final.Epoch.AssertLive();earlyEpoch=true;}catch{}Interlocked.Exchange(ref finalAge.Time,5000);}return Interlocked.Read(ref finalAge.Time);});
            Reject(final.Start);Check(final.State=="hold" && !earlyEpoch);AwaitDenialSettled(final);final.Dispose();Check(GatewayCoreLifetimeChannel.RetainedCount==baseline);
            Link cadence=new Link();bool moved=false;
            GatewayCoreLifetimeChannel cadenced=New(cadence,null,delegate{
                if(!moved)foreach(StackFrame frame in new StackTrace().GetFrames()){System.Reflection.MethodBase method=frame.GetMethod();if(method.DeclaringType==typeof(GatewayCoreProtocol) && method.Name=="Challenge"){moved=true;Interlocked.Exchange(ref cadence.Time,1);break;}}
                return Interlocked.Read(ref cadence.Time);
            });
            cadenced.Start();Check(moved);Interlocked.Exchange(ref cadence.Time,2000);Thread.Sleep(250);Check(cadence.Pulses==1 && cadence.Losses==0);
            Interlocked.Exchange(ref cadence.Time,2001);Await(delegate{return cadence.Pulses==2;});cadenced.Dispose();Check(GatewayCoreLifetimeChannel.RetainedCount==baseline);
            // A rollback visible only to the channel must not hide between
            // separate protocol/epoch observations (2 -> 1 -> 2).
            Link backwards=new Link();bool rollback=false;
            GatewayCoreLifetimeChannel regressed=New(backwards,null,delegate{
                bool epochConstructor=false,channelNow=false;
                foreach(StackFrame frame in new StackTrace().GetFrames()){
                    MethodBase method=frame.GetMethod();
                    if(method.DeclaringType==typeof(GatewayCoreEpoch) && method.Name==".ctor")epochConstructor=true;
                    if(method.DeclaringType==typeof(GatewayCoreLifetimeChannel) && method.Name=="Now")channelNow=true;
                }
                if(epochConstructor)Interlocked.Exchange(ref backwards.Time,2);
                if(channelNow && !epochConstructor && Interlocked.Read(ref backwards.Time)==2 && !rollback){rollback=true;return 1;}
                return Interlocked.Read(ref backwards.Time);
            });
            Reject(regressed.Start);Check(rollback && regressed.State=="hold" && backwards.Losses==1);
            Reject(delegate{regressed.Epoch.AssertLive();});AwaitDenialSettled(regressed);regressed.Dispose();Check(GatewayCoreLifetimeChannel.RetainedCount==baseline);
            // A sample begun before a concurrent advance is not a rollback.
            Link overlap=new Link();int reads=0;long older=-1;Exception overlapFailure=null;
            using(ManualResetEvent sampled=new ManualResetEvent(false))using(ManualResetEvent finish=new ManualResetEvent(false)){
                GatewayCoreLifetimeChannel overlapping=New(overlap,null,delegate{
                    int read=Interlocked.Increment(ref reads);if(read==1)return 0;
                    if(read==2){sampled.Set();finish.WaitOne();return 1;}return read==3?2:1;
                });
                MethodInfo observe=typeof(GatewayCoreLifetimeChannel).GetMethod("Now",BindingFlags.Instance|BindingFlags.NonPublic);
                Check((long)observe.Invoke(overlapping,null)==0);
                Thread delayed=new Thread(delegate(){try{older=(long)observe.Invoke(overlapping,null);}catch(Exception error){overlapFailure=error;}});delayed.Start();
                try{Check(sampled.WaitOne(3000));Check((long)observe.Invoke(overlapping,null)==2);}finally{finish.Set();}
                Check(delayed.Join(3000) && overlapFailure==null && older==1 && overlap.Losses==0);
                bool denied=false;try{observe.Invoke(overlapping,null);}catch(TargetInvocationException error){denied=error.InnerException is OwnerFailure;}
                Check(denied && overlap.Losses==1);overlapping.Dispose();Check(GatewayCoreLifetimeChannel.RetainedCount==baseline);
            }
            // White-box custody test only: no NativeClaim is issued. Exercise
            // the actual lease object with a fake owner and a retained counter.
            Link workLink=new Link();GatewayCoreLifetimeChannel workOwner=New(workLink);workOwner.Start();
            Type claimType=typeof(GatewayCoreLifetimeChannel.NativeClaim);
            bool issueRejected=false;try{claimType.GetMethod("Issue",BindingFlags.Static|BindingFlags.NonPublic).Invoke(null,new object[]{workOwner});}catch(TargetInvocationException error){issueRejected=error.InnerException is OwnerFailure;}
            Check(issueRejected);Reject(delegate{workOwner.CaptureNativeClaim();});
            object claimGate=typeof(GatewayCoreLifetimeChannel).GetField("admission",BindingFlags.Static|BindingFlags.NonPublic).GetValue(null);
            issueRejected=false;lock(claimGate){try{claimType.GetMethod("Issue",BindingFlags.Static|BindingFlags.NonPublic).Invoke(null,new object[]{workOwner});}catch(TargetInvocationException error){issueRejected=error.InnerException is OwnerFailure;}}
            Check(issueRejected);
            FieldInfo current=typeof(GatewayCoreLifetimeChannel).GetField("native",BindingFlags.Static|BindingFlags.NonPublic),heldClaim=typeof(GatewayCoreLifetimeChannel).GetField("nativeClaim",BindingFlags.Instance|BindingFlags.NonPublic);
            Check(current.GetValue(null)==null);
            object pureMetadata=Activator.CreateInstance(claimType,BindingFlags.Instance|BindingFlags.NonPublic,null,new object[]{workOwner},null);
            try{current.SetValue(null,workOwner);heldClaim.SetValue(workOwner,pureMetadata);Reject(delegate{workOwner.CaptureNativeClaim();});}
            finally{heldClaim.SetValue(workOwner,null);current.SetValue(null,null);}

            Type leaseType=claimType.GetNestedType("ForwardLease",BindingFlags.NonPublic);
            object lease=Activator.CreateInstance(leaseType,BindingFlags.Instance|BindingFlags.NonPublic,null,new object[]{workOwner},null);
            FieldInfo work=typeof(GatewayCoreLifetimeChannel).GetField("forwardWork",BindingFlags.Instance|BindingFlags.NonPublic);
            work.SetValue(workOwner,1);leaseType.GetField("Retained",BindingFlags.Instance|BindingFlags.NonPublic).SetValue(lease,true);
            bool wrongThread=false;Thread wrong=new Thread(delegate(){try{((IDisposable)lease).Dispose();}catch(OwnerFailure){wrongThread=true;}});wrong.Start();
            Check(wrong.Join(3000) && wrongThread && (int)work.GetValue(workOwner)==1);
            Reject(workOwner.Dispose);Check(!workLink.Closed && workOwner.State=="hold" && GatewayCoreLifetimeChannel.RetainedCount==baseline+1);
            ((IDisposable)lease).Dispose();((IDisposable)lease).Dispose();Check((int)work.GetValue(workOwner)==0);
            workOwner.Dispose();Check(workLink.Closed && GatewayCoreLifetimeChannel.RetainedCount==baseline);
            Link unused=new Link();GatewayCoreLifetimeChannel closed=New(unused);closed.Dispose();Reject(closed.Start);Check(unused.Opens==0 && unused.Closed);
            Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_CORE_LIFETIME_CHANNEL_ONLY\",\"checks\":"+checks+",\"actualNamedPipeOpened\":false,\"nativeOwnerOpened\":false,\"platformChanged\":false}");return 0;
        }catch(Exception error){Console.Error.WriteLine("OFFLINE_CHANNEL_FAILURE:checks="+checks+":"+error.Message+":"+error.StackTrace);return 2;}
    }
}
