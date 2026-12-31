// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;

namespace HyperWatch.GatewayOwner
{
    internal interface IGatewayCoreLifetimeLink:IDisposable
    {void Open();void Connect(int milliseconds);byte[] ReadFrame(int milliseconds);void WriteFrame(byte[] frame,int milliseconds);}
    internal sealed class NativeGatewayCoreLifetimeLink:IGatewayCoreLifetimeLink
    {
        private readonly GatewayCoreLifetimePipe pipe=new GatewayCoreLifetimePipe();
        internal void BindOwner(GatewayCoreLifetimeChannel owner){pipe.BindOwner(owner);}
        public void Open(){pipe.Open();}public void Connect(int milliseconds){pipe.Connect(milliseconds);}
        public byte[] ReadFrame(int milliseconds){return pipe.ReadFrame(milliseconds);}
        public void WriteFrame(byte[] frame,int milliseconds){pipe.WriteFrame(frame,milliseconds);}
        public void Dispose(){pipe.Dispose();}
    }
    // Retained handshake, independent watchdog and concrete fixed pipe adapter.
    // Still private/unregistered: native forward paths must retain this SAME
    // epoch before this component can become installed gateway authority.
    // Native denial may occur inside a private privilege scope. This sealed
    // notification is atomic metadata only: no delegate, callback, event, lock,
    // allocation or coordinator work runs at the notification boundary.
    internal sealed class NativeCoreLifetimeLoss
    {
        private int denied;
        internal bool Denied{get{return Volatile.Read(ref denied)!=0;}}
        internal void Deny(){Interlocked.Exchange(ref denied,1);}
    }
    internal sealed class GatewayCoreLifetimeChannel:IDisposable
    {
        private static readonly HashSet<GatewayCoreLifetimeChannel> roots=new HashSet<GatewayCoreLifetimeChannel>();
        private static readonly object admission=new object();private static GatewayCoreLifetimeChannel native;
        private readonly object cleanup=new object(),startup=new object();
        private readonly GatewayHostOwnerIdentity recoveryIdentity;private readonly GatewayBuildIdentity build;private readonly string core,helper;
        private readonly IGatewayCoreLifetimeLink link;private readonly Action<Thread> startThread;private readonly Func<long> clock;private readonly Func<bool> running;private readonly Action lost;
        private ManualResetEvent stop,initial;
        private byte[] key;private GatewayCoreProtocol protocol;private GatewayCoreEpoch epoch;
        private Thread exchange,watchdog;private bool exchangeStarted,watchdogStarted,eventsClosed;
        private NativeCoreLifetimeLoss nativeLoss;private NativeClaim nativeClaim;private int forwardWork;
        private GatewayHostRequestBudget activeRequest;
        private long observedClock=-1;
        private int dead,used,lossFailed,closed,published;private string state="new";
        internal GatewayCoreLifetimeChannel(GatewayBuildIdentity source,string coreNonce,string helperEpoch,byte[] helperKey,
            IGatewayCoreLifetimeLink transport,Func<long> monotonic,Func<bool> active,Action onLoss,Action<Thread> beginThread=null)
        {
            if(source==null || transport==null || monotonic==null || active==null || onLoss==null || helperKey==null || helperKey.Length!=32)throw new OwnerFailure("GW_CORE_LIFETIME_CHANNEL");
            GatewayHostBuildPolicy.Arguments(source.Commit,source.Tree);GatewayBundleManifest.Digest(coreNonce);GatewayBundleManifest.Digest(helperEpoch);
            recoveryIdentity=new GatewayHostOwnerIdentity(coreNonce,helperEpoch,source.Commit,source.Tree);build=source;core=coreNonce;helper=helperEpoch;key=(byte[])helperKey.Clone();link=transport;clock=monotonic;running=active;lost=onLoss;startThread=beginThread??delegate(Thread thread){thread.Start();};
        }
        internal GatewayHostOwnerIdentity RecoveryIdentity{get{return recoveryIdentity;}}
        internal string State {get{return Volatile.Read(ref closed)!=0?"closed":Volatile.Read(ref dead)!=0?"hold":state;}}
        internal GatewayCoreEpoch Epoch {get{GatewayCoreEpoch actual=epoch;if(Volatile.Read(ref published)==0 || Volatile.Read(ref dead)!=0 || actual==null)throw new OwnerFailure("GW_CORE_LIFETIME_CHANNEL");actual.AssertLive();if(Volatile.Read(ref dead)!=0)throw new OwnerFailure("GW_CORE_LIFETIME_CHANNEL");return actual;}}
        internal static int RetainedCount {get{lock(roots)return roots.Count;}}
        // The eventual authenticated HostHelper facade alone reads its fixed
        // protected helper key, calls this private factory, and clears its bytes.
        // No RPC/HTTP route currently invokes it.
        internal static GatewayCoreLifetimeChannel StartNative(GatewayHostRoot root,byte[] helperKey,NativeCoreLifetimeLoss loss,GatewayHostRequestBudget request)
        {
            if(root==null || loss==null || loss.Denied || request==null)throw new OwnerFailure("GW_CORE_LIFETIME_CHANNEL");
            request.Remaining();
            new NativeOwnerPlatform().AssertHelper();GatewayBuildIdentity source=GatewayBuildIdentity.Current();
            GatewayHostOwnerIdentity binding=root.AssertStarting(loss,request);GatewayHostBuildPolicy.Assert(binding.SourceCommit,binding.SourceTree,source);
            GatewayCoreLifetimeChannel owner;
            lock(admission){
                if(native!=null)throw new OwnerFailure("GW_CORE_LIFETIME_CHANNEL_ACTIVE");
                Stopwatch age=Stopwatch.StartNew();NativeGatewayCoreLifetimeLink transport=new NativeGatewayCoreLifetimeLink();
                owner=new GatewayCoreLifetimeChannel(source,binding.CoreNonce,binding.HelperEpoch,helperKey,transport,
                    delegate{return age.ElapsedMilliseconds;},delegate{return age.IsRunning;},loss.Deny);owner.nativeLoss=loss;owner.activeRequest=request;transport.BindOwner(owner);try{owner.nativeClaim=NativeClaim.Issue(owner);}catch{owner.ClearKey();throw;}native=owner;
            }
            try{request.Remaining();owner.Start();request.Remaining();return owner;}catch{owner.Deny();throw new GatewayCoreLifetimeRecoveryRequired(owner);}
        }

        // The actual facade registers before any request effect and completes
        // only after successful reply flush. Reply retention never increments
        // forwardWork: safety cleanup waits for native effects, not a blocked
        // response. Exact references and terminal CAS isolate stale observers.
        internal void RegisterRequest(GatewayHostRequestBudget request)
        {
            if(request==null)throw new OwnerFailure("GW_HOST_REQUEST_DEADLINE");request.Remaining();CaptureNativeClaim();
            if(Interlocked.CompareExchange(ref activeRequest,request,null)!=null)throw new OwnerFailure("GW_HOST_REQUEST_ACTIVE");
            try{request.Remaining();CaptureNativeClaim();}catch{request.Abandon();Deny();throw;}
        }
        internal void CheckResponse(GatewayHostRequestBudget request)
        {
            if(request==null || !Object.ReferenceEquals(Volatile.Read(ref activeRequest),request))throw new OwnerFailure("GW_HOST_REQUEST_ACTIVE");
            CaptureNativeClaim();request.Remaining();if(Volatile.Read(ref dead)!=0 || nativeLoss.Denied)throw new OwnerFailure("GW_CORE_LIFETIME_CHANNEL");
        }
        internal void CompleteRequest(GatewayHostRequestBudget request)
        {
            if(request==null || !Object.ReferenceEquals(Volatile.Read(ref activeRequest),request))throw new OwnerFailure("GW_HOST_REQUEST_ACTIVE");
            try{CaptureNativeClaim();request.Complete();}catch{if(request.Terminal!=1){request.Abandon();Deny();}throw;}
            Interlocked.CompareExchange(ref activeRequest,null,request);
        }
        internal void AbandonRequest(GatewayHostRequestBudget request)
        {if(request!=null && Object.ReferenceEquals(Volatile.Read(ref activeRequest),request) && request.Abandon())Deny();}
        private void CheckRequest()
        {
            GatewayHostRequestBudget actual=Volatile.Read(ref activeRequest);if(actual==null)return;
            try{actual.CheckActive();}catch{Deny();throw;}
        }

        internal void CheckPipe()
        {
            if(nativeLoss==null || nativeLoss.Denied || !Object.ReferenceEquals(Volatile.Read(ref native),this) ||
               Volatile.Read(ref dead)!=0 || Volatile.Read(ref closed)!=0)throw new OwnerFailure("GW_CORE_LIFETIME_CHANNEL");
            try{CheckRequest();GatewayCoreEpoch actual=epoch;if(actual==null)throw new OwnerFailure("GW_CORE_LIFETIME_CHANNEL");if(Volatile.Read(ref published)!=0)actual.AssertLive();else actual.Watch();CheckRequest();}
            catch{Deny();throw;}
            if(Volatile.Read(ref dead)!=0 || nativeLoss.Denied)throw new OwnerFailure("GW_CORE_LIFETIME_CHANNEL");
        }

        // This capability is issued ONLY inside StartNative, after the native
        // actor/build guards and actual concrete-link reservation. Constructible
        // protocol/epoch objects and offline channel instances cannot mint it.
        internal sealed class NativeClaim
        {
            private readonly GatewayCoreLifetimeChannel owner;
            private NativeClaim(GatewayCoreLifetimeChannel actual){owner=actual;}
            internal static NativeClaim Issue(GatewayCoreLifetimeChannel actual)
            {
                if(!Monitor.IsEntered(admission) || native!=null || actual==null || actual.nativeLoss==null || actual.nativeLoss.Denied || actual.nativeClaim!=null || actual.link.GetType()!=typeof(NativeGatewayCoreLifetimeLink) || Volatile.Read(ref actual.used)!=0)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");
                new NativeOwnerPlatform().AssertHelper();GatewayBuildIdentity source=GatewayBuildIdentity.Current();
                if(source.Commit!=actual.build.Commit || source.Tree!=actual.build.Tree || source.SupervisorSha256!=actual.build.SupervisorSha256)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");
                return new NativeClaim(actual);
            }
            internal void Check(){owner.AssertNativeClaim(this);}
            internal string CoreNonce{get{Check();return owner.core;}}
            internal string HelperEpoch{get{Check();return owner.helper;}}
            internal void AssertRequest(string coreNonce,string helperEpoch)
            {Check();if(coreNonce!=owner.core || helperEpoch!=owner.helper)throw new OwnerFailure("GW_CORE_LIFETIME_BINDING");Check();}
            internal IDisposable Enter()
            {
                Check();ForwardLease lease=new ForwardLease(owner);
                for(;;){int count=Volatile.Read(ref owner.forwardWork);if(count==Int32.MaxValue)throw new OwnerFailure("GW_CORE_LIFETIME_CAPACITY");if(Interlocked.CompareExchange(ref owner.forwardWork,count+1,count)==count)break;}
                lease.Retained=true;try{Check();return lease;}catch{lease.Dispose();throw;}
            }
            private sealed class ForwardLease:IDisposable
            {
                private readonly GatewayCoreLifetimeChannel owner;private readonly int thread=Thread.CurrentThread.ManagedThreadId;internal bool Retained;
                internal ForwardLease(GatewayCoreLifetimeChannel actual){owner=actual;}
                public void Dispose(){if(!Retained)return;if(thread!=Thread.CurrentThread.ManagedThreadId)throw new OwnerFailure("GW_CORE_LIFETIME_WORK_THREAD");Retained=false;Interlocked.Decrement(ref owner.forwardWork);}
            }
        }
        internal NativeClaim CaptureNativeClaim()
        {NativeClaim actual=nativeClaim;if(actual==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");AssertNativeClaim(actual);return actual;}
        private void AssertNativeClaim(NativeClaim actual)
        {
            if(actual==null || nativeLoss==null || nativeLoss.Denied || !Object.ReferenceEquals(nativeClaim,actual) || !Object.ReferenceEquals(Volatile.Read(ref native),this) || !(link is NativeGatewayCoreLifetimeLink) || Volatile.Read(ref published)==0 || Volatile.Read(ref closed)!=0 || Volatile.Read(ref dead)!=0)
                throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");
            try{CheckRequest();epoch.AssertLive();CheckRequest();}catch{Deny();throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");}
            if(Volatile.Read(ref dead)!=0 || Volatile.Read(ref closed)!=0 || !Object.ReferenceEquals(Volatile.Read(ref native),this))throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");
        }
        // Every participant observes the SAME clock history. Compare with the
        // observation already published before sampling; an overlapping older
        // sample may complete after another thread without being a rollback.
        // No monitor is held across a caller clock or the watchdog's deny path.
        private long Now()
        {
            try{
                if(Volatile.Read(ref dead)!=0)throw new OwnerFailure("GW_CORE_LIFETIME_CHANNEL");
                CheckRequest();bool active=running();long before=Interlocked.Read(ref observedClock);long now=clock();CheckRequest();
                if(!active || Volatile.Read(ref dead)!=0 || now<0 || now>Int64.MaxValue-10000 || now<before)throw new OwnerFailure("GW_CORE_LIFETIME_CHANNEL");
                for(;;){long previous=Interlocked.Read(ref observedClock);if(now<=previous || Interlocked.CompareExchange(ref observedClock,now,previous)==previous)break;}
                if(Volatile.Read(ref dead)!=0)throw new OwnerFailure("GW_CORE_LIFETIME_CHANNEL");return now;
            }catch{Deny();throw new OwnerFailure("GW_CORE_LIFETIME_CHANNEL");}
        }
        private int StartupLeft(long began)
        {if(Volatile.Read(ref dead)!=0)throw new OwnerFailure("GW_CORE_LIFETIME_CHANNEL");epoch.Watch();long left=5000-(Now()-began);if(left<1 || left>5000)throw new OwnerFailure("GW_CORE_LIFETIME_CHANNEL");return (int)left;}
        private int LiveLeft()
        {epoch.AssertLive();long left=protocol.AcceptedDeadline-Now();if(left<1)throw new OwnerFailure("GW_CORE_LIFETIME_CHANNEL");return (int)Math.Min(left,GatewayCoreLifetimePipe.MaximumMilliseconds);}
        private void ClearKey(){byte[] held=Interlocked.Exchange(ref key,null);if(held!=null)Array.Clear(held,0,held.Length);}
        internal void Deny()
        {
            Interlocked.Exchange(ref dead,1);GatewayCoreProtocol wire=protocol;if(wire!=null)wire.Revoke();GatewayCoreEpoch actual=epoch;if(actual!=null)actual.Revoke();
            // Exactly-one notification is independent of the permanent failure
            // latch. The epoch is already dead before callbacks or signaling.
            if(Interlocked.CompareExchange(ref notification,1,0)==0){
                try{
                    // Native claim checks may run inside a privilege scope:
                    // publish only atomic denial here. Owned channel threads
                    // and explicit cleanup perform event signaling separately.
                    try{NativeCoreLifetimeLoss actualLoss=nativeLoss;if(actualLoss!=null)actualLoss.Deny();else lost();}catch{Interlocked.Exchange(ref lossFailed,1);}
                }finally{Volatile.Write(ref notification,2);}
            }
        }
        private int notification,signals;
        private void SignalStops()
        {
            if(Interlocked.CompareExchange(ref signals,1,0)!=0)return;
            try{try{if(stop!=null)stop.Set();if(initial!=null)initial.Set();}catch{Interlocked.Exchange(ref lossFailed,1);}}
            finally{Volatile.Write(ref signals,2);}
        }

        internal void Start()
        {
            lock(startup){
                if(Interlocked.Exchange(ref used,1)!=0 || Volatile.Read(ref dead)!=0 || Volatile.Read(ref closed)!=0)throw new OwnerFailure("GW_CORE_LIFETIME_CHANNEL");
                lock(roots)roots.Add(this);state="starting";
                try{
                    stop=new ManualResetEvent(false);initial=new ManualResetEvent(false);
                    long began=Now();protocol=new GatewayCoreProtocol(build,core,helper,Now,running,PipeNative.Nonce);epoch=new GatewayCoreEpoch(protocol,Now);
                    exchange=new Thread(delegate(){Exchange(began);});exchange.IsBackground=true;exchange.Name="HyperWatch Core lifetime exchange";
                    watchdog=new Thread(Watch);watchdog.IsBackground=true;watchdog.Name="HyperWatch Core lifetime watchdog";
                    StartupLeft(began);watchdogStarted=true;startThread(watchdog);StartupLeft(began);exchangeStarted=true;startThread(exchange);
                    if(!initial.WaitOne(StartupLeft(began)))throw new OwnerFailure("GW_CORE_LIFETIME_CHANNEL");
                    epoch.AssertLive();StartupLeft(began);if(Volatile.Read(ref dead)!=0)throw new OwnerFailure("GW_CORE_LIFETIME_CHANNEL");state="live";Volatile.Write(ref published,1);if(Volatile.Read(ref dead)!=0)throw new OwnerFailure("GW_CORE_LIFETIME_CHANNEL");
                }catch{Deny();SignalStops();state="hold";throw new OwnerFailure("GW_CORE_LIFETIME_CHANNEL");}
            }
        }
        private void Watch()
        {
            try{while(!stop.WaitOne(100)){Now();epoch.Watch();Now();if(Volatile.Read(ref dead)!=0)throw new OwnerFailure("GW_CORE_LIFETIME_CHANNEL");}}
            catch{Deny();SignalStops();}
        }
        private void Exchange(long began)
        {
            try{
                StartupLeft(began);link.Open();StartupLeft(began);link.Connect(StartupLeft(began));StartupLeft(began);
                GatewayCoreAuthentication authentication=new GatewayCoreAuthentication(build,helper);
                byte[] hello=link.ReadFrame(StartupLeft(began));StartupLeft(began);
                byte[] proof=authentication.Accept(hello,key);ClearKey();
                if(authentication.CoreNonce!=core)throw new OwnerFailure("GW_CORE_LIFETIME_CHANNEL");
                link.WriteFrame(proof,StartupLeft(began));StartupLeft(began);
                byte[] frame=protocol.Challenge();long sentAt=Now();link.WriteFrame(frame,StartupLeft(began));protocol.ConfirmSent();StartupLeft(began);
                protocol.Accept(link.ReadFrame(StartupLeft(began)));StartupLeft(began);epoch.ConfirmInitial();epoch.AssertLive();initial.Set();
                for(;;){
                    epoch.AssertLive();long now=Now();int wait=(int)Math.Max(0,Math.Min(100,sentAt+2000-now));
                    if(stop.WaitOne(wait))break;epoch.AssertLive();now=Now();
                    if(now>=sentAt+2000){
                        frame=protocol.Challenge();sentAt=Now();link.WriteFrame(frame,LiveLeft());protocol.ConfirmSent();epoch.AssertLive();
                        protocol.Accept(link.ReadFrame(LiveLeft()));epoch.AssertLive();
                    }
                }
            }catch{Deny();SignalStops();}
            finally{ClearKey();Deny();SignalStops();}
        }
        private static int CloseLeft(Stopwatch age)
        {long left=5000-age.ElapsedMilliseconds;if(!age.IsRunning || left<1)throw new OwnerFailure("GW_CORE_LIFETIME_CLEANUP");return (int)left;}
        private static void JoinOwned(Thread thread,bool attempted,Stopwatch age)
        {
            if(!attempted)return;if(thread==null || Thread.CurrentThread==thread)throw new OwnerFailure("GW_CORE_LIFETIME_CLEANUP");
            // Start attempt custody is recorded BEFORE Thread.Start. After the
            // startup monitor quiesces, Unstarted is definitive; every other
            // actual thread must join, including Start throwing after acceptance.
            if((thread.ThreadState & System.Threading.ThreadState.Unstarted)!=0)return;
            if(!thread.Join(CloseLeft(age)))throw new OwnerFailure("GW_CORE_LIFETIME_CLEANUP");
        }
        public void Dispose()
        {
            if(Volatile.Read(ref closed)!=0)return;Stopwatch age=Stopwatch.StartNew();Deny();SignalStops();
            if(!Monitor.TryEnter(cleanup,CloseLeft(age)))throw new OwnerFailure("GW_CORE_LIFETIME_CLEANUP");
            try{
                if(Volatile.Read(ref closed)!=0)return;if(Volatile.Read(ref notification)==1 || Volatile.Read(ref signals)==1)throw new OwnerFailure("GW_CORE_LIFETIME_CLEANUP");state="closing";
                if(Monitor.IsEntered(startup))throw new OwnerFailure("GW_CORE_LIFETIME_CLEANUP");
                if(!Monitor.TryEnter(startup,CloseLeft(age)))throw new OwnerFailure("GW_CORE_LIFETIME_CLEANUP");
                Monitor.Exit(startup);
                JoinOwned(exchange,exchangeStarted,age);JoinOwned(watchdog,watchdogStarted,age);
                while(Volatile.Read(ref forwardWork)!=0){CloseLeft(age);Thread.Sleep(1);}
                CloseLeft(age);link.Dispose();CloseLeft(age);ClearKey();
                if(!eventsClosed){if(stop!=null)stop.Dispose();if(initial!=null)initial.Dispose();eventsClosed=true;}
                if(!Monitor.TryEnter(admission,CloseLeft(age)))throw new OwnerFailure("GW_CORE_LIFETIME_CLEANUP");
                try{
                    if(!Monitor.TryEnter(roots,CloseLeft(age)))throw new OwnerFailure("GW_CORE_LIFETIME_CLEANUP");
                    try{CloseLeft(age);if(Volatile.Read(ref lossFailed)!=0)throw new OwnerFailure("GW_CORE_LIFETIME_CLEANUP");
                        roots.Remove(this);if(Object.ReferenceEquals(native,this))native=null;Volatile.Write(ref closed,1);state="closed";
                    }finally{Monitor.Exit(roots);}
                }finally{Monitor.Exit(admission);}
            }catch{state="hold";throw new OwnerFailure("GW_CORE_LIFETIME_CLEANUP");}
            finally{Monitor.Exit(cleanup);}
        }
    }
    internal sealed class GatewayCoreLifetimeRecoveryRequired:Exception
    {internal readonly GatewayCoreLifetimeChannel Retained;internal GatewayCoreLifetimeRecoveryRequired(GatewayCoreLifetimeChannel actual):base("GW_CORE_LIFETIME_CLEANUP_REQUIRED"){Retained=actual;}}
    internal interface ISupervisionChannel
    {
        void Start();
        void Exchange(string operation);
        void AssertHealthy(bool stopping);
        bool WaitForStop(int milliseconds);
        void Close();
    }

    // Called by a future HostHelper owner-lifetime coordinator. It owns the
    // serial exchange loop, never the profile or independent Linux stop proof.
    internal sealed class LeasePump
    {
        private readonly ISupervisionChannel channel;
        private readonly Func<long> clock;
        private readonly Action startupAcknowledged;
        private long last = -1;
        private int used;
        internal LeasePump(ISupervisionChannel value, Func<long> monotonic, Action acknowledged=null)
        { if(value == null || monotonic == null) throw new OwnerFailure("GW_SUPERVISION_ARGUMENT"); channel=value; clock=monotonic; startupAcknowledged=acknowledged; }
        private long Now()
        {
            long now=clock();
            if(now<0 || now<last || now>Int64.MaxValue-10000) throw new OwnerFailure("GW_SUPERVISION_CLOCK");
            last=now; return now;
        }
        internal void Run()
        {
            if(Interlocked.Exchange(ref used,1)!=0) throw new OwnerFailure("GW_SUPERVISION_ALREADY_USED");
            try
            {
                if(channel.WaitForStop(0)) return;
                channel.Start();
                long sentAt=Now(); channel.AssertHealthy(false); channel.Exchange("start"); channel.AssertHealthy(false);
                long acknowledgedAt=Now();
                if(acknowledgedAt-sentAt>=WorkerProtocol.StartupMilliseconds) throw new OwnerFailure("GW_SUPERVISION_LEASE_EXPIRED");
                // A cold start that already crossed a heartbeat interval sends
                // its first heartbeat immediately. Linux enforces its own lease.
                sentAt=Math.Max(sentAt,acknowledgedAt-2000);
                // Suppress publication after cancellation, while preserving
                // the established bounded graceful stop exchange below.
                if(!channel.WaitForStop(0) && startupAcknowledged!=null) startupAcknowledged();
                for(;;)
                {
                    long now=Now();
                    if(now-sentAt>=WorkerProtocol.LeaseMilliseconds) throw new OwnerFailure("GW_SUPERVISION_LEASE_EXPIRED");
                    int wait=(int)Math.Max(0,Math.Min(100, sentAt+2000-now));
                    if(channel.WaitForStop(wait))
                    {
                        // The peer may close stderr after emitting stopped.
                        // EOF is allowed only with a valid source-bound stop ACK.
                        if(Now()-sentAt>=WorkerProtocol.LeaseMilliseconds) throw new OwnerFailure("GW_SUPERVISION_LEASE_EXPIRED");
                        channel.AssertHealthy(false); channel.Exchange("stop"); channel.AssertHealthy(true); return;
                    }
                    channel.AssertHealthy(false); now=Now();
                    if(now-sentAt>=WorkerProtocol.LeaseMilliseconds) throw new OwnerFailure("GW_SUPERVISION_LEASE_EXPIRED");
                    if(now>=sentAt+2000) { sentAt=now; channel.Exchange("heartbeat"); channel.AssertHealthy(false); }
                }
            }
            finally { channel.Close(); }
        }
    }

    // Reads at most one byte and never stores/logs its content. A byte, a read
    // error or unexpected EOF faults the session. Quiet stderr stays one
    // cancellable async request rather than repeated timeout/retry reads.
    internal sealed class StderrWatch
    {
        private static readonly HashSet<StderrWatch> roots=new HashSet<StderrWatch>();
        private readonly BoundedPipe pipe;
        private readonly ManualResetEvent stop=new ManualResetEvent(false);
        private readonly Thread thread;
        private readonly object gate=new object();
        private string state="new";
        private bool closed, closing, started;
        internal static int RetainedCount { get { lock(roots) return roots.Count; } }
        internal StderrWatch(BoundedPipe value)
        {
            if(value==null) throw new OwnerFailure("GW_SUPERVISION_ARGUMENT"); pipe=value;
            thread=new Thread(Observe); thread.IsBackground=true; thread.Name="HyperWatch gateway stderr";
        }
        internal void Start()
        {
            lock(gate)
            {
                if(state!="new" || closed || closing) throw new OwnerFailure("GW_STDERR_ALREADY_USED");
                state="watching"; lock(roots) roots.Add(this);
                try { thread.Start(); started=true; } catch { state="failed"; throw new OwnerFailure("GW_STDERR_START"); }
            }
        }
        private void Observe()
        {
            string result="failed";
            try { int count=pipe.Observe(stop); result=count<0 ? "canceled" : count==0 ? "eof" : "output"; }
            catch { }
            lock(gate) state=result;
        }
        internal void AssertHealthy(bool stopping)
        {
            lock(gate)
            {
                if(closed || (state!="watching" && !(stopping && state=="eof"))) throw new OwnerFailure("GW_STDERR_UNHEALTHY");
            }
        }
        internal void Close()
        {
            lock(gate) { if(closed) return; closing=true; stop.Set(); }
            // Never hold gate across Join: the observer publishes its result.
            if(started && !thread.Join(2000)) throw new OwnerFailure("GW_STDERR_JOIN_UNCONFIRMED");
            pipe.CancelAndClose();
            lock(gate) { if(closed) return; stop.Dispose(); closed=true; lock(roots) roots.Remove(this); }
        }
        internal void AssertClosedWithoutOutput()
        {
            lock(gate)
                if(!closed || (state!="new" && state!="canceled" && state!="eof")) throw new OwnerFailure("GW_STDERR_UNHEALTHY");
        }
    }

    internal sealed class SupervisionChannel : ISupervisionChannel
    {
        private readonly WorkerConversation conversation;
        private readonly BoundedPipe input, output;
        private readonly StderrWatch error;
        private readonly WaitHandle requestedStop;
        internal SupervisionChannel(WorkerConversation value, BoundedPipe stdin, BoundedPipe stdout, BoundedPipe stderr, WaitHandle stop)
        {
            if(value==null || stdin==null || stdout==null || stderr==null || stop==null ||
                Object.ReferenceEquals(stdin,stdout) || Object.ReferenceEquals(stdin,stderr) || Object.ReferenceEquals(stdout,stderr)) throw new OwnerFailure("GW_SUPERVISION_ARGUMENT");
            conversation=value; input=stdin; output=stdout; requestedStop=stop; error=new StderrWatch(stderr);
        }
        public void Start() { error.Start(); }
        public void Exchange(string operation) { conversation.Exchange(operation); }
        public void AssertHealthy(bool stopping) { error.AssertHealthy(stopping); }
        public bool WaitForStop(int milliseconds) { return requestedStop.WaitOne(milliseconds); }
        public void Close()
        {
            // Attempt every close even if one pending operation is retained.
            bool complete=true;
            try { input.CancelAndClose(); } catch { complete=false; }
            try { output.CancelAndClose(); } catch { complete=false; }
            try { error.Close(); error.AssertClosedWithoutOutput(); } catch { complete=false; }
            if(!complete) throw new OwnerFailure("GW_SUPERVISION_CLEANUP_UNCONFIRMED");
        }
    }
}
