// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    internal static int ColdOpeningTransactionCases()
    {
        int before=checks;MethodInfo finish=typeof(GatewayRuntimeOpening).GetMethod("CompleteOrdinaryOpening",BindingFlags.Static|BindingFlags.NonPublic);Check(finish!=null);
        foreach(bool removal in new bool[]{false,true})foreach(string shape in new string[]{"clean","running","start","stop","failure"})
        {
            MemoryGatewayStore store=ControllerStore();GatewayRecord original=store.Read();
            if(shape!="clean"){original.Phase=shape=="start"?"stopped":"imported";original.PossiblyRunning=true;original.Pending=shape=="start"?"start":shape=="stop"?"stop":"";original.OperationId=original.Pending==""?"":InitializationGeneration;store.Bytes=GatewayRecordCodec.Encode(original);}
            RuntimeRecoveryRun recovery=new RuntimeRecoveryRun();GatewayRunController controller=new GatewayRunController(store,original.Binding(),delegate{},recovery);
            try{
                // The real removal opening admits retained start/stop state;
                // its later source assertion needs the completed stop commit.
                if(removal)GatewayRemovalOpening.Assert(original);
                int writes=store.Writes.Count,calls=0;
                recovery.FailStop=shape=="failure";Action stop=delegate{calls++;controller.Stop();};
                if(shape=="failure"){
                    bool rejected=false;try{finish.Invoke(null,new object[]{original,stop});}catch(TargetInvocationException failure){rejected=failure.InnerException is OwnerFailure && failure.InnerException.Message=="GW_TEST_STOP_UNCONFIRMED";}Check(rejected && calls==1 && store.Writes.Count==writes+1 && store.Read().Pending=="stop" && store.Read().PossiblyRunning);
                    recovery.FailStop=false;controller.Stop();
                }else{
                    finish.Invoke(null,new object[]{original,stop});GatewayRecord actual=store.Read();
                    Check(calls==(shape=="clean"?0:1) && actual.Phase=="stopped" && actual.Pending=="" && !actual.PossiblyRunning);
                    Check(store.Writes.Count==writes+(shape=="clean"?0:2));Check(recovery.Recoveries==(shape=="clean"?0:1) && recovery.Stops==recovery.Recoveries);
                    if(shape!="clean")Check(store.Writes[writes].StartsWith("stop:") && store.Writes[writes+1]==":stopped:False");
                    if(removal){int committedWrites=store.Writes.Count;controller.Stop();Check(store.Writes.Count==committedWrites && store.Read().Pending=="" && !store.Read().PossiblyRunning);}
                }
            }finally{controller.Dispose();}
        }
        return checks-before;
    }
    private sealed class RuntimeAttempt : IRuntimeAdmissionAttempt
    {
        internal readonly RetirementFixture Fixture;internal GatewayRecord Actual;internal byte[] Journal;internal string Fault="";internal bool Closed;internal int CloseFailures,CloseAfterFailures;
        private readonly object gate=new object(),claim=new object();private readonly GatewayPublicationReservation owner=new GatewayPublicationReservation();
        internal RuntimeAttempt(RetirementFixture f){Fixture=f;Actual=f.Witness.Current;Journal=GatewayRetirementJournal.Begin(f.Plan,f.Witness,f.Crypto);for(int i=0;i<10;i++)Journal=GatewayRetirementJournal.Advance(Journal,f.Witness,f.Crypto);}
        public GatewayRecord Safety{get{return Actual.Copy();}}
        public void WithEvidence(Action action){owner.Use(gate,claim,delegate{if(Closed)throw new IOException("CLOSED");},action);}
        public void CheckSafety(GatewayRecord expected){if(!GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(expected),GatewayRecordCodec.Encode(Actual)))throw new IOException("SAFETY");}
        internal GatewayRuntimeAudit Audit(){return new GatewayRuntimeAudit(Actual,Fixture.Witness.Build,Fixture.Witness.MainRoot,Fixture.Witness.Root,Fixture.Witness.File,Fixture.Witness.Cipher,Journal,Fixture.Absent,Fixture.Crypto);}
        public void CheckFresh(GatewayRecord expected){CheckSafety(expected);if(Fault=="fresh")throw new IOException("FRESH");if(Fault=="slow")Thread.Sleep(GatewayPublicationHold.FreshMilliseconds+100);Check(Audit().Classification=="authenticated-retirement-audit-reconciliation-required");}
        public void AssertOwnerStopped(){if(Fault=="owner")throw new IOException("OWNER");}
        public void Dispose(){owner.Close(gate,claim,delegate{if(Closed)return;if(CloseFailures-->0)throw new IOException("CLOSE");Closed=true;if(CloseAfterFailures-->0)throw new IOException("CLOSE-AFTER");});}
    }
    private sealed class RuntimeRecoveryRun : IGatewayOwnedRunFactory,IGatewayRecoveryRunFactory,IGatewayOwnedRun
    {
        internal int Recoveries,Stops;internal bool FailStop;private GatewayRecord record;
        public IGatewayOwnedRun Create(){throw new Exception("UNEXPECTED_START");}
        public IGatewayOwnedRun Recover(GatewayRecord actual){Recoveries++;record=actual.Copy();return this;}
        public void Start(GatewayRecord actual){throw new Exception("UNEXPECTED_START");}
        public WorkerStartupReceipt WaitForStartup(int ms){throw new Exception("UNEXPECTED_START");}
        public void StopAndConfirm(GatewayRecord actual){GatewayRunIdentity.Assert(record,actual);Stops++;if(FailStop)throw new OwnerFailure("GW_TEST_STOP_UNCONFIRMED");}
    }
    private sealed class CoreNeverLink:IGatewayCoreLifetimeLink
    {
        internal int Effects,Closes;
        public void Open(){Effects++;throw new Exception("UNEXPECTED_NATIVE_LINK");}public void Connect(int milliseconds){Effects++;throw new Exception("UNEXPECTED_NATIVE_LINK");}
        public byte[] ReadFrame(int milliseconds){Effects++;throw new Exception("UNEXPECTED_NATIVE_LINK");}public void WriteFrame(byte[] bytes,int milliseconds){Effects++;throw new Exception("UNEXPECTED_NATIVE_LINK");}public void Dispose(){Closes++;}
    }
    private sealed class CoreForwardCounter:IDisposable
    {
        internal object Gate;internal int Calls;
        public void Dispose(){Check(!Monitor.IsEntered(Gate));Calls++;}
    }
    private static void CoreRuntimeLeaseCase(bool token)
    {
        object gate=new object();CoreForwardCounter forward=new CoreForwardCounter{Gate=gate};IDisposable initial=null;Type holder;
        if(token){initial=new GatewayTokenDeadline().Enter(gate);holder=typeof(GatewayRuntimeLifetime).GetNestedType("TokenLease",BindingFlags.NonPublic);}
        else{Monitor.Enter(gate);holder=typeof(GatewayRuntimeLifetime).GetNestedType("Lease",BindingFlags.NonPublic);}
        IDisposable lease=(IDisposable)Activator.CreateInstance(holder,BindingFlags.Instance|BindingFlags.NonPublic,null,new object[]{token?(object)initial:gate,forward},null);Exception wrong=null;
        Thread thread=new Thread(delegate(){try{lease.Dispose();}catch(Exception error){wrong=error;}});thread.Start();
        Check(thread.Join(3000) && wrong is SynchronizationLockException && Monitor.IsEntered(gate) && forward.Calls==0);
        lease.Dispose();lease.Dispose();Check(!Monitor.IsEntered(gate) && forward.Calls==1);
    }
    private static void CoreAtomicCloseCases()
    {
        BindingFlags access=BindingFlags.Instance|BindingFlags.NonPublic;
        using(ManualResetEvent entered=new ManualResetEvent(false))using(ManualResetEvent release=new ManualResetEvent(false))using(ManualResetEvent stopped=new ManualResetEvent(false))using(ManualResetEvent initial=new ManualResetEvent(false)){
            CoreNeverLink link=new CoreNeverLink();int callbacks=0;Exception failure=null;
            GatewayCoreLifetimeChannel owner=new GatewayCoreLifetimeChannel(new GatewayBuildIdentity(new string('a',40),new string('b',40),new string('c',64)),new string('d',64),new string('e',64),new byte[32],link,delegate{return 0;},delegate{return true;},delegate{Interlocked.Increment(ref callbacks);entered.Set();if(!release.WaitOne(3000))throw new Exception("CALLBACK_RELEASE_TIMEOUT");});
            typeof(GatewayCoreLifetimeChannel).GetField("stop",access).SetValue(owner,stopped);typeof(GatewayCoreLifetimeChannel).GetField("initial",access).SetValue(owner,initial);
            Thread deny=new Thread(delegate(){try{owner.Deny();}catch(Exception error){failure=error;}});
            try{deny.Start();Check(entered.WaitOne(3000));owner.Deny();Check(callbacks==1 && !stopped.WaitOne(0) && !initial.WaitOne(0));
                Reject("GW_CORE_LIFETIME_CLEANUP",owner.Dispose);Check(link.Closes==0 && owner.State=="hold");Check(stopped.WaitOne(0) && initial.WaitOne(0));}
            finally{release.Set();Check(deny.Join(3000));}
            Check(failure==null && callbacks==1);owner.Dispose();owner.Dispose();Check(link.Closes==1 && link.Effects==0 && owner.State=="closed");
        }
        using(ManualResetEvent stopped=new ManualResetEvent(false))using(ManualResetEvent initial=new ManualResetEvent(false)){
            CoreNeverLink link=new CoreNeverLink();GatewayCoreLifetimeChannel owner=new GatewayCoreLifetimeChannel(new GatewayBuildIdentity(new string('a',40),new string('b',40),new string('c',64)),new string('d',64),new string('e',64),new byte[32],link,delegate{return 0;},delegate{return true;},delegate{});
            typeof(GatewayCoreLifetimeChannel).GetField("stop",access).SetValue(owner,stopped);typeof(GatewayCoreLifetimeChannel).GetField("initial",access).SetValue(owner,initial);
            FieldInfo signals=typeof(GatewayCoreLifetimeChannel).GetField("signals",access);signals.SetValue(owner,1);
            Reject("GW_CORE_LIFETIME_CLEANUP",owner.Dispose);Check(link.Closes==0 && owner.State=="hold" && !stopped.WaitOne(0) && !initial.WaitOne(0));
            signals.SetValue(owner,2);owner.Dispose();Check(link.Closes==1 && link.Effects==0 && owner.State=="closed");
        }
    }
    private static void CoreRequestFinalClockCase(bool pipe)
    {
        BindingFlags access=BindingFlags.Instance|BindingFlags.NonPublic;FieldInfo current=typeof(GatewayCoreLifetimeChannel).GetField("native",BindingFlags.Static|BindingFlags.NonPublic);Check(current.GetValue(null)==null);
        Action advance=null;CoreNeverLink link=new CoreNeverLink();GatewayBuildIdentity build=new GatewayBuildIdentity(new string('a',40),new string('b',40),new string('c',64));string core=new string('d',64),helper=new string('e',64);
        GatewayCoreLifetimeChannel owner=new GatewayCoreLifetimeChannel(build,core,helper,new byte[32],link,delegate{if(advance!=null)advance();return 0;},delegate{return true;},delegate{});
        Func<long> clock=(Func<long>)Delegate.CreateDelegate(typeof(Func<long>),owner,typeof(GatewayCoreLifetimeChannel).GetMethod("Now",access));
        GatewayCoreProtocol protocol=new GatewayCoreProtocol(build,core,helper,clock,delegate{return true;},delegate{return new string('f',64);});typeof(GatewayCoreLifetimeChannel).GetField("protocol",access).SetValue(owner,protocol);
        GatewayCoreEpoch epoch=new GatewayCoreEpoch(protocol,clock);typeof(GatewayCoreLifetimeChannel).GetField("epoch",access).SetValue(owner,epoch);
        string challenge=System.Text.Encoding.ASCII.GetString(protocol.Challenge());protocol.ConfirmSent();protocol.Accept(System.Text.Encoding.ASCII.GetBytes(challenge.Substring(0,challenge.Length-9)+"ACK"));epoch.ConfirmInitial();
        GatewayHostRequestBudget budget=GatewayHostRequestBudget.Create("GatewayRuntimeOpen",DateTimeOffset.UtcNow.AddMilliseconds(4500).ToString("yyyy-MM-ddTHH:mm:ss.fffZ",System.Globalization.CultureInfo.InvariantCulture));
        System.Diagnostics.Stopwatch age=(System.Diagnostics.Stopwatch)typeof(GatewayHostRequestBudget).GetField("age",access).GetValue(budget);NativeCoreLifetimeLoss loss=new NativeCoreLifetimeLoss();
        typeof(GatewayCoreLifetimeChannel).GetField("nativeLoss",access).SetValue(owner,loss);typeof(GatewayCoreLifetimeChannel).GetField("activeRequest",access).SetValue(owner,budget);typeof(GatewayCoreLifetimeChannel).GetField("published",access).SetValue(owner,1);
        int reads=0;advance=delegate{if(++reads==(pipe?2:1))age.Stop();};
        // Pure protocol/epoch and temporary root metadata only. No claim is
        // issued, native factory called or actual link/pipe opened.
        try{current.SetValue(null,owner);if(pipe)Reject("GW_CORE_LIFETIME_EPOCH",owner.CheckPipe);else Reject("GW_CORE_LIFETIME_CHANNEL",delegate{clock();});
            Check(!age.IsRunning && loss.Denied && budget.Terminal==2 && link.Effects==0);}
        finally{advance=null;current.SetValue(null,null);owner.Dispose();Check(link.Closes==1 && link.Effects==0);}
    }
    private static void CoreRequestPipeCases()
    {
        foreach(bool write in new bool[]{false,true})foreach(bool expire in new bool[]{false,true})using(ManualResetEvent started=new ManualResetEvent(false)){
            FakeRequest untouched=new FakeRequest{Count=1};FakePipe driver=new FakePipe{Next=untouched};BoundedPipe pipe=new BoundedPipe(driver);
            object gate=typeof(BoundedPipe).GetField("gate",BindingFlags.Instance|BindingFlags.NonPublic).GetValue(pipe);
            System.Diagnostics.Stopwatch age=System.Diagnostics.Stopwatch.StartNew();GatewayHostRequestState request=new GatewayHostRequestState(5000);Exception failure=null;
            Thread queued=new Thread(delegate(){started.Set();try{pipe.TransferGuarded(write,new byte[1],1,expire?50:5000,age,delegate{request.Observe(true,0,5000);});}catch(Exception error){failure=error;}});
            Monitor.Enter(gate);try{queued.Start();Check(started.WaitOne(3000));if(expire)Check(SpinWait.SpinUntil(delegate{return age.ElapsedMilliseconds>=50;},3000));else Check(request.Abandon());}finally{Monitor.Exit(gate);}
            Check(queued.Join(3000) && failure is OwnerFailure && Object.ReferenceEquals(driver.Next,untouched) && driver.Writes.Count==0);pipe.CancelAndClose();Check(driver.Closed);
        }
        BindingFlags access=BindingFlags.Instance|BindingFlags.NonPublic|BindingFlags.Public|BindingFlags.Static;
        MethodInfo guarded=typeof(BoundedPipe).GetMethod("TransferGuarded",access,null,new Type[]{typeof(bool),typeof(byte[]),typeof(int),typeof(int),typeof(System.Diagnostics.Stopwatch),typeof(Action)},null);
        bool connects=false,reads=false,writes=false;
        foreach(Type closure in typeof(GatewayCoreLifetimePipe).GetNestedTypes(access))foreach(MethodInfo method in closure.GetMethods(access|BindingFlags.DeclaredOnly)){
            if(method.GetMethodBody()==null)continue;if(HostCallOffset(closure,method.Name,guarded)<0)continue;
            if(method.Name.Contains("Connect"))connects=true;if(method.Name.Contains("ReadFrame"))reads=true;if(method.Name.Contains("WriteFrame"))writes=true;
        }
        Check(connects && reads && writes);
        int fence=HostCallOffset(typeof(GatewayCoreLifetimePipe),"OpenCore",typeof(GatewayCoreLifetimePipe).GetMethod("LiveRemaining",access));
        int effect=HostCallOffset(typeof(GatewayCoreLifetimePipe),"OpenCore",typeof(PipeNative).GetMethod("CreateNamedPipeW",access));Check(fence>=0 && effect>fence);
        Check(HostCallOffset(typeof(GatewayCoreLifetimePipe),"Check",typeof(GatewayCoreLifetimeChannel).GetMethod("CheckPipe",access))>=0);
    }
    private static void CoreRequestBudgetCases()
    {
        Reject("GW_HOST_REQUEST_DEADLINE",delegate{new GatewayHostRequestState(0);});Reject("GW_HOST_REQUEST_DEADLINE",delegate{new GatewayHostRequestState(660001);});
        GatewayHostRequestState live=new GatewayHostRequestState(5000);Check(live.Observe(true,100,4900)==4900);Check(live.Observe(true,200,999999)==4800);
        GatewayHostRequestState wall=new GatewayHostRequestState(5000);Reject("GW_HOST_REQUEST_DEADLINE",delegate{wall.Observe(true,1,0);});Check(wall.Terminal==2 && !wall.Abandon());
        foreach(long spent in new long[]{-1,5000,6000}){GatewayHostRequestState late=new GatewayHostRequestState(5000);Reject("GW_HOST_REQUEST_DEADLINE",delegate{late.Observe(true,spent,5000);});Check(late.Terminal==2);}
        GatewayHostRequestState stopped=new GatewayHostRequestState(5000);Reject("GW_HOST_REQUEST_DEADLINE",delegate{stopped.Observe(false,0,5000);});Check(stopped.Terminal==2);
        GatewayHostRequestState abandoned=new GatewayHostRequestState(5000);Check(abandoned.Abandon() && !abandoned.Abandon());Reject("GW_HOST_REQUEST_DEADLINE",delegate{abandoned.Complete(true,0,5000);});Check(abandoned.Terminal==3);
        GatewayHostRequestState a=new GatewayHostRequestState(5000),b=new GatewayHostRequestState(5000);a.Complete(true,100,4900);Check(a.Terminal==1 && !a.Abandon());
        Check(a.Observe(false,9000,-1000)==0 && b.Observe(true,0,5000)==5000 && b.Terminal==0);Reject("GW_HOST_REQUEST_DEADLINE",delegate{a.Complete(true,100,4900);});
        for(int n=0;n<32;n++){
            GatewayHostRequestState racing=new GatewayHostRequestState(5000);Exception unexpected=null;
            Thread expire=new Thread(delegate(){try{racing.Observe(true,5000,5000);}catch(OwnerFailure){}catch(Exception error){unexpected=error;}});expire.Start();
            try{racing.Complete(true,1,4999);}catch(OwnerFailure){}Check(expire.Join(3000) && unexpected==null && (racing.Terminal==1 || racing.Terminal==2));
            if(racing.Terminal==1)Check(racing.Observe(false,6000,-1)==0);else Reject("GW_HOST_REQUEST_DEADLINE",delegate{racing.Observe(true,1,4999);});
        }
        string soon=DateTimeOffset.UtcNow.AddMilliseconds(4500).ToString("yyyy-MM-ddTHH:mm:ss.fffZ",System.Globalization.CultureInfo.InvariantCulture);
        GatewayHostRequestBudget concrete=GatewayHostRequestBudget.Create("GatewayRuntimeOpen",soon);Check(concrete.Remaining()>0 && concrete.Remaining()<=4500);
        Reject("GW_HOST_REQUEST_OPERATION",delegate{GatewayHostRequestBudget.Create("gatewayruntimeopen",soon);});
        GatewayHostRequestBudget coldAdmission=GatewayHostRequestBudget.Create("GatewayInstalledAdmission",DateTimeOffset.UtcNow.AddSeconds(29).ToString("yyyy-MM-ddTHH:mm:ss.fffZ"));
        Check(coldAdmission.Remaining()>5000 && coldAdmission.Remaining()<=29000);
        Check(coldAdmission.Abandon());Reject("GW_HOST_REQUEST_DEADLINE",delegate{coldAdmission.Remaining();});
        Reject("GW_HOST_REQUEST_DEADLINE",delegate{GatewayHostRequestBudget.Create("GatewayInstalledAdmission",DateTimeOffset.UtcNow.AddSeconds(31).ToString("yyyy-MM-ddTHH:mm:ss.fffZ"));});
        // An ordinary start of Core opens the gateway with this operation when a
        // removal request was left behind. Five seconds were too short for it on a
        // busy server, so it has the same limit as an installation.
        foreach(string opening in new string[]{"GatewayRuntimeOpen","GatewayRuntimeInstall"}){
            GatewayHostRequestBudget slow=GatewayHostRequestBudget.Create(opening,DateTimeOffset.UtcNow.AddSeconds(650).ToString("yyyy-MM-ddTHH:mm:ss.fffZ"));Check(slow.Remaining()>600000);
            Reject("GW_HOST_REQUEST_DEADLINE",delegate{GatewayHostRequestBudget.Create(opening,DateTimeOffset.UtcNow.AddSeconds(670).ToString("yyyy-MM-ddTHH:mm:ss.fffZ"));});
        }
        Reject("GW_HOST_REQUEST_DEADLINE",delegate{GatewayHostRequestBudget.Create("GatewayRuntimeInspect",DateTimeOffset.UtcNow.AddSeconds(30).ToString("yyyy-MM-ddTHH:mm:ss.fffZ"));});
        // A grant or a check that runs out of time ends every remote desktop. Both get
        // half a minute, so that a server without a free processor can still answer.
        foreach(string transport in new string[]{"GatewayTransportIssue","GatewayTransportValidate"}){
            GatewayHostRequestBudget patient=GatewayHostRequestBudget.Create(transport,DateTimeOffset.UtcNow.AddSeconds(29).ToString("yyyy-MM-ddTHH:mm:ss.fffZ"));Check(patient.Remaining()>25000);
            Reject("GW_HOST_REQUEST_DEADLINE",delegate{GatewayHostRequestBudget.Create(transport,DateTimeOffset.UtcNow.AddSeconds(31).ToString("yyyy-MM-ddTHH:mm:ss.fffZ"));});
        }
        Reject("GW_HOST_REQUEST_DEADLINE",delegate{GatewayHostRequestBudget.Create("GatewayRuntimeOpen","2020-01-01T00:00:00.000Z");});
        Reject("GW_HOST_REQUEST_DEADLINE",delegate{GatewayHostRequestBudget.Create("GatewayRuntimeOpen","2026-10-21T00:00:00Z");});
        concrete.Complete();concrete.CheckActive();Check(concrete.Terminal==1 && !concrete.Abandon());Reject("GW_HOST_REQUEST_DEADLINE",delegate{concrete.Remaining();});
        BindingFlags access=BindingFlags.Instance|BindingFlags.NonPublic;CoreNeverLink link=new CoreNeverLink();NativeCoreLifetimeLoss loss=new NativeCoreLifetimeLoss();int callbacks=0;
        GatewayCoreLifetimeChannel owner=new GatewayCoreLifetimeChannel(new GatewayBuildIdentity(new string('a',40),new string('b',40),new string('c',64)),new string('d',64),new string('e',64),new byte[32],link,delegate{return 0;},delegate{return true;},delegate{callbacks++;});
        GatewayHostRequestBudget failed=GatewayHostRequestBudget.Create("GatewayRuntimeOpen",soon);Check(failed.Abandon());
        typeof(GatewayCoreLifetimeChannel).GetField("nativeLoss",access).SetValue(owner,loss);typeof(GatewayCoreLifetimeChannel).GetField("activeRequest",access).SetValue(owner,failed);
        try{typeof(GatewayCoreLifetimeChannel).GetMethod("CheckRequest",access).Invoke(owner,null);Check(false);}catch(TargetInvocationException error){Check(error.InnerException is OwnerFailure);}
        Check(loss.Denied && callbacks==0 && owner.State=="hold" && link.Effects==0 && (int)typeof(GatewayCoreLifetimeChannel).GetField("forwardWork",access).GetValue(owner)==0);
        owner.Dispose();Check(link.Closes==1 && link.Effects==0);
    }
    private static int CoreRuntimeCases()
    {
        int before=checks;BindingFlags access=BindingFlags.Public|BindingFlags.NonPublic|BindingFlags.Instance|BindingFlags.Static;
        CoreNeverLink link=new CoreNeverLink();GatewayCoreLifetimeChannel owner=new GatewayCoreLifetimeChannel(new GatewayBuildIdentity(new string('a',40),new string('b',40),new string('c',64)),new string('d',64),new string('e',64),new byte[32],link,delegate{return 0;},delegate{return true;},delegate{});
        GatewayCoreLifetimeChannel.NativeClaim fake=(GatewayCoreLifetimeChannel.NativeClaim)Activator.CreateInstance(typeof(GatewayCoreLifetimeChannel.NativeClaim),BindingFlags.Instance|BindingFlags.NonPublic,null,new object[]{owner},null);
        GatewayRuntimeLifetime lifetime=new GatewayRuntimeLifetime(null,fake);int effects=0;
        Reject("GW_CORE_LIFETIME_NATIVE_CLAIM",delegate{GatewayHostRuntime.OpenForCore(null);});Reject("GW_CORE_LIFETIME_NATIVE_CLAIM",delegate{GatewayHostRuntime.OpenForCore(fake);});
        Reject("GW_CORE_LIFETIME_NATIVE_CLAIM",delegate{GatewayHostRuntime.InstallForCore(new string('c',64),null);});Reject("GW_CORE_LIFETIME_NATIVE_CLAIM",delegate{GatewayHostRuntime.InstallForCore(new string('c',64),fake);});
        Check(typeof(GatewayHostRuntime).GetField("current",access).GetValue(null)==null && link.Effects==0);
        Reject("GW_CORE_LIFETIME_NATIVE_CLAIM",lifetime.Check);Reject("GW_CORE_LIFETIME_NATIVE_CLAIM",delegate{lifetime.Use(delegate{effects++;});});Check(effects==0);
        lifetime.Close(delegate{effects++;});Check(effects==1);Reject("GW_RUNTIME_ADMISSION_REVOKED",lifetime.Check);
        NativeOwnerProcessKernel kernel=new NativeOwnerProcessKernel();Reject("GW_CORE_LIFETIME_BINDING",delegate{kernel.BindCore(null);});Reject("GW_CORE_LIFETIME_NATIVE_CLAIM",delegate{kernel.BindCore(fake);});
        Check(typeof(NativeOwnerProcessKernel).GetField("core",access).GetValue(kernel)==null);Check(link.Effects==0);
        MethodInfo fence=typeof(NativeOwnerProcessKernel).GetMethod("FenceCore",access);
        {int guarded=HostCallOffset(typeof(NativeOwnerProcessKernel),"Prepare",fence),effect=HostCallOffset(typeof(NativeOwnerProcessKernel),"Prepare",typeof(WorkerNative).GetMethod("CreateJobObjectW",access));Check(guarded>=0 && effect>guarded);}
        {int guarded=HostCallOffset(typeof(NativeOwnerProcessKernel),"HoldExecutable",fence),effect=HostCallOffset(typeof(NativeOwnerProcessKernel),"HoldExecutable",typeof(WorkerNative).GetMethod("CreateFileW",access));Check(guarded>=0 && effect>guarded);}
        Check(HostCallOffset(typeof(NativeOwnerProcessKernel),"TakeResumeThread",fence)>=0);
        {int guarded=HostCallOffset(typeof(NativeOwnerProcessKernel),"AssignJob",fence),effect=HostCallOffset(typeof(NativeOwnerProcessKernel),"AssignJob",typeof(WorkerNative).GetMethod("AssignProcessToJobObject",access));Check(guarded>=0 && effect>guarded);}
        bool actualCreateFenced=false;
        foreach(Type closure in typeof(NativeOwnerProcessKernel).GetNestedTypes(access))foreach(MethodInfo method in closure.GetMethods(access|BindingFlags.DeclaredOnly)){
            if(method.GetMethodBody()==null)continue;int create=HostCallOffset(closure,method.Name,typeof(WorkerNative).GetMethod("CreateProcessAsUserW",access));
            if(create>=0){int guarded=HostCallOffset(closure,method.Name,fence);Check(guarded>=0 && guarded<create);
                int importAge=HostCallOffset(closure,method.Name,typeof(GatewayImportDeadline).GetMethod("Remaining",access)),exchangeAge=HostCallOffset(closure,method.Name,typeof(GatewayExchangeDeadline).GetMethod("Remaining",access));
                Check(importAge>guarded && importAge<create && exchangeAge>guarded && exchangeAge<create);actualCreateFenced=true;}
        }
        Check(actualCreateFenced);
        object tokenGate=new object();IDisposable tokenLease=new GatewayTokenDeadline().Enter(tokenGate);Exception wrongThread=null;
        Thread wrong=new Thread(delegate(){try{tokenLease.Dispose();}catch(Exception error){wrongThread=error;}});wrong.Start();Check(wrong.Join(3000) && wrongThread is SynchronizationLockException);
        Check(Monitor.IsEntered(tokenGate));tokenLease.Dispose();Check(!Monitor.IsEntered(tokenGate));tokenLease.Dispose();
        CoreRuntimeLeaseCase(false);CoreRuntimeLeaseCase(true);
        // Construct only a data-only store shell; no filesystem constructor or
        // positive native capability issuance is exercised by this regression.
        NativeGatewayStore store=(NativeGatewayStore)System.Runtime.Serialization.FormatterServices.GetUninitializedObject(typeof(NativeGatewayStore));
        Reject("GW_CORE_LIFETIME_NATIVE_CLAIM",delegate{store.BindCore(null);});Reject("GW_CORE_LIFETIME_NATIVE_CLAIM",delegate{store.BindCore(fake);});
        Reject("GW_CORE_LIFETIME_NATIVE_CLAIM",delegate{store.RequireForwardCore();});
        typeof(NativeGatewayStore).GetField("forwardCore",access).SetValue(store,fake);
        Reject("GW_CORE_LIFETIME_NATIVE_CLAIM",store.AssertForwardCore);
        MethodInfo storeFence=typeof(NativeGatewayStore).GetMethod("FenceForward",access);
        Check(HostCallOffset(typeof(NativeGatewayStore),"WriteCore",storeFence)>=0);
        Check(HostCallOffset(typeof(NativeGatewayStore),"ArchiveRemovedCore",storeFence)>=0);
        Check(HostCallOffset(typeof(NativeGatewayStore),"ReplaceImported",storeFence)>=0);
        Check(HostCallOffset(typeof(NativeGatewayStore),"ReadCore",storeFence)<0);
        Check(HostCallOffset(typeof(NativeGatewayStore),"CloseCore",storeFence)<0);
        foreach(Type backend in new Type[]{typeof(NativeGatewayImportAttemptBackend),typeof(NativeGatewayImportOriginBackend),typeof(NativeGatewayImportInputBackend),typeof(NativeInitializationKeyBackend)}){
            Check(HostCallOffset(backend,backend==typeof(NativeGatewayImportOriginBackend)?"Begin":"CreateNew",typeof(NativeGatewayStore).GetMethod("AssertForwardCore",access))>=0);
            Check(HostCallOffset(backend,backend==typeof(NativeGatewayImportInputBackend)?"FlushAndCloseWriter":"Flush",typeof(NativeGatewayStore).GetMethod("AssertForwardCore",access))>=0);
        }

        Reject("GW_CORE_LIFETIME_NATIVE_CLAIM",delegate{new NativeInitializationKeyCrypto(fake);});

        Reject("GW_CORE_LIFETIME_NATIVE_CLAIM",delegate{new NativeImportTransitionCrypto(fake);});
        Reject("GW_CORE_LIFETIME_NATIVE_CLAIM",delegate{new NativeImportTransitionCrypto().Protect(new byte[]{1},new byte[32]);});
        Reject("GW_CORE_LIFETIME_NATIVE_CLAIM",delegate{new NativeInitializationKeyCrypto().Protect(new byte[16],new byte[32]);});
        Reject("GW_CORE_LIFETIME_NATIVE_CLAIM",delegate{new NativeInitializationKeyCrypto().Fill(new byte[16]);});
        Check(HostCallOffset(typeof(NativeGatewayRuntime),"Start",typeof(NativeGatewayRuntime).GetMethod("ForwardWork",access))>=0);
        Check(HostCallOffset(typeof(NativeGatewayRuntime),"Stop",typeof(NativeGatewayRuntime).GetMethod("ForwardWork",access))>=0);
        Check(HostCallOffset(typeof(NativeGatewayRuntime),"Status",typeof(NativeGatewayRuntime).GetMethod("ForwardWork",access))>=0);
        Check(HostCallOffset(typeof(NativeGatewayRuntime),"RecoverAndClose",typeof(NativeGatewayRuntime).GetMethod("ForwardWork",access))<0);

        MethodInfo checkCore=typeof(GatewayCoreLifetimeChannel.NativeClaim).GetMethod("Check",access),freshAge=typeof(GatewayPublicationHold).GetMethod("AssertFresh",access);
        int publicationCore=HostCallOffset(typeof(NativePublicationFiles),"Replace",checkCore),publicationAge=HostCallOffset(typeof(NativePublicationFiles),"Replace",freshAge),replacement=HostCallOffset(typeof(NativePublicationFiles),"Replace",typeof(File).GetMethod("Replace",new Type[]{typeof(string),typeof(string),typeof(string),typeof(bool)}));
        Check(publicationCore>=0 && publicationAge>publicationCore && replacement>publicationAge);
        Type storage=typeof(OwnerContext.NativeImportSession).GetNestedType("NativeImportStorage",access);
        int hardeningCore=HostCallOffset(storage,"HardenDisk",checkCore),hardeningAge=HostCallOffset(storage,"HardenDisk",typeof(GatewayHardeningDeadline).GetMethod("Check",access)),hardeningEffect=HostCallOffset(storage,"HardenDisk",storage.GetMethod("SetSecurityInfo",access));
        Check(hardeningCore>=0 && hardeningAge>hardeningCore && hardeningEffect>hardeningAge);
        ConstructorInfo guardedStream=typeof(GatewayInstallationStream).GetConstructor(access,null,new Type[]{typeof(Stream),typeof(Action)},null);
        foreach(Type backend in new Type[]{typeof(NativeGatewayImportAttemptBackend),typeof(NativeGatewayImportOriginBackend),typeof(NativeGatewayImportInputBackend),typeof(NativeInitializationKeyBackend)})
            Check(HostCallOffset(backend,backend==typeof(NativeGatewayImportInputBackend)?"get_Output":"CreateNew",guardedStream)>=0);


        CoreAtomicCloseCases();CoreRequestBudgetCases();CoreRequestPipeCases();CoreRequestFinalClockCase(false);CoreRequestFinalClockCase(true);
        Check(owner.State=="new"); // A fabricated claim must not poison an unrelated owner.
        int callbacks=0;CoreNeverLink atomicLink=new CoreNeverLink();GatewayCoreLifetimeChannel atomicOwner=new GatewayCoreLifetimeChannel(new GatewayBuildIdentity(new string('a',40),new string('b',40),new string('c',64)),new string('d',64),new string('e',64),new byte[32],atomicLink,delegate{return 0;},delegate{return true;},delegate{callbacks++;});
        NativeCoreLifetimeLoss nativeLoss=new NativeCoreLifetimeLoss();
        using(ManualResetEvent stopped=new ManualResetEvent(false))using(ManualResetEvent initial=new ManualResetEvent(false)){
            typeof(GatewayCoreLifetimeChannel).GetField("nativeLoss",access).SetValue(atomicOwner,nativeLoss);
            typeof(GatewayCoreLifetimeChannel).GetField("stop",access).SetValue(atomicOwner,stopped);typeof(GatewayCoreLifetimeChannel).GetField("initial",access).SetValue(atomicOwner,initial);
            atomicOwner.Deny();atomicOwner.Deny();Check(nativeLoss.Denied && callbacks==0 && atomicOwner.State=="hold");
            Check(!stopped.WaitOne(0) && !initial.WaitOne(0) && atomicLink.Effects==0);
            atomicOwner.Dispose();Check(atomicOwner.State=="closed" && callbacks==0 && atomicLink.Effects==0);
        }
        MethodInfo signal=typeof(GatewayCoreLifetimeChannel).GetMethod("SignalStops",access),deny=typeof(GatewayCoreLifetimeChannel).GetMethod("Deny",access);
        Check(HostCallOffset(typeof(GatewayCoreLifetimeChannel),"Deny",typeof(System.Threading.EventWaitHandle).GetMethod("Set"))<0);
        Check(HostCallOffset(typeof(GatewayCoreLifetimeChannel),"Deny",signal)<0);
        Check(HostCallOffset(typeof(GatewayCoreLifetimeChannel),"AssertNativeClaim",deny)>=0);
        GatewayHostOwnerIdentity identity=owner.RecoveryIdentity;Check(identity.CoreNonce==new string('d',64) && identity.HelperEpoch==new string('e',64) && identity.SourceCommit==new string('a',40) && identity.SourceTree==new string('b',40));
        Check(identity.Matches(new GatewayHostOwnerIdentity(identity.CoreNonce,identity.HelperEpoch,identity.SourceCommit,identity.SourceTree)));
        Check(!identity.Matches(new GatewayHostOwnerIdentity(new string('f',64),identity.HelperEpoch,identity.SourceCommit,identity.SourceTree)));
        owner.Dispose();Check(Object.ReferenceEquals(identity,owner.RecoveryIdentity));Reject("GW_CORE_LIFETIME_NATIVE_CLAIM",fake.Check);
        owner.Dispose();Check(link.Effects==0);return checks-before;
    }
    private static void RuntimeAdmissionCases()
    {
        RetirementFixture f=new RetirementFixture();RuntimeAttempt model=new RuntimeAttempt(f);GatewayRecord current=f.Witness.Current;
        Check(GatewayRuntimeProjection.Hash(current,current.Revision)==GatewayImportAttemptPlan.Hash(GatewayRecordCodec.Encode(current)));
        Check(typeof(GatewayRuntimeProjection).GetMethods(BindingFlags.Static|BindingFlags.NonPublic).All(m=>m.ReturnType!=typeof(GatewayRecord)));
        ConstructorInfo[] constructors=typeof(NativeRuntimeAdmission).GetConstructors(BindingFlags.Instance|BindingFlags.NonPublic);Check(constructors.Length==1 && constructors[0].IsPrivate);
        Reject("GW_RUNTIME_ADMISSION_ARGUMENT",delegate{NativeRuntimeAdmission.Reconcile(null,null,null);});
        GatewayRuntimeAudit audit=model.Audit();Check(audit.Classification=="authenticated-retirement-audit-reconciliation-required");GatewayRecord copy=audit.Current;copy.Credential[0]^=1;Check(audit.Current.Credential[0]==current.Credential[0]);
        GatewayRuntimeAudit.AssertWitnessName(f.Record,f.Record.Installation+"."+f.Record.Operation+".committed");checks++;
        Reject("GW_RUNTIME_AUDIT_NAME",delegate{GatewayRuntimeAudit.AssertWitnessName(f.Record,f.Record.Installation+"."+InitializationGeneration+".committed");});
        bool sourceEffects=false;GatewayRecord foreignSource=current.Copy();foreignSource.SourceTree=new string('f',40);
        Reject("GW_RUNTIME_BUILD_BINDING",delegate{GatewayRuntimeOpening.Run(foreignSource,f.Witness.Build,delegate{sourceEffects=true;},delegate{sourceEffects=true;},delegate{sourceEffects=true;});});Check(!sourceEffects);
        // Actual evolving main, never a fabricated historical record authority.
        for(int revision=0;revision<6;revision++)foreach(string phase in new string[]{"stopped","imported"})foreach(string pending in new string[]{"","start","stop"})
        {
            GatewayRecord actual=current.Copy();actual.Revision+=revision;actual.Phase=phase;actual.Pending=pending;actual.OperationId=pending==""?"":InitializationGeneration;actual.PossiblyRunning=phase=="imported" || pending=="start";
            try{actual.Validate();}catch(OwnerFailure){continue;}
            model.Actual=actual;Check(GatewayRuntimeProjection.Hash(actual,current.Revision)==f.Record.MainHash);Check(model.Audit().Classification=="authenticated-retirement-audit-reconciliation-required");
        }
        foreach(string field in new string[]{"source","tree","bundle","owner","profile","registration","storage","directory","disk","credential","revision","unregister"})
        {
            GatewayRecord changed=current.Copy();
            if(field=="source")changed.SourceCommit=new string('f',40);if(field=="tree")changed.SourceTree=new string('f',40);if(field=="bundle")changed.BundleSha256=new string('f',64);if(field=="owner")changed.OwnerSid=changed.MachineSid+"-1002";if(field=="profile")changed.Profile=changed.Profile.Replace("Users","Profiles");
            if(field=="registration")changed.Registration="{66666666-6666-4666-8666-666666666666}";if(field=="storage")changed.Storage="D:"+changed.Storage.Substring(2);if(field=="directory")changed.StorageIdentity=RetireId(900);if(field=="disk")changed.DiskIdentity=RetireId(901);if(field=="credential")changed.Credential[0]^=1;if(field=="revision")changed.Revision--;if(field=="unregister"){changed.Pending="unregister";changed.OperationId=InitializationGeneration;}
            model.Actual=changed;Check(RetireFails(delegate{model.Audit();}));
        }
        model.Actual=current.Copy();byte[] final=(byte[])model.Journal.Clone();
        for(int frames=0;frames<10;frames++){model.Journal=GatewayRetirementJournal.Begin(f.Plan,f.Witness,f.Crypto);for(int i=0;i<frames;i++)model.Journal=GatewayRetirementJournal.Advance(model.Journal,f.Witness,f.Crypto);Check(RetireFails(delegate{model.Audit();}));}
        model.Journal=final;
        for(int i=0;i<final.Length;i+=97){model.Journal=final.Take(i).ToArray();Check(RetireFails(delegate{model.Audit();}));model.Journal=(byte[])final.Clone();model.Journal[i]^=1;Check(RetireFails(delegate{model.Audit();}));}model.Journal=final;
        for(int slot=0;slot<5;slot++)
        {
            GatewayRetirementObservation[] leaves=(GatewayRetirementObservation[])f.Absent.Clone();leaves[slot]=f.Present[slot];
            Check(RetireFails(delegate{new GatewayRuntimeAudit(current,f.Witness.Build,f.Witness.MainRoot,f.Witness.Root,f.Witness.File,f.Witness.Cipher,final,leaves,f.Crypto);}));
            leaves[slot]=f.Observe(slot,null,3,null);Check(RetireFails(delegate{new GatewayRuntimeAudit(current,f.Witness.Build,f.Witness.MainRoot,f.Witness.Root,f.Witness.File,f.Witness.Cipher,final,leaves,f.Crypto);}));
        }
        foreach(string fault in new string[]{"root","file","main-root","supervisor","cipher"})
        {
            byte[] cipher=f.Witness.Cipher;if(fault=="cipher")cipher[0]^=1;
            GatewayBuildIdentity build=fault=="supervisor"?new GatewayBuildIdentity(current.SourceCommit,current.SourceTree,(f.Witness.Build.SupervisorSha256[0]=='f'?"e":"f")+f.Witness.Build.SupervisorSha256.Substring(1)):f.Witness.Build;
            bool rejected=RetireFails(delegate{new GatewayRuntimeAudit(current,build,fault=="main-root"?RetireId(900):f.Witness.MainRoot,fault=="root"?RetireId(901):f.Witness.Root,fault=="file"?RetireId(902):f.Witness.File,cipher,final,f.Absent,f.Crypto);});if(!rejected)throw new Exception("RUNTIME_AUDIT_ACCEPTED_"+fault);Check(rejected);
        }
        GatewayRecord start=current.Copy();start.Revision++;start.Pending="start";start.OperationId=InitializationGeneration;start.PossiblyRunning=true;
        GatewayRuntimeProjection.AssertTransition(current,start,current.Revision);checks++;
        byte[] captured=GatewayOrdinaryStoreWrite.Capture(start);GatewayRecord alias=start.Copy();alias.Credential[0]^=1;byte[] poisoned=GatewayOrdinaryStoreWrite.Capture(alias);alias.Credential=(byte[])start.Credential.Clone();
        GatewayRuntimeProjection.AssertTransition(current,GatewayRecordCodec.Decode(captured),current.Revision);checks++;
        Check(RetireFails(delegate{GatewayRuntimeProjection.AssertTransition(current,GatewayRecordCodec.Decode(poisoned),current.Revision);}));
        start.Credential[0]^=1;Check(!GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(start),captured));start=GatewayRecordCodec.Decode(captured);
        Check(GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(start),captured));
        GatewayRecord running=start.Copy();running.Revision++;running.Phase="imported";running.Pending="";running.OperationId="";GatewayRuntimeProjection.AssertTransition(start,running,current.Revision);checks++;
        GatewayRecord stop=running.Copy();stop.Revision++;stop.Pending="stop";stop.OperationId=InitializationGeneration;GatewayRuntimeProjection.AssertTransition(running,stop,current.Revision);checks++;
        GatewayRecord stopped=stop.Copy();stopped.Revision++;stopped.Phase="stopped";stopped.Pending="";stopped.OperationId="";stopped.PossiblyRunning=false;GatewayRuntimeProjection.AssertTransition(stop,stopped,current.Revision);checks++;
        foreach(GatewayRecord bad in new GatewayRecord[]{current.Copy(),running.Copy(),stopped.Copy()}){bad.Revision=current.Revision+1;Check(RetireFails(delegate{GatewayRuntimeProjection.AssertTransition(current,bad,current.Revision);}));}
        using(System.Security.SecureString password=FixturePassword())
        {
            foreach(string fault in new string[]{"","fresh","owner","open","worker","controls","windows","close","slow"})
            {
                FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);RuntimeAttempt attempt=new RuntimeAttempt(f){Fault=fault};ImportStopFactory factory=new ImportStopFactory(owner){Fault=fault};GatewayRuntimeLifetime live=null;
                if(fault==""){live=context.ConfirmRuntimeAdmission(attempt,factory);live.Check();checks++;Check(!factory.WorkerInstance.Inner.Resumed && factory.WorkerInstance.Inner.WindowsStopped && !owner.Profile.Unloaded);}
                else try{context.ConfirmRuntimeAdmission(attempt,factory);throw new Exception("EXPECTED_RUNTIME_HOLD");}catch(OwnerRecoveryRequired){Check(!owner.Profile.Unloaded && !attempt.Closed);}
                factory.Fault="";attempt.Fault="";factory.Running();context.Dispose();Check(owner.Profile.Unloaded && attempt.Closed);if(live!=null)Reject("GW_RUNTIME_ADMISSION_REVOKED",live.Check);
            }
            // Failed launch inputs never preclude already-owned safety stop.
            foreach(bool failBundle in new bool[]{false,true})
            {
                FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);RuntimeAttempt attempt=new RuntimeAttempt(f);ImportStopFactory factory=new ImportStopFactory(owner);bool attached=false;
                bool failed=RetireFails(delegate{GatewayRuntimeOpening.Run(attempt.Safety,f.Witness.Build,delegate{context.ConfirmRuntimeAdmission(attempt,factory);},delegate{Check(factory.WorkerInstance.Inner.WindowsStopped && !factory.WorkerInstance.Inner.Resumed);if(failBundle)throw new IOException("BUNDLE");},delegate{attached=true;});});
                Check(failed==failBundle && attached!=failBundle && !owner.Profile.Unloaded);context.Dispose();Check(attempt.Closed && owner.Profile.Unloaded);
            }
            foreach(string late in new string[]{"source-before","source-after","ownership-before","ownership-after","profile-before","profile-after","custody-after"})
            {
                FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);RuntimeAttempt attempt=new RuntimeAttempt(f);ImportStopFactory factory=new ImportStopFactory(owner);GatewayRuntimeLifetime live=context.ConfirmRuntimeAdmission(attempt,factory);
                if(late=="source-before")attempt.CloseFailures=1;if(late=="source-after")attempt.CloseAfterFailures=1;if(late=="ownership-before")factory.Backend.DisposeFailures=1;if(late=="ownership-after")factory.Backend.DisposeAfterFailures=1;if(late=="profile-before")owner.UnloadFailures=1;if(late=="profile-after")owner.UnloadAfterFailures=1;if(late=="custody-after")owner.CustodyCloseAfterFailures=1;
                try{context.Dispose();throw new Exception("EXPECTED_RUNTIME_CLOSE_HOLD");}catch(OwnerRecoveryRequired){Check(!owner.Reduced.Closed);}Reject("GW_RUNTIME_ADMISSION_REVOKED",live.Check);int clients=factory.ControlsFactory.Clients.Count;factory.Running();context.Dispose();Check(owner.Reduced.Closed && owner.Profile.Unloaded && attempt.Closed);if(!late.StartsWith("source"))Check(factory.ControlsFactory.Clients.Count==clients);
            }
        }
        // Revocation waits for the actual admitted effect scope, then rejects
        // every new operation. No check/effect race against token disposal.
        using(ManualResetEvent entered=new ManualResetEvent(false))using(ManualResetEvent release=new ManualResetEvent(false))using(ManualResetEvent revoked=new ManualResetEvent(false))
        {
            GatewayRuntimeLifetime lifetime=new GatewayRuntimeLifetime(null);Exception error=null;
            Thread effect=new Thread(delegate(){try{lifetime.Use(delegate{entered.Set();if(!release.WaitOne(5000))throw new Exception("TIMEOUT");});}catch(Exception e){error=e;}});effect.Start();Check(entered.WaitOne(5000));
            Thread close=new Thread(delegate(){lifetime.Revoke();revoked.Set();});close.Start();Check(!revoked.WaitOne(20));release.Set();Check(effect.Join(5000) && close.Join(5000) && error is OwnerFailure && error.Message=="GW_RUNTIME_ADMISSION_REVOKED");Reject("GW_RUNTIME_ADMISSION_REVOKED",delegate{lifetime.Use(delegate{throw new Exception("MUST_NOT_RUN");});});
        }
        using(ManualResetEvent entered=new ManualResetEvent(false))using(ManualResetEvent release=new ManualResetEvent(false))
        {
            GatewayRuntimeLifetime lifetime=new GatewayRuntimeLifetime(null);Exception error=null;
            Thread effect=new Thread(delegate(){try{lifetime.Use(delegate{entered.Set();if(!release.WaitOne(5000))throw new Exception("TIMEOUT");});}catch(Exception e){error=e;}});effect.Start();Check(entered.WaitOne(5000));
            Reject("GW_RUNTIME_ADMISSION_BUSY",delegate{lifetime.Revoke(20);});Reject("GW_RUNTIME_ADMISSION_REVOKED",lifetime.Check);release.Set();Check(effect.Join(5000) && error is OwnerFailure);lifetime.Revoke(20);checks++;
        }
        // Store close revokes before releasing custody, and failed close remains
        // dead through explicit retry rather than reopening worker admission.
        foreach(bool after in new bool[]{false,true})
        {
            GatewayRuntimeLifetime closing=new GatewayRuntimeLifetime(null);int effects=0;
            Check(RetireFails(delegate{closing.Close(delegate{Reject("GW_RUNTIME_ADMISSION_REVOKED",closing.Check);if(after)effects++;throw new IOException("STORE-CLOSE");});}));
            Reject("GW_RUNTIME_ADMISSION_REVOKED",closing.Check);Check(effects==(after?1:0));closing.Close(delegate{effects++;});Check(effects==(after?2:1));
        }
        MemoryGatewayStore state=new MemoryGatewayStore();GatewayRecord coldPending=running.Copy();coldPending.Pending="start";coldPending.OperationId=InitializationGeneration;state.Bytes=GatewayRecordCodec.Encode(coldPending);RuntimeRecoveryRun recovered=new RuntimeRecoveryRun();GatewayRunController controller=new GatewayRunController(state,Binding(),delegate{},recovered);controller.Stop();Check(recovered.Recoveries==1 && recovered.Stops==1 && state.Read().Phase=="stopped" && !state.Read().PossiblyRunning);controller.Dispose();
        model.Dispose();f.Crypto.Cleared();
    }
}
