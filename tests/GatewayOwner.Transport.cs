// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    internal static int StartupResponseWindowCases()
    {
        int before=checks;LocalPipePair pair=LocalPipePair.Open(false);
        FakePipe writer=new FakePipe();BoundedPipe input=new BoundedPipe(writer);
        string nonce=new string('d',64);Exception peerFailure=null;
        Thread peer=new Thread(delegate(){try{
            Thread.Sleep(9000);byte[] reply=Utf8(Status("running-unverified",0,1,nonce)+"\n");
            pair.TestPeer.Write(reply,0,reply.Length);
        }catch(Exception failure){peerFailure=failure;}});peer.IsBackground=true;
        Stopwatch clock=Stopwatch.StartNew();WorkerProtocol protocol=new WorkerProtocol(Binding(),nonce);
        try{
            WorkerConversation conversation=new WorkerConversation(protocol,input,pair.Parent,delegate{return clock.ElapsedMilliseconds;});
            peer.Start();conversation.Exchange("start");
            Check(peer.Join(2000) && peerFailure==null && clock.ElapsedMilliseconds>=8500 && clock.ElapsedMilliseconds<WorkerProtocol.StartupMilliseconds);
            Check(conversation.StartupReceipt().Session==nonce && writer.Writes.Count==1 && protocol.State=="running");
        }finally{peer.Join(2000);pair.Close();input.CancelAndClose();}
        return checks-before;
    }
    internal static int StartupDiagnosticCases()
    {
        ProtocolDiagnosticCases();
        int before=checks;var flags=System.Reflection.BindingFlags.Public|System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Instance;
        WorkerStartupPhaseCases();
        var detail=typeof(OwnerWorker).GetProperty("StartupFailureCode",flags);Check(detail!=null);
        foreach(Exception cause in new Exception[]{new OwnerFailure("GW_PIPE_CLOSED"),new OwnerFailure("GW_SECRET_NEVER_COPY"),new OwnerFailure("GW_BAD|PRIVATE"),new Exception("password=PRIVATE")})
        using(System.Security.SecureString password=FixturePassword())
        {
            FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);FakeWorker platform=new FakeWorker(owner);
            platform.SupervisionScript=delegate(OwnerBinding binding,WaitHandle stop,Action<WorkerStartupReceipt> ack){throw cause;};
            try{
                context.StartWorker(platform,@"C:\Windows\System32");AwaitLifetime(delegate{return platform.SupervisionExited;});
                Reject("GW_STARTUP_UNCONFIRMED",delegate{context.WaitForWorkerStartup(1000);});
                var held=(OwnerWorker)typeof(OwnerContext).GetField("worker",flags).GetValue(context);
                string code=(string)detail.GetValue(held,null),expected="GW_WORKER_DETAIL_"+unchecked((uint)GatewayConfigurationProgram.FailureExit(cause)).ToString("X8",System.Globalization.CultureInfo.InvariantCulture);
                Check(code==expected && !code.Contains("SECRET") && !code.Contains("PRIVATE") && !code.Contains("password"));
                Check(context.WorkerFailureCode=="GW_WORKER_SUPERVISION_FAILED");
            }finally{context.Dispose();}
            Check(owner.Profile.Unloaded && platform.Closed);
        }
        return checks-before;
    }
    private static void WorkerStartupPhaseCases()
    {
        var build=new GatewayBuildIdentity(new string('a',40),new string('b',40),new string('c',64));
        Guid audit=Guid.Parse("a1234567-1234-4234-8234-123456789abc");
        foreach(GatewayWorkerStartupPhase phase in Enum.GetValues(typeof(GatewayWorkerStartupPhase)))
        foreach(long age in new long[]{0,660000}){
            string line=GatewayNativeEvidence.FormatWorkerStartupPhase(phase,age,audit,build,17);
            Check(line=="HW_GATEWAY_WORKER_PHASE|1.3.9|9|"+build.Commit+"|"+build.Tree+"|17|"+audit.ToString("D")+"|"+phase.ToString()+"|elapsedMsCapped="+age.ToString(System.Globalization.CultureInfo.InvariantCulture));
            Check(line.Length<256 && !line.Contains("\n") && !line.Contains("\r"));
        }
        foreach(long invalid in new long[]{-1,660001,Int64.MaxValue})Reject("GW_NATIVE_EVIDENCE_FIELDS",delegate{GatewayNativeEvidence.FormatWorkerStartupPhase(GatewayWorkerStartupPhase.StartWritten,invalid,audit,build,17);});
        Reject("GW_NATIVE_EVIDENCE_FIELDS",delegate{GatewayNativeEvidence.FormatWorkerStartupPhase((GatewayWorkerStartupPhase)999,0,audit,build,17);});
        Reject("GW_NATIVE_EVIDENCE_FIELDS",delegate{GatewayNativeEvidence.FormatWorkerStartupPhase(GatewayWorkerStartupPhase.StartWritten,0,Guid.Empty,build,17);});
        Guid prior=GatewayNativeEvidence.CurrentAudit;using(GatewayNativeEvidence.Begin(audit)){Check(GatewayNativeEvidence.CurrentAudit==audit);}Check(GatewayNativeEvidence.CurrentAudit==prior);
        foreach(string mode in new[]{"valid","cold-wsl-read","diagnostic-throws","write-expired","read-begin-expired","read-expired"}){
            long now=0;string nonce=new string('d',64);var phases=new List<GatewayWorkerStartupPhase>();
            FakePipe writer=new FakePipe(),reader=new FakePipe();reader.Data.Enqueue(Utf8(Status("running-unverified",0,1,nonce)+"\n"));
            var input=new BoundedPipe(writer);var output=new BoundedPipe(reader);var protocol=new WorkerProtocol(Binding(),nonce);
            var conversation=new WorkerConversation(protocol,input,output,delegate{return now;},null,delegate(GatewayWorkerStartupPhase phase){
                phases.Add(phase);
                if(mode=="diagnostic-throws")throw new Exception("password=PRIVATE");
                if(mode=="cold-wsl-read" && phase==GatewayWorkerStartupPhase.ReplyReadBeginning)now=25000;
                if((mode=="write-expired" && phase==GatewayWorkerStartupPhase.StartWritten) || (mode=="read-begin-expired" && phase==GatewayWorkerStartupPhase.ReplyReadBeginning) || (mode=="read-expired" && phase==GatewayWorkerStartupPhase.ReplyReadCompleted))now=WorkerProtocol.StartupMilliseconds;
            });
            try{
                if(mode=="write-expired" || mode=="read-begin-expired" || mode=="read-expired"){
                    Reject("GW_PROTOCOL_TRANSPORT_FAILED",delegate{conversation.Exchange("start");});Check(protocol.State=="faulted" && writer.Writes.Count==1);
                    Reject("GW_STARTUP_NOT_ACKNOWLEDGED",delegate{conversation.StartupReceipt();});
                    Reject("GW_PROTOCOL_TRANSPORT_FAILED",delegate{conversation.Exchange("start");});Check(writer.Writes.Count==1);
                }else{
                    conversation.Exchange("start");Check(conversation.StartupReceipt().Session==nonce && protocol.State=="running");
                    Check(phases.Count==3 && phases[0]==GatewayWorkerStartupPhase.StartWritten && phases[1]==GatewayWorkerStartupPhase.ReplyReadBeginning && phases[2]==GatewayWorkerStartupPhase.ReplyReadCompleted);
                }
            }finally{input.CancelAndClose();output.CancelAndClose();}
        }
    }
    private sealed class DiagnosticRequest : IPipeRequest
    {
        internal int Count; internal bool Timeout, Canceled;
        public bool Ready(int milliseconds) { return !Timeout || Canceled; }
        public int End() { return Count; }
        public void Cancel() { Canceled=true; }
        public void Dispose() { }
    }
    private sealed class DiagnosticDriver : IPipeDriver
    {
        internal string Mode;
        public IPipeRequest Begin(bool write,byte[] buffer,int count)
        {
            if(Mode=="write")throw new InvalidOperationException("password=PRIVATE");
            if(write)return new DiagnosticRequest{Count=count};
            if(Mode=="deadline")return new DiagnosticRequest{Timeout=true};
            if(Mode=="frame"){byte[] bytes=Utf8("{}\n");Buffer.BlockCopy(bytes,0,buffer,0,bytes.Length);return new DiagnosticRequest{Count=bytes.Length};}
            return new DiagnosticRequest();
        }
        public void Close() { }
    }
    private static void ProtocolDiagnosticCases()
    {
        int roots=BoundedPipe.RetainedCount;var fingerprints=new HashSet<int>();
        foreach(string mode in new string[]{"write","eof","frame","deadline","forward","unknown"})
        {
            var input=new BoundedPipe(new DiagnosticDriver{Mode=mode=="write"?mode:"ok"});
            var output=new BoundedPipe(new DiagnosticDriver{Mode=mode});
            var protocol=new WorkerProtocol(Binding(),new string('d',64));OwnerFailure observed=null;
            var phases=new List<GatewayWorkerStartupPhase>();
            var conversation=new WorkerConversation(protocol,input,output,delegate{if(mode=="unknown")throw new Exception("secret=PRIVATE");return 0;},delegate{if(mode=="forward")throw new Exception("secret=PRIVATE");},phases.Add);
            try{conversation.Exchange("start");Check(false);}catch(OwnerFailure failure){observed=failure;Check(failure.Message=="GW_PROTOCOL_TRANSPORT_FAILED");}
            finally{input.CancelAndClose();output.CancelAndClose();}
            Check(phases.Contains(GatewayWorkerStartupPhase.ReplyReadDeadline)==(mode=="deadline"));
            Check(protocol.State=="faulted" && observed!=null);
            int fingerprint=GatewayConfigurationProgram.FailureExit(observed);Check(fingerprints.Add(fingerprint));
            using(var password=FixturePassword())
            {
                var owner=new FakePlatform();var context=OwnerContext.Open(Binding(),password,owner);var worker=new FakeWorker(owner);
                worker.SupervisionScript=delegate(OwnerBinding b,WaitHandle stop,Action<WorkerStartupReceipt> ack){throw observed;};
                try{context.StartWorker(worker,@"C:\Windows\System32");AwaitLifetime(delegate{return worker.SupervisionExited;});
                    Reject("GW_STARTUP_UNCONFIRMED",delegate{context.WaitForWorkerStartup(1000);});
                    var flags=System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic;
                    var held=(OwnerWorker)typeof(OwnerContext).GetField("worker",flags).GetValue(context);
                    Check(held.StartupFailureCode=="GW_WORKER_DETAIL_"+unchecked((uint)fingerprint).ToString("X8"));
                    Check(!held.StartupFailureCode.Contains("PRIVATE"));
                }finally{context.Dispose();}
            }
            Reject("GW_PROTOCOL_TRANSPORT_FAILED",delegate{conversation.Exchange("start");});
        }
        Check(BoundedPipe.RetainedCount==roots);
    }
    private static void AwaitLifetime(Func<bool> ready)
    {
        Stopwatch timer=Stopwatch.StartNew(); while(!ready() && timer.ElapsedMilliseconds<2000) Thread.Sleep(1); Check(ready());
    }
    private sealed class ObserveStartChannel : ISupervisionChannel
    {
        internal ISupervisionChannel Inner;
        internal ManualResetEvent Started;
        public void Start() {Inner.Start();}
        public void Exchange(string operation) {Inner.Exchange(operation);if(operation=="start") Started.Set();}
        public void AssertHealthy(bool stopping) {Inner.AssertHealthy(stopping);}
        public bool WaitForStop(int milliseconds) {return Inner.WaitForStop(milliseconds);}
        public void Close() {Inner.Close();}
    }
    private static void WorkerLifetimeCases()
    {
        using(System.Security.SecureString password=FixturePassword())
        {
            // Run actual protocol/pump/stderr composition under the owner
            // lifetime bridge, with fake Windows effects and a synthetic peer.
            FakePlatform wireOwner=new FakePlatform(); OwnerContext wireContext=OwnerContext.Open(Binding(),password,wireOwner);
            LocalPipePair wireError=LocalPipePair.Open(false); FakePipe writer=new FakePipe(), reader=new FakePipe(); string wireNonce=new string('d',64);
            reader.Data.Enqueue(Utf8(Status("running-unverified",0,1,wireNonce)+"\n"+Status("stopped",1,2,wireNonce)+"\n"));
            using(ManualResetEvent started=new ManualResetEvent(false))
            {
                FakeWorker wireWorker=new FakeWorker(wireOwner);
                wireWorker.SupervisionScript=delegate(OwnerBinding binding,WaitHandle stop,Action<WorkerStartupReceipt> acknowledged)
                {
                    BoundedPipe stdin=new BoundedPipe(writer),stdout=new BoundedPipe(reader);
                    WorkerConversation conversation=new WorkerConversation(new WorkerProtocol(binding,wireNonce),stdin,stdout,delegate {return 0;});
                    ISupervisionChannel channel=new SupervisionChannel(conversation,stdin,stdout,wireError.Parent,stop);
                    new LeasePump(new ObserveStartChannel {Inner=channel,Started=started},delegate {return 0;},delegate {acknowledged(conversation.StartupReceipt());}).Run();
                };
                try
                {
                    wireContext.StartWorker(wireWorker,@"C:\Windows\System32");Check(started.WaitOne(2000));
                    WorkerStartupReceipt receipt=wireContext.WaitForWorkerStartup(2000); Check(receipt.Session==wireNonce && receipt.Binding.SourceCommit==Binding().SourceCommit);
                    Check(!wireOwner.Profile.Unloaded && !wireOwner.Reduced.Closed);wireContext.Dispose();
                    Check(wireWorker.Closed && wireWorker.SupervisionExited && wireOwner.Profile.Unloaded && wireContext.WorkerFailureCode=="none");
                    Check(writer.Writes.Count==2 && Encoding.UTF8.GetString(writer.Writes[0]).Contains("\"operation\":\"start\"") && Encoding.UTF8.GetString(writer.Writes[1]).Contains("\"operation\":\"stop\""));
                    Check(wireOwner.Events.IndexOf("worker-close")<wireOwner.Events.IndexOf("unload"));
                }
                finally {wireContext.Dispose();wireError.Close();}
            }
            foreach(bool throws in new bool[] {false,true})
            {
                FakePlatform owner=new FakePlatform(); OwnerContext context=OwnerContext.Open(Binding(),password,owner); FakeWorker worker=new FakeWorker(owner);
                context.StartWorker(worker,@"C:\Windows\System32"); AwaitLifetime(delegate {return worker.SupervisionEntered;});
                if(throws) worker.FailSupervision=true; else worker.EndSupervision=true;
                AwaitLifetime(delegate {return worker.Closed;});
                Check(worker.SupervisionExited && worker.WindowsStopped && worker.WindowsStops==1);
                Check(context.WorkerFailureCode==(throws ? "GW_WORKER_SUPERVISION_FAILED" : "GW_WORKER_SUPERVISION_ENDED"));
                Check(!context.WorkerFailureCode.Contains("SECRET") && !owner.Profile.Unloaded && !owner.Reduced.Closed);
                context.Dispose(); Check(owner.Profile.Unloaded && owner.Reduced.Closed && worker.WindowsStops==1);
            }
            FakePlatform retained=new FakePlatform(); OwnerContext pending=OwnerContext.Open(Binding(),password,retained);
            FakeWorker unconfirmed=new FakeWorker(retained) {LinuxStopped=false}; pending.StartWorker(unconfirmed,@"C:\Windows\System32");
            AwaitLifetime(delegate {return unconfirmed.SupervisionEntered;}); unconfirmed.FailSupervision=true;
            AwaitLifetime(delegate {return pending.WorkerFailureCode=="GW_WORKER_CLEANUP_UNCONFIRMED";});
            Check(unconfirmed.WindowsStopped && !unconfirmed.Closed && !retained.Profile.Unloaded && !retained.Reduced.Closed && !retained.Custody.Closed);
            try { pending.Dispose(); throw new Exception("EXPECTED_BACKGROUND_RECOVERY"); } catch(OwnerRecoveryRequired error) {Check(error.RetainedContext==pending);}
            try { OwnerContext.Open(Binding(),password,new FakePlatform()); throw new Exception("EXPECTED_BACKGROUND_ADMISSION_BLOCK"); } catch(OwnerRecoveryRequired error) {Check(error.RetainedContext==pending);}
            unconfirmed.LinuxStopped=true; pending.Dispose(); Check(retained.Profile.Unloaded && unconfirmed.Closed && unconfirmed.WindowsStops==1);

            FakePlatform held=new FakePlatform(); OwnerContext joining=OwnerContext.Open(Binding(),password,held);
            FakeWorker slow=new FakeWorker(held) {HoldSupervision=true}; joining.StartWorker(slow,@"C:\Windows\System32",5);
            AwaitLifetime(delegate {return slow.SupervisionEntered;});
            try { joining.Dispose(); throw new Exception("EXPECTED_JOIN_RECOVERY"); } catch(OwnerRecoveryRequired error) {Check(error.RetainedContext==joining);}
            Check(!slow.WindowsStopped && !slow.Closed && !held.Profile.Unloaded && !held.Reduced.Closed && !held.Custody.Closed);
            slow.HoldSupervision=false; AwaitLifetime(delegate {return slow.SupervisionExited;}); joining.Dispose(); Check(held.Profile.Unloaded && slow.Closed);

            FakePlatform blockedCleanup=new FakePlatform(); OwnerContext cleanup=OwnerContext.Open(Binding(),password,blockedCleanup);
            FakeWorker stuckCleanup=new FakeWorker(blockedCleanup) {HoldCleanup=true}; cleanup.StartWorker(stuckCleanup,@"C:\Windows\System32",5);
            AwaitLifetime(delegate {return stuckCleanup.SupervisionEntered;}); stuckCleanup.FailSupervision=true;
            AwaitLifetime(delegate {return stuckCleanup.CleanupEntered;}); Stopwatch bounded=Stopwatch.StartNew();
            try {cleanup.Dispose();throw new Exception("EXPECTED_CLEANUP_JOIN_RECOVERY");} catch(OwnerRecoveryRequired error) {Check(error.RetainedContext==cleanup);}
            Check(bounded.ElapsedMilliseconds<1000 && !blockedCleanup.Profile.Unloaded && !blockedCleanup.Reduced.Closed && !blockedCleanup.Custody.Closed);
            Check(cleanup.WorkerFailureCode=="GW_WORKER_SUPERVISION_FAILED");
            stuckCleanup.HoldCleanup=false; AwaitLifetime(delegate {return stuckCleanup.Closed;});cleanup.Dispose();Check(blockedCleanup.Profile.Unloaded);

            FakePlatform concurrent=new FakePlatform(); OwnerContext both=OwnerContext.Open(Binding(),password,concurrent); FakeWorker normal=new FakeWorker(concurrent);
            both.StartWorker(normal,@"C:\Windows\System32"); AwaitLifetime(delegate {return normal.SupervisionEntered;});
            Exception first=null,second=null;
            Thread one=new Thread(delegate() {try {both.Dispose();} catch(Exception error) {first=error;}}), two=new Thread(delegate() {try {both.Dispose();} catch(Exception error) {second=error;}});
            one.Start();two.Start();Check(one.Join(2000) && two.Join(2000) && first==null && second==null);
            Check(normal.SupervisionExited && normal.WindowsStops==1 && normal.Closed && concurrent.Profile.Unloaded);
        }
    }
    private static void StartupAcknowledgementCases()
    {
        string nonce=new string('e',64);
        WorkerProtocol protocol=new WorkerProtocol(Binding(),nonce);
        Reject("GW_STARTUP_NOT_ACKNOWLEDGED",delegate {protocol.StartupReceipt();});
        protocol.Start(0);
        Reject("GW_STARTUP_NOT_ACKNOWLEDGED",delegate {protocol.StartupReceipt();});
        protocol.Accept(Utf8(Status("running-unverified",0,1,nonce)),1);
        Check(protocol.StartupReceipt().Session==nonce);
        protocol.Next("heartbeat",2);
        Reject("GW_STARTUP_NOT_ACKNOWLEDGED",delegate {protocol.StartupReceipt();});
        protocol.Accept(Utf8(Status("lease-ack",1,2,nonce)),3);
        Reject("GW_STARTUP_NOT_ACKNOWLEDGED",delegate {protocol.StartupReceipt();});
        foreach(string invalid in new string[] {null,"",new string('E',64),new string('e',63)})
            Reject("GW_STARTUP_RECEIPT",delegate {new WorkerStartupReceipt(Binding(),invalid,new string('f',64));});

        using(System.Security.SecureString password=FixturePassword())
        {
            foreach(string mode in new string[] {"accepted","missing","foreign","duplicate","late","failure","return","dispose"})
            {
                FakePlatform owner=new FakePlatform(); OwnerContext context=OwnerContext.Open(Binding(),password,owner);
                FakeWorker worker=new FakeWorker(owner); Action<WorkerStartupReceipt> callback=null;
                using(ManualResetEvent entered=new ManualResetEvent(false))
                using(ManualResetEvent release=new ManualResetEvent(false))
                {
                    worker.SupervisionScript=delegate(OwnerBinding binding,WaitHandle stop,Action<WorkerStartupReceipt> acknowledged)
                    {
                        callback=acknowledged; entered.Set();
                        if(mode=="failure") throw new OwnerFailure("GW_TEST_STARTUP_SECRET");
                        if(mode=="return") return;
                        if(mode=="accepted" || mode=="duplicate")
                        {
                            acknowledged(new WorkerStartupReceipt(binding,nonce,new string('f',64)));
                            if(mode=="duplicate") acknowledged(new WorkerStartupReceipt(binding,nonce,new string('f',64)));
                        }
                        if(mode=="foreign") acknowledged(new WorkerStartupReceipt(new OwnerBinding(binding.InstallationId,binding.OwnerSid,new string('f',40),binding.SourceTree,binding.BundleSha256),nonce,new string('f',64)));
                        if(mode=="late") {release.WaitOne(); try {acknowledged(new WorkerStartupReceipt(binding,nonce,new string('f',64)));} catch(OwnerFailure) {Interlocked.Increment(ref checks);} return;}
                        stop.WaitOne();
                    };
                    try
                    {
                        Reject("GW_STARTUP_INACTIVE",delegate {context.WaitForWorkerStartup(5);});
                        context.StartWorker(worker,@"C:\Windows\System32"); Check(entered.WaitOne(2000));
                        foreach(int invalid in new int[] {0,-1,WorkerProtocol.StartupMilliseconds+1,Int32.MaxValue})
                            Reject("GW_STARTUP_TIMEOUT_ARGUMENT",delegate {context.WaitForWorkerStartup(invalid);});
                        if(mode=="accepted")
                        {
                            WorkerStartupReceipt receipt=context.WaitForWorkerStartup(2000);
                            WslOwnershipPolicy.AssertBinding(Binding(),receipt.Binding); Check(receipt.Session==nonce);
                            Check(Object.ReferenceEquals(receipt,context.WaitForWorkerStartup(5)));
                        }
                        else if(mode=="dispose")
                        {
                            Exception observed=null; Thread waiter=new Thread(delegate() {try {context.WaitForWorkerStartup(10000);} catch(Exception error) {observed=error;}});
                            waiter.Start();context.Dispose(); Check(waiter.Join(2000) && observed is OwnerFailure);
                        }
                        else if(mode=="missing" || mode=="late")
                        {
                            Reject("GW_STARTUP_TIMEOUT",delegate {context.WaitForWorkerStartup(5);});
                            Reject("GW_STARTUP_UNCONFIRMED",delegate {context.WaitForWorkerStartup(5);});
                            Check(!owner.Profile.Unloaded && !owner.Reduced.Closed);release.Set();
                        }
                        else
                        {
                            AwaitLifetime(delegate {return worker.SupervisionExited;});
                            Reject("GW_STARTUP_UNCONFIRMED",delegate {context.WaitForWorkerStartup(100);});
                        }
                    }
                    finally {release.Set();context.Dispose();}
                    Reject("GW_STARTUP_INACTIVE",delegate {context.WaitForWorkerStartup(5);});
                    Reject("GW_STARTUP_REJECTED",delegate {callback(new WorkerStartupReceipt(Binding(),nonce,new string('f',64)));});
                    Check(worker.Closed && owner.Profile.Unloaded && owner.Reduced.Closed);
                }
            }
        }
        foreach(string mode in new string[] {"good","cold-start","failed-start","health","expired","stopped","callback-failure"})
        {
            FakeSupervision channel=new FakeSupervision(); int accepted=0;
            if(mode=="cold-start")channel.StartDelay=12000;
            if(mode=="failed-start")channel.FailOperation="start";
            if(mode=="health")channel.BadHealth=true;
            if(mode=="expired")channel.StartDelay=WorkerProtocol.StartupMilliseconds;
            if(mode=="stopped")channel.StopInitially=true;
            try {new LeasePump(channel,delegate {return channel.Now;},delegate {accepted++;if(mode=="callback-failure")throw new OwnerFailure("GW_TEST_CALLBACK");}).Run();}
            catch(OwnerFailure) {Check(mode!="good" && mode!="cold-start" && mode!="stopped");}
            Check(accepted==(mode=="good" || mode=="cold-start" || mode=="callback-failure" ? 1 : 0) && channel.Closed==1);
            if(mode=="cold-start")Check(channel.Operations[1]=="heartbeat" && channel.Times[1]==12000);
        }
    }
    private sealed class FakeSupervision : ISupervisionChannel
    {
        internal long Now;
        internal int Heartbeats, StartDelay, Oversleep, Closed, HealthChecks;
        internal bool StopInitially, StopAfterStart, ClockBack, BadHealth;
        internal string FailOperation;
        internal readonly List<string> Operations=new List<string>();
        internal readonly List<long> Times=new List<long>();
        public void Start() { }
        public bool WaitForStop(int milliseconds) { Now+=milliseconds+Oversleep; return StopInitially || (StopAfterStart && Operations.Contains("start")) || Heartbeats>=2; }
        public void AssertHealthy(bool stopping) { HealthChecks++; if(BadHealth) throw new OwnerFailure("GW_TEST_HEALTH"); }
        public void Exchange(string operation)
        {
            Operations.Add(operation); Times.Add(Now);
            if(operation==FailOperation) throw new OwnerFailure("GW_TEST_EXCHANGE");
            if(operation=="start") { Now+=StartDelay; if(ClockBack) Now=-1; }
            if(operation=="heartbeat") Heartbeats++;
        }
        public void Close() { Closed++; }
    }
    private static void AwaitStderrFailure(StderrWatch watch)
    {
        Stopwatch timer=Stopwatch.StartNew();
        while(timer.ElapsedMilliseconds<2000)
        {
            try { watch.AssertHealthy(false); } catch(OwnerFailure) { Check(true); return; }
            Thread.Sleep(1);
        }
        throw new Exception("STDERR_DID_NOT_FAULT");
    }
    private sealed class StopAfterStart : ISupervisionChannel
    {
        internal SupervisionChannel Inner;
        internal ManualResetEvent Stop;
        internal BoundedPipe Stderr;
        public void Start()
        {
            Inner.Start(); Stopwatch timer=Stopwatch.StartNew(); while(!Stderr.Pending && timer.ElapsedMilliseconds<1000) Thread.Sleep(1);
            Check(Stderr.Pending);
        }
        public void Exchange(string operation) { Inner.Exchange(operation); if(operation=="start") Stop.Set(); }
        public void AssertHealthy(bool stopping) { Inner.AssertHealthy(stopping); }
        public bool WaitForStop(int milliseconds) { return Inner.WaitForStop(milliseconds); }
        public void Close() { Inner.Close(); }
    }
    private static void SupervisionCases()
    {
        FakeSupervision healthy=new FakeSupervision { StartDelay=500 };
        LeasePump pump=new LeasePump(healthy,delegate { return healthy.Now; }); pump.Run();
        Check(String.Join(",",healthy.Operations)=="start,heartbeat,heartbeat,stop");
        Check(healthy.Times[0]==0 && healthy.Times[1]==2000 && healthy.Times[2]==4000 && healthy.Closed==1);
        Reject("GW_SUPERVISION_ALREADY_USED",delegate { pump.Run(); }); Check(healthy.Closed==1);
        FakeSupervision preStopped=new FakeSupervision { StopInitially=true };
        new LeasePump(preStopped,delegate { return preStopped.Now; }).Run(); Check(preStopped.Closed==1 && preStopped.Operations.Count==0);
        FakeSupervision canceledStart=new FakeSupervision {StopAfterStart=true};int canceledAcknowledgements=0;
        new LeasePump(canceledStart,delegate {return canceledStart.Now;},delegate {canceledAcknowledgements++;}).Run();
        Check(canceledAcknowledgements==0 && String.Join(",",canceledStart.Operations)=="start,stop" && canceledStart.Closed==1);
        foreach(string operation in new string[] { "start","heartbeat","stop" })
        {
            FakeSupervision bad=new FakeSupervision { FailOperation=operation };
            Reject("GW_TEST_EXCHANGE",delegate { new LeasePump(bad,delegate { return bad.Now; }).Run(); });
            Check(bad.Closed==1 && bad.Operations[bad.Operations.Count-1]==operation);
        }
        foreach(FakeSupervision bad in new FakeSupervision[] {
            new FakeSupervision { Oversleep=11000 }, new FakeSupervision { ClockBack=true },
            new FakeSupervision { BadHealth=true }, new FakeSupervision { Now=Int64.MaxValue }
        })
        {
            try { new LeasePump(bad,delegate { return bad.Now; }).Run(); throw new Exception("EXPECTED_SUPERVISION_REJECTION"); }
            catch(OwnerFailure) { Check(bad.Closed==1 && bad.Heartbeats==0); }
        }
        int roots=StderrWatch.RetainedCount;
        // Cancellation can lose to a normal read completion. Keep byte/EOF,
        // accept only ERROR_OPERATION_ABORTED as a canceled observation.
        using(ManualResetEvent cancelObservation=new ManualResetEvent(true))
        foreach(int completion in new int[] {0,1,2,3,4,5})
        {
            FakeRequest request=new FakeRequest { Complete=false, CompleteOnCancel=true, Count=completion };
            if(completion==3) request.EndFailure=new IOException("FIXTURE_ABORTED",unchecked((int)0x800703e3));
            if(completion==4) request.EndFailure=new OwnerFailure("GW_TEST_UNKNOWN_COMPLETION");
            if(completion==5) request.EndFailure=new OperationCanceledException();
            BoundedPipe pipe=new BoundedPipe(new FakePipe { Next=request });
            try
            {
                if(completion==2 || completion==4) Reject("GW_PIPE_TRANSFER_FAILED",delegate { pipe.Observe(cancelObservation); });
                else Check(pipe.Observe(cancelObservation)==(completion==3 || completion==5 ? -1 : completion));
                Check(request.Ends==1 && request.Disposes==1);
            }
            finally { pipe.CancelAndClose(); }
        }
        foreach(bool failedCompletion in new bool[] {false,true})
        {
            // Read completes during Close, after the last stop-health snapshot.
            // A valid source-bound stop ACK must not hide the final outcome.
            FakeRequest request=new FakeRequest { Complete=false,CompleteOnCancel=true,Count=1,ReadyDelay=1 };
            if(failedCompletion) request.EndFailure=new OwnerFailure("GW_TEST_LATE_STDERR_FAILURE");
            FakePipe statuses=new FakePipe(); string nonce=new string('d',64);
            statuses.Data.Enqueue(Utf8(Status("running-unverified",0,1,nonce)+"\n"+Status("stopped",1,2,nonce)+"\n"));
            BoundedPipe stdin=new BoundedPipe(new FakePipe()), stdout=new BoundedPipe(statuses), stderrPipe=new BoundedPipe(new FakePipe {Next=request});
            using(ManualResetEvent stop=new ManualResetEvent(false))
            {
                SupervisionChannel channel=new SupervisionChannel(new WorkerConversation(new WorkerProtocol(Binding(),nonce),stdin,stdout,delegate {return 0;}),stdin,stdout,stderrPipe,stop);
                StopAfterStart wrapped=new StopAfterStart {Inner=channel,Stop=stop,Stderr=stderrPipe};
                Reject("GW_SUPERVISION_CLEANUP_UNCONFIRMED",delegate {new LeasePump(wrapped,delegate {return 0;}).Run();});
                Check(request.Ends==1 && request.Disposes==1 && !stderrPipe.Pending);
            }
        }
        LocalPipePair quiet=LocalPipePair.Open(false); StderrWatch quietWatch=new StderrWatch(quiet.Parent);
        try { quietWatch.Start(); Thread.Sleep(1100); quietWatch.AssertHealthy(false); Check(quiet.Parent.Pending); quietWatch.Close(); Check(!quiet.Parent.Pending); }
        finally { quietWatch.Close(); quiet.Close(); } quietWatch.AssertClosedWithoutOutput();
        foreach(bool eof in new bool[] { false,true })
        {
            LocalPipePair pair=LocalPipePair.Open(false); StderrWatch watch=new StderrWatch(pair.Parent);
            try
            {
                watch.Start(); if(eof) pair.TestPeer.Dispose(); else pair.TestPeer.WriteByte(0xff);
                AwaitStderrFailure(watch);
                if(eof) watch.AssertHealthy(true); else Reject("GW_STDERR_UNHEALTHY",delegate { watch.AssertHealthy(true); });
            }
            finally { watch.Close(); pair.Close(); }
            if(eof) watch.AssertClosedWithoutOutput(); else Reject("GW_STDERR_UNHEALTHY",delegate { watch.AssertClosedWithoutOutput(); });
        }
        FakeRequest stuck=new FakeRequest { Complete=false, ReadyDelay=1 }; BoundedPipe retained=new BoundedPipe(new FakePipe { Next=stuck });
        StderrWatch retainedWatch=new StderrWatch(retained);
        retainedWatch.Start(); Stopwatch pending=Stopwatch.StartNew(); while(!retained.Pending && pending.ElapsedMilliseconds<1000) Thread.Sleep(1); Check(retained.Pending);
        Reject("GW_PIPE_CANCEL_UNCONFIRMED",delegate { retainedWatch.Close(); }); Check(StderrWatch.RetainedCount==roots+1 && stuck.Disposes==0);
        stuck.Complete=true; retainedWatch.Close(); Check(stuck.Ends==1 && stuck.Disposes==1 && StderrWatch.RetainedCount==roots);
        StderrWatch neverStarted=new StderrWatch(new BoundedPipe(new FakePipe())); neverStarted.Close();
        Reject("GW_STDERR_ALREADY_USED",delegate { neverStarted.Start(); }); Check(StderrWatch.RetainedCount==roots && LocalPipePair.RetainedCount==0);
    }
    private sealed class ConsoleControl : IPipeDriver
    {
        public IPipeRequest Begin(bool write, byte[] buffer, int count)
        {
            if (!write) throw new Exception("FIXTURE_WRITE_ONLY");
            Console.Write(Encoding.UTF8.GetString(buffer,0,count)); Console.Out.Flush();
            return new FakeRequest { Count=count };
        }
        public void Close() { }
    }
    private static void ConversationFixture() { ConversationFixture(false); }
    private static void ConversationFixture(bool autonomous)
    {
        LocalPipePair pair=LocalPipePair.Open(false); BoundedPipe input=new BoundedPipe(new ConsoleControl());
        LocalPipePair stderr=LocalPipePair.Open(false); ManualResetEvent stop=new ManualResetEvent(false);
        Exception bridgeFailure=null;
        Thread bridge=new Thread(delegate() {
            try { for(int i=0;i<3;i++) { byte[] frame=ReadFixture(); pair.TestPeer.Write(frame,0,frame.Length); pair.TestPeer.WriteByte(10); if(autonomous && i==1) stop.Set(); } }
            catch(Exception error) { bridgeFailure=error; try { pair.TestPeer.Dispose(); } catch { } }
        }); bridge.IsBackground=true;
        try
        {
            WorkerProtocol protocol=new WorkerProtocol(Binding(),new string('d',64)); Stopwatch clock=Stopwatch.StartNew();
            WorkerConversation conversation=new WorkerConversation(protocol,input,pair.Parent,delegate { return clock.ElapsedMilliseconds; });
            bridge.Start();
            if(autonomous) new LeasePump(new SupervisionChannel(conversation,input,pair.Parent,stderr.Parent,stop),delegate { return clock.ElapsedMilliseconds; }).Run();
            else { conversation.Exchange("start"); conversation.Exchange("heartbeat"); conversation.Exchange("stop"); }
            Check(bridge.Join(1000) && bridgeFailure==null && protocol.State=="stopped" && !protocol.LinuxStopProven);
            Console.WriteLine(autonomous ? "PASS_OFFLINE_AUTONOMOUS_SUPERVISION_ONLY" : "PASS_OFFLINE_DELAYED_CONVERSATION_ONLY");
        }
        finally { pair.Close(); stderr.Close(); input.CancelAndClose(); stop.Dispose(); }
    }
    private static void WriteProtocolFixture()
    {
        string nonce=new string('d',64); WorkerProtocol protocol=new WorkerProtocol(Binding(),nonce);
        Console.WriteLine(Encoding.UTF8.GetString(protocol.Start(0))); protocol.Accept(Utf8(Status("running-unverified",0,1,nonce)),1);
        Console.WriteLine(Encoding.UTF8.GetString(protocol.Next("heartbeat",2000))); protocol.Accept(Utf8(Status("lease-ack",1,2,nonce)),2001);
        Console.WriteLine(Encoding.UTF8.GetString(protocol.Next("stop",4000)));
    }
    private static byte[] ReadFixture()
    {
        using(MemoryStream buffer=new MemoryStream())
        {
            for(int i=0;i<=4096;i++) { int next=Console.In.Read(); if(next==10 && buffer.Length>0) return buffer.ToArray(); if(next<0 || next>127 || next==13) break; buffer.WriteByte((byte)next); }
        }
        throw new OwnerFailure("GW_PROTOCOL_FIXTURE_SIZE");
    }
    private static void VerifyProtocolFixture()
    {
        WorkerProtocol protocol=new WorkerProtocol(Binding(),new string('d',64)); protocol.Start(0); protocol.Accept(ReadFixture(),1);
        protocol.Next("heartbeat",2000);protocol.Accept(ReadFixture(),2001);protocol.Next("stop",4000);protocol.Accept(ReadFixture(),4001);
        Check(protocol.State=="stopped" && !protocol.LinuxStopProven); Console.WriteLine("PASS_OFFLINE_CROSS_LANGUAGE_PROTOCOL_ONLY");
    }
    private sealed class FakeRequest : IPipeRequest
    {
        internal bool Complete = true, CompleteOnCancel, EndBad, ReadyBad, CancelBad;
        internal Exception EndFailure;
        internal int Ends, Disposes, DisposeFailures, Count, ReadyDelay;
        public bool Ready(int timeout) { if (ReadyDelay > 0) Thread.Sleep(ReadyDelay); if (ReadyBad) throw new OwnerFailure("GW_TEST_READY"); return Complete; }
        public int End() { Check(Complete && Ends++ == 0); if (EndFailure!=null) throw EndFailure; if (EndBad) throw new OwnerFailure("GW_TEST_END"); return Count; }
        public void Cancel() { if (CompleteOnCancel) Complete = true; if (CancelBad) throw new OwnerFailure("GW_TEST_CANCEL"); }
        public void Dispose() { Check(Complete); if (DisposeFailures-- > 0) throw new OwnerFailure("GW_TEST_DISPOSE"); Disposes++; }
    }
    private sealed class FakePipe : IPipeDriver
    {
        internal readonly Queue<byte[]> Data = new Queue<byte[]>();
        internal readonly List<byte[]> Writes = new List<byte[]>();
        internal FakeRequest Next;
        internal bool BeginBad, Closed;
        internal int CloseFailures;
        private byte[] remainder;
        public IPipeRequest Begin(bool write, byte[] buffer, int count)
        {
            if (BeginBad) throw new OwnerFailure("GW_TEST_BEGIN");
            FakeRequest request = Next; Next = null;
            if (request != null) return request;
            if (write) { byte[] copy = new byte[count]; Buffer.BlockCopy(buffer, 0, copy, 0, count); Writes.Add(copy); return new FakeRequest { Count = count }; }
            if (remainder == null && Data.Count == 0) return new FakeRequest { Count = 0 };
            byte[] value = remainder ?? Data.Dequeue(); int length = Math.Min(count,value.Length); Buffer.BlockCopy(value, 0, buffer, 0, length);
            remainder = value.Length == length ? null : new byte[value.Length-length]; if(remainder!=null) Buffer.BlockCopy(value,length,remainder,0,remainder.Length);
            return new FakeRequest { Count = length };
        }
        public void Close() { if(CloseFailures-- > 0) throw new OwnerFailure("GW_TEST_DRIVER_CLOSE"); Closed = true; }
    }
    private static string Status(string state, long control, long sequence, string nonce)
    {
        OwnerBinding binding = Binding();
        return "{\"bundleSha256\":\"" + binding.BundleSha256 + "\",\"controlSequence\":" + control + ",\"gatewayVerified\":false,\"guestSessionVerified\":false,\"installationId\":\"" + binding.InstallationId +
            "\",\"kind\":\"managed-gateway-supervisor\",\"packageVersion\":\"1.3.7\",\"schemaVersion\":9,\"session\":\"" + nonce + "\",\"sourceCommit\":\"" + binding.SourceCommit +
            "\",\"sourceTree\":\"" + binding.SourceTree + "\",\"state\":\"" + state + "\",\"statusSequence\":" + sequence + ",\"webCertificateSha256\":\""+new string('f',64)+"\",\"windowsOwnerSid\":\"" + Sid + "\"}";
    }
    private static byte[] Utf8(string value) { return Encoding.UTF8.GetBytes(value); }
    private static void PipeAndProtocol()
    {
        int roots = BoundedPipe.RetainedCount;
        foreach (bool write in new bool[] { false, true })
        {
            FakePipe io = new FakePipe { Next = new FakeRequest { Count = 4 } }; BoundedPipe pipe = new BoundedPipe(io);
            Check(pipe.Transfer(write, new byte[4], 4, 1) == 4); pipe.CancelAndClose(); Check(io.Closed);
        }
        foreach (FakeRequest request in new FakeRequest[] {
            new FakeRequest { Complete = false, CompleteOnCancel = true }, new FakeRequest { EndBad = true },
            new FakeRequest { Count = 2 }, new FakeRequest { Count = 4, DisposeFailures = 1 }
        })
        {
            FakePipe io = new FakePipe { Next = request }; BoundedPipe pipe = new BoundedPipe(io);
            Reject("GW_PIPE_", delegate { pipe.Transfer(true, new byte[4], 4, 1); }); pipe.CancelAndClose(); Check(io.Closed && request.Ends == 1 && request.Disposes == 1);
        }
        FakeRequest delayed = new FakeRequest { Complete = false, CancelBad = true }; FakePipe delayedIo = new FakePipe { Next = delayed }; BoundedPipe retained = new BoundedPipe(delayedIo);
        Reject("GW_PIPE_CANCEL_UNCONFIRMED", delegate { retained.Transfer(false, new byte[4], 4, 1); });
        Check(retained.Pending && delayed.Disposes == 0 && BoundedPipe.RetainedCount == roots + 1);
        Reject("GW_PIPE_CANCEL_UNCONFIRMED", delegate { retained.CancelAndClose(); }); Check(!delayedIo.Closed);
        delayed.Complete = true; retained.CancelAndClose(); Check(delayed.Ends == 1 && delayed.Disposes == 1 && delayedIo.Closed);
        FakeRequest brokenReady = new FakeRequest { ReadyBad = true }; FakePipe readyIo = new FakePipe { Next = brokenReady }; BoundedPipe ready = new BoundedPipe(readyIo);
        Reject("GW_PIPE_CANCEL_UNCONFIRMED", delegate { ready.Transfer(false, new byte[4], 4, 1); }); Check(ready.Pending && brokenReady.Ends == 0);
        brokenReady.ReadyBad = false; ready.CancelAndClose(); Check(brokenReady.Ends == 1);
        FakePipe badBegin = new FakePipe { BeginBad = true }; BoundedPipe badPipe = new BoundedPipe(badBegin);
        Reject("GW_PIPE_BEGIN", delegate { badPipe.Transfer(false, new byte[4], 4, 1); }); badPipe.CancelAndClose();
        FakePipe late = new FakePipe { Next = new FakeRequest { Count=4, ReadyDelay=30 } }; BoundedPipe latePipe = new BoundedPipe(late);
        Reject("GW_PIPE_TRANSFER_FAILED",delegate { latePipe.Transfer(true,new byte[4],4,10); });latePipe.CancelAndClose();
        FakePipe closeFailure = new FakePipe { CloseFailures=1 }; BoundedPipe closeRetry = new BoundedPipe(closeFailure);
        Reject("GW_TEST_DRIVER_CLOSE",delegate { closeRetry.CancelAndClose(); });Check(!closeFailure.Closed);closeRetry.CancelAndClose();Check(closeFailure.Closed);
        Check(BoundedPipe.RetainedCount == roots);
        FakePipe chunks = new FakePipe(); chunks.Data.Enqueue(Utf8("ab")); chunks.Data.Enqueue(Utf8("c\ndef\n")); BoundedPipe channel = new BoundedPipe(chunks); FramedPipe framed = new FramedPipe(channel);
        Check(Encoding.UTF8.GetString(framed.Read(1000)) == "abc" && Encoding.UTF8.GetString(framed.Read(1000)) == "def");
        Reject("GW_FRAME_EOF", delegate { framed.Read(1000); }); Reject("GW_FRAME_FAILED", delegate { framed.Read(1000); }); channel.CancelAndClose();
        foreach (string invalid in new string[] { "\n", "abc\r\n", new string('x',4097) + "\n" })
        {
            FakePipe io = new FakePipe(); byte[] bytes = Utf8(invalid);
            for (int offset = 0; offset < bytes.Length; offset += 512) { int count = Math.Min(512, bytes.Length-offset); byte[] part = new byte[count]; Buffer.BlockCopy(bytes,offset,part,0,count); io.Data.Enqueue(part); }
            BoundedPipe pipe = new BoundedPipe(io); FramedPipe frame = new FramedPipe(pipe); Reject("GW_FRAME_", delegate { frame.Read(1000); }); pipe.CancelAndClose();
        }
        FakePipe maximum = new FakePipe(); for (int i=0;i<8;i++) maximum.Data.Enqueue(Utf8(new string('x',512))); maximum.Data.Enqueue(Utf8("\n"));
        BoundedPipe maxPipe = new BoundedPipe(maximum); Check(new FramedPipe(maxPipe).Read(1000).Length == 4096); maxPipe.CancelAndClose();
        ProtocolCases(); RealLocalPipes();
        DelayedHeartbeatCase();
        Check(BoundedPipe.RetainedCount == roots && LocalPipePair.RetainedCount == 0);
    }
    private static void ProtocolCases()
    {
        string nonce = new string('d',64); WorkerProtocol protocol = new WorkerProtocol(Binding(), nonce);
        byte[] start = protocol.Start(0); Check(Encoding.UTF8.GetString(start).Contains(Binding().SourceTree));
        protocol.Accept(Utf8(Status("running-unverified",0,1,nonce)),10); Check(protocol.State == "running" && !protocol.LinuxStopProven);
        Check(Encoding.UTF8.GetString(protocol.Next("heartbeat",2000)).Contains("\"sequence\":1")); protocol.Accept(Utf8(Status("lease-ack",1,2,nonce)),2100);
        protocol.Next("stop",4000); protocol.Accept(Utf8(Status("stopped",2,3,nonce)),4100); Check(protocol.State == "stopped" && !protocol.LinuxStopProven);
        Reject("GW_PROTOCOL_REJECTED", delegate { protocol.Next("heartbeat",4200); });
        foreach(long sentAt in new long[]{2000,9500})
        {
            WorkerProtocol heartbeat=new WorkerProtocol(Binding(),nonce);
            heartbeat.Start(0);heartbeat.Accept(Utf8(Status("running-unverified",0,1,nonce)),10);
            heartbeat.Next("heartbeat",sentAt);
            Check(heartbeat.HeartbeatRemaining(sentAt+100)==(sentAt==2000?7900:410));
            long expires=sentAt==2000?10000:10010;
            Reject("GW_PROTOCOL_REJECTED",delegate{heartbeat.Accept(Utf8(Status("lease-ack",1,2,nonce)),expires);});
            Check(heartbeat.State=="faulted");
        }
        foreach(long replyAt in new long[] {12000,14000})
        {
            WorkerProtocol stopping=new WorkerProtocol(Binding(),nonce); stopping.Start(0); stopping.Accept(Utf8(Status("running-unverified",0,1,nonce)),1);
            stopping.Next("heartbeat",2000); stopping.Accept(Utf8(Status("lease-ack",1,2,nonce)),2001); stopping.Next("stop",4000);
            if(replyAt==12000) { stopping.Accept(Utf8(Status("stopped",2,3,nonce)),replyAt); Check(stopping.State=="stopped" && !stopping.LinuxStopProven); }
            else Reject("GW_PROTOCOL_REJECTED",delegate { stopping.Accept(Utf8(Status("stopped",2,3,nonce)),replyAt); });
        }
        WorkerProtocol expiredStop=new WorkerProtocol(Binding(),nonce); expiredStop.Start(0); expiredStop.Accept(Utf8(Status("running-unverified",0,1,nonce)),1);
        Reject("GW_PROTOCOL_REJECTED",delegate { expiredStop.Next("stop",10001); });
        foreach (string bad in new string[] {
            Status("running-unverified",0,1,new string('e',64)), Status("stopped",0,1,nonce), Status("running-unverified",1,1,nonce),
            Status("running-unverified",0,2,nonce), Status("running-unverified",0,1,nonce).Replace(new string('a',40),new string('e',40)),
            Status("running-unverified",0,1,nonce).Replace("\"schemaVersion\":9","\"schemaVersion\":8"),
            Status("running-unverified",0,1,nonce).Replace("\"gatewayVerified\":false","\"gatewayVerified\":true"),
            Status("running-unverified",0,1,nonce).Replace("\"statusSequence\":1","\"statusSequence\":01"),
            Status("running-unverified",0,1,nonce).Replace("\"controlSequence\":0","\"controlSequence\":0,\"controlSequence\":0"),
            Status("running-unverified",0,1,nonce)+" ", "\ufeff"+Status("running-unverified",0,1,nonce), "{\"state\":\"running-unverified\"}"
        })
        { WorkerProtocol entry = new WorkerProtocol(Binding(),nonce); entry.Start(0); Reject("GW_PROTOCOL_REJECTED",delegate { entry.Accept(Utf8(bad),1); }); Check(entry.State=="faulted"); }
        WorkerProtocol malformed = new WorkerProtocol(Binding(),nonce); malformed.Start(0); Reject("GW_PROTOCOL_REJECTED",delegate { malformed.Accept(new byte[] { 0xff },1); });
        foreach(long now in new long[] { -1,WorkerProtocol.StartupMilliseconds,Int64.MaxValue }) { WorkerProtocol entry = new WorkerProtocol(Binding(),nonce); entry.Start(0); Reject("GW_PROTOCOL_REJECTED",delegate { entry.Accept(Utf8(Status("running-unverified",0,1,nonce)),now); }); }
        WorkerProtocol stale = new WorkerProtocol(Binding(),nonce); stale.Start(0); stale.Accept(Utf8(Status("running-unverified",0,1,nonce)),12000);
        Reject("GW_PROTOCOL_REJECTED",delegate { stale.Next("heartbeat",22000); });
        WorkerProtocol replay = new WorkerProtocol(Binding(),nonce); replay.Start(10); replay.Accept(Utf8(Status("running-unverified",0,1,nonce)),20);
        Reject("GW_PROTOCOL_REJECTED",delegate { replay.Accept(Utf8(Status("running-unverified",0,1,nonce)),21); });
        WorkerProtocol overlapping = new WorkerProtocol(Binding(),nonce); overlapping.Start(0); overlapping.Accept(Utf8(Status("running-unverified",0,1,nonce)),1); overlapping.Next("heartbeat",2);
        Reject("GW_PROTOCOL_REJECTED",delegate { overlapping.Next("heartbeat",3); });
        FakePipe writer = new FakePipe(), reader = new FakePipe(); reader.Data.Enqueue(Utf8(Status("running-unverified",0,1,nonce)+"\n"));
        BoundedPipe input = new BoundedPipe(writer), output = new BoundedPipe(reader); WorkerProtocol binding = new WorkerProtocol(Binding(),nonce);
        new WorkerConversation(binding,input,output,delegate { return 0; }).Exchange("start"); Check(binding.State=="running" && writer.Writes.Count==1); input.CancelAndClose();output.CancelAndClose();
    }
    private static void DelayedHeartbeatCase()
    {
        string nonce=new string('d',64);
        LocalPipePair pair=LocalPipePair.Open(false);
        FakePipe writer=new FakePipe();BoundedPipe input=new BoundedPipe(writer);
        Exception peerFailure=null;
        Thread peer=new Thread(delegate(){try{
            Thread.Sleep(2000);
            byte[] reply=Utf8(Status("lease-ack",1,2,nonce)+"\n");
            pair.TestPeer.Write(reply,0,reply.Length);
        }catch(Exception failure){peerFailure=failure;}});peer.IsBackground=true;
        try{
            Stopwatch clock=Stopwatch.StartNew();WorkerProtocol protocol=new WorkerProtocol(Binding(),nonce);
            protocol.Start(0);protocol.Accept(Utf8(Status("running-unverified",0,1,nonce)),0);
            WorkerConversation conversation=new WorkerConversation(protocol,input,pair.Parent,delegate{return clock.ElapsedMilliseconds;});
            peer.Start();conversation.Exchange("heartbeat");
            Check(peer.Join(1000) && peerFailure==null && writer.Writes.Count==1 && protocol.State=="running");
        }finally{pair.Close();input.CancelAndClose();peer.Join(3000);}
    }
    private static void RealLocalPipes()
    {
        foreach(bool writes in new bool[] { false,true })
        {
            LocalPipePair pair = LocalPipePair.Open(writes);
            try
            {
                byte[] bytes=Utf8("local-fixture\n");
                if(writes) { Check(pair.Parent.Transfer(true,bytes,bytes.Length,1000)==bytes.Length); byte[] read=new byte[bytes.Length]; int count=pair.TestPeer.Read(read,0,read.Length); Check(count==bytes.Length && Encoding.UTF8.GetString(read)=="local-fixture\n"); }
                else { pair.TestPeer.Write(bytes,0,bytes.Length); Check(Encoding.UTF8.GetString(new FramedPipe(pair.Parent).Read(1000))=="local-fixture"); }
            }
            finally { pair.Close(); }
        }
        LocalPipePair idle=LocalPipePair.Open(false);
        try { Reject("GW_PIPE_",delegate { idle.Parent.Transfer(false,new byte[4],4,20); }); Check(!idle.Parent.Pending); } finally { idle.Close(); }
        LocalPipePair eof=LocalPipePair.Open(false);
        try { eof.TestPeer.Dispose(); try { new FramedPipe(eof.Parent).Read(1000); throw new Exception("EXPECTED_PIPE_EOF"); } catch(OwnerFailure error) { Check(error.Message=="GW_FRAME_EOF" || error.Message=="GW_PIPE_TRANSFER_FAILED"); } }
        finally { eof.Close(); }
        LocalPipePair cancel=LocalPipePair.Open(false); Exception failure=null;
        Thread thread=new Thread(delegate() { try { cancel.Parent.Transfer(false,new byte[4],4,2000); } catch(Exception error) { failure=error; } }); thread.IsBackground=true;
        try
        {
            thread.Start(); Stopwatch timer=Stopwatch.StartNew(); while(!cancel.Parent.Pending && timer.ElapsedMilliseconds<1000) Thread.Sleep(1);
            Check(cancel.Parent.Pending); cancel.Parent.CancelAndClose(); Check(thread.Join(1500) && failure is OwnerFailure && !cancel.Parent.Pending);
        }
        finally { cancel.Close(); if(thread.IsAlive) Check(thread.Join(2500)); }
        LocalPipePair backpressure=LocalPipePair.Open(true);
        try
        {
            bool stopped=false; for(int i=0;i<64;i++) { try { backpressure.Parent.Transfer(true,new byte[4097],4097,20); } catch(OwnerFailure) { stopped=true;break; } }
            Check(stopped && !backpressure.Parent.Pending);
        }
        finally { backpressure.Close(); }
    }
}
