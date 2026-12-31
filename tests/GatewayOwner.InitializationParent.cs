// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Reflection;
using HyperWatch.GatewayOwner;
internal static partial class GatewayOwnerOffline
{
    private sealed class InitializationParentBackend : IGatewayInitializationParentBackend,IDisposable
    {
        internal readonly List<string> Calls=new List<string>();internal readonly KeyEffects Keys=new KeyEffects();internal readonly ImportAttemptBackend Journal=new ImportAttemptBackend();
        internal readonly GatewayImportAttempt History;internal readonly GatewayInitializationKey Key;internal readonly GatewayInitializationExchange Exchange;
        internal string Fault="";internal bool After,WrongReply,NullReceipt;internal int Effects,Fences,FaultFence;internal Action<string> Hook;internal byte[] Reply;
        internal InitializationParentBackend()
        {GatewayRecord record=InitializationRecord();History=new GatewayImportAttempt(record,Journal,true);ImportV2Register(History,record,delegate{});Key=new GatewayInitializationKey(record,InitializationGeneration,Keys,Keys);Key.Prepare();Exchange=Key.CreateExchange(History,new string('d',64));}
        private void Step(string phase,Action effect)
        {Calls.Add(phase);bool fail=Fault==phase || (phase=="fence" && ++Fences==FaultFence);if(fail && !After)throw new OwnerFailure("TEST_INITIALIZE_"+phase);if(effect!=null)effect();if(Hook!=null)Hook(phase);if(fail && After)throw new OwnerFailure("TEST_INITIALIZE_AFTER_"+phase);}
        public void Fence(){Step("fence",null);}
        public byte[] Run(GatewayExchangeDeadline age)
        {Step("run",delegate{byte[] packet=GatewayInitializationPacket.Create(Exchange);Check(packet.Length<=4097 && packet[packet.Length-1]==10 && packet[packet.Length-2]!=10);for(int i=0;i<packet.Length-1;i++)Check(packet[i]!=10);Array.Clear(packet,0,packet.Length);Reply=InitializationAck();if(WrongReply)Reply[Reply.Length-4]^=1;});return Reply;}
        public GatewayInitializationExchange.Receipt Accept(byte[] reply){GatewayInitializationExchange.Receipt result=null;Step("accept",delegate{result=NullReceipt?null:Exchange.Accept(reply,0,false);});return result;}
        public void Record(GatewayInitializationExchange.Receipt receipt){Step("record",delegate{History.RecordInitialization(receipt);Effects++;});}
        public void Dispose(){Exchange.Dispose();Key.Dispose();History.Dispose();Keys.Cleared();}
    }
    internal static int InitializationParentBudgetCases()
    {
        int before=checks;long now=0;
        const int Response=GatewayExchangeDeadline.InitializationResponseMilliseconds,Parent=GatewayExchangeDeadline.InitializationParentMilliseconds;
        Check(Response==120000 && Parent==300000);
        // WSL can still be cold when the Windows request is submitted. Its
        // boot time is part of the ORIGINAL Windows parent operation, while
        // initialize_main independently retains its ten-second Linux window.
        foreach(string mode in new[]{"cold-valid","tampered","expired","prior-preparation","parse-expired","backwards"})
        {
            now=0;GatewayExchangeDeadline original=new GatewayExchangeDeadline(delegate{return now;},GatewayExchangeDeadline.InitializationParentMilliseconds).InitializationResponseWindow();
            if(mode=="prior-preparation")now=19000;
            int samples=0;
            using(GatewayInitializationExchange exchange=new GatewayInitializationExchange(InitializationRecord(),InitializationKey(),InitializationGeneration,new string('d',64),delegate{
                if(mode=="parse-expired" && ++samples==4)now=Response;return now;
            },original))
            {
                byte[] retained=InitializationHeldKey(exchange),packet=exchange.Start();Array.Clear(packet,0,packet.Length);
                now=mode=="expired"?Response:mode=="prior-preparation"?Response:mode=="parse-expired"?Response-1:mode=="backwards"?-1:75000;
                byte[] reply=InitializationAck();if(mode=="tampered")reply[reply.Length-4]^=1;
                if(mode=="cold-valid")
                {
                    Check(exchange.Accept(reply,0,false)!=null && exchange.State=="accepted");
                    now=Response-1000;Check(original.Remaining()==1000);
                    now=Response;Check(ConfigurationFails(delegate{original.Remaining();}));
                }
                else{Check(ConfigurationFails(delegate{exchange.Accept(reply,0,false);}));Check(exchange.State=="faulted");}
                InitializationKeyCleared(retained);Array.Clear(reply,0,reply.Length);
            }
        }
        now=0;Reject("GW_EXCHANGE_CLOCK",delegate{new GatewayExchangeDeadline(delegate{return now;},Response);});
        foreach(int invalidBudget in new[]{5000,10000,30000,Parent})
        {
            now=0;Reject("GW_INITIALIZE_ARGUMENT",delegate{new GatewayInitializationExchange(InitializationRecord(),InitializationKey(),InitializationGeneration,new string('d',64),delegate{return now;},new GatewayExchangeDeadline(delegate{return now;},invalidBudget));});
        }
        // The real key factory must retain the SAME parent, including time
        // already spent before the initialization-intent journal is written.
        foreach(bool alreadyExpired in new[]{false,true})
        {
            now=0;GatewayExchangeDeadline original=new GatewayExchangeDeadline(delegate{return now;},GatewayExchangeDeadline.InitializationParentMilliseconds).InitializationResponseWindow();
            GatewayRecord record=InitializationRecord();KeyEffects effects=new KeyEffects();ImportAttemptBackend journal;
            using(GatewayInitializationKey key=new GatewayInitializationKey(record,InitializationGeneration,effects,effects))
            using(GatewayImportAttempt history=RegisteredKeyHistory(record,out journal))
            {
                key.Prepare();if(alreadyExpired)now=Response;
                if(alreadyExpired){Reject("GW_KEY_EXCHANGE_BLOCKED",delegate{key.CreateExchange(history,new string('d',64),original);});Check(history.State=="registered");}
                else using(GatewayInitializationExchange exchange=key.CreateExchange(history,new string('d',64),original))
                {
                    byte[] packet=exchange.Start();Array.Clear(packet,0,packet.Length);now=Response;
                    Reject("GW_INITIALIZE_REJECTED",delegate{exchange.Accept(InitializationAck(),0,false);});Check(exchange.Rejection==GatewayInitializationRejection.Deadline && history.State=="initialize-intent");
                }
                Check(history.StopObligation);effects.Cleared();
            }
        }
        // Reproduce the native cold-WSL failure: a valid response arrives at
        // five seconds, but verified teardown finishes at eleven seconds.
        // The old validate-after-Run ordering wrongly charges teardown to
        // the child's unchanged ten-second response window.
        using(GatewayInitializationExchange exchange=InitializationExchange(delegate{return now;}))
        {
            now=0;byte[] packet=exchange.Start();Array.Clear(packet,0,packet.Length);
            ExchangePlatform platform=new ExchangePlatform{Reply=InitializationAck(),Hook=delegate(string phase){if(phase=="collect")now=5000;if(phase=="linux")now=11000;}};
            byte[] reply=new GatewayExchangeClient(platform).Run(Binding(),Facts(true),new GatewayExchangeDeadline(delegate{return now;},30000));
            Check(ConfigurationFails(delegate{exchange.Accept(reply,0,false);}));Array.Clear(reply,0,reply.Length);
        }
        foreach(string mode in new[]{"valid","late","tampered","cleanup-failed","parent-expired"})
        using(GatewayInitializationExchange exchange=InitializationExchange(delegate{return now;}))
        {
            now=0;byte[] packet=exchange.Start();Array.Clear(packet,0,packet.Length);
            ExchangePlatform platform=new ExchangePlatform{Reply=InitializationAck(),Hook=delegate(string phase){if(phase=="collect")now=mode=="late"?10000:5000;if(phase=="linux")now=mode=="parent-expired"?30000:11000;}};
            if(mode=="tampered")platform.Reply[platform.Reply.Length-4]^=1;
            if(mode=="cleanup-failed")platform.Fault="linux";
            GatewayExchangeClient client=new GatewayExchangeClient(platform);GatewayInitializationExchange.Receipt accepted=null;
            Action run=delegate{client.Run(Binding(),Facts(true),new GatewayExchangeDeadline(delegate{return now;},30000),delegate(byte[] reply){
                Check(!platform.Calls.Contains("windows") && !client.Completed);accepted=exchange.Accept(reply,0,false);
            });};
            if(mode=="valid"){run();Check(accepted!=null && client.Completed && client.Closed && now==11000);}
            else{Check(ConfigurationFails(run));Check(!client.Completed);foreach(byte value in platform.Reply)Check(value==0);}
            if(mode=="late" || mode=="tampered")Check(accepted==null);
            if(mode=="cleanup-failed" || mode=="parent-expired")Check(accepted!=null && !client.Completed);
            Check(platform.Calls.Contains("windows"));Array.Clear(platform.Reply,0,platform.Reply.Length);
        }
        // Real WSL shutdown can retire owner processes for up to 65 seconds.
        // A response accepted inside its window must still have bounded time
        // to prove shutdown; shutdown never extends response admission.
        const int Stopped=Response+55000;
        foreach(string mode in new[]{"slow-stop","late-reply","tampered-reply","stop-failed","completion-expired","stop-clock-reversed","completion-clock-failed","late-final-fence"})
        {
            now=0;bool clockFailed=false;
            GatewayExchangeDeadline completion=new GatewayExchangeDeadline(delegate{if(clockFailed)throw new OwnerFailure("TEST_CLOCK_FAILED");return now;},GatewayExchangeDeadline.InitializationParentMilliseconds);
            GatewayExchangeDeadline response=completion.InitializationResponseWindow();Check(response.IsInitializationResponseOf(completion));
            using(GatewayInitializationExchange exchange=new GatewayInitializationExchange(InitializationRecord(),InitializationKey(),InitializationGeneration,new string('d',64),delegate{return now;},response))
            {
                byte[] packet=exchange.Start();Array.Clear(packet,0,packet.Length);
                ExchangePlatform platform=new ExchangePlatform{Reply=InitializationAck(),Hook=delegate(string phase){
                    if(phase=="collect")now=mode=="late-reply"?Response:Response-18000;
                    if(phase=="linux"){now=mode=="completion-expired"?Parent:mode=="stop-clock-reversed"?Response-19000:Stopped;if(mode=="completion-clock-failed")clockFailed=true;}
                    if(phase=="fence" && now==Stopped && mode=="late-final-fence")now=Parent;
                }};
                if(mode=="tampered-reply")platform.Reply[platform.Reply.Length-4]^=1;
                if(mode=="stop-failed")platform.Fault="linux";
                GatewayExchangeClient client=new GatewayExchangeClient(platform);GatewayInitializationExchange.Receipt accepted=null;
                Action run=delegate{client.Run(Binding(),Facts(true),response,delegate(byte[] reply){accepted=exchange.Accept(reply,0,false);});};
                if(mode=="slow-stop"){
                    run();Check(accepted!=null && client.Completed && client.Closed && now==Stopped);
                    Check(completion.Remaining()==Parent-Stopped);Check(ConfigurationFails(delegate{response.Remaining();}));
                }else{Check(ConfigurationFails(run));Check(!client.Completed);foreach(byte value in platform.Reply)Check(value==0);}
                if(mode=="late-reply" || mode=="tampered-reply")Check(accepted==null);
                else Check(accepted!=null);
                Array.Clear(platform.Reply,0,platform.Reply.Length);
            }
        }
        now=0;GatewayExchangeDeadline originalCompletion=new GatewayExchangeDeadline(delegate{return now;},GatewayExchangeDeadline.InitializationParentMilliseconds);
        now=Response-1000;GatewayExchangeDeadline lateWindow=originalCompletion.InitializationResponseWindow();Check(lateWindow.Remaining()==1000);
        now=Response;Check(ConfigurationFails(delegate{originalCompletion.InitializationResponseWindow();}));
        Check(ConfigurationFails(delegate{lateWindow.Remaining();}));Check(originalCompletion.Remaining()==Parent-Response);
        Check(ConfigurationFails(delegate{new GatewayExchangeDeadline(delegate{return 0;},30000).InitializationResponseWindow();}));
        now=0;
        using(InitializationParentBackend backend=new InitializationParentBackend())
        {
            // The child's ten-second budget cannot also pay for all native
            // preparation and verified teardown in the original parent clock.
            backend.Hook=delegate(string phase){if(phase=="fence" && now==0)now=12000;else if(phase=="run")now=22000;};
            new GatewayInitializationParentStep().Run(backend,new GatewayExchangeDeadline(delegate{return now;},GatewayExchangeDeadline.InitializationParentMilliseconds));
            Check(backend.Effects==1 && backend.History.State=="initialized" && now==22000);
            foreach(byte value in backend.Reply)Check(value==0);
        }
        foreach(bool backwards in new bool[]{false,true})using(InitializationParentBackend backend=new InitializationParentBackend())
        {
            now=0;backend.Hook=delegate(string phase){if(phase=="run")now=backwards?-1:GatewayExchangeDeadline.InitializationParentMilliseconds;};
            Check(ConfigurationFails(delegate{new GatewayInitializationParentStep().Run(backend,new GatewayExchangeDeadline(delegate{return now;},GatewayExchangeDeadline.InitializationParentMilliseconds));}));
            Check(backend.Effects==0 && backend.History.StopObligation);
        }
        return checks-before;
    }
    internal static int InitializationParentCases()
    {
        int before=checks;
        using(InitializationParentBackend normal=new InitializationParentBackend())
        {
            new GatewayInitializationParentStep().Run(normal,new GatewayExchangeDeadline(delegate{return 0;},GatewayExchangeDeadline.InitializationParentMilliseconds));
            Check(normal.Effects==1 && normal.Exchange.State=="accepted" && normal.History.State=="initialized" && normal.History.StopObligation);Check(String.Join(",",normal.Calls.ToArray())=="fence,run,accept,fence,record,fence");foreach(byte b in normal.Reply)Check(b==0);
            GatewayRecord pending=InitializationRecord();Check(normal.History.ReadV2Progress(pending).Common.Phase=="initialized");normal.Keys.Cleared();
        }
        foreach(bool after in new bool[]{false,true})foreach(string phase in new string[]{"fence","run","accept","record"})
        using(InitializationParentBackend backend=new InitializationParentBackend())
        {
            backend.Fault=phase;backend.After=after;GatewayInitializationParentStep step=new GatewayInitializationParentStep();Check(ConfigurationFails(delegate{step.Run(backend,new GatewayExchangeDeadline(delegate{return 0;},GatewayExchangeDeadline.InitializationParentMilliseconds));}));Check(backend.Effects==(phase=="record" && after?1:0));Check(backend.History.StopObligation);Check(ConfigurationFails(delegate{step.Run(backend,new GatewayExchangeDeadline(delegate{return 0;},GatewayExchangeDeadline.InitializationParentMilliseconds));}));
            // A backend that throws instead of returning owns its unreturned
            // temporary; the real exchange client wipes that failed copy.
            if(backend.Reply!=null && !(phase=="run" && after))foreach(byte b in backend.Reply)Check(b==0);
        }
        foreach(string phase in new string[]{"run","accept","record"})foreach(bool backwards in new bool[]{false,true})
        using(InitializationParentBackend backend=new InitializationParentBackend())
        {long now=0;backend.Hook=delegate(string step){if(step==phase)now=backwards?-1:GatewayExchangeDeadline.InitializationParentMilliseconds;};Check(ConfigurationFails(delegate{new GatewayInitializationParentStep().Run(backend,new GatewayExchangeDeadline(delegate{return now;},GatewayExchangeDeadline.InitializationParentMilliseconds));}));Check(backend.Effects==(phase=="record"?1:0));if(backend.Reply!=null)foreach(byte b in backend.Reply)Check(b==0);}
        foreach(int fence in new int[]{2,3})using(InitializationParentBackend backend=new InitializationParentBackend())
        {backend.FaultFence=fence;Check(ConfigurationFails(delegate{new GatewayInitializationParentStep().Run(backend,new GatewayExchangeDeadline(delegate{return 0;},GatewayExchangeDeadline.InitializationParentMilliseconds));}));Check(backend.Effects==(fence==3?1:0));foreach(byte b in backend.Reply)Check(b==0);}
        foreach(string mode in new string[]{"wrong-reply","null-receipt","borrowed-clock"})using(InitializationParentBackend backend=new InitializationParentBackend())
        {backend.WrongReply=mode=="wrong-reply";backend.NullReceipt=mode=="null-receipt";Check(ConfigurationFails(delegate{new GatewayInitializationParentStep().Run(backend,new GatewayExchangeDeadline(delegate{return 0;},mode=="borrowed-clock"?5000:GatewayExchangeDeadline.InitializationParentMilliseconds));}));Check(backend.Effects==0 && backend.History.StopObligation);if(backend.Reply!=null)foreach(byte b in backend.Reply)Check(b==0);}
        GatewayRecord original=InitializationRecord();OwnerProcessPlan initialize=OwnerProcessPlan.Initialize(original,@"C:\Windows\System32");string command=initialize.CommandLine;
        Check(command=="\"C:\\Windows\\System32\\wsl.exe\" --distribution "+original.DistributionName+" --user root --exec /usr/bin/python3 -I -B /opt/hyperwatch-gateway/gateway-supervisor.py --initialize");
        original.Profile=@"C:\foreign";original.InstallationId="bad --exec";Check(initialize.CommandLine==command);Check(!command.Contains("secretKey") && !initialize.EnvironmentBlock.Contains("secretKey"));
        Check(new WorkerPlan(Binding(),InitializationRecord().Profile,@"C:\Windows\System32").CommandLine.Contains("--user hyperwatch-gateway --exec"));
        Check(ConfigurationFails(delegate{OwnerProcessPlan.Initialize(null,@"C:\Windows\System32");}));Check(ConfigurationFails(delegate{OwnerProcessPlan.Configure(null,InitializationRecord(),@"C:\Windows\System32");}));
        foreach(bool imported in new bool[]{false,true})foreach(string next in new string[]{"hardening","configuration","initialization"})
        {
            GatewayImportSessionState state=new GatewayImportSessionState();Check(ConfigurationFails(state.AssertForward));state.Prepared();state.AssertForward();if(imported)state.Begin();state.AssertForward();
            // Same poison used at the start of actual CleanupBeforeProfile,
            // even when a later close throws and retains all other resources.
            int effects=0;bool released=false;Check(ConfigurationFails(delegate{GatewayImportSessionClosure.Run(delegate{state.PreparationFailed();throw new OwnerFailure("PARTIAL_CLEANUP");},delegate{released=true;});}));
            Check(ConfigurationFails(delegate{state.AssertForward();effects++;}));Check(effects==0 && !released && next.Length>0);Check(ConfigurationFails(state.Prepared));
        }
        BindingFlags flags=BindingFlags.Public|BindingFlags.NonPublic|BindingFlags.Instance|BindingFlags.Static;
        foreach(ConstructorInfo constructor in typeof(OwnerProcessPlan).GetConstructors(flags))Check(constructor.IsPrivate);
        Type session=typeof(OwnerContext.NativeImportSession);MethodInfo guard=typeof(GatewayImportSessionState).GetMethod("AssertForward",flags),poison=typeof(GatewayImportSessionState).GetMethod("PreparationFailed",flags);
        Check(PublicationCallOffset(session,"AssertHardenedStorage",guard)>=0);Check(PublicationCallOffset(session,"HardenStorage",guard)>=0);
        Check(PublicationCallOffset(session,"AssertHardenedStorage",session.GetMethod("FenceSources",flags))>PublicationCallOffset(session,"AssertHardenedStorage",guard));
        Check(PublicationCallOffset(session,"HardenStorage",typeof(GatewayImportHardeningStep).GetMethod("Run",flags))>PublicationCallOffset(session,"HardenStorage",guard));
        int poisonAt=PublicationCallOffset(session,"StopKnownImportClients",poison),initClose=PublicationCallOffset(session,"StopKnownImportClients",session.GetMethod("CloseInitializationClient",flags)),configClose=PublicationCallOffset(session,"StopKnownImportClients",session.GetMethod("CloseConfigurationClient",flags)),rawClose=PublicationCallOffset(session,"CleanupBeforeProfile",session.GetMethod("CloseRawRegistration",flags));
        Check(poisonAt>=0 && initClose>poisonAt && configClose>initClose && rawClose>PublicationCallOffset(session,"CleanupBeforeProfile",session.GetMethod("StopKnownImportClients",flags)));
        // Exchange submission has not happened when mount grant or suspended
        // process creation fails. The real adapter must still prove native
        // stop before consuming that already-owned durable mount obligation.
        Type nativeInitialize=session.GetNestedType("InitializationProcess",flags);
        int stopMount=PublicationCallOffset(nativeInitialize,"Close",nativeInitialize.GetMethod("ConfirmLinuxStopped",flags));
        int disposeMount=PublicationCallOffset(nativeInitialize,"Close",typeof(GatewayVhdMountLease).GetMethod("Dispose",flags));
        Check(stopMount>=0 && disposeMount>stopMount);
        Check(Enum.GetValues(typeof(WslControlOperation)).Length==2);return checks-before;
    }
}
