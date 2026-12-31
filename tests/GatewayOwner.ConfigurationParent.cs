// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using HyperWatch.GatewayOwner;
internal static partial class GatewayOwnerOffline
{
    private sealed class ExchangePlatform : IGatewayExchangePlatform
    {
        internal readonly List<string> Calls=new List<string>();internal string Fault="";internal int Faults=1,Fences,FaultFence;internal bool After,Stopped,Closed;internal Action<string> Hook;internal Action<TokenFacts> Change;
        internal byte[] Reply=new byte[]{11,22};
        private void Step(string name,Action effect)
        {Calls.Add(name);bool fail=(Fault==name || (name=="fence" && ++Fences==FaultFence)) && Faults-->0;if(fail && !After)throw new OwnerFailure("TEST_EXCHANGE_"+name);if(effect!=null)effect();if(Hook!=null)Hook(name);if(fail && After)throw new OwnerFailure("TEST_EXCHANGE_AFTER_"+name);}
        public void Fence(){Step("fence",null);}public void Prepare(GatewayExchangeDeadline age){Step("prepare",null);}public void CreateSuspended(GatewayExchangeDeadline age){Step("create",null);}
        public TokenFacts MeasureChild(){Step("measure",null);TokenFacts result=Facts(true);if(Change!=null)Change(result);return result;}
        public void AssignJob(){Step("assign",null);}public void VerifyJob(){Step("verify",null);}public void CloseChildPipeEnds(){Step("pipes",null);}
        public void BeforeSubmission(){Step("journal",null);}public void Resume(GatewayExchangeDeadline age){Step("resume",null);}public byte[] Collect(GatewayExchangeDeadline age){Step("collect",null);return Reply;}
        public void StopWindowsAndConfirm(){Step("windows",delegate{Stopped=true;});}public void ConfirmLinuxStopped(){Check(Stopped);Step("linux",null);}public void Close(){Check(Stopped);Step("close",delegate{Closed=true;});}
    }
    private sealed class ConfigurationParentBackend : IGatewayConfigurationParentBackend
    {
        internal readonly List<string> Calls=new List<string>();internal string Fault="";internal bool After;internal int Effects;internal byte[] Reply;internal WslRegistrationFacts Actual;internal Action<string> Hook;
        internal ConfigurationParentBackend(GatewayConfigurationRequest request)
        {ConfigurationBackend backend=new ConfigurationBackend(request);Reply=new GatewayConfigurationExecution().Run(request,backend,new GatewayConfigurationDeadline(delegate{return 0;}));Actual=backend.Facts;}
        private void Step(string name,Action effect){Calls.Add(name);if(Fault==name && !After)throw new OwnerFailure("TEST_PARENT_"+name);if(effect!=null)effect();if(Hook!=null)Hook(name);if(Fault==name && After)throw new OwnerFailure("TEST_PARENT_AFTER_"+name);}
        public void Fence(){Step("fence",null);}public void AssertRaw(){Step("raw",null);}public void BeforeConfiguration(){Step("intent",null);}public byte[] Run(GatewayExchangeDeadline age){Check(Calls.Contains("intent"));Step("run",null);return Reply;}public WslRegistrationFacts ReadConfigured(){Step("read",null);return Actual;}public void RecordConfigured(WslRegistrationFacts actual){Step("record",delegate{Effects++;});}
    }
    internal static int ConfigurationParentCases()
    {
        int before=checks;long now=0;
        ExchangePlatform good=new ExchangePlatform();GatewayExchangeClient client=new GatewayExchangeClient(good);byte[] success=client.Run(Binding(),Facts(true),new GatewayExchangeDeadline(delegate{return now;},5000));Check(success[0]==11 && client.Completed && client.Closed && client.PossiblySubmitted);
        Check(String.Join(",",good.Calls.ToArray())=="fence,prepare,fence,create,measure,assign,verify,pipes,fence,journal,resume,collect,windows,linux,close,fence");
        foreach(bool after in new bool[]{false,true})foreach(string phase in new string[]{"prepare","create","measure","assign","verify","pipes","journal","resume","collect","windows","linux","close"})
        {
            ExchangePlatform platform=new ExchangePlatform{Fault=phase,After=after};GatewayExchangeClient failed=new GatewayExchangeClient(platform);
            Check(ConfigurationFails(delegate{failed.Run(Binding(),Facts(true),new GatewayExchangeDeadline(delegate{return 0;},5000));}));Check(!failed.Completed);
            bool submitted=Array.IndexOf(new string[]{"resume","collect","windows","linux","close"},phase)>=0;Check(failed.PossiblySubmitted==submitted);Check(platform.Calls.Contains("windows"));
            if(phase=="windows")Check(!platform.Calls.Contains("linux") && !platform.Calls.Contains("close"));if(phase=="linux")Check(!platform.Calls.Contains("close"));
            Check(platform.Calls.FindAll(delegate(string call){return call==phase;}).Count==1);platform.Fault="";failed.StopAndDispose();Check(failed.Closed && !failed.Completed);
            if(Array.IndexOf(new string[]{"windows","linux","close"},phase)>=0)foreach(byte b in platform.Reply)Check(b==0);
            Check(ConfigurationFails(delegate{failed.Run(Binding(),Facts(true),new GatewayExchangeDeadline(delegate{return 0;},5000));}));
        }
        for(int fence=1;fence<=4;fence++)
        {
            ExchangePlatform platform=new ExchangePlatform{FaultFence=fence};GatewayExchangeClient failed=new GatewayExchangeClient(platform);Check(ConfigurationFails(delegate{failed.Run(Binding(),Facts(true),new GatewayExchangeDeadline(delegate{return 0;},5000));}));Check(!failed.Completed && failed.Closed);if(fence==4)foreach(byte b in platform.Reply)Check(b==0);
        }
        foreach(string phase in new string[]{"fence","prepare","create","measure","assign","verify","pipes","journal","resume","collect","windows","linux","close"})foreach(bool backwards in new bool[]{false,true})
        {
            now=0;ExchangePlatform platform=new ExchangePlatform{Hook=delegate(string call){if(call==phase)now=backwards?-1:5000;}};GatewayExchangeClient failed=new GatewayExchangeClient(platform);Check(ConfigurationFails(delegate{failed.Run(Binding(),Facts(true),new GatewayExchangeDeadline(delegate{return now;},5000));}));Check(!failed.Completed && failed.Closed);if(platform.Calls.Contains("collect"))foreach(byte b in platform.Reply)Check(b==0);
        }
        foreach(Action<TokenFacts> change in new Action<TokenFacts>[]{delegate(TokenFacts f){f.Authentication="0000000000123457";},delegate(TokenFacts f){f.LogonSid="S-1-5-5-0-1193047";},delegate(TokenFacts f){f.Type=2;},delegate(TokenFacts f){f.Session=1;},delegate(TokenFacts f){f.Elevated=true;},delegate(TokenFacts f){f.Privileges=new string[]{"SeDebugPrivilege"};}})
        {ExchangePlatform platform=new ExchangePlatform{Change=change};GatewayExchangeClient failed=new GatewayExchangeClient(platform);Check(ConfigurationFails(delegate{failed.Run(Binding(),Facts(true),new GatewayExchangeDeadline(delegate{return 0;},5000));}));Check(!failed.PossiblySubmitted && !failed.Completed && failed.Closed && !platform.Calls.Contains("journal"));}
        foreach(byte[] reply in new byte[][]{null,new byte[4098]})
        {ExchangePlatform platform=new ExchangePlatform{Reply=reply};GatewayExchangeClient failed=new GatewayExchangeClient(platform);Check(ConfigurationFails(delegate{failed.Run(Binding(),Facts(true),new GatewayExchangeDeadline(delegate{return 0;},5000));}));Check(!failed.Completed && failed.Closed);}
        now=0;int effects=0;Check(ConfigurationFails(delegate{GatewayExchangeSubmission.Run(new GatewayExchangeDeadline(delegate{return now;},5000),delegate{now=5000;},delegate{effects++;});}));Check(effects==0);
        // Cold native preparation may exceed the child's API budget before
        // any resume. Parent preparation retains its own single finite clock.
        now=0;ExchangePlatform cold=new ExchangePlatform{Hook=delegate(string call){if(call=="create")now=6000;}};
        GatewayExchangeClient coldClient=new GatewayExchangeClient(cold);
        GatewayExchangeDeadline parentAge=new GatewayExchangeDeadline(delegate{return now;},GatewayExchangeDeadline.ConfigurationParentMilliseconds);
        coldClient.Run(Binding(),Facts(true),parentAge);Check(coldClient.Completed && parentAge.Remaining()==24000);
        now=0;GatewayConfigurationDeadline childAge=new GatewayConfigurationDeadline(delegate{return now;});now=5000;
        Check(ConfigurationFails(childAge.Check)); // The child's mutation clock is unchanged.
        foreach(string phase in new[]{"prepare","create","measure","assign","verify","pipes","journal","resume","collect","windows","linux","close"})foreach(bool backwards in new[]{false,true}){
            now=0;ExchangePlatform late=new ExchangePlatform{Hook=delegate(string call){if(call==phase)now=backwards?-1:GatewayExchangeDeadline.ConfigurationParentMilliseconds;}};
            GatewayExchangeClient lateClient=new GatewayExchangeClient(late);
            Check(ConfigurationFails(delegate{lateClient.Run(Binding(),Facts(true),new GatewayExchangeDeadline(delegate{return now;},GatewayExchangeDeadline.ConfigurationParentMilliseconds));}));
            Check(!lateClient.Completed && lateClient.Closed);
            if(phase=="create")Check(!lateClient.PossiblySubmitted && !late.Calls.Contains("resume"));
        }
        GatewayConfigurationRequest request=ConfigurationRequest();ConfigurationParentBackend normal=new ConfigurationParentBackend(request);new GatewayConfigurationParentStep().Run(request,normal,new GatewayExchangeDeadline(delegate{return 0;},GatewayExchangeDeadline.ConfigurationParentMilliseconds));Check(normal.Effects==1 && String.Join(",",normal.Calls.ToArray())=="fence,raw,intent,run,read,record,fence");
        foreach(bool after in new bool[]{false,true})foreach(string phase in new string[]{"fence","raw","intent","run","read","record"})
        {
            ConfigurationParentBackend backend=new ConfigurationParentBackend(request){Fault=phase,After=after};GatewayConfigurationParentStep step=new GatewayConfigurationParentStep();Check(ConfigurationFails(delegate{step.Run(request,backend,new GatewayExchangeDeadline(delegate{return 0;},GatewayExchangeDeadline.ConfigurationParentMilliseconds));}));Check(backend.Effects==(phase=="record" && after?1:0));Check(ConfigurationFails(delegate{step.Run(request,backend,new GatewayExchangeDeadline(delegate{return 0;},GatewayExchangeDeadline.ConfigurationParentMilliseconds));}));
        }
        foreach(string phase in new string[]{"raw","intent","run","read","record"})foreach(bool backwards in new bool[]{false,true})
        {now=0;ConfigurationParentBackend backend=new ConfigurationParentBackend(request){Hook=delegate(string call){if(call==phase)now=backwards?-1:GatewayExchangeDeadline.ConfigurationParentMilliseconds;}};Check(ConfigurationFails(delegate{new GatewayConfigurationParentStep().Run(request,backend,new GatewayExchangeDeadline(delegate{return now;},GatewayExchangeDeadline.ConfigurationParentMilliseconds));}));Check(backend.Effects==(phase=="record"?1:0));}
        foreach(string mode in new string[]{"bad-receipt","wrong-uid","wrong-flags","wrong-guid","wrong-path","borrowed-clock"})
        {
            ConfigurationParentBackend backend=new ConfigurationParentBackend(request);if(mode=="bad-receipt")backend.Reply[0]^=1;if(mode=="wrong-uid")backend.Actual.DefaultUid=0;if(mode=="wrong-flags")backend.Actual.Flags=15;if(mode=="wrong-guid")backend.Actual.Registration="{11111111-1111-4111-8111-111111111111}";if(mode=="wrong-path")backend.Actual.BasePath+= "-other";
            Check(ConfigurationFails(delegate{new GatewayConfigurationParentStep().Run(request,backend,new GatewayExchangeDeadline(delegate{return 0;},mode=="borrowed-clock"?10000:GatewayExchangeDeadline.ConfigurationParentMilliseconds));}));Check(backend.Effects==0);
        }
        foreach(bool configured in new bool[]{false,true})
        {
            WslRegistrationFacts raw=ConfigurationFacts(request);if(configured){raw.DefaultUid=10001;raw.Flags=0;}int reads=0;WslRegistrationFacts valid=GatewayConfiguredRegistration.Read(request,delegate{reads++;return raw;},delegate{return raw;},configured);Check(valid!=raw && reads==2);
            foreach(string mode in new string[]{"original-deleted","fresh-denied","late-original-deleted","uid","flags","state","guid","base","owner"})
            {
                WslRegistrationFacts first=ConfigurationFacts(request),other=ConfigurationFacts(request);if(configured){first.DefaultUid=other.DefaultUid=10001;first.Flags=other.Flags=0;}int retainedReads=0;
                if(mode=="uid")other.DefaultUid=configured?0u:10001u;if(mode=="flags")other.Flags=configured?8u:7u;if(mode=="state")other.State=2;if(mode=="guid")other.Registration="{11111111-1111-4111-8111-111111111111}";if(mode=="base")other.BasePath+="-other";if(mode=="owner")other.OwnerSid=Sid+"0";
                Check(ConfigurationFails(delegate{GatewayConfiguredRegistration.Read(request,delegate{retainedReads++;if(mode=="original-deleted" || (mode=="late-original-deleted" && retainedReads==2))throw new OwnerFailure("DELETED");return first;},delegate{if(mode=="fresh-denied")throw new OwnerFailure("DENIED");return other;},configured);}));
            }
        }
        return checks-before;
    }
}
