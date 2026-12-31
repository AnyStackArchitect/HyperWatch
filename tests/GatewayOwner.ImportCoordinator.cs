// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Reflection;
using HyperWatch.GatewayOwner;
internal static partial class GatewayOwnerOffline
{
    private sealed class CoordinatorBackend : IGatewayImportPublicationCoordinator
    {
        internal readonly List<string> Calls=new List<string>();internal readonly GatewayImportSessionState State=new GatewayImportSessionState();internal string Fault="",Result="replaced-uncommitted-hold";internal bool After;internal int Stops,Replaces;
        internal CoordinatorBackend(){State.Prepared();State.Begin();}
        private void Step(string name,Action effect){Calls.Add(name);if(Fault==name && !After)throw new OwnerFailure("COORDINATOR_BEFORE");if(effect!=null)effect();if(Fault==name && After)throw new OwnerFailure("COORDINATOR_AFTER");}
        public void AssertInitialized(){Step("initialized",State.AssertForward);}public void AssertRuntimeKeyCopied(){Step("runtime-key",State.AssertForward);}public void CloseForwardAdmission(){Step("close-forward",State.PreparationFailed);}public void ConfirmStopped(){Step("stop",delegate{Check(ImportV2Fails(State.AssertForward));Stops++;});}public string AttemptReplacement(){Step("replace",delegate{Check(ImportV2Fails(State.AssertForward) && Stops==1);Replaces++;});return Result;}
    }
    internal static int ImportCoordinatorCases()
    {
        int start=checks;CoordinatorBackend good=new CoordinatorBackend();Check(new GatewayImportPublicationCoordinator().Run(good)=="replaced-uncommitted-hold");Check(String.Join(",",good.Calls.ToArray())=="initialized,runtime-key,close-forward,stop,replace" && good.Replaces==1);
        foreach(bool after in new bool[]{false,true})foreach(string phase in new string[]{"initialized","runtime-key","close-forward","stop","replace"})
        {
            CoordinatorBackend backend=new CoordinatorBackend{Fault=phase,After=after};GatewayImportPublicationCoordinator step=new GatewayImportPublicationCoordinator();Check(ImportV2Fails(delegate{step.Run(backend);}));Check(backend.Replaces==(phase=="replace" && after?1:0));Check(backend.Stops==(phase=="replace" || (phase=="stop" && after)?1:0));Check(ImportV2Fails(delegate{step.Run(backend);}));
        }
        foreach(string result in new string[]{null,"","committed","ready","replaced-uncommitted-hold-extra"})Check(ImportV2Fails(delegate{new GatewayImportPublicationCoordinator().Run(new CoordinatorBackend{Result=result});}));
        BindingFlags flags=BindingFlags.NonPublic|BindingFlags.Public|BindingFlags.Instance|BindingFlags.Static;
        Type sessionType=typeof(OwnerContext.NativeImportSession);FieldInfo attached=typeof(OwnerContext).GetField("nativeImportSession",flags);
        // Only the pure private constructor is used. No Prepare(), native
        // factory, protected store, credential, account/profile or actual root
        // is fabricated. Existing explicit fakes exercise the real Dispose
        // wiring and actual reservation/close implementation end to end.
        using(System.Security.SecureString password=FixturePassword())foreach(string fault in new string[]{"none","publication-before","publication-after","profile-before","profile-after","source-close","client-close","ambiguous-client","runtime-key-close-before","runtime-key-close-after"})
        {
            PublicationFixture f=new PublicationFixture(password);OwnerContext.NativeImportSession held=(OwnerContext.NativeImportSession)Activator.CreateInstance(sessionType,true);
            sessionType.GetField("context",flags).SetValue(held,f.Context);sessionType.GetField("key",flags).SetValue(held,f.Key);sessionType.GetField("history",flags).SetValue(held,f.History);sessionType.GetField("origin",flags).SetValue(held,f.Origin);
            GatewayImportSessionState state=(GatewayImportSessionState)sessionType.GetField("lifecycle",flags).GetValue(held);state.Prepared();state.Begin();attached.SetValue(f.Context,held);
            RuntimeCopyBackend runtimeBackend=null;GatewayRuntimeKeyCopy runtimeCopy=null;
            if(fault.StartsWith("runtime-key-close",StringComparison.Ordinal))
            {
                runtimeBackend=new RuntimeCopyBackend();GatewayInitializationKeyPlan keyPlan=new GatewayInitializationKeyPlan(InitializationRecord(),InitializationGeneration);
                runtimeCopy=new GatewayRuntimeKeyCopy(new GatewayRuntimeKeyCopyPlan(InitializationRecord(),InitializationGeneration,GatewayInitializationKeyEnvelope.Encode(keyPlan,new byte[]{1,2,3})),runtimeBackend);runtimeCopy.Prepare();
                if(fault=="runtime-key-close-before")runtimeBackend.CloseFailures=1;else runtimeBackend.CloseAfterFailures=1;sessionType.GetField("runtimeKeyCopy",flags).SetValue(held,runtimeCopy);
            }
            Check(f.Run()=="replaced-uncommitted-hold" && f.Replaced);Check(ImportV2Fails(f.Key.Dispose) && ImportV2Fails(f.History.Dispose) && ImportV2Fails(f.Origin.Dispose));
            ImportClientPlatform clientPlatform=null;GatewayImportClient known=null;
            if(fault=="client-close" || fault=="ambiguous-client")
            {
                clientPlatform=new ImportClientPlatform{Fault=fault=="client-close"?"windows":"collect"};
                if(fault=="client-close")clientPlatform.OnStep=delegate(string name){if(name=="prepare")throw new OwnerFailure("EXPECTED_PARTIAL_CLIENT_PREPARATION");};
                known=new GatewayImportClient(clientPlatform);Check(ImportV2Fails(delegate{known.Run(Binding(),Facts(true),new GatewayImportDeadline(delegate{return 0;}));}));clientPlatform.OnStep=null;
                Check(!known.Completed);clientPlatform.FailureCount=1;sessionType.GetField("client",flags).SetValue(held,known);
            }
            if(fault=="publication-before")f.CloseFailures=1;if(fault=="publication-after")f.FaultAt=f.Calls.Count+2;if(fault=="profile-before")f.Owner.UnloadFailures=1;if(fault=="profile-after")f.Owner.UnloadAfterFailures=1;if(fault=="source-close")f.OriginEffects.CloseFailures=1;
            if(fault!="none")
            {
                bool failed=false;try{held.Dispose();}catch(OwnerRecoveryRequired){failed=true;}Check(failed && !f.Owner.Reduced.Closed);Check(ImportV2Fails(state.AssertForward));
                if(fault.StartsWith("publication",StringComparison.Ordinal) || fault=="source-close" || fault=="client-close" || fault=="ambiguous-client")Check(!f.Owner.Profile.Unloaded);
                if(runtimeCopy!=null)Check(runtimeCopy.State=="closing" && !f.Owner.Profile.Unloaded && f.Closed && f.KeyEffects.Closed && f.HistoryEffects.Closed);
                if(fault=="client-close" || fault=="ambiguous-client")Check(!f.Closed && !f.KeyEffects.Closed && !f.HistoryEffects.Closed && !f.OriginEffects.Closed);
                if(fault=="ambiguous-client")
                {
                    known.StopAndDispose();Check(known.Closed && known.PossiblySubmitted && !known.Completed);bool stillBlocked=false;try{held.Dispose();}catch(OwnerRecoveryRequired){stillBlocked=true;}Check(stillBlocked && !f.Closed && !f.Owner.Profile.Unloaded && !f.Owner.Reduced.Closed);
                    // Test-fixture teardown only, after proving repeated
                    // refusal. There is no actual process/root/store/profile
                    // here and no production API clears this ambiguous client.
                    sessionType.GetField("client",flags).SetValue(held,null);
                }
                if(clientPlatform!=null)clientPlatform.Fault="";
                f.FaultAt=0;f.CloseFailures=0;f.OriginEffects.CloseFailures=0;
            }
            held.Dispose();Check(f.Closed && f.Owner.Profile.Unloaded && f.Owner.Reduced.Closed && f.KeyEffects.Closed && f.HistoryEffects.Closed && f.OriginEffects.Closed);held.Dispose();Check(ImportV2Fails(state.AssertForward));f.KeyEffects.Cleared();
            if(runtimeCopy!=null)Check(runtimeCopy.State=="closed" && runtimeBackend.Closed && sessionType.GetField("runtimeKeyCopy",flags).GetValue(held)==null);
            Check(sessionType.GetField("key",flags).GetValue(held)==null && sessionType.GetField("history",flags).GetValue(held)==null && sessionType.GetField("origin",flags).GetValue(held)==null);
        }
        int early=PublicationCallOffset(typeof(OwnerContext),"Dispose",sessionType.GetMethod("StopKnownImportClients",flags)),late=PublicationCallOffset(typeof(OwnerContext),"Dispose",sessionType.GetMethod("CleanupBeforeProfile",flags)),unload=PublicationCallOffset(typeof(OwnerContext),"Dispose",typeof(IOwnerProfile).GetMethod("Unload",flags));Check(early>=0 && late>early && unload>late);
        int poison=PublicationCallOffset(sessionType,"StopKnownImportClients",typeof(GatewayImportSessionState).GetMethod("PreparationFailed",flags)),clients=PublicationCallOffset(sessionType,"StopKnownImportClients",sessionType.GetMethod("CloseInitializationClient",flags));Check(poison>=0 && clients>poison);
        return checks-start;
    }
}
