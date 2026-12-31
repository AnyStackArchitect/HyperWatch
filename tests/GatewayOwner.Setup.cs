// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Threading;
using HyperWatch.GatewayOwner;
internal static partial class GatewayOwnerOffline
{
    private sealed class SetupFake:IGatewaySetupSequence<object>
    {
        internal readonly List<string> Calls=new List<string>();internal readonly object Runtime=new object();internal string Fault="",Publication="replaced-uncommitted-hold";internal bool After,NullResult;internal Action<string> Pause;
        private void Step(string value){Calls.Add(value);if(Pause!=null)Pause(value);if(Fault==value && !After)throw new OwnerFailure("GW_SETUP_SYNTHETIC_BEFORE");Check(true);if(Fault==value && After)throw new OwnerFailure("GW_SETUP_SYNTHETIC_AFTER");}
        public void PrepareImport(){Step("prepare");}public void Import(){Step("import");}public void Harden(){Step("harden");}public void Configure(){Step("configure");}public void Initialize(){Step("initialize");}public void PreserveRuntimeKey(){Step("key");}public string Publish(){Step("publish");return Publication;}public object CompletePublication(){Step("complete");return NullResult?null:Runtime;}
    }
    private sealed class SetupLifetimeFake:IGatewayCompletionLifetime<object>
    {
        internal readonly SetupFake Steps=new SetupFake();internal readonly GatewayCompletionLifetime<object> Lifetime;internal readonly bool[] Owned=new bool[4],Closed=new bool[4];internal readonly List<int> CloseOrder=new List<int>();internal int Fault=-1,Transfers,Poisoned;internal bool AfterClose,Released;
        internal SetupLifetimeFake(){Lifetime=new GatewayCompletionLifetime<object>(this);Owned[3]=true;Steps.Pause=delegate(string step){if(step=="prepare"){Owned[2]=true;Owned[3]=false;}if(step=="complete"){Owned[1]=true;Owned[2]=false;}};}
        public object Complete(){object actual=new GatewaySetupSequence<object>().Run(Steps);Owned[0]=true;Owned[1]=false;return actual;}
        public void Transfer(object actual){Check(Object.ReferenceEquals(actual,Steps.Runtime) && Owned[0] && !Owned[1] && !Owned[2] && !Owned[3]);Owned[0]=false;Transfers++;Released=true;}
        public void Poison(){Poisoned++;}
        private void Close(int slot){if(!Owned[slot])return;CloseOrder.Add(slot);if(Fault==slot && !AfterClose)throw new OwnerFailure("GW_SETUP_CLOSE");Closed[slot]=true;if(Fault==slot && AfterClose)throw new OwnerFailure("GW_SETUP_CLOSE");Owned[slot]=false;}
        public void Cleanup(){GatewaySetupCleanup.Run(delegate{Close(0);},delegate{Close(1);},delegate{Close(2);},delegate{Close(3);},delegate{Check(Owned.All(value=>!value));Released=true;});}
    }
    internal static int SetupCases()
    {
        int start=checks;SetupFake good=new SetupFake();GatewaySetupSequence<object> sequence=new GatewaySetupSequence<object>();Check(Object.ReferenceEquals(sequence.Run(good),good.Runtime));string[] order=good.Calls.ToArray();Check(order.SequenceEqual(new string[]{"prepare","import","harden","configure","initialize","key","publish","complete"}));Reject("GW_SETUP_USED",delegate{sequence.Run(good);});
        foreach(bool after in new bool[]{false,true})foreach(string stage in order)
        {
            SetupFake fake=new SetupFake{Fault=stage,After=after};sequence=new GatewaySetupSequence<object>();Reject(after?"GW_SETUP_SYNTHETIC_AFTER":"GW_SETUP_SYNTHETIC_BEFORE",delegate{sequence.Run(fake);});Check(fake.Calls.SequenceEqual(order.Take(Array.IndexOf(order,stage)+1)));int count=fake.Calls.Count;Reject("GW_SETUP_USED",delegate{sequence.Run(fake);});Check(fake.Calls.Count==count);
        }
        foreach(string result in new string[]{null,"","PASS","authenticated-commit-witness-hold","runtime-reconciled-not-started"}){SetupFake fake=new SetupFake{Publication=result};sequence=new GatewaySetupSequence<object>();Reject("GW_SETUP_PUBLICATION",delegate{sequence.Run(fake);});Check(fake.Calls.Last()=="publish" && !fake.Calls.Contains("complete"));}
        sequence=new GatewaySetupSequence<object>();Reject("GW_SETUP_ARGUMENT",delegate{sequence.Run(null);});Reject("GW_SETUP_USED",delegate{sequence.Run(good);});
        sequence=new GatewaySetupSequence<object>();SetupFake absent=new SetupFake{NullResult=true};Reject("GW_SETUP_RESULT",delegate{sequence.Run(absent);});Reject("GW_SETUP_USED",delegate{sequence.Run(good);});
        foreach(bool after in new bool[]{false,true})foreach(string stage in order)
        {
            SetupLifetimeFake fake=new SetupLifetimeFake();fake.Steps.Fault=stage;fake.Steps.After=after;Reject("GW_SETUP_SYNTHETIC",delegate{fake.Lifetime.Run();});Check(fake.Poisoned==1 && fake.Transfers==0 && !fake.Released);int count=fake.Steps.Calls.Count;Reject("GW_COMPLETION_USED",delegate{fake.Lifetime.Run();});fake.Lifetime.Dispose();Check(fake.Released && fake.Steps.Calls.Count==count);fake.Lifetime.Dispose();Check(fake.Steps.Calls.Count==count);
        }
        foreach(bool after in new bool[]{false,true})for(int slot=0;slot<4;slot++)
        {
            SetupLifetimeFake fake=new SetupLifetimeFake();for(int i=0;i<4;i++)fake.Owned[i]=true;fake.Fault=slot;fake.AfterClose=after;
            for(int retry=0;retry<2;retry++){Reject("GW_SETUP_CLOSE",fake.Lifetime.Dispose);Check(!fake.Released && fake.Owned[slot]);for(int later=slot+1;later<4;later++)Check(!fake.Closed[later]);}
            fake.Fault=-1;fake.Lifetime.Dispose();Check(fake.Released && fake.Owned.All(value=>!value));Check(fake.CloseOrder.Take(slot).SequenceEqual(Enumerable.Range(0,slot)));Reject("GW_COMPLETION_USED",delegate{fake.Lifetime.Run();});
        }
        SetupLifetimeFake success=new SetupLifetimeFake();Check(Object.ReferenceEquals(success.Lifetime.Run(),success.Steps.Runtime));Check(success.Transfers==1 && success.Released);success.Lifetime.Dispose();Check(success.CloseOrder.Count==0);
        foreach(string pause in order)using(ManualResetEvent reached=new ManualResetEvent(false))using(ManualResetEvent release=new ManualResetEvent(false))using(ManualResetEvent disposing=new ManualResetEvent(false))
        {
            SetupLifetimeFake fake=new SetupLifetimeFake();Action<string> previous=fake.Steps.Pause;fake.Steps.Pause=delegate(string stage){previous(stage);if(stage==pause){reached.Set();if(!release.WaitOne(5000))throw new Exception("SETUP_PAUSE_TIMEOUT");}};Exception runFailure=null,closeFailure=null;object result=null;
            Thread run=new Thread(delegate(){try{result=fake.Lifetime.Run();}catch(Exception error){runFailure=error;}}),close=new Thread(delegate(){disposing.Set();try{fake.Lifetime.Dispose();}catch(Exception error){closeFailure=error;}});
            run.Start();try{Check(reached.WaitOne(5000));close.Start();Check(disposing.WaitOne(5000));Check(fake.CloseOrder.Count==0 && !fake.Released);}finally{release.Set();Check(run.Join(5000));Check(close.Join(5000));}Check(runFailure==null && closeFailure==null && Object.ReferenceEquals(result,fake.Steps.Runtime) && fake.Transfers==1 && fake.CloseOrder.Count==0);
        }
        BindingFlags flags=BindingFlags.Instance|BindingFlags.Static|BindingFlags.Public|BindingFlags.NonPublic;Type native=typeof(OwnerContext.NativeSetup),backend=native.GetNestedType("Backend",flags);Check(native.GetConstructors(flags).All(value=>value.IsPrivate));
        string[] adapters={"Import","Harden","Configure","Initialize","PreserveRuntimeKey","Publish"};string[] methods={"Import","HardenStorage","ConfigureRegistration","InitializeDistribution","PreserveRuntimeKey","PublishInitializedImport"};for(int i=0;i<adapters.Length;i++)Check(PublicationCallOffset(backend,adapters[i],typeof(OwnerContext.NativeImportSession).GetMethod(methods[i],flags))>=0);
        Check(PublicationCallOffset(backend,"CompletePublication",typeof(OwnerContext.NativeImportSession).GetMethod("CompletePublication",flags))>=0);
        Check(backend.GetMethod("PrepareImport",flags).GetMethodBody().ExceptionHandlingClauses.Any(value=>value.CatchType==typeof(NativeImportRecoveryRequired)));
        Check(backend.GetMethod("CompletePublication",flags).GetMethodBody().ExceptionHandlingClauses.Any(value=>value.CatchType==typeof(OwnerContext.NativeImportSession.NativeCompletionRecoveryRequired)));
        Check(native.GetMethod("Reserve",flags).GetMethodBody().ExceptionHandlingClauses.Any(value=>value.Flags==ExceptionHandlingClauseOptions.Clause && value.CatchType==typeof(GatewayInstallationRecoveryRequired)));
        Check(PublicationCallOffset(native,"Cleanup",typeof(GatewaySetupCleanup).GetMethod("Run",flags))>=0);
        // Pure constructor metadata without reservation is not native authority.
        // Run must fail before any factory/effect, retaining this exact object.
        OwnerContext.NativeSetup unreserved=(OwnerContext.NativeSetup)native.GetConstructors(flags).Single().Invoke(new object[0]);
        using(GatewayNativeEvidence.Begin(Guid.Empty))
        {
            try{unreserved.Run();throw new Exception("EXPECTED_UNRESERVED_SETUP_DENIAL");}
            catch(GatewaySetupRecoveryRequired retained)
            {
                Check(Object.ReferenceEquals(retained.RetainedSetup,unreserved));
                Check(retained.InnerException is OwnerFailure && retained.InnerException.Message=="GW_CORE_LIFETIME_NATIVE_CLAIM");
                Check(retained.Message=="GW_SETUP_RECOVERY_REQUIRED" && GatewayNativeEvidence.FailureCode(retained)=="GW_CORE_LIFETIME_NATIVE_CLAIM");
            }
        }
        GatewaySetupRecoveryRequired legacySetup=new GatewaySetupRecoveryRequired(unreserved);
        Check(Object.ReferenceEquals(legacySetup.RetainedSetup,unreserved) && legacySetup.InnerException==null);
        foreach(string name in new string[]{"preparation","import","completion","runtime"})Check(native.GetField(name,flags).GetValue(unreserved)==null);
        unreserved.Dispose();unreserved.Dispose();Reject("GW_COMPLETION_USED",delegate{unreserved.Run();});
        // Exercise the production Prepare catch before any Core/native effect.
        Type installationType=typeof(OwnerContext.NativeInstallation);
        OwnerContext.NativeInstallation unreservedInstallation=(OwnerContext.NativeInstallation)installationType.GetConstructors(flags).Single().Invoke(new object[]{new string('c',64),Binding().InstallationId,new GatewayBuildIdentity(new string('a',40),new string('b',40),new string('c',64))});
        try
        {
            using(GatewayNativeEvidence.Begin(Guid.Empty))
            {
                try{unreservedInstallation.Prepare();throw new Exception("EXPECTED_UNRESERVED_INSTALLATION_DENIAL");}
                catch(GatewayInstallationRecoveryRequired retained)
                {
                    Check(Object.ReferenceEquals(retained.RetainedInstallation,unreservedInstallation));
                    Check(retained.InnerException is OwnerFailure && retained.InnerException.Message=="GW_CORE_LIFETIME_NATIVE_CLAIM");
                    Check(retained.Message=="GW_INSTALLATION_RECONCILIATION_REQUIRED" && GatewayNativeEvidence.FailureCode(retained)=="GW_CORE_LIFETIME_NATIVE_CLAIM");
                }
            }
            GatewayInstallationRecoveryRequired legacyInstallation=new GatewayInstallationRecoveryRequired(unreservedInstallation);
            Check(Object.ReferenceEquals(legacyInstallation.RetainedInstallation,unreservedInstallation) && legacyInstallation.InnerException==null);
            foreach(string name in new string[]{"core","claim","directories","candidate","store","inbox","bundle","staging","effect"})Check(installationType.GetField(name,flags).GetValue(unreservedInstallation)==null);
            Check(!OwnerContext.NativeInstallation.Exists);
        }
        finally{unreservedInstallation.Dispose();}
        Check(!OwnerContext.NativeInstallation.Exists);
        return checks-start;
    }
}
