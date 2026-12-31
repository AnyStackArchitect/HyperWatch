// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Threading;
using System.Linq;
using System.Reflection;
using HyperWatch.GatewayOwner;
internal static partial class GatewayOwnerOffline
{
    private sealed class CompletionBackend : IGatewayPublicationCompletion
    {
        internal readonly List<string> Calls=new List<string>();internal string Fault="",Witness="authenticated-commit-witness-hold";internal bool After,ImportClosed,PublicationOpen,PublicationStopped,PublicationClosed,Prepared,PreparationClosed,RetirementOpen,RetirementStopped,RetirementClosed,RuntimeOpened;internal int Retired;internal Action<string> OnStep;
        private void Step(string name,Action effect){Calls.Add(name);if(OnStep!=null)OnStep(name);if(Fault==name && !After)throw new Exception("SYNTHETIC-COMPLETION-BEFORE");effect();if(Fault==name && After)throw new Exception("SYNTHETIC-COMPLETION-AFTER");}
        public void CloseImport(){Step("close-import",delegate{ImportClosed=true;});}
        public void OpenPublicationRecovery(){Step("open-publication",delegate{Check(ImportClosed);PublicationOpen=true;});}
        public void ConfirmPublicationStop(){Step("stop-publication",delegate{Check(PublicationOpen);PublicationStopped=true;});}
        public string WriteCommittedWitness(){Step("witness",delegate{Check(PublicationStopped);PublicationStopped=false;});return Witness;}
        public void ClosePublicationRecovery(){Step("close-publication",delegate{PublicationOpen=false;PublicationClosed=true;});}
        public void PrepareRetirement(){Step("prepare-retirement",delegate{Check(PublicationClosed && !PublicationOpen);Prepared=true;});}
        public void CloseRetirementPreparation(){Step("close-preparation",delegate{Check(Prepared);PreparationClosed=true;});}
        public void OpenRetirement(){Step("open-retirement",delegate{Check(PreparationClosed);RetirementOpen=true;});}
        public void ConfirmRetirementStop(int slot){Step("stop-retirement-"+slot,delegate{Check(RetirementOpen && slot==Retired && !RetirementStopped);RetirementStopped=true;});}
        public void RetireOne(int slot){Step("retire-"+slot,delegate{Check(RetirementStopped && slot==Retired);RetirementStopped=false;Retired++;});}
        public void AssertRetired(){Step("audit-retired",delegate{Check(Retired==5 && !RetirementStopped);});}
        public void CloseRetirement(){Step("close-retirement",delegate{RetirementOpen=false;RetirementClosed=true;});}
        public void OpenRuntime(){Step("open-runtime",delegate{Check(RetirementClosed && !RetirementOpen);RuntimeOpened=true;});}
    }
    private sealed class CompletionCleanupEffects
    {
        internal readonly bool[] Owned=Enumerable.Repeat(true,8).ToArray(),Closed=new bool[8];internal readonly List<int> Calls=new List<int>();internal int Fault=-1;internal bool After,Released;
        private void Close(int slot)
        {if(!Owned[slot])return;Calls.Add(slot);if(slot==Fault && !After)throw new Exception("CLEANUP-BEFORE");Closed[slot]=true;if(slot==Fault && After)throw new Exception("CLEANUP-AFTER");Owned[slot]=false;}
        internal void Run(){GatewayCompletionCleanup.Run(delegate{Close(0);},delegate{Close(1);},delegate{Close(2);},delegate{Close(3);},delegate{Close(4);},delegate{Close(5);},delegate{Close(6);},delegate{Close(7);},delegate{Check(Owned.All(value=>!value) && Closed.All(value=>value));Released=true;});}
    }
    // This fixture models the prefix where a retained metadata holder exists
    // but its sealed native claim has NOT been issued. It fabricates no native
    // permit, invokes no positive native factory and supplies no real resource.
    // Production admission paths must reject before their first native effect.
    private sealed class CompletionInjectedOwner : IGatewayCompletionLifetime<object>,IDisposable
    {
        private readonly OwnerContext.NativeImportSession.NativeCompletion metadata;
        internal readonly CompletionBackend Stages=new CompletionBackend();internal readonly CompletionCleanupEffects CleanupEffects=new CompletionCleanupEffects();
        internal readonly GatewayCompletionLifetime<object> Lifetime;internal readonly object Runtime=new object();internal int Transfers,Cleanups,Poisoned;internal bool NullResult,TransferFailure;
        internal CompletionInjectedOwner()
        {
            BindingFlags flags=BindingFlags.Instance|BindingFlags.Static|BindingFlags.Public|BindingFlags.NonPublic;Type sessionType=typeof(OwnerContext.NativeImportSession),rootType=typeof(OwnerContext.NativeImportSession.NativeCompletion);FieldInfo active=rootType.GetField("activeCompletion",flags);Check(active.GetValue(null)==null);
            Check(sessionType.GetField("current",flags).GetValue(null)==null && typeof(NativeGatewayRuntime).GetField("active",flags).GetValue(null)==null);OwnerContext.NativeImportSession session=(OwnerContext.NativeImportSession)Activator.CreateInstance(sessionType,true);Reject("GW_COMPLETION_SOURCE",delegate{OwnerContext.NativeImportSession.NativeCompletion.Reserve(session);});RetirementFixture fixture=new RetirementFixture();sessionType.GetField("publicationMain",flags).SetValue(session,GatewayRecordCodec.Encode(fixture.Witness.Current));
            metadata=(OwnerContext.NativeImportSession.NativeCompletion)rootType.GetConstructors(flags).Single(c=>c.GetParameters().Length==2).Invoke(new object[]{session,fixture.Witness.Build});Check(rootType.GetField("claim",flags).GetValue(metadata)==null);active.SetValue(null,metadata);Lifetime=new GatewayCompletionLifetime<object>(this);
        }
        public object Complete(){Check(new GatewayPublicationCompletion().Run(Stages)=="runtime-reconciled-not-started");return NullResult?null:Runtime;}
        public void Transfer(object actual){Check(Object.ReferenceEquals(actual,Runtime));if(TransferFailure)throw new Exception("TRANSFER-BEFORE");metadata.Dispose();Transfers++;}
        public void Poison(){Poisoned++;metadata.Fail();}
        public void Cleanup(){Cleanups++;CleanupEffects.Run();metadata.Dispose();}
        public void Dispose(){CleanupEffects.Fault=-1;Lifetime.Dispose();}
        internal void Denied()
        {
            Check(OwnerContext.NativeImportSession.CompletionExists);FakePlatform platform=new FakePlatform();using(System.Security.SecureString password=FixturePassword())Reject("GW_COMPLETION_ACTIVE",delegate{OwnerContext.Open(Binding(),password,platform);});Check(platform.Original==null && platform.Reduced==null && platform.Events.SequenceEqual(new string[]{"helper"}));
            Reject("GW_OWNER_CONTEXT_ACTIVE",delegate{OwnerContext.NativeImportSession.Prepare();});Reject("GW_COMPLETION_ACTIVE",delegate{NativeGatewayRuntime.Open();});Reject("GW_OWNER_CONTEXT_ACTIVE",delegate{OwnerContext.ReserveTeardown();});
        }
    }
    internal static int CompletionCases()
    {
        int start=checks;CompletionBackend good=new CompletionBackend();GatewayPublicationCompletion pipeline=new GatewayPublicationCompletion();Check(pipeline.Run(good)=="runtime-reconciled-not-started" && good.RuntimeOpened && good.Retired==5);string[] order=good.Calls.ToArray();Check(order.Length==21);int count=good.Calls.Count;Reject("GW_COMPLETION_USED",delegate{pipeline.Run(good);});Check(good.Calls.Count==count);
        foreach(bool after in new bool[]{false,true})foreach(string stage in order)
        {
            CompletionBackend backend=new CompletionBackend{Fault=stage,After=after};pipeline=new GatewayPublicationCompletion();Check(RetireFails(delegate{pipeline.Run(backend);}));int frontier=Array.IndexOf(order,stage);Check(backend.Calls.Count==frontier+1);for(int i=0;i<backend.Calls.Count;i++)Check(backend.Calls[i]==order[i]);count=backend.Calls.Count;Reject("GW_COMPLETION_USED",delegate{pipeline.Run(backend);});Check(backend.Calls.Count==count);Check(backend.RuntimeOpened==(stage=="open-runtime" && after));
        }
        foreach(string witness in new string[]{null,"","committed","ready","authenticated-commit-witness-hold-extra"})
        {CompletionBackend backend=new CompletionBackend{Witness=witness};Reject("GW_COMPLETION_WITNESS",delegate{new GatewayPublicationCompletion().Run(backend);});Check(backend.Calls.Count==4 && !backend.Prepared && !backend.RuntimeOpened);}
        pipeline=new GatewayPublicationCompletion();Reject("GW_COMPLETION_ARGUMENT",delegate{pipeline.Run(null);});Reject("GW_COMPLETION_USED",delegate{pipeline.Run(new CompletionBackend());});
        CompletionBackend concurrent=new CompletionBackend();pipeline=new GatewayPublicationCompletion();int successes=0,rejections=0;List<Exception> errors=new List<Exception>();
        using(ManualResetEvent startGate=new ManualResetEvent(false))
        {
            ThreadStart run=delegate{startGate.WaitOne();try{pipeline.Run(concurrent);Interlocked.Increment(ref successes);}catch(OwnerFailure error){if(error.Message=="GW_COMPLETION_USED")Interlocked.Increment(ref rejections);else lock(errors)errors.Add(error);}catch(Exception error){lock(errors)errors.Add(error);}};Thread first=new Thread(run),second=new Thread(run);first.Start();second.Start();startGate.Set();Check(first.Join(5000) && second.Join(5000));
        }
        Check(successes==1 && rejections==1 && errors.Count==0 && concurrent.Retired==5 && concurrent.Calls.Count==21);
        // The rest of a build that ended, before its gateway is removed. It
        // starts at the publication or at one frame of the journal, and it
        // never opens the runtime.
        for(int frontier=-1;frontier<=9;frontier++)
        {
            int from=frontier,first=Math.Max(0,frontier)/2;Func<CompletionBackend> left=delegate{return new CompletionBackend{ImportClosed=true,PreparationClosed=from>=0,Retired=first};};
            List<string> wanted=new List<string>();if(frontier<0)wanted.AddRange(order.Skip(1).Take(6));wanted.Add("open-retirement");for(int slot=first;slot<5;slot++){wanted.Add("stop-retirement-"+slot);wanted.Add("retire-"+slot);}wanted.Add("audit-retired");wanted.Add("close-retirement");
            CompletionBackend rest=left();pipeline=new GatewayPublicationCompletion();Check(pipeline.Resume(rest,frontier)=="evidence-retired" && rest.Retired==5 && rest.RetirementClosed && !rest.RuntimeOpened && rest.Calls.SequenceEqual(wanted));
            Reject("GW_COMPLETION_USED",delegate{pipeline.Resume(left(),from);});Reject("GW_COMPLETION_USED",delegate{pipeline.Run(new CompletionBackend());});
            foreach(bool after in new bool[]{false,true})foreach(string stage in wanted)
            {
                CompletionBackend backend=left();backend.Fault=stage;backend.After=after;Check(RetireFails(delegate{new GatewayPublicationCompletion().Resume(backend,from);}));
                Check(!backend.RuntimeOpened && backend.Calls.SequenceEqual(wanted.Take(wanted.IndexOf(stage)+1)));
            }
        }
        {CompletionBackend backend=new CompletionBackend{ImportClosed=true,Witness="ready"};Reject("GW_COMPLETION_WITNESS",delegate{new GatewayPublicationCompletion().Resume(backend,-1);});Check(!backend.Prepared && !backend.RetirementOpen);}
        Reject("GW_COMPLETION_ARGUMENT",delegate{new GatewayPublicationCompletion().Resume(null,0);});Reject("GW_COMPLETION_ARGUMENT",delegate{new GatewayPublicationCompletion().Resume(new CompletionBackend(),10);});
        for(int frames=-1;frames<=11;frames++)for(int leaves=-1;leaves<=6;leaves++)
        {
            int f=frames,l=leaves;bool fits=frames<0?leaves==5:frames<=9 && (leaves==5-frames/2 || (frames%2==1 && leaves==4-frames/2));
            if(fits)Check(GatewayCompletionFrontier.Assert(f,l)==f);else Reject("GW_COMPLETION_RESUME_STATE",delegate{GatewayCompletionFrontier.Assert(f,l);});
        }
        object claim=new object(),foreign=new object();
        // The cleanup of a failed admission has to know whether it is already
        // inside the claim's own use.
        GatewayPublicationReservation reserved=new GatewayPublicationReservation();object reservedGate=new object();Check(!reserved.Uses(claim) && !reserved.Uses(null));
        reserved.Use(reservedGate,claim,delegate{},delegate{Check(reserved.Uses(claim) && !reserved.Uses(foreign) && !reserved.Uses(null));bool elsewhere=true;Thread other=new Thread(delegate(){elsewhere=reserved.Uses(claim);});other.Start();other.Join();Check(!elsewhere);});
        Check(!reserved.Uses(claim));Reject("GW_PUBLICATION_SOURCE_RESERVED",reserved.AssertAccess);reserved.Use(reservedGate,claim,delegate{},reserved.AssertAccess);checks++;
        foreach(bool runtime in new bool[]{false,true})
        {
            GatewayCompletionClaimPolicy.Assert(null,null,false,false,false,"",runtime);checks++;Reject("GW_COMPLETION_CLAIM_EXPIRED",delegate{GatewayCompletionClaimPolicy.Assert(null,claim,false,false,false,"",runtime);});
            foreach(string phase in new string[]{"reserved","publication-context","retirement-context","runtime-opening","runtime-held","closing-import","retirement-mutating","closed"})
            {
                bool allowed=runtime?phase=="runtime-opening":phase=="publication-context" || phase=="retirement-context" || phase=="runtime-opening";
                foreach(object presented in new object[]{null,claim,foreign})foreach(bool failed in new bool[]{false,true})foreach(bool closed in new bool[]{false,true})
                {
                    bool rejected=RetireFails(delegate{GatewayCompletionClaimPolicy.Assert(claim,presented,true,failed,closed,phase,runtime);});Check(rejected!=(!failed && !closed && Object.ReferenceEquals(claim,presented) && allowed));
                }
            }
        }
        Reject("GW_COMPLETION_ACTIVE",delegate{GatewayCompletionClaimPolicy.Assert(null,null,true,false,false,"publication-context",false);});
        Reject("GW_COMPLETION_STATE",delegate{GatewayCompletionClaimPolicy.Assert(claim,null,false,false,false,"",false);});Reject("GW_COMPLETION_STATE",delegate{GatewayCompletionClaimPolicy.Assert(null,null,false,true,false,"",false);});Reject("GW_COMPLETION_STATE",delegate{GatewayCompletionClaimPolicy.Assert(null,null,false,false,true,"",false);});Reject("GW_COMPLETION_STATE",delegate{GatewayCompletionClaimPolicy.Assert(null,null,false,false,false,"runtime-opening",false);});
        Reject("GW_COMPLETION_CLAIM",delegate{OwnerContext.OpenForCompletion(null,null,null);});Reject("GW_COMPLETION_CLAIM",delegate{NativeGatewayRuntime.OpenForCompletion(null);});Reject("GW_COMPLETION_SOURCE",delegate{OwnerContext.NativeImportSession.NativeCompletion.Reserve(null);});
        foreach(bool after in new bool[]{false,true})for(int slot=0;slot<8;slot++)
        {
            CompletionCleanupEffects effects=new CompletionCleanupEffects{Fault=slot,After=after};Check(RetireFails(effects.Run));Check(!effects.Released && effects.Owned[slot] && effects.Closed[slot]==after);
            for(int i=0;i<8;i++){Check(effects.Owned[i]==(i>=slot));Check(effects.Closed[i]==(i<slot || (i==slot && after)));}
            Check(RetireFails(effects.Run));Check(!effects.Released && effects.Owned[slot]);effects.Fault=-1;effects.Run();Check(effects.Released && effects.Owned.All(value=>!value));int calls=effects.Calls.Count;effects.Run();Check(effects.Calls.Count==calls);
        }
        BindingFlags flags=BindingFlags.NonPublic|BindingFlags.Public|BindingFlags.Instance|BindingFlags.Static;Type root=typeof(OwnerContext.NativeImportSession.NativeCompletion),session=typeof(OwnerContext.NativeImportSession),claimType=typeof(OwnerContext.NativeImportSession.NativeCompletion.Claim);
        Check(root.GetConstructors(flags).All(c=>c.IsPrivate) && claimType.GetConstructors(flags).All(c=>c.IsPrivate));
        Check(PublicationCallOffset(typeof(OwnerContext),"AssertNoOwnerContext",session.GetProperty("CompletionExists",flags).GetGetMethod(true))>=0 && PublicationCallOffset(typeof(OwnerContext),"ReserveTeardown",session.GetProperty("CompletionExists",flags).GetGetMethod(true))>=0);
        Check(PublicationCallOffset(typeof(OwnerContext),"OpenClaimed",root.GetMethod("AssertAdmission",flags))>=0);
        int admitted=PublicationCallOffset(typeof(NativeGatewayRuntime),"OpenClaimed",typeof(OwnerContext).GetMethod("AssertCompletionAdmission",flags)),storeOpened=PublicationCallOffset(typeof(NativeGatewayRuntime),"OpenClaimed",typeof(NativeGatewayStore).GetMethod("OpenExisting",flags));Check(admitted>=0 && storeOpened>admitted);
        int current=PublicationCallOffset(typeof(NativeGatewayRuntime),"OpenClaimed",claimType.GetMethod("AssertCurrent",flags)),reconcile=PublicationCallOffset(typeof(NativeGatewayRuntime),"OpenClaimed",typeof(GatewayRuntimeOpening).GetMethod("Run",flags));Check(current>storeOpened && reconcile>current);
        Check(PublicationCallOffset(root,"Cleanup",typeof(GatewayCompletionCleanup).GetMethod("Run",flags))>=0);
        // A gateway whose build ended is refused before its account is opened,
        // and a removal finishes that build before it opens the gateway.
        int named=PublicationCallOffset(typeof(NativeGatewayRuntime),"OpenClaimed",typeof(NativeUnfinishedCompletion).GetMethod("Find",flags));Check(named>storeOpened && reconcile>named);
        Reject("GW_CORE_LIFETIME_NATIVE_CLAIM",delegate{OwnerContext.NativeImportSession.NativeCompletion.ReserveForRemoval(null,new string('a',64));});
        int finish=PublicationCallOffset(typeof(GatewayHostRuntime),"Remove",root.GetMethod("FinishForRemoval",flags)),opened=PublicationCallOffset(typeof(GatewayHostRuntime),"Remove",typeof(NativeGatewayRuntime).GetMethod("OpenForRemoval",flags)),removed=PublicationCallOffset(typeof(GatewayHostRuntime),"Remove",typeof(NativeGatewayRuntime).GetMethod("RemoveOwnedInstallation",flags));Check(finish>=0 && opened>finish && removed>opened);
        int authorized=PublicationCallOffset(root,"FinishForRemoval",typeof(GatewayRemovalAuthority).GetMethods(flags).Single(m=>m.Name=="Assert" && m.GetParameters().Length==0)),inspected=PublicationCallOffset(root,"FinishForRemoval",typeof(NativeUnfinishedCompletion).GetMethod("Inspect",flags)),resumed=PublicationCallOffset(root,"FinishForRemoval",typeof(GatewayPublicationCompletion).GetMethod("Resume",flags));Check(authorized>=0 && inspected>authorized && resumed>inspected);
        Check(PublicationCallOffset(root,"Run",typeof(GatewayCompletionLifetime<NativeGatewayRuntime>).GetMethod("Run",flags))>=0 && PublicationCallOffset(root,"Dispose",typeof(GatewayCompletionLifetime<NativeGatewayRuntime>).GetMethod("Dispose",flags))>=0);
        Type backendType=root.GetNestedType("Backend",flags);int authenticated=PublicationCallOffset(backendType,"OpenPublicationRecovery",typeof(GatewayPublicationRecovery).GetMethod("Recover",flags)),discarded=PublicationCallOffset(backendType,"OpenPublicationRecovery",typeof(NativeUnfinishedCompletion).GetMethod("DiscardDerived",flags)),account=PublicationCallOffset(backendType,"OpenPublicationRecovery",root.GetMethod("OpenContext",flags));Check(authenticated>=0 && discarded>authenticated && account>discarded);
        int closeContext=PublicationCallOffset(backendType,"ClosePublicationRecovery",root.GetMethod("CloseContext",flags)),closeStore=PublicationCallOffset(backendType,"ClosePublicationRecovery",root.GetMethod("CloseStore",flags));Check(closeContext>=0 && closeStore>closeContext);
        closeContext=PublicationCallOffset(backendType,"CloseRetirement",root.GetMethod("CloseContext",flags));closeStore=PublicationCallOffset(backendType,"CloseRetirement",root.GetMethod("CloseStore",flags));Check(closeContext>=0 && closeStore>closeContext);
        Check(PublicationCallOffset(backendType,"ConfirmRetirementStop",typeof(NativeRetirementStopSession).GetMethod("Confirm",flags))>=0 && PublicationCallOffset(backendType,"RetireOne",typeof(NativeRetirementStopSession).GetMethod("RetireNext",flags))>=0);
        Check(PublicationCallOffset(backendType,"OpenRuntime",typeof(NativeGatewayRuntime).GetMethod("OpenForCompletion",flags))>=0);
        // Pause the real shared coordinator/lifetime with fake stage factories
        // immediately after old-root release and before each cold factory.
        foreach(string pause in new string[]{"open-publication","prepare-retirement","open-retirement","open-runtime"})
        using(CompletionInjectedOwner owner=new CompletionInjectedOwner())
        using(ManualResetEvent reached=new ManualResetEvent(false))using(ManualResetEvent release=new ManualResetEvent(false))
        {
            object result=null;Exception failure=null;owner.Stages.OnStep=delegate(string name){if(name==pause){reached.Set();if(!release.WaitOne(5000))throw new Exception("PAUSE-TIMEOUT");}};
            Thread running=new Thread(delegate(){try{result=owner.Lifetime.Run();}catch(Exception error){failure=error;}});running.Start();Check(reached.WaitOne(5000));try{Check(owner.Stages.ImportClosed);owner.Denied();Check(!owner.Stages.RuntimeOpened);}finally{release.Set();Check(running.Join(5000));}
            Check(failure==null && Object.ReferenceEquals(result,owner.Runtime) && owner.Transfers==1 && owner.Poisoned==0 && !OwnerContext.NativeImportSession.CompletionExists);Reject("GW_COMPLETION_USED",delegate{owner.Lifetime.Run();});Check(owner.Transfers==1);
        }
        foreach(bool after in new bool[]{false,true})for(int slot=0;slot<8;slot++)
        using(CompletionInjectedOwner owner=new CompletionInjectedOwner())
        {
            owner.Stages.Fault="open-publication";Check(RetireFails(delegate{owner.Lifetime.Run();}));Check(owner.Stages.ImportClosed && owner.Poisoned==1 && owner.Transfers==0);owner.Denied();owner.CleanupEffects.Fault=slot;owner.CleanupEffects.After=after;Check(RetireFails(owner.Lifetime.Dispose));owner.Denied();Check(owner.Transfers==0 && owner.CleanupEffects.Owned[slot] && !owner.CleanupEffects.Released);Check(RetireFails(owner.Lifetime.Dispose));owner.Denied();owner.CleanupEffects.Fault=-1;owner.Lifetime.Dispose();Check(!OwnerContext.NativeImportSession.CompletionExists && owner.CleanupEffects.Released && owner.Transfers==0);Reject("GW_COMPLETION_USED",delegate{owner.Lifetime.Run();});
        }
        foreach(bool fail in new bool[]{false,true})
        using(CompletionInjectedOwner owner=new CompletionInjectedOwner())
        using(ManualResetEvent reached=new ManualResetEvent(false))using(ManualResetEvent release=new ManualResetEvent(false))using(ManualResetEvent disposeStarted=new ManualResetEvent(false))using(ManualResetEvent disposeDone=new ManualResetEvent(false))
        {
            object result=null;List<Exception> failures=new List<Exception>();owner.Stages.Fault=fail?"open-publication":"";owner.Stages.OnStep=delegate(string name){if(name=="open-publication"){reached.Set();if(!release.WaitOne(5000))throw new Exception("PAUSE-TIMEOUT");}};
            Thread running=new Thread(delegate(){try{result=owner.Lifetime.Run();}catch(Exception error){lock(failures)failures.Add(error);}}),disposing=new Thread(delegate(){disposeStarted.Set();try{owner.Lifetime.Dispose();}catch(Exception error){lock(failures)failures.Add(error);}finally{disposeDone.Set();}});
            running.Start();Check(reached.WaitOne(5000));disposing.Start();try{Check(disposeStarted.WaitOne(5000) && !disposeDone.WaitOne(20));owner.Denied();}finally{release.Set();Check(running.Join(5000) && disposing.Join(5000));}
            Check(failures.Count==(fail?1:0) && owner.Transfers==(fail?0:1) && owner.Cleanups==(fail?1:0) && !OwnerContext.NativeImportSession.CompletionExists);Check(fail?result==null:Object.ReferenceEquals(result,owner.Runtime));
        }
        foreach(string fault in new string[]{"null-result","transfer"})using(CompletionInjectedOwner owner=new CompletionInjectedOwner())
        {owner.NullResult=fault=="null-result";owner.TransferFailure=fault=="transfer";Check(RetireFails(delegate{owner.Lifetime.Run();}));Check(owner.Transfers==0 && owner.Poisoned==1);owner.Denied();owner.Lifetime.Dispose();Check(!OwnerContext.NativeImportSession.CompletionExists);}
        using(CompletionInjectedOwner owner=new CompletionInjectedOwner())using(ManualResetEvent startGate=new ManualResetEvent(false))
        {
            int accepted=0,denied=0;List<Exception> errors2=new List<Exception>();ThreadStart invoke=delegate{startGate.WaitOne();try{Check(Object.ReferenceEquals(owner.Lifetime.Run(),owner.Runtime));Interlocked.Increment(ref accepted);}catch(OwnerFailure error){if(error.Message=="GW_COMPLETION_USED")Interlocked.Increment(ref denied);else lock(errors2)errors2.Add(error);}catch(Exception error){lock(errors2)errors2.Add(error);}};
            Thread first=new Thread(invoke),second=new Thread(invoke);first.Start();second.Start();startGate.Set();Check(first.Join(5000) && second.Join(5000));Check(accepted==1 && denied==1 && errors2.Count==0 && owner.Transfers==1 && owner.Cleanups==0 && !OwnerContext.NativeImportSession.CompletionExists);
        }
        using(CompletionInjectedOwner owner=new CompletionInjectedOwner())
        {owner.Lifetime.Dispose();Reject("GW_COMPLETION_USED",delegate{owner.Lifetime.Run();});Check(owner.Stages.Calls.Count==0 && owner.Transfers==0 && owner.Cleanups==1 && !OwnerContext.NativeImportSession.CompletionExists);}
        return checks-start;
    }
}
