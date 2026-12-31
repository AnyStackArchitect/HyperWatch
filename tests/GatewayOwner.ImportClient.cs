// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Reflection;
using System.Threading;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private sealed class ImportClientPlatform : IImportClientPlatform
    {
        internal readonly List<string> Calls=new List<string>();internal string Fault="";internal bool After,Windows,Closed,Resumed;
        internal int FenceCount,FaultFence,FailureCount=1;internal Action<string> OnStep;internal Action<TokenFacts> ChildChange;
        internal WslControlResult Result=new WslControlResult(0,new byte[0],false);
        private void Step(string name,Action effect)
        {
            Calls.Add(name);bool fail=(Fault==name || (name=="fence" && ++FenceCount==FaultFence)) && FailureCount-->0;
            if(fail && !After)throw new OwnerFailure("GW_TEST_IMPORT_"+name);
            if(effect!=null)effect();if(OnStep!=null)OnStep(name);
            if(fail && After)throw new OwnerFailure("GW_TEST_IMPORT_AFTER_"+name);
        }
        public void Fence(){Step("fence",null);}
        public void Prepare(GatewayImportDeadline age){Step("prepare",null);}
        public void CreateSuspended(GatewayImportDeadline age){Step("create",null);}
        public TokenFacts MeasureChild(){Step("measure",null);TokenFacts actual=Facts(true);if(ChildChange!=null)ChildChange(actual);return actual;}
        public void AssignJob(){Step("assign",null);}
        public void VerifyJob(){Step("verify",null);}
        public void CloseChildPipeEnds(){Step("child-pipes",null);}
        public void BeforeSubmission(){Step("journal",null);}
        public void Resume(GatewayImportDeadline age){Step("resume",delegate{Resumed=true;});}
        public WslControlResult Collect(GatewayImportDeadline age){Step("collect",null);return Result;}
        public void StopWindowsAndConfirm(){Step("windows",delegate{Windows=true;});}
        public void ConfirmLinuxStopped(){Check(Windows);Step("linux",null);}
        public void Close(){Check(Windows);Step("close",delegate{Closed=true;});}
    }
    private static void ImportClientCases()
    {
        OwnerBinding binding=Binding();long now=0;
        ImportClientPlatform good=new ImportClientPlatform();GatewayImportClient success=new GatewayImportClient(good);
        success.Run(binding,Facts(true),new GatewayImportDeadline(delegate{return now;}));
        Check(success.Completed && success.Closed && success.PossiblySubmitted && good.Resumed);
        Check(String.Join(",",good.Calls.ToArray())=="fence,prepare,fence,create,measure,assign,verify,child-pipes,fence,journal,resume,collect,windows,linux,close,fence");
        int finished=good.Calls.Count;success.StopAndDispose();Check(good.Calls.Count==finished);
        Reject("GW_IMPORT_CLIENT_USED",delegate{success.Run(binding,Facts(true),new GatewayImportDeadline(delegate{return now;}));});
        foreach(bool after in new bool[]{false,true})foreach(string phase in new string[]{"prepare","create","measure","assign","verify","child-pipes","journal","resume","collect","windows","linux","close"})
        {
            ImportClientPlatform platform=new ImportClientPlatform{Fault=phase,After=after};GatewayImportClient client=new GatewayImportClient(platform);
            Reject("GW_TEST_IMPORT_",delegate{client.Run(binding,Facts(true),new GatewayImportDeadline(delegate{return now;}));});
            Check(!client.Completed);bool submitted=phase=="resume" || phase=="collect" || phase=="windows" || phase=="linux" || phase=="close";
            Check(client.PossiblySubmitted==submitted);
            Check(platform.Calls.Contains("windows"));
            if(!submitted)Check(!platform.Calls.Contains("linux"));
            if(phase=="windows")Check(!platform.Calls.Contains("linux") && !platform.Calls.Contains("close"));
            if(phase=="linux")Check(!platform.Calls.Contains("close"));
            if(phase=="windows" || phase=="linux" || phase=="close")Check(!client.Closed);
            // Cleanup failures require explicit caller retry; no automatic
            // replay after an unknown terminate/close outcome inside Run.
            Check(platform.Calls.FindAll(delegate(string s){return s==phase;}).Count==1);
            platform.Fault="";client.StopAndDispose();Check(client.Closed && !client.Completed);
            Check(client.ConfirmedExecutionAndClosed==(phase=="windows" || phase=="linux" || phase=="close"));
            Check(platform.Calls.IndexOf("windows")<platform.Calls.LastIndexOf("close"));
            Reject("GW_IMPORT_CLIENT_USED",delegate{client.Run(binding,Facts(true),new GatewayImportDeadline(delegate{return now;}));});
        }
        for(int index=1;index<=4;index++)
        {
            ImportClientPlatform platform=new ImportClientPlatform{FaultFence=index};GatewayImportClient client=new GatewayImportClient(platform);
            Reject("GW_TEST_IMPORT_",delegate{client.Run(binding,Facts(true),new GatewayImportDeadline(delegate{return now;}));});
            Check(client.Closed && !client.Completed);Check(platform.Calls.Contains("linux")==client.PossiblySubmitted);
            if(index==4)Check(platform.Calls.IndexOf("linux")<platform.Calls.LastIndexOf("fence"));
        }
        foreach(Action<TokenFacts> mutate in new Action<TokenFacts>[] {
            delegate(TokenFacts f){f.Sid="S-1-5-21-1001-2002-3003-1005";},delegate(TokenFacts f){f.Authentication="0000000000123457";},
            delegate(TokenFacts f){f.LogonSid="S-1-5-5-0-1193047";},delegate(TokenFacts f){f.Session=1;},delegate(TokenFacts f){f.Elevated=true;},
            delegate(TokenFacts f){f.Type=2;},delegate(TokenFacts f){f.Integrity=16384;},delegate(TokenFacts f){f.Privileges=new string[]{"SeDebugPrivilege"};}})
        {
            ImportClientPlatform platform=new ImportClientPlatform{ChildChange=mutate};GatewayImportClient client=new GatewayImportClient(platform);
            Check(ImportV2Fails(delegate{client.Run(binding,Facts(true),new GatewayImportDeadline(delegate{return now;}));}));
            Check(client.Closed && !client.Completed && !client.PossiblySubmitted && !platform.Resumed && !platform.Calls.Contains("assign"));
        }
        foreach(WslControlResult result in new WslControlResult[]{null,new WslControlResult(0,null,false),new WslControlResult(1,new byte[0],false),new WslControlResult(0,new byte[0],true),new WslControlResult(0,new byte[65537],false)})
        {
            ImportClientPlatform platform=new ImportClientPlatform{Result=result};GatewayImportClient client=new GatewayImportClient(platform);
            Reject("GW_IMPORT_CLIENT_RESULT",delegate{client.Run(binding,Facts(true),new GatewayImportDeadline(delegate{return now;}));});
            Check(client.PossiblySubmitted && client.Closed && !client.Completed && !client.ConfirmedExecutionAndClosed && platform.Calls.Contains("linux"));
        }
        foreach(string phase in new string[]{"fence","prepare","create","measure","assign","verify","child-pipes","journal","resume","collect","windows","linux","close"})foreach(bool backwards in new bool[]{false,true})
        {
            now=10;ImportClientPlatform platform=new ImportClientPlatform();platform.OnStep=delegate(string step){if(step==phase)now=backwards?0:180000;};
            GatewayImportClient client=new GatewayImportClient(platform);
            Reject(backwards?"GW_IMPORT_CLOCK":"GW_IMPORT_TIMEOUT",delegate{client.Run(binding,Facts(true),new GatewayImportDeadline(delegate{return now;}));});
            Check(!client.Completed && client.Closed);Check(platform.Calls.Contains("linux")==client.PossiblySubmitted);
        }
        foreach(long invalid in new long[]{-1,180000,180001,Int64.MaxValue})Reject("GW_IMPORT_CLOCK",delegate{new GatewayImportDeadline(delegate{return invalid;});});
        now=179999;GatewayImportDeadline final=new GatewayImportDeadline(delegate{return now;});Check(final.Remaining()==1);now=180000;Reject("GW_IMPORT_TIMEOUT",delegate{final.Remaining();});
        Reject("GW_IMPORT_CLOCK",delegate{new GatewayImportDeadline(null);});Reject("GW_IMPORT_CLIENT_ARGUMENT",delegate{new GatewayImportClient(null);});
        // A submitted import can fail before stop proof. Its first exception
        // must survive a second Linux-stop failure without granting closure.
        OwnerFailure primary=new OwnerFailure("GW_TEST_PRIMARY"),secondary=new OwnerFailure("GW_TEST_CLEANUP");
        ImportClientPlatform dual=new ImportClientPlatform();dual.OnStep=delegate(string step){if(step=="collect")throw primary;if(step=="linux")throw secondary;};
        GatewayImportClient retained=new GatewayImportClient(dual);Exception observed=null;
        try{retained.Run(binding,Facts(true),new GatewayImportDeadline(delegate{return 0;}));}catch(Exception error){observed=error;}
        Check(Object.ReferenceEquals(observed,primary) && (string)observed.Data["HyperWatchGatewayCleanupCode"]=="GW_TEST_CLEANUP");
        Check(retained.PossiblySubmitted && !retained.Closed && !retained.Completed && !retained.ConfirmedExecutionAndClosed);
        dual.OnStep=null;retained.StopAndDispose();Check(retained.Closed && !retained.Completed && !retained.ConfirmedExecutionAndClosed);
        ImportClientPlatform refused=new ImportClientPlatform{Result=new WslControlResult(9,new byte[0],3)};
        refused.OnStep=delegate(string step){if(step=="linux")throw secondary;};GatewayImportClient invalidResultClient=new GatewayImportClient(refused);observed=null;
        try{invalidResultClient.Run(binding,Facts(true),new GatewayImportDeadline(delegate{return 0;}));}catch(Exception error){observed=error;}
        Check(observed is OwnerFailure && observed.Message=="GW_IMPORT_CLIENT_RESULT" && (string)observed.Data["HyperWatchGatewayCleanupCode"]=="GW_TEST_CLEANUP");
        Check(!invalidResultClient.Closed && !invalidResultClient.Completed);refused.OnStep=null;invalidResultClient.StopAndDispose();Check(invalidResultClient.Closed && !invalidResultClient.Completed);
        // Actual command is entirely derived from one validated private copy.
        GatewayRecord record=InitializationRecord();OwnerProcessPlan import=OwnerProcessPlan.Import(record,@"C:\Windows\System32");string command=import.CommandLine;
        record.InstallationId=Guid.NewGuid().ToString("D");record.Profile=@"C:\foreign";record.OperationId=Guid.NewGuid().ToString("D");
        Check(import.CommandLine==command && command.Contains("--import "+binding.DistributionName+" ") && command.EndsWith(" --version 2",StringComparison.Ordinal));
        Check(!command.Contains("--terminate") && !command.Contains("--exec"));
        Reject("GW_PROCESS_PLAN",delegate{OwnerProcessPlan.Import(null,@"C:\Windows\System32");});
        GatewayRecord invalidRecord=InitializationRecord();invalidRecord.InstallationId="evil --exec";Check(ImportV2Fails(delegate{OwnerProcessPlan.Import(invalidRecord,@"C:\Windows\System32");}));
        NativeOwnerProcessKernel kernel=new NativeOwnerProcessKernel();
        Reject("GW_PROCESS_RESUME",delegate{kernel.TakeResumeThread();});Reject("GW_PROCESS_HANDLE",delegate{IntPtr ignored=kernel.ProcessHandle;});
        Reject("GW_PROCESS_IO",delegate{BoundedPipe ignored=kernel.Input;});Reject("GW_PROCESS_IO",delegate{BoundedPipe ignored=kernel.Output;});Reject("GW_PROCESS_IO",delegate{BoundedPipe ignored=kernel.Error;});
        Reject("GW_PROCESS_PLAN",delegate{kernel.Prepare(import);});Reject("GW_PROCESS_PLAN",delegate{kernel.Create(null,import);});Reject("GW_PROCESS_PLAN",delegate{kernel.HoldExecutable(null);});
        kernel.Close();kernel.Close();Reject("GW_PROCESS_PLAN",delegate{kernel.Prepare(import);});Reject("GW_PROCESS_RESUME",delegate{kernel.TakeResumeThread();});
        BindingFlags flags=BindingFlags.NonPublic|BindingFlags.Public|BindingFlags.Static|BindingFlags.Instance;
        object shared=typeof(NativeWorkerPlatform).GetField("inheritingLaunch",flags).GetValue(null);Check(Object.ReferenceEquals(shared,OwnerProcessLaunch.Gate));
        System.Reflection.ConstructorInfo[] constructors=typeof(OwnerProcessPlan).GetConstructors(flags);
        Check(constructors.Length==5 && Array.TrueForAll(constructors,delegate(System.Reflection.ConstructorInfo constructor){return constructor.IsPrivate;}) && Array.FindAll(constructors,delegate(System.Reflection.ConstructorInfo constructor){ParameterInfo[] parameters=constructor.GetParameters();return parameters.Length==3 && parameters[0].ParameterType==typeof(OwnerContext.NativeInitializedRollback);}).Length==1 && typeof(OwnerContext.NativeImportSession).GetConstructors(flags)[0].IsPrivate);
        Reject("GW_REMOVAL_PROCESS_PLAN",delegate{OwnerProcessPlan.Removal(null,InitializationRecord(),@"C:\Windows\System32");});
        Reject("GW_INITIALIZED_ROLLBACK_PROCESS_PLAN",delegate{OwnerProcessPlan.InitializedRemoval(null,InitializationRecord(),@"C:\Windows\System32");});
        Reject("GW_REMOVAL_NATIVE_CLAIM",delegate{new NativeGatewayRuntime.OwnedRemoval(null);});
        NativeGatewayRuntime forged=(NativeGatewayRuntime)System.Runtime.Serialization.FormatterServices.GetUninitializedObject(typeof(NativeGatewayRuntime));
        Reject("GW_REMOVAL_NATIVE_CLAIM",delegate{new NativeGatewayRuntime.OwnedRemoval(forged);});
        NativeGatewayStore forgedStore=(NativeGatewayStore)System.Runtime.Serialization.FormatterServices.GetUninitializedObject(typeof(NativeGatewayStore));
        Reject("GW_REMOVAL_STORE_CLAIM",delegate{forgedStore.WriteForRemoval(null,0,InitializationRecord());});
        Reject("GW_REMOVAL_STORE_CLAIM",delegate{forgedStore.ArchiveRemovedForRemoval(null,InitializationRecord());});
        Reject("GW_INSTALLED_REMOVAL_SELECTION",delegate{new GatewayInstalledPackageCustody.RemovalSelection(null,null);});
        MethodInfo cleanup=typeof(OwnerContext.NativeImportSession).GetMethod("CleanupBeforeProfile",flags),unload=typeof(IOwnerProfile).GetMethod("Unload",flags);
        int cleanupAt=PublicationCallOffset(typeof(OwnerContext),"Dispose",cleanup),unloadAt=PublicationCallOffset(typeof(OwnerContext),"Dispose",unload);Check(cleanupAt>=0 && unloadAt>cleanupAt);
        Check(Enum.GetValues(typeof(WslControlOperation)).Length==2);
        WslOwnershipPolicy.AssertStorageAcl(GatewayImportStoragePolicy.Security(Sid),Sid,true);checks++;
        foreach(long late in new long[]{-1,180000,Int64.MaxValue})
        {
            now=0;bool effected=false;GatewayImportDeadline original=new GatewayImportDeadline(delegate{return now;});
            Reject(late<0?"GW_IMPORT_CLOCK":"GW_IMPORT_TIMEOUT",delegate{GatewayImportSubmission.Run(original,delegate{now=late;},delegate{effected=true;});});Check(!effected);
        }
        now=0;bool finalEffect=false;GatewayImportSubmission.Run(new GatewayImportDeadline(delegate{return now;}),delegate{now=179999;},delegate{finalEffect=true;});Check(finalEffect);
        foreach(bool completedPreparation in new bool[]{false,true})
        {
            GatewayImportSessionState state=new GatewayImportSessionState();if(completedPreparation)state.Prepared();state.PreparationFailed();
            bool storageEffect=false;Reject("GW_IMPORT_SESSION_NOT_READY",delegate{state.Begin();storageEffect=true;});Check(!storageEffect);
            Reject("GW_IMPORT_SESSION_PREPARATION",state.Prepared);Reject("GW_IMPORT_SESSION_NOT_READY",state.Begin);
        }
        GatewayImportSessionState once=new GatewayImportSessionState();Reject("GW_IMPORT_SESSION_NOT_READY",once.Begin);once.Prepared();once.Begin();
        Reject("GW_IMPORT_SESSION_NOT_READY",once.Begin);Reject("GW_IMPORT_SESSION_PREPARATION",once.Prepared);
        int readyAt=PublicationCallOffset(typeof(OwnerContext.NativeImportSession),"Import",typeof(GatewayImportSessionState).GetMethod("Begin",flags));
        int createAt=PublicationCallOffset(typeof(OwnerContext.NativeImportSession),"Import",typeof(OwnerContext.NativeImportSession).GetNestedType("NativeImportStorage",BindingFlags.NonPublic).GetMethod("Create",flags));Check(readyAt>=0 && createAt>readyAt);
        int actorAt=PublicationCallOffset(typeof(NativeOwnerProcessKernel),"CreateCore",typeof(Action).GetMethod("Invoke",flags));
        int privilegeAt=PublicationCallOffset(typeof(NativeOwnerProcessKernel),"CreateCore",typeof(ProfilePrivileges).GetMethod("RunProcessCreation",flags));Check(actorAt>=0 && privilegeAt>actorAt);
        GatewayImportStoragePolicy.Assert(GatewayImportStoragePolicy.Security(Sid),Sid);checks++;
        foreach(string acl in new string[]{
            "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1201bf;;;"+Sid+")",
            "O:SYG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1201bf;;;"+Sid+")",
            "O:SYG:SYD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1201bf;;;"+Sid+")",
            "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+Sid+")",
            "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1201bf;;;"+Sid+")",
            "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1201bf;;;"+Sid+")(A;;FR;;;WD)"})
            Reject("GW_IMPORT_STORAGE_ACL",delegate{GatewayImportStoragePolicy.Assert(Descriptor(acl),Sid);});
        using(System.Security.SecureString password=FixturePassword())foreach(string late in new string[]{"profile","profile-after","custody","custody-after"})
        {
            FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(binding,password,owner);bool storeReleased=false;
            if(late=="profile")owner.UnloadFailures=1;if(late=="profile-after")owner.UnloadAfterFailures=1;
            if(late=="custody")owner.CustodyCloseFailures=1;if(late=="custody-after")owner.CustodyCloseAfterFailures=1;
            try{GatewayImportSessionClosure.Run(context.Dispose,delegate{storeReleased=true;});throw new Exception("EXPECTED_IMPORT_LATE_CLOSE_HOLD");}
            catch(OwnerRecoveryRequired){Check(!storeReleased && !owner.Reduced.Closed);}
            GatewayImportSessionClosure.Run(context.Dispose,delegate{Check(owner.Reduced.Closed && owner.Custody.Closed && owner.Profile.Unloaded);storeReleased=true;});Check(storeReleased);
        }
        FieldInfo root=typeof(OwnerContext.NativeImportSession).GetField("current",flags);Check(root.GetValue(null)==null);
        OwnerContext.NativeImportSession inert=(OwnerContext.NativeImportSession)typeof(OwnerContext.NativeImportSession).GetConstructors(flags)[0].Invoke(new object[0]);
        root.SetValue(null,inert);
        try
        {
            using(System.Security.SecureString password=FixturePassword())
            {
                FakePlatform blocked=new FakePlatform();Reject("GW_IMPORT_SESSION_ACTIVE",delegate{OwnerContext.Open(binding,password,blocked);});Check(!blocked.Events.Contains("logon"));
                Reject("GW_OWNER_CONTEXT_ACTIVE",OwnerContext.AssertNoOwnerContext);Reject("GW_OWNER_CONTEXT_ACTIVE",delegate{OwnerContext.ReserveTeardown();});
            }
        }
        finally{root.SetValue(null,null);}
        using(OwnerContext.ReserveTeardown())Reject("GW_IMPORT_SESSION_ACTIVE",delegate{OwnerContext.NativeImportSession.Prepare();});
        ImportCaptureCases();
    }
    private static void ImportCaptureCases()
    {
        int roots=BoundedPipe.RetainedCount;
        foreach(string fault in new string[]{"","wait","timeout","exit","stderr","output-limit","late","backwards","input-close","read"})
        {
            long now=0;FakePipe stdin=new FakePipe(),stdout=new FakePipe(),stderr=new FakePipe();
            if(fault=="stderr")stderr.Data.Enqueue(new byte[]{1});
            if(fault=="output-limit")stdout.Data.Enqueue(new byte[65537]);
            if(fault=="input-close")stdin.CloseFailures=1;if(fault=="read")stdout.BeginBad=true;
            GatewayImportCapture capture=new GatewayImportCapture(new BoundedPipe(stdin),new BoundedPipe(stdout),new BoundedPipe(stderr));GatewayImportDeadline age=new GatewayImportDeadline(delegate{return now;});
            Func<WslControlResult> run=delegate{return capture.Collect(age,delegate(int timeout){Check(timeout==180000);if(fault=="late")now=180000;if(fault=="backwards")now=-1;return fault=="wait"?UInt32.MaxValue:fault=="timeout"?258u:0u;},delegate{return fault=="exit"?1u:0u;});};
            try
            {
                if(fault=="" || fault=="exit" || fault=="stderr"){WslControlResult result=run();Check(result.ExitCode==(fault=="exit"?1u:0u) && result.HasErrorOutput==(fault=="stderr"));}
                else Check(ImportV2Fails(delegate{run();}));
                Reject("GW_IMPORT_CAPTURE_ARGUMENT",delegate{run();});
            }
            finally{capture.CancelAndJoin();}
        }
        Check(BoundedPipe.RetainedCount==roots);
    }
}
