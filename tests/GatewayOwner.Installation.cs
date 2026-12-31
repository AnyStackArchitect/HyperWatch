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
    private sealed class InstallationBackend:IGatewayFreshInstallation<object>
    {
        internal readonly List<string> Calls=new List<string>();internal readonly object Session=new object();internal string Fault="";internal bool After,NullResult,Inbox,Parents,Staged,Bundle,Store,Pending,Roots,Captured,SourcesClosed,Opened;internal Action<string> Callback;internal Func<object> ImportFactory;
        private void Step(string name,Action effect){Calls.Add(name);if(Callback!=null)Callback(name);if(Fault==name && !After)throw new OwnerFailure("GW_INSTALLATION_SYNTHETIC");effect();if(Fault==name && After)throw new OwnerFailure("GW_INSTALLATION_SYNTHETIC");}
        public void VerifyInbox(){Step("inbox",delegate{Inbox=true;});}public void PrepareStageParents(){Step("parents",delegate{Check(Inbox);Parents=true;});}
        public void StageBundle(){Step("stage",delegate{Check(Inbox && Parents);Staged=true;});}public void OpenPublishedBundle(){Step("bundle",delegate{Check(Staged);Bundle=true;});}
        public void CreateReservedStore(){Step("store",delegate{Check(Bundle);Store=true;});}public void PrepareOwnerAndImportIntent(){Step("owner",delegate{Check(Store);Pending=true;});}
        public void PrepareImportRoots(){Step("roots",delegate{Check(Pending);Roots=true;});}public void CapturePending(){Step("capture",delegate{Check(Roots && Pending);Captured=true;});}
        public void ClosePreparationSources(){Step("close",delegate{Check(Captured);SourcesClosed=true;});}public object OpenImport(){Step("import",delegate{Check(SourcesClosed);Opened=true;});return ImportFactory!=null?ImportFactory():NullResult?null:Session;}
    }
    private sealed class InstallationCaptureStore:IGatewayStore
    {
        internal readonly MemoryGatewayStore Inner=new MemoryGatewayStore();internal readonly List<byte[]> Images=new List<byte[]>();
        internal InstallationCaptureStore(){Images.Add((byte[])Inner.Bytes.Clone());}public GatewayRecord Read(){return Inner.Read();}
        public void Write(long previous,GatewayRecord next){Inner.Write(previous,next);Images.Add((byte[])Inner.Bytes.Clone());}public void Dispose(){}public void ArchiveRemoved(GatewayRecord record){throw new Exception("INSTALLATION_ARCHIVE_FORBIDDEN");}
    }
    private sealed class InstallationSlowStream:System.IO.MemoryStream
    {
        internal Action DuringWrite;internal int Writes,CloseFailures,Closes;
        public override void Write(byte[] buffer,int offset,int count){Writes++;base.Write(buffer,offset,count);if(DuringWrite!=null)DuringWrite();}
        protected override void Dispose(bool disposing){Closes++;if(CloseFailures-->0)throw new System.IO.IOException("SYNTHETIC_STREAM_CLOSE");base.Dispose(disposing);}
    }
    // Only a pure metadata root with NO native claim is injected. This proves
    // ordinary entry denial, never positive claim issuance/native factories.
    internal static int InstallationReservationCases()
    {
        int start=checks;BindingFlags flags=BindingFlags.Public|BindingFlags.NonPublic|BindingFlags.Static|BindingFlags.Instance;
        Type directories=typeof(OwnerContext.NativeInstallation.Directories);
        MethodInfo reservation=directories.GetMethod("ReservationName",flags);Check(reservation!=null);
        string committed=NativeCommittedFiles.Root,retirement=NativeRetirementBackend.Root;
        Check((string)reservation.Invoke(null,new object[]{committed})==".committed.lock");
        Check((string)reservation.Invoke(null,new object[]{retirement})==".retirement.lock");
        foreach(string path in new string[]{null,"",committed+"\\foreign",committed+"\\..",System.IO.Path.GetDirectoryName(committed),NativeGatewayImportOriginBackend.Root,NativeGatewayImportAttemptBackend.Root,NativeInitializationKeyBackend.Root,NativeImportTransitionBackend.Root,GatewayPublicationHold.Root,GatewayRuntimeKeyFiles.Root,NativeWslOwnership.StorageRoot})
            Check(reservation.Invoke(null,new object[]{path})==null);
        MethodInfo create=directories.GetMethod("CreateReservation",flags);Check(create!=null && create.IsPrivate);
        Check(PublicationCallOffset(directories,"CreateImportRoots",directories.GetMethod("Create",flags))>=0 && PublicationCallOffset(directories,"Create",create)>=0);
        OwnerContext.NativeInstallation.Directories held=new OwnerContext.NativeInstallation.Directories(new RetirementFixture().Witness.Build);
        try{try{create.Invoke(held,new object[]{null,null,true});Check(false);}catch(TargetInvocationException error){Check(error.InnerException is OwnerFailure && error.InnerException.Message=="GW_INSTALLATION_CLAIM");}}finally{held.Dispose();}
        return checks-start;
    }    private sealed class InstallationMetadataRoot:IDisposable
    {
        private readonly OwnerContext.NativeInstallation metadata;private readonly Type type=typeof(OwnerContext.NativeInstallation);
        internal InstallationMetadataRoot()
        {
            BindingFlags flags=BindingFlags.Instance|BindingFlags.Static|BindingFlags.Public|BindingFlags.NonPublic;Check(type.GetField("current",flags).GetValue(null)==null);RetirementFixture fixture=new RetirementFixture();
            metadata=(OwnerContext.NativeInstallation)type.GetConstructors(flags).Single().Invoke(new object[]{new string('c',64),Binding().InstallationId,fixture.Witness.Build});Check(type.GetField("claim",flags).GetValue(metadata)==null);type.GetField("current",flags).SetValue(null,metadata);
        }
        internal void Denied()
        {
            Check(OwnerContext.NativeInstallation.Exists);FakePlatform platform=new FakePlatform();using(System.Security.SecureString password=FixturePassword())Reject("GW_INSTALLATION_ACTIVE",delegate{OwnerContext.Open(Binding(),password,platform);});Check(platform.Original==null && platform.Events.SequenceEqual(new string[]{"helper"}));
            Reject("GW_INSTALLATION_ACTIVE",delegate{OwnerContext.NativeImportSession.Prepare();});Reject("GW_INSTALLATION_ACTIVE",delegate{NativeGatewayRuntime.Open();});Reject("GW_OWNER_CONTEXT_ACTIVE",delegate{OwnerContext.ReserveTeardown();});
        }
        public void Dispose(){metadata.Dispose();}
    }
    private sealed class InstallationLifetimeFake:IGatewayCompletionLifetime<object>,IDisposable
    {
        internal readonly InstallationMetadataRoot Metadata=new InstallationMetadataRoot();internal readonly InstallationBackend Stages=new InstallationBackend();internal readonly GatewayCompletionLifetime<object> Lifetime;
        internal readonly bool[] Owned=Enumerable.Repeat(true,8).ToArray(),Closed=new bool[8];internal readonly List<int> ClosedSlots=new List<int>();internal int CloseFault=-1,Transfers,Poisoned;internal bool AfterClose,Transferred,SessionDirectories,FailAfterTransfer;
        internal InstallationLifetimeFake()
        {
            Lifetime=new GatewayCompletionLifetime<object>(this);
            Stages.Callback=delegate(string step){if(step=="close")CloseSources();};
            Stages.ImportFactory=delegate{
                GatewayInstallationWindow window=new GatewayInstallationWindow(delegate{return 0;},delegate{return true;});
                GatewayInstallationHandoff.Run(window,delegate{Check(Stages.SourcesClosed && Owned[7] && Owned[0]);},delegate{SessionDirectories=true;},delegate{Owned[7]=false;Owned[0]=false;Transferred=true;Metadata.Dispose();});
                if(FailAfterTransfer)throw new OwnerFailure("GW_INSTALLATION_SYNTHETIC_POSTTRANSFER");return Stages.Session;
            };
        }
        private void Close(int slot)
        {if(!Owned[slot])return;ClosedSlots.Add(slot);if(CloseFault==slot && !AfterClose)throw new OwnerFailure("GW_INSTALLATION_CLOSE");Closed[slot]=true;if(CloseFault==slot && AfterClose)throw new OwnerFailure("GW_INSTALLATION_CLOSE");Owned[slot]=false;}
        private void CloseSources(){GatewayInstallationSources.Close(delegate{Close(1);},delegate{Close(2);},delegate{Close(3);},delegate{Close(4);},delegate{Close(5);},delegate{Close(6);});}
        public object Complete(){return new GatewayInstallationSequence<object>().Run(Stages);}
        public void Transfer(object actual){Check(Transferred && Object.ReferenceEquals(actual,Stages.Session));Transfers++;}
        public void Poison(){Poisoned++;}
        public void Cleanup(){if(Transferred)return;GatewayInstallationCleanup.Run(delegate{Close(0);},CloseSources,delegate{Close(7);},delegate{Check(Owned.All(value=>!value));Metadata.Dispose();});}
        public void Dispose(){CloseFault=-1;Lifetime.Dispose();}
    }
    private static bool InstallationClosureCall(MethodBase method,MethodInfo expected,HashSet<int> visited)
    {
        if(!visited.Add(method.MetadataToken))return false;byte[] il=method.GetMethodBody().GetILAsByteArray();Dictionary<ushort,System.Reflection.Emit.OpCode> codes=new Dictionary<ushort,System.Reflection.Emit.OpCode>();
        foreach(FieldInfo item in typeof(System.Reflection.Emit.OpCodes).GetFields(BindingFlags.Public|BindingFlags.Static)){System.Reflection.Emit.OpCode code=(System.Reflection.Emit.OpCode)item.GetValue(null);codes[unchecked((ushort)code.Value)]=code;}
        for(int p=0;p<il.Length;)
        {
            ushort value=il[p++];if(value==0xfe)value=(ushort)(0xfe00|il[p++]);System.Reflection.Emit.OpCode code=codes[value];
            if(code.OperandType==System.Reflection.Emit.OperandType.InlineMethod && (code==System.Reflection.Emit.OpCodes.Call || code==System.Reflection.Emit.OpCodes.Callvirt || code==System.Reflection.Emit.OpCodes.Ldftn))
            {
                MethodBase called=method.Module.ResolveMethod(BitConverter.ToInt32(il,p));if(called.Module==expected.Module && called.MetadataToken==expected.MetadataToken)return true;
                if(code==System.Reflection.Emit.OpCodes.Ldftn && called.Module==method.Module && called.DeclaringType.IsDefined(typeof(System.Runtime.CompilerServices.CompilerGeneratedAttribute),false) && InstallationClosureCall(called,expected,visited))return true;
            }
            switch(code.OperandType)
            {
                case System.Reflection.Emit.OperandType.InlineNone:break;
                case System.Reflection.Emit.OperandType.ShortInlineBrTarget:case System.Reflection.Emit.OperandType.ShortInlineI:case System.Reflection.Emit.OperandType.ShortInlineVar:p++;break;
                case System.Reflection.Emit.OperandType.InlineVar:p+=2;break;
                case System.Reflection.Emit.OperandType.InlineI8:case System.Reflection.Emit.OperandType.InlineR:p+=8;break;
                case System.Reflection.Emit.OperandType.InlineSwitch:int count=BitConverter.ToInt32(il,p);p+=4+count*4;break;
                default:p+=4;break;
            }
        }
        return false;
    }
    internal static int InstallationCases()
    {
        int start=checks;InstallationBackend good=new InstallationBackend();GatewayInstallationSequence<object> sequence=new GatewayInstallationSequence<object>();Check(Object.ReferenceEquals(sequence.Run(good),good.Session) && good.Opened);string[] order=good.Calls.ToArray();Check(order.SequenceEqual(new string[]{"inbox","parents","stage","bundle","store","owner","roots","capture","close","import"}));Reject("GW_INSTALLATION_USED",delegate{sequence.Run(good);});
        foreach(bool after in new bool[]{false,true})foreach(string stage in order)
        {
            InstallationBackend fake=new InstallationBackend{Fault=stage,After=after};sequence=new GatewayInstallationSequence<object>();Reject("GW_INSTALLATION_SYNTHETIC",delegate{sequence.Run(fake);});Check(fake.Calls.SequenceEqual(order.Take(Array.IndexOf(order,stage)+1)));int count=fake.Calls.Count;Reject("GW_INSTALLATION_USED",delegate{sequence.Run(fake);});Check(fake.Calls.Count==count);
        }
        InstallationBackend missing=new InstallationBackend{NullResult=true};sequence=new GatewayInstallationSequence<object>();Reject("GW_INSTALLATION_TRANSFER",delegate{sequence.Run(missing);});Reject("GW_INSTALLATION_USED",delegate{sequence.Run(missing);});
        sequence=new GatewayInstallationSequence<object>();Reject("GW_INSTALLATION_ARGUMENT",delegate{sequence.Run(null);});Reject("GW_INSTALLATION_USED",delegate{sequence.Run(good);});
        object expected=new object();foreach(bool foreign in new bool[]{false,true})foreach(bool failed in new bool[]{false,true})foreach(bool closed in new bool[]{false,true})foreach(bool expired in new bool[]{false,true})foreach(string phase in new string[]{null,"","opening","store","roots","closed","transferred"})
        {object actual=foreign?new object():expected;if(!foreign && !failed && !closed && !expired && phase=="opening"){GatewayInstallationClaimPolicy.Assert(actual,expected,false,false,false,phase,"opening");Check(true);}else Reject("GW_INSTALLATION_CLAIM",delegate{GatewayInstallationClaimPolicy.Assert(actual,expected,failed,closed,expired,phase,"opening");});}
        foreach(string pause in order)
        using(InstallationMetadataRoot holder=new InstallationMetadataRoot())using(ManualResetEvent reached=new ManualResetEvent(false))using(ManualResetEvent release=new ManualResetEvent(false))
        {
            InstallationBackend fake=new InstallationBackend();sequence=new GatewayInstallationSequence<object>();object result=null;Exception failure=null;fake.Callback=delegate(string stage){if(stage==pause){reached.Set();if(!release.WaitOne(5000))throw new Exception("INSTALLATION_PAUSE_TIMEOUT");}};
            Thread run=new Thread(delegate(){try{result=sequence.Run(fake);}catch(Exception error){failure=error;}});run.Start();try{Check(reached.WaitOne(5000));holder.Denied();}finally{release.Set();Check(run.Join(5000));}Check(failure==null && Object.ReferenceEquals(result,fake.Session));holder.Denied();
        }
        Check(!OwnerContext.NativeInstallation.Exists);
        BindingFlags access=BindingFlags.Instance|BindingFlags.Static|BindingFlags.Public|BindingFlags.NonPublic;Type root=typeof(OwnerContext.NativeInstallation),claim=typeof(OwnerContext.NativeInstallation.Claim),session=typeof(OwnerContext.NativeImportSession);
        Check(root.GetConstructors(access).All(c=>c.IsPrivate) && claim.GetConstructors(access).All(c=>c.IsPrivate));
        ConstructorInfo eagerStage=typeof(NativeGatewayStageFile).GetConstructor(access,null,new Type[]{typeof(string)},null);
        MethodBody eagerBody=eagerStage.GetMethodBody();Check(eagerBody.ExceptionHandlingClauses.Count==1);
        ExceptionHandlingClause eagerCatch=eagerBody.ExceptionHandlingClauses[0];Check(eagerCatch.Flags==ExceptionHandlingClauseOptions.Clause && eagerCatch.CatchType==typeof(object));
        Check(InstallationClosureCall(eagerStage,typeof(NativeGatewayStageFile).GetMethod("Dispose",access),new HashSet<int>()));
        Check(PublicationCallOffset(typeof(OwnerContext),"OpenClaimed",root.GetMethod("AssertOrdinaryAdmission",access))>=0 && PublicationCallOffset(session,"PrepareClaimed",root.GetMethod("AssertOrdinaryAdmission",access))>=0);
        int admit=PublicationCallOffset(typeof(NativeGatewayRuntime),"OpenClaimed",typeof(OwnerContext).GetMethod("AssertInstallationAdmission",access)),opened=PublicationCallOffset(typeof(NativeGatewayRuntime),"OpenClaimed",typeof(NativeGatewayStore).GetMethod("OpenExisting",access));Check(admit>=0 && opened>admit);
        int reserve=PublicationCallOffset(session,"PrepareClaimed",claim.GetMethod("ReserveCandidate",access)),accept=PublicationCallOffset(session,"PrepareClaimed",claim.GetMethod("Accept",access)),original=PublicationCallOffset(session,"PrepareClaimed",typeof(GatewayImportOrigin).GetMethod("OpenNative",access));Check(reserve>=0 && accept>reserve && original>accept);
        Check(PublicationCallOffset(claim,"Accept",typeof(GatewayInstallationHandoff).GetMethod("Run",access))>=0);
        Check(InstallationClosureCall(claim.GetMethod("Accept",access),session.GetMethod("AcceptInstallationDirectories",access),new HashSet<int>()) && InstallationClosureCall(claim.GetMethod("Accept",access),typeof(OwnerContext.NativeInstallation.Directories).GetMethod("AssertComplete",access),new HashSet<int>()));
        Check(PublicationCallOffset(session,"FenceSources",typeof(OwnerContext.NativeInstallation.Directories).GetMethod("Check",access))>=0 && PublicationCallOffset(session,"CloseSources",typeof(OwnerContext.NativeInstallation.Directories).GetMethod("Dispose",access))>=0);
        Reject("GW_INSTALLATION_CLAIM",delegate{NativeGatewayStore.AllocateForInstallation(null);});Reject("GW_INSTALLATION_CLAIM",delegate{OwnerContext.NativeImportSession.PrepareForInstallation(null);});
        OwnerContext.NativeInstallation.Directories metadataDirectories=new OwnerContext.NativeInstallation.Directories(new RetirementFixture().Witness.Build);Reject("GW_INSTALLATION_CLAIM",delegate{metadataDirectories.CreateStageParents(null);});Reject("GW_INSTALLATION_DIRECTORIES_INCOMPLETE",metadataDirectories.AssertComplete);metadataDirectories.Dispose();Reject("GW_INSTALLATION_DIRECTORIES_CLOSED",metadataDirectories.Check);
        // A blocking final source/directory proof cannot renew the original
        // window or transfer either resource ownership or exclusion when late.
        foreach(string invalid in new string[]{"deadline","stopped","backward"})
        {
            long elapsed=539999;bool running=true;GatewayInstallationWindow window=new GatewayInstallationWindow(delegate{return elapsed;},delegate{return running;});int accepted=0,relinquished=0;bool oldDirectories=true,candidateHeld=true;
            Reject("GW_INSTALLATION_WINDOW",delegate{GatewayInstallationHandoff.Run(window,delegate{if(invalid=="deadline")elapsed=540000;else if(invalid=="stopped")running=false;else elapsed=539998;},delegate{accepted++;oldDirectories=false;},delegate{relinquished++;candidateHeld=false;});});Check(accepted==0 && relinquished==0 && oldDirectories && candidateHeld);
            elapsed=0;running=true;Reject("GW_INSTALLATION_WINDOW",window.Check);
        }
        {
            long elapsed=0;bool active=true;GatewayInstallationWindow window=new GatewayInstallationWindow(delegate{return elapsed;},delegate{return active;});List<string> calls=new List<string>();GatewayInstallationHandoff.Run(window,delegate{calls.Add("prove");elapsed=539999;},delegate{calls.Add("accept");},delegate{calls.Add("relinquish");});Check(calls.SequenceEqual(new string[]{"prove","accept","relinquish"}));
        }
        // The production staging stream performs per-I/O original-clock
        // fences, rejects further writes after a late effect, and cleanup does
        // not call expired forward authority or flush an application buffer.
        foreach(bool late in new bool[]{false,true})
        {
            long elapsed=0;GatewayInstallationWindow window=new GatewayInstallationWindow(delegate{return elapsed;},delegate{return true;});InstallationSlowStream inner=new InstallationSlowStream();GatewayInstallationStream stream=new GatewayInstallationStream(inner,window.Check);
            if(late)inner.DuringWrite=delegate{elapsed=540000;};
            if(late)Reject("GW_INSTALLATION_WINDOW",delegate{stream.Write(new byte[]{1,2,3},0,3);});else{stream.Write(new byte[]{1,2,3},0,3);elapsed=540000;}
            Reject("GW_INSTALLATION_WINDOW",delegate{stream.Write(new byte[]{4},0,1);});Check(inner.Writes==1 && inner.ToArray().SequenceEqual(new byte[]{1,2,3}));inner.CloseFailures=1;Check(RetireFails(stream.Dispose));Check(inner.Closes==1 && inner.Writes==1);stream.Dispose();Check(inner.Closes==2 && inner.Writes==1 && !stream.CanWrite);Reject("GW_INSTALLATION_STREAM_CLOSED",delegate{stream.Write(new byte[]{4},0,1);});
        }
        InstallationCaptureStore captured=new InstallationCaptureStore();new GatewayLifecycle(captured,new GatewayEffects(captured.Inner)).PrepareImport();Check(captured.Images.Count==8);
        string preparedProfile=@"C:\Users\"+Binding().AccountName;
        for(int i=1;i<captured.Images.Count;i++)
        {
            GatewayRecord before=GatewayRecordCodec.Decode(captured.Images[i-1]),next=GatewayRecordCodec.Decode(captured.Images[i]);GatewayInstallationWritePolicy.Assert(before,next,before.Revision,Sid,new byte[]{1,2,3},preparedProfile);Check(true);
            foreach(Action<GatewayRecord> mutate in new Action<GatewayRecord>[]{delegate(GatewayRecord record){record.SourceCommit=new string('f',40);},delegate(GatewayRecord record){record.SourceTree=new string('f',40);},delegate(GatewayRecord record){record.BundleSha256=new string('e',64);},delegate(GatewayRecord record){record.Revision++;},delegate(GatewayRecord record){record.Credential=new byte[]{9,8,7};},delegate(GatewayRecord record){record.OwnerSid="S-1-5-21-1001-2002-3003-1005";},delegate(GatewayRecord record){record.Profile=@"C:\wrong\"+record.AccountName;}})
            {GatewayRecord bad=next.Copy();mutate(bad);Check(RetireFails(delegate{GatewayInstallationWritePolicy.Assert(before,bad,before.Revision,Sid,new byte[]{1,2,3},preparedProfile);}));}
        }
        GatewayRecord last=GatewayRecordCodec.Decode(captured.Images.Last());Check(RetireFails(delegate{GatewayInstallationWritePolicy.Assert(last,last.Copy(),last.Revision,Sid,new byte[]{1,2,3},preparedProfile);}));
        // Full source proofs precede the store monitor; final write fences
        // contain no native/helper, Owner admission or source-file callback.
        MethodInfo enter=typeof(Monitor).GetMethod("Enter",new Type[]{typeof(object),typeof(bool).MakeByRefType()});int prepared=PublicationCallOffset(typeof(NativeGatewayStore),"Write",claim.GetMethod("PrepareWrite",access)),entered=PublicationCallOffset(typeof(NativeGatewayStore),"Write",enter);Check(prepared>=0 && entered>prepared);
        Check(PublicationCallOffset(claim,"FenceWrite",root.GetMethod("AssertPhase",access))<0 && PublicationCallOffset(claim,"FenceWrite",typeof(NativeGatewayStore).GetMethod("Read",access))<0 && PublicationCallOffset(claim,"FenceWrite",typeof(GatewayInstallationWindow).GetMethod("Check",access))>=0);
        Check(PublicationCallOffset(typeof(NativeGatewayStore),"WriteCore",claim.GetMethod("AssertWriteImage",access))>=0 && PublicationCallOffset(typeof(NativeGatewayStore),"WriteCore",claim.GetMethod("CommitWrite",access))>=0);
        Check(PublicationCallOffset(typeof(NativeGatewayStageBackend),"Append",claim.GetMethod("FenceStaging",access))>=0 && PublicationCallOffset(typeof(NativeGatewayStageFile),"FlushAndCheck",claim.GetMethod("FenceStaging",access))>=0);
        Check(PublicationCallOffset(root,"Prepare",typeof(GatewayCompletionLifetime<OwnerContext.NativeImportSession>).GetMethod("Run",access))>=0 && PublicationCallOffset(root,"Dispose",typeof(GatewayCompletionLifetime<OwnerContext.NativeImportSession>).GetMethod("Dispose",access))>=0);
        Check(PublicationCallOffset(root,"Cleanup",typeof(GatewayInstallationCleanup).GetMethod("Run",access))>=0 && PublicationCallOffset(root,"ClosePreparation",typeof(GatewayInstallationSources).GetMethod("Close",access))>=0);
        for(int slot=0;slot<8;slot++)foreach(bool after in new bool[]{false,true})
        using(InstallationLifetimeFake fake=new InstallationLifetimeFake())
        {
            fake.Stages.Fault="inbox";Reject("GW_INSTALLATION_SYNTHETIC",delegate{fake.Lifetime.Run();});Check(fake.Poisoned==1 && !fake.Transferred);fake.CloseFault=slot;fake.AfterClose=after;Reject("GW_INSTALLATION_CLOSE",fake.Lifetime.Dispose);Check(fake.Owned[slot] && fake.Closed[slot]==after);fake.Metadata.Denied();Reject("GW_INSTALLATION_CLOSE",fake.Lifetime.Dispose);fake.Metadata.Denied();fake.CloseFault=-1;fake.Lifetime.Dispose();Check(!OwnerContext.NativeInstallation.Exists && fake.Owned.All(value=>!value) && fake.Transfers==0);Reject("GW_COMPLETION_USED",delegate{fake.Lifetime.Run();});
        }
        foreach(bool postFailure in new bool[]{false,true})using(InstallationLifetimeFake fake=new InstallationLifetimeFake())
        {
            fake.FailAfterTransfer=postFailure;if(postFailure)Reject("GW_INSTALLATION_SYNTHETIC_POSTTRANSFER",delegate{fake.Lifetime.Run();});else Check(Object.ReferenceEquals(fake.Lifetime.Run(),fake.Stages.Session));
            Check(fake.Transferred && fake.SessionDirectories && !OwnerContext.NativeInstallation.Exists && !fake.Owned[7]);int closes=fake.ClosedSlots.Count;fake.Lifetime.Dispose();Check(fake.ClosedSlots.Count==closes && fake.SessionDirectories && fake.Transfers==(postFailure?0:1));
        }
        foreach(bool fail in new bool[]{false,true})using(InstallationLifetimeFake fake=new InstallationLifetimeFake())using(ManualResetEvent reached=new ManualResetEvent(false))using(ManualResetEvent release=new ManualResetEvent(false))using(ManualResetEvent disposeStarted=new ManualResetEvent(false))using(ManualResetEvent disposeDone=new ManualResetEvent(false))
        {
            fake.Stages.Fault=fail?"store":"";Action<string> real=fake.Stages.Callback;fake.Stages.Callback=delegate(string step){real(step);if(step=="store"){reached.Set();if(!release.WaitOne(5000))throw new Exception("INSTALLATION_LIFETIME_PAUSE_TIMEOUT");}};
            List<Exception> errors=new List<Exception>();Thread running=new Thread(delegate(){try{fake.Lifetime.Run();}catch(Exception error){lock(errors)errors.Add(error);}}),disposing=new Thread(delegate(){disposeStarted.Set();try{fake.Lifetime.Dispose();}catch(Exception error){lock(errors)errors.Add(error);}finally{disposeDone.Set();}});running.Start();Check(reached.WaitOne(5000));disposing.Start();
            try{Check(disposeStarted.WaitOne(5000) && !disposeDone.WaitOne(20));fake.Metadata.Denied();}finally{release.Set();Check(running.Join(5000) && disposing.Join(5000));}Check(errors.Count==(fail?1:0) && !OwnerContext.NativeInstallation.Exists && fake.Transferred==!fail);
        }
        return checks-start;
    }
}
