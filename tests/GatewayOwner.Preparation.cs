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
    private sealed class PreparationBackend:IGatewayPreparationBackend
    {
        internal readonly List<string> Calls=new List<string>();internal readonly bool[] Owned=Enumerable.Repeat(true,7).ToArray(),Closed=new bool[7];
        internal string Fault="";internal bool After,Published;internal int CloseFault=-1;internal Action<string> Callback;
        private void Step(string stage,Action effect=null){Calls.Add(stage);if(Callback!=null)Callback(stage);if(Fault==stage && !After)throw new OwnerFailure("GW_PREPARATION_SYNTHETIC");if(effect!=null)effect();if(Fault==stage && After)throw new OwnerFailure("GW_PREPARATION_SYNTHETIC");}
        public void AssertIntent(){Step("intent");}public void CreateOwner(){Step("create-owner");}public void CheckFreshProfile(){Step("fresh-profile");}public void CreateProfile(){Step("create-profile");}
        public void RecoverCredential(){Step("credential");}public void EnableOwner(){Step("enable-owner");}public void Logon(){Step("logon");}public void MeasureToken(){Step("measure");}
        public void OpenProfileCustody(){Step("profile-custody");}public void CreateConfig(){Step("config");}public void VerifyProfile(){Step("verify-profile");}
        public void CloseResources(){Step("close",delegate{for(int i=0;i<Owned.Length;i++){if(!Owned[i])continue;if(CloseFault==i && !After)throw new OwnerFailure("GW_PREPARATION_CLOSE");Closed[i]=true;if(CloseFault==i && After)throw new OwnerFailure("GW_PREPARATION_CLOSE");Owned[i]=false;}});}
        public void PublishResult(){Step("publish",delegate{Check(Owned.All(value=>!value));Published=true;});}
    }
    private sealed class PreparationWriteFault:IGatewayStore
    {
        internal readonly MemoryGatewayStore Inner=new MemoryGatewayStore();internal int Count,At;internal bool After;
        public GatewayRecord Read(){return Inner.Read();}
        public void Write(long previous,GatewayRecord next)
        {int slot=Count++;if(slot==At && !After)throw new System.IO.IOException("PREPARATION_BEFORE_WRITE");Inner.Write(previous,next);if(slot==At && After)throw new System.IO.IOException("PREPARATION_AFTER_WRITE");}
        public void ArchiveRemoved(GatewayRecord record){throw new Exception("PREPARATION_MUST_NOT_ARCHIVE");}
        public void Dispose(){}
    }
    private static int PreparationFieldStore(Type type,string name,string field)
    {
        BindingFlags flags=BindingFlags.Instance|BindingFlags.Static|BindingFlags.Public|BindingFlags.NonPublic;MethodInfo method=type.GetMethod(name,flags);FieldInfo expected=type.GetField(field,flags);byte[] il=method.GetMethodBody().GetILAsByteArray();
        Dictionary<ushort,System.Reflection.Emit.OpCode> codes=new Dictionary<ushort,System.Reflection.Emit.OpCode>();foreach(FieldInfo item in typeof(System.Reflection.Emit.OpCodes).GetFields(BindingFlags.Public|BindingFlags.Static)){System.Reflection.Emit.OpCode code=(System.Reflection.Emit.OpCode)item.GetValue(null);codes[unchecked((ushort)code.Value)]=code;}
        for(int p=0;p<il.Length;)
        {
            int offset=p;ushort value=il[p++];if(value==0xfe)value=(ushort)(0xfe00|il[p++]);System.Reflection.Emit.OpCode code=codes[value];
            if(code==System.Reflection.Emit.OpCodes.Stfld){FieldInfo actual=method.Module.ResolveField(BitConverter.ToInt32(il,p));if(actual.Module==expected.Module && actual.MetadataToken==expected.MetadataToken)return offset;}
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
        return -1;
    }
    internal static int PreparationCases()
    {
        int start=checks;
        foreach(GatewayPreparationKind kind in new GatewayPreparationKind[]{GatewayPreparationKind.CreateOwner,GatewayPreparationKind.EnableOwner,GatewayPreparationKind.PrepareProfile})
        {
            PreparationBackend good=new PreparationBackend();GatewayPreparationOperation operation=new GatewayPreparationOperation(kind,good);operation.Run();Check(operation.Completed && good.Published && good.Owned.All(v=>!v));string[] order=good.Calls.ToArray();Check(order[0]=="intent" && order[order.Length-2]=="close" && order.Last()=="publish");
            Check(order.Contains("create-owner")== (kind==GatewayPreparationKind.CreateOwner));Check(order.Contains("enable-owner")== (kind==GatewayPreparationKind.EnableOwner));Check(order.Contains("create-profile")== (kind==GatewayPreparationKind.PrepareProfile));
            Reject("GW_PREPARATION_USED",operation.Run);operation.Dispose();
            foreach(bool after in new bool[]{false,true})foreach(string stage in order)
            {
                PreparationBackend fake=new PreparationBackend{Fault=stage,After=after};operation=new GatewayPreparationOperation(kind,fake);Reject("GW_PREPARATION_SYNTHETIC",operation.Run);Check(!operation.Completed);Check(fake.Calls.SequenceEqual(order.Take(Array.IndexOf(order,stage)+1)));int count=fake.Calls.Count;Reject("GW_PREPARATION_USED",operation.Run);Check(fake.Calls.Count==count);fake.Fault="";operation.Dispose();Check(fake.Owned.All(v=>!v));
            }
            for(int slot=0;slot<7;slot++)foreach(bool after in new bool[]{false,true})
            {
                PreparationBackend fake=new PreparationBackend{CloseFault=slot,After=after};operation=new GatewayPreparationOperation(kind,fake);Reject("GW_PREPARATION_CLOSE",operation.Run);Check(!operation.Completed && !fake.Published && fake.Owned[slot] && fake.Closed[slot]==after);Reject("GW_PREPARATION_CLOSE",operation.Dispose);Check(fake.Owned[slot]);fake.CloseFault=-1;operation.Dispose();Check(fake.Owned.All(v=>!v) && fake.Closed.All(v=>v) && !fake.Published);Reject("GW_PREPARATION_USED",operation.Run);
            }
        }
        Reject("GW_PREPARATION_ARGUMENT",delegate{new GatewayPreparationOperation((GatewayPreparationKind)99,new PreparationBackend());});
        // Exact journal sequence ends at import intent, with no import effect
        // and no fabricated stopped/registered completion.
        MemoryGatewayStore store=new MemoryGatewayStore();GatewayEffects effects=new GatewayEffects(store);GatewayLifecycle lifecycle=new GatewayLifecycle(store,effects);GatewayRecord pending=lifecycle.PrepareImport();
        Check(pending.Phase=="profile" && pending.Pending=="import" && pending.Revision==7 && pending.Registration=="" && pending.Storage=="" && !pending.PossiblyRunning);
        Check(effects.Calls.SequenceEqual(new string[]{"verify","create-owner","ownership","enable-owner","ownership","prepare-profile","ownership"}));
        Check(store.Writes.SequenceEqual(new string[]{"create-owner:reserved:False",":owner-disabled:False","enable-owner:owner-disabled:False",":owner:False","prepare-profile:owner:False",":profile:False","import:profile:False"}));
        Check(GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(pending),store.Bytes));byte[] frozen=(byte[])store.Bytes.Clone();pending.SourceCommit=new string('f',40);Check(GatewayImportAttemptLog.Equal(frozen,store.Bytes));
        Reject("GW_PREPARATION_PHASE",delegate{lifecycle.PrepareImport();});Check(GatewayImportAttemptLog.Equal(frozen,store.Bytes) && !effects.Calls.Contains("import"));
        Reject("GW_STATE_RECONCILE_REQUIRED",lifecycle.Install);
        foreach(string fail in new string[]{"verify","ownership","create-owner","enable-owner","prepare-profile"})
        {
            store=new MemoryGatewayStore();effects=new GatewayEffects(store){Fail=fail};lifecycle=new GatewayLifecycle(store,effects);Check(RetireFails(delegate{lifecycle.PrepareImport();}));Check(!effects.Calls.Contains("import"));if(store.Read().Pending!="")Reject("GW_PREPARATION_PHASE",delegate{lifecycle.PrepareImport();});
        }
        foreach(string fail in new string[]{"before","after"})
        {store=new MemoryGatewayStore{Fail=fail};effects=new GatewayEffects(store);lifecycle=new GatewayLifecycle(store,effects);Reject("GW_STATE_WRITE_UNCONFIRMED",delegate{lifecycle.PrepareImport();});Check(!effects.Calls.Contains("create-owner"));Reject("GW_STATE_REOPEN_REQUIRED",delegate{lifecycle.PrepareImport();});}
        for(int at=0;at<7;at++)foreach(bool after in new bool[]{false,true})
        {
            PreparationWriteFault fault=new PreparationWriteFault{At=at,After=after};effects=new GatewayEffects(fault.Inner);lifecycle=new GatewayLifecycle(fault,effects);Reject("GW_STATE_WRITE_UNCONFIRMED",delegate{lifecycle.PrepareImport();});Check(fault.Count==at+1 && !effects.Calls.Contains("import"));byte[] held=(byte[])fault.Inner.Bytes.Clone();int calls=effects.Calls.Count;Reject("GW_STATE_REOPEN_REQUIRED",delegate{lifecycle.PrepareImport();});Check(calls==effects.Calls.Count && GatewayImportAttemptLog.Equal(held,fault.Inner.Bytes));
        }
        store=ControllerStore();effects=new GatewayEffects(store);lifecycle=new GatewayLifecycle(store,effects);Reject("GW_PREPARATION_PHASE",delegate{lifecycle.PrepareImport();});Check(effects.Calls.Count==0);
        // Disposal serializes against execution and cannot close credentials
        // while a native/fake step owns them. A failed Run cannot be replayed.
        foreach(bool fail in new bool[]{false,true})using(ManualResetEvent reached=new ManualResetEvent(false))using(ManualResetEvent release=new ManualResetEvent(false))using(ManualResetEvent disposing=new ManualResetEvent(false))using(ManualResetEvent disposed=new ManualResetEvent(false))
        {
            PreparationBackend fake=new PreparationBackend{Fault=fail?"logon":""};GatewayPreparationOperation operation=new GatewayPreparationOperation(GatewayPreparationKind.EnableOwner,fake);List<Exception> failures=new List<Exception>();
            fake.Callback=delegate(string stage){if(stage=="logon"){reached.Set();if(!release.WaitOne(5000))throw new Exception("PREPARATION_PAUSE_TIMEOUT");}};
            Thread run=new Thread(delegate(){try{operation.Run();}catch(Exception error){lock(failures)failures.Add(error);}}),close=new Thread(delegate(){disposing.Set();try{operation.Dispose();}catch(Exception error){lock(failures)failures.Add(error);}finally{disposed.Set();}});run.Start();Check(reached.WaitOne(5000));close.Start();
            try{Check(disposing.WaitOne(5000) && !disposed.WaitOne(20));Check(fake.Owned.All(v=>v));}finally{release.Set();Check(run.Join(5000) && close.Join(5000));}
            Check(failures.Count==(fail?1:0) && operation.Completed==!fail && fake.Owned.All(v=>!v));
        }
        BindingFlags access=BindingFlags.Instance|BindingFlags.Static|BindingFlags.Public|BindingFlags.NonPublic;
        Check(PublicationCallOffset(typeof(GatewayLifecycle),"Install",typeof(GatewayLifecycle).GetMethod("PrepareInstallCore",access))>=0 && PublicationCallOffset(typeof(GatewayLifecycle),"PrepareImport",typeof(GatewayLifecycle).GetMethod("PrepareInstallCore",access))>=0);
        Type backend=typeof(GatewayProvision).GetNestedType("PreparationBackend",access);Check(backend!=null);
        Check(PublicationCallOffset(backend,"OpenProfileCustody",typeof(NativeProfileCustody).GetMethod("Acquire",access))>=0);
        Check(PublicationCallOffset(backend,"CreateConfig",typeof(NativeOwnerConfigFile).GetMethod("Acquire",access))>=0);
        MethodInfo bootstrap=typeof(NativeProfile).GetMethod("CreateHeadlessBootstrap",access);
        Check(PublicationCallOffset(backend,"CreateConfig",typeof(NativeOwnerPlatform).GetMethod("LoadProfile",access))<0);
        Check(PublicationCallOffset(backend,"CreateConfig",bootstrap)<0);
        Type import=typeof(OwnerContext.NativeImportSession);
        int admitted=PublicationCallOffset(import,"Import",typeof(NativeWslRegistration).GetMethod("AssertPendingImportNamespaceAbsent",access));
        int prepared=PublicationCallOffset(import,"Import",bootstrap);
        int submit=PublicationCallOffset(import,"Import",typeof(GatewayImportClient).GetMethod("Run",access));
        Check(admitted>=0 && admitted<prepared && prepared<submit);
        MethodInfo acquireOwnedPath=typeof(GatewayPathCustody).GetMethod("Acquire",access,null,new Type[]{typeof(string),typeof(bool),typeof(bool)},null);
        Check(acquireOwnedPath!=null && PublicationCallOffset(backend,"CheckFreshProfile",acquireOwnedPath)>=0);
        foreach(string[] pair in new string[][]{new string[]{"OpenProfileCustody","profile"},new string[]{"CreateConfig","config"},new string[]{"CheckFreshProfile","profiles"}})
        {
            MethodInfo acquire=pair[1]=="profile"?typeof(NativeProfileCustody).GetMethod("Acquire",access):
                pair[1]=="config"?typeof(NativeOwnerConfigFile).GetMethod("Acquire",access):acquireOwnedPath;
            int stored=PreparationFieldStore(backend,pair[0],pair[1]);Check(stored>=0 && PublicationCallOffset(backend,pair[0],acquire)>stored);
        }
        Check(PublicationCallOffset(backend,"Source",typeof(NativeGatewayStore).GetMethod("Read",access))>=0 && PublicationCallOffset(backend,"PublishResult",backend.GetMethod("Source",access))>=0);
        GatewayPathCustody pathCustody=new GatewayPathCustody();pathCustody.Dispose();Reject("GW_STATE_CUSTODY_USED",delegate{pathCustody.Acquire(@"C:\offline-do-not-open",true,true);});
        NativeProfileCustody profileCustody=new NativeProfileCustody();profileCustody.Dispose();Reject("GW_OWNER_PROFILE_USED",delegate{profileCustody.Acquire(Binding().AccountName,Sid,null);});
        NativeOwnerConfigFile configFile=new NativeOwnerConfigFile(@"C:\Users\"+Binding().AccountName,Sid);configFile.Dispose();Reject("GW_OWNER_CONFIG_USED",delegate{configFile.Acquire(true);});
        PreparationBackend disposedBackend=new PreparationBackend();GatewayPreparationOperation disposedOperation=new GatewayPreparationOperation(GatewayPreparationKind.CreateOwner,disposedBackend);disposedOperation.Dispose();Reject("GW_PREPARATION_USED",disposedOperation.Run);Check(!disposedOperation.Completed && !disposedBackend.Published && disposedBackend.Calls.SequenceEqual(new string[]{"close"}));
        Reject("GW_PREPARATION_ARGUMENT",delegate{GatewayProvision.PrepareNativeEffect(GatewayPreparationKind.CreateOwner,null,NewGatewayRecord());});
        return checks-start;
    }
}
