// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Collections.Generic;
using System.Threading;
using System.Reflection;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private sealed class RuntimeCopyBackend : IRuntimeKeyCopyBackend
    {
        internal GatewayRecord Current=InitializationRecord();internal readonly ImportJournalStream File=new ImportJournalStream();internal readonly List<string> Calls=new List<string>();
        internal int FaultAt,CloseFailures,CloseAfterFailures,FreshCloseFailures,FreshCloseAfterFailures;internal bool Created,Closed,Bad,Drift,FreshOwned,FreshClosed;internal Action<string> OnStep;
        private void Step(string name){Calls.Add(name);if(OnStep!=null)OnStep(name);if(FaultAt==Calls.Count)throw new IOException("SYNTHETIC-CIPHERTEXT-COPY-FAULT");}
        public void AssertSource(GatewayRuntimeKeyCopyPlan plan){Step("source-before");plan.Source.Import.Assert(Current);if(Drift)Current.Revision++;Step("source-after");}
        public Stream CreateNew(GatewayRuntimeKeyCopyPlan plan){Step("create-before");if(Created)throw new IOException("COLLISION");Created=true;Step("create-after");return File;}
        public void Flush(){Step("flush-before");Step("flush-after");}
        public void Verify(GatewayRuntimeKeyCopyPlan plan,byte[] expected){Step("verify-before");FreshOwned=true;FreshClosed=false;Step("fresh-opened");if(Bad || !GatewayImportAttemptLog.Equal(expected,File.ToArray()))throw new IOException("READBACK");expected[0]^=1;CloseFresh();Step("verify-after");}
        private void CloseFresh(){if(!FreshOwned)return;Step("fresh-close-before");if(FreshCloseFailures-->0)throw new IOException("FRESH-CLOSE");FreshClosed=true;if(FreshCloseAfterFailures-->0)throw new IOException("FRESH-CLOSE-AFTER");Step("fresh-close-after");FreshOwned=false;}
        public void Dispose(){Step("close-before");CloseFresh();if(CloseFailures-->0)throw new IOException("CLOSE");Closed=true;if(CloseAfterFailures-->0)throw new IOException("CLOSE-AFTER");Step("close-after");}
    }
    private static byte[] RuntimeReseal(byte[] bytes)
    {byte[] value=(byte[])bytes.Clone();using(System.Security.Cryptography.SHA256 h=System.Security.Cryptography.SHA256.Create())Buffer.BlockCopy(h.ComputeHash(value,0,value.Length-32),0,value,value.Length-32,32);return value;}
    private static byte[] RuntimeEnvelope(string[] fields,long revision,string generation,byte[] cipher,int marker,int version,string package,int schema,byte[] extraAnchor,byte[] extraHeader)
    {
        using(MemoryStream a=new MemoryStream())using(BinaryWriter aw=new BinaryWriter(a,new UTF8Encoding(false,true)))
        using(MemoryStream h=new MemoryStream())using(BinaryWriter hw=new BinaryWriter(h,new UTF8Encoding(false,true)))
        using(MemoryStream e=new MemoryStream())using(BinaryWriter ew=new BinaryWriter(e,new UTF8Encoding(false,true)))
        {
            aw.Write(0x48574931);aw.Write(1);aw.Write("1.3.7");aw.Write(9);aw.Write(revision);foreach(string field in fields)aw.Write(field);aw.Write(extraAnchor);aw.Flush();
            hw.Write(marker);hw.Write(version);hw.Write(package);hw.Write(schema);hw.Write((int)a.Length);hw.Write(a.ToArray());hw.Write(generation);hw.Write(extraHeader);hw.Flush();
            ew.Write((int)h.Length);ew.Write(h.ToArray());ew.Write(cipher.Length);ew.Write(cipher);ew.Write(new byte[32]);ew.Flush();return RuntimeReseal(e.ToArray());
        }
    }
    internal static int RuntimeKeyCases()
    {
        int start=checks;GatewayRecord pending=InitializationRecord();GatewayInitializationKeyPlan original=new GatewayInitializationKeyPlan(pending,InitializationGeneration);
        byte[] cipher=Enumerable.Range(1,48).Select(i=>(byte)i).ToArray(),bytes=GatewayInitializationKeyEnvelope.Encode(original,cipher);GatewayRuntimeKeyEnvelope decoded=GatewayRuntimeKeyEnvelope.Read(bytes);
        Check(decoded.Installation==pending.InstallationId && decoded.Operation==pending.OperationId && decoded.OriginalRevision==pending.Revision && decoded.OriginalRecordSha256==new GatewayImportAttemptPlan(pending).RecordSha256);
        Check(decoded.Name==pending.InstallationId+"."+InitializationGeneration+".key" && decoded.Generation==InitializationGeneration && decoded.Sha256==GatewayImportAttemptPlan.Hash(bytes));
        Check(GatewayImportAttemptLog.Equal(decoded.Cipher(),cipher) && GatewayImportAttemptLog.Equal(decoded.Entropy(),original.Entropy()));
        byte[] owned=decoded.Bytes();owned[0]^=1;Check(GatewayImportAttemptLog.Equal(decoded.Bytes(),bytes));owned=decoded.Cipher();owned[0]^=1;Check(GatewayImportAttemptLog.Equal(decoded.Cipher(),cipher));
        byte[] caller=(byte[])bytes.Clone();decoded=GatewayRuntimeKeyEnvelope.Read(caller);caller[0]^=1;Check(GatewayImportAttemptLog.Equal(decoded.Bytes(),bytes));
        for(int n=0;n<bytes.Length;n++)Reject("GW_RUNTIME_KEY_REJECTED",delegate{GatewayRuntimeKeyEnvelope.Read(bytes.Take(n).ToArray());});
        for(int i=0;i<bytes.Length;i++){byte[] corrupt=(byte[])bytes.Clone();corrupt[i]^=128;Reject("GW_RUNTIME_KEY_REJECTED",delegate{GatewayRuntimeKeyEnvelope.Read(corrupt);});}
        foreach(byte[] invalid in new byte[][]{null,new byte[0],new byte[8193],Join(bytes,new byte[]{0}),Join(bytes,bytes)})Reject("GW_RUNTIME_KEY_REJECTED",delegate{GatewayRuntimeKeyEnvelope.Read(invalid);});
        string[] valid={pending.InstallationId,pending.OperationId,pending.MachineSid,pending.OwnerSid,pending.Profile,pending.SourceCommit,pending.SourceTree,pending.BundleSha256,new GatewayImportAttemptPlan(pending).RecordSha256};
        foreach(string change in new string[]{"marker","version","package","schema","negative-revision","max-revision","generation","anchor-tail","header-tail","empty-cipher","big-cipher"})
        {
            byte[] invalid=RuntimeEnvelope(valid,change=="negative-revision"?-1:change=="max-revision"?Int64.MaxValue:pending.Revision,change=="generation"?"bad":InitializationGeneration,change=="empty-cipher"?new byte[0]:change=="big-cipher"?new byte[4097]:cipher,change=="marker"?0:0x48574b31,change=="version"?2:1,change=="package"?"1.3.5":"1.3.7",change=="schema"?8:9,change=="anchor-tail"?new byte[]{0}:new byte[0],change=="header-tail"?new byte[]{0}:new byte[0]);
            Reject("GW_RUNTIME_KEY_REJECTED",delegate{GatewayRuntimeKeyEnvelope.Read(invalid);});
        }
        for(int field=0;field<valid.Length;field++)foreach(string bad in new string[]{"", "bad",new string('a',1025)})
        {string[] fields=(string[])valid.Clone();fields[field]=bad;byte[] invalid=RuntimeEnvelope(fields,pending.Revision,InitializationGeneration,cipher,0x48574b31,1,"1.3.7",9,new byte[0],new byte[0]);Reject("GW_RUNTIME_KEY_REJECTED",delegate{GatewayRuntimeKeyEnvelope.Read(invalid);});}
        foreach(int offset in new int[]{0,22,4+original.Header().Length})foreach(int length in new int[]{Int32.MinValue,-1,0,Int32.MaxValue,8192})
        {byte[] invalid=(byte[])bytes.Clone();Buffer.BlockCopy(BitConverter.GetBytes(length),0,invalid,offset,4);invalid=RuntimeReseal(invalid);Reject("GW_RUNTIME_KEY_REJECTED",delegate{GatewayRuntimeKeyEnvelope.Read(invalid);});}
        foreach(int offset in new int[]{26,30,40}){byte[] invalid=(byte[])bytes.Clone();invalid[offset]^=1;invalid=RuntimeReseal(invalid);Reject("GW_RUNTIME_KEY_REJECTED",delegate{GatewayRuntimeKeyEnvelope.Read(invalid);});}
        foreach(int offset in new int[]{13,35}){byte[] invalid=(byte[])bytes.Clone();invalid[offset]=255;invalid=RuntimeReseal(invalid);Reject("GW_RUNTIME_KEY_REJECTED",delegate{GatewayRuntimeKeyEnvelope.Read(invalid);});}
        foreach(int offset in new int[]{12,34})
        {
            // Insert the forbidden extra zero length byte while preserving
            // otherwise coherent enclosing sizes and envelope checksum.
            byte[] invalid=Join(bytes.Take(offset+1).ToArray(),Join(new byte[]{0},bytes.Skip(offset+1).ToArray()));invalid[offset]|=128;
            Buffer.BlockCopy(BitConverter.GetBytes(original.Header().Length+1),0,invalid,0,4);if(offset==34)Buffer.BlockCopy(BitConverter.GetBytes(new GatewayImportAttemptPlan(pending).Encode().Length+1),0,invalid,22,4);
            invalid=RuntimeReseal(invalid);Reject("GW_RUNTIME_KEY_REJECTED",delegate{GatewayRuntimeKeyEnvelope.Read(invalid);});invalid[offset+1]=128;invalid=RuntimeReseal(invalid);Reject("GW_RUNTIME_KEY_REJECTED",delegate{GatewayRuntimeKeyEnvelope.Read(invalid);});
        }
        foreach(int size in new int[]{127,128,240})
        {GatewayRecord bounded=pending.Copy();bounded.Profile="C:\\"+new string('u',size-4-bounded.AccountName.Length)+"\\"+bounded.AccountName;GatewayInitializationKeyPlan boundedPlan=new GatewayInitializationKeyPlan(bounded,InitializationGeneration);Check(GatewayRuntimeKeyEnvelope.Read(GatewayInitializationKeyEnvelope.Encode(boundedPlan,cipher)).Profile==bounded.Profile);}
        GatewayRecord unicode=pending.Copy();unicode.Profile="C:\\"+new string('\u00e9',130)+"\\"+unicode.AccountName;unicode.Validate();GatewayInitializationKeyPlan unicodePlan=new GatewayInitializationKeyPlan(unicode,InitializationGeneration);byte[] unicodeBytes=GatewayInitializationKeyEnvelope.Encode(unicodePlan,new byte[4096]);GatewayRuntimeKeyEnvelope unicodeEnvelope=GatewayRuntimeKeyEnvelope.Read(unicodeBytes);Check(unicodeEnvelope.Profile==unicode.Profile && GatewayImportAttemptLog.Equal(unicodeEnvelope.Entropy(),unicodePlan.Entropy()));
        // Integrity alone is not authentication. Every well-formed mutation
        // must still fail the independently sealed witness/current binding.
        RetirementFixture f=new RetirementFixture();GatewayRuntimeKeyEnvelope runtime=GatewayRuntimeKeyEnvelope.Read(f.Bytes[2]);runtime.AssertHistoricalBinding(f.Record,f.Witness.Current);checks++;
        for(int i=0;i<f.Bytes[2].Length-32;i++)
        {
            byte[] mutation=(byte[])f.Bytes[2].Clone();mutation[i]^=1;mutation=RuntimeReseal(mutation);
            Check(RetireFails(delegate{GatewayRuntimeKeyEnvelope.Read(mutation).AssertHistoricalBinding(f.Record,f.Witness.Current);}));
        }
        foreach(string field in new string[]{"profile","credential","source","tree","owner","bundle","revision","registration","directory","disk"})
        {
            GatewayRecord current=f.Witness.Current;if(field=="profile")current.Profile=current.Profile.Replace("Users","Profiles");if(field=="credential")current.Credential[0]^=1;if(field=="source")current.SourceCommit=new string('f',40);if(field=="tree")current.SourceTree=new string('f',40);if(field=="owner")current.OwnerSid=current.MachineSid+"-1002";if(field=="bundle")current.BundleSha256=new string('f',64);if(field=="revision")current.Revision--;if(field=="registration")current.Registration="{66666666-6666-4666-8666-666666666666}";if(field=="directory")current.StorageIdentity=RetireId(900);if(field=="disk")current.DiskIdentity=RetireId(901);
            Check(RetireFails(delegate{runtime.AssertHistoricalBinding(f.Record,current);}));
        }
        GatewayRecord evolving=f.Witness.Current;evolving.Revision++;evolving.Pending="start";evolving.OperationId=InitializationGeneration;evolving.PossiblyRunning=true;runtime.AssertHistoricalBinding(f.Record,evolving);checks++;
        foreach(string field in new string[]{"installation","source","tree","machine-owner","bundle"})
        {
            string[] fields=f.Record.Fields();if(field=="installation")fields[0]="55555555-5555-4555-8555-555555555555";if(field=="source")fields[2]=new string('f',40);if(field=="tree")fields[3]=new string('f',40);if(field=="machine-owner"){fields[5]="S-1-5-21-1111-2222-3333";fields[6]=fields[5]+"-1004";}if(field=="bundle")fields[24]=new string('f',64);
            GatewayCommittedRecord wrong=new GatewayCommittedRecord(fields,f.Record.Revision,f.Record.Generation);Reject("GW_RUNTIME_KEY_BINDING",delegate{runtime.AssertHistoricalBinding(wrong,f.Witness.Current);});
        }
        foreach(int index in new int[]{1,19,20}){string[] fields=f.Record.Fields();fields[index]=index==19?new string('f',64):"55555555-5555-4555-8555-555555555555";GatewayCommittedRecord wrong=new GatewayCommittedRecord(fields,f.Record.Revision,f.Record.Generation);Reject("GW_RUNTIME_KEY_BINDING",delegate{runtime.AssertHistoricalBinding(wrong,f.Witness.Current);});}
        Reject("GW_RUNTIME_KEY_BINDING",delegate{runtime.AssertHistoricalBinding(new GatewayCommittedRecord(f.Record.Fields(),f.Record.Revision+1,f.Record.Generation),f.Witness.Current);});
        Reject("GW_RUNTIME_KEY_BINDING",delegate{runtime.AssertHistoricalBinding(null,f.Witness.Current);});Reject("GW_RUNTIME_KEY_BINDING",delegate{runtime.AssertHistoricalBinding(f.Record,null);});
        GatewayRuntimeKeyCopyPlan plan=new GatewayRuntimeKeyCopyPlan(pending,InitializationGeneration,bytes);RuntimeCopyBackend backend=new RuntimeCopyBackend();GatewayRuntimeKeyCopy copy=new GatewayRuntimeKeyCopy(plan,backend);copy.Prepare();copy.AssertReady();Check(copy.State=="ready" && backend.Created && !backend.Closed && GatewayImportAttemptLog.Equal(backend.File.ToArray(),bytes));
        int count=backend.Calls.Count;Reject("GW_RUNTIME_KEY_USED",copy.Prepare);Check(count==backend.Calls.Count);copy.Dispose();Check(copy.State=="closed" && backend.Closed);copy.Dispose();Reject("GW_RUNTIME_KEY_COPY_REJECTED",copy.AssertReady);
        for(int fault=1;fault<=count;fault++)
        {
            backend=new RuntimeCopyBackend{FaultAt=fault};copy=new GatewayRuntimeKeyCopy(plan,backend);try{copy.Prepare();copy.AssertReady();throw new Exception("EXPECTED-COPY-FAULT");}catch(OwnerFailure error){Check(error.Message=="GW_RUNTIME_KEY_COPY_BLOCKED" || error.Message=="GW_RUNTIME_KEY_COPY_REJECTED");}
            Check(copy.State=="blocked");int calls=backend.Calls.Count;Reject("GW_RUNTIME_KEY_USED",copy.Prepare);Check(calls==backend.Calls.Count);backend.FaultAt=0;copy.Dispose();Check(backend.Closed);
        }
        foreach(string fault in new string[]{"partial","write-after","drift","verify","not-fresh","collision"})
        {
            backend=new RuntimeCopyBackend();if(fault=="partial")backend.File.Fault="write-partial";if(fault=="write-after")backend.File.Fault="write-after";if(fault=="drift")backend.Drift=true;if(fault=="verify")backend.Bad=true;if(fault=="not-fresh")backend.File.WriteByte(1);if(fault=="collision")backend.Created=true;
            copy=new GatewayRuntimeKeyCopy(plan,backend);Reject("GW_RUNTIME_KEY_COPY_BLOCKED",copy.Prepare);Check(copy.State=="blocked");backend.File.Fault="";copy.Dispose();Check(backend.Closed);
        }
        foreach(string fault in new string[]{"source","bytes","verify","close-before","close-after"})
        {
            backend=new RuntimeCopyBackend();copy=new GatewayRuntimeKeyCopy(plan,backend);copy.Prepare();
            if(fault.StartsWith("close",StringComparison.Ordinal)){if(fault=="close-before")backend.CloseFailures=1;else backend.CloseAfterFailures=1;Check(RetireFails(copy.Dispose));Check(copy.State=="closing");Reject("GW_RUNTIME_KEY_COPY_REJECTED",copy.AssertReady);}
            else{if(fault=="source")backend.Current.Revision++;if(fault=="bytes")backend.File.WriteByte(0);if(fault=="verify")backend.Bad=true;Reject("GW_RUNTIME_KEY_COPY_REJECTED",copy.AssertReady);Check(copy.State=="blocked");}
            copy.Dispose();Check(copy.State=="closed" && backend.Closed);
        }
        foreach(bool after in new bool[]{false,true})
        {
            backend=new RuntimeCopyBackend();if(after)backend.FreshCloseAfterFailures=1;else backend.FreshCloseFailures=1;copy=new GatewayRuntimeKeyCopy(plan,backend);Reject("GW_RUNTIME_KEY_COPY_BLOCKED",copy.Prepare);Check(copy.State=="blocked" && backend.FreshOwned && backend.FreshClosed==after && !backend.Closed);Reject("GW_RUNTIME_KEY_USED",copy.Prepare);
            if(after)backend.FreshCloseAfterFailures=1;else backend.FreshCloseFailures=1;Check(RetireFails(copy.Dispose));Check(copy.State=="closing" && backend.FreshOwned && !backend.Closed);copy.Dispose();Check(copy.State=="closed" && backend.Closed && !backend.FreshOwned && backend.FreshClosed);
        }
        GatewayRecord changed=pending.Copy();changed.Revision++;Reject("GW_KEY_ENVELOPE_BINDING",delegate{new GatewayRuntimeKeyCopyPlan(changed,InitializationGeneration,bytes);});Reject("GW_KEY_ENVELOPE_BINDING",delegate{new GatewayRuntimeKeyCopyPlan(pending,"55555555-5555-4555-8555-555555555555",bytes);});
        foreach(string field in new string[]{"credential","operation","profile"})
        {GatewayRecord drift=pending.Copy();if(field=="credential")drift.Credential[0]^=1;if(field=="operation")drift.OperationId="55555555-5555-4555-8555-555555555555";if(field=="profile")drift.Profile=drift.Profile.Replace("Users","Profiles");Reject("GW_KEY_ENVELOPE_BINDING",delegate{new GatewayRuntimeKeyCopyPlan(drift,InitializationGeneration,bytes);});}
        Reject("GW_RUNTIME_KEY_ARGUMENT",delegate{new GatewayRuntimeKeyCopy(null,new RuntimeCopyBackend());});Reject("GW_RUNTIME_KEY_ARGUMENT",delegate{new GatewayRuntimeKeyCopy(plan,null);});
        backend=new RuntimeCopyBackend();copy=new GatewayRuntimeKeyCopy(plan,backend);int success=0,rejected=0;List<Exception> errors=new List<Exception>();
        using(ManualResetEvent startGate=new ManualResetEvent(false))
        {
            ThreadStart run=delegate{startGate.WaitOne();try{copy.Prepare();Interlocked.Increment(ref success);}catch(OwnerFailure error){if(error.Message=="GW_RUNTIME_KEY_USED")Interlocked.Increment(ref rejected);else lock(errors)errors.Add(error);}catch(Exception error){lock(errors)errors.Add(error);}};
            Thread first=new Thread(run),second=new Thread(run);first.Start();second.Start();startGate.Set();Check(first.Join(5000) && second.Join(5000));
        }
        Check(success==1 && rejected==1 && errors.Count==0);copy.Dispose();
        foreach(bool prepare in new bool[]{false,true})foreach(string close in new string[]{"success","before","after"})
        {
            RuntimeCopyBackend raceBackend=new RuntimeCopyBackend();GatewayRuntimeKeyCopy race=new GatewayRuntimeKeyCopy(plan,raceBackend);if(!prepare)race.Prepare();if(close=="before")raceBackend.CloseFailures=1;if(close=="after")raceBackend.CloseAfterFailures=1;
            using(ManualResetEvent reached=new ManualResetEvent(false))using(ManualResetEvent release=new ManualResetEvent(false))using(ManualResetEvent closeStarted=new ManualResetEvent(false))using(ManualResetEvent closeDone=new ManualResetEvent(false))
            {
                List<Exception> raceErrors=new List<Exception>();raceBackend.OnStep=delegate(string step){if(step=="source-before"){reached.Set();if(!release.WaitOne(5000))throw new IOException("RACE_TIMEOUT");}};
                Thread worker=new Thread(delegate(){try{if(prepare)race.Prepare();else race.AssertReady();}catch(Exception error){lock(raceErrors)raceErrors.Add(error);}});
                Thread closer=new Thread(delegate(){closeStarted.Set();try{race.Dispose();}catch(Exception error){lock(raceErrors)raceErrors.Add(error);}finally{closeDone.Set();}});
                worker.Start();Check(reached.WaitOne(5000));closer.Start();Check(closeStarted.WaitOne(5000));Check(!closeDone.WaitOne(20) && !raceBackend.Closed);release.Set();Check(worker.Join(5000) && closer.Join(5000));Check(raceErrors.Count==(close=="success"?0:1));
            }
            raceBackend.OnStep=null;Check(race.State==(close=="success"?"closed":"closing"));Reject("GW_RUNTIME_KEY_COPY_REJECTED",race.AssertReady);race.Dispose();Check(race.State=="closed" && raceBackend.Closed);
        }
        foreach(int expected in new int[]{0,1,2})
        {
            string[] names=expected==0?new string[0]:expected==1?new string[]{GatewayRuntimeKeyFiles.LockName}:new string[]{GatewayRuntimeKeyFiles.LockName,plan.Envelope.Name};GatewayRuntimeKeyNamespace.Assert(names,plan.Envelope.Name,expected);checks++;
            foreach(string[] invalid in new string[][]{null,new string[]{"unexpected"},new string[]{GatewayRuntimeKeyFiles.LockName,GatewayRuntimeKeyFiles.LockName},new string[]{plan.Envelope.Name},new string[]{GatewayRuntimeKeyFiles.LockName,plan.Envelope.Name,"extra"}})Reject("GW_RUNTIME_KEY_NAMESPACE",delegate{GatewayRuntimeKeyNamespace.Assert(invalid,plan.Envelope.Name,expected);});
        }
        BindingFlags flags=BindingFlags.Public|BindingFlags.NonPublic|BindingFlags.Instance|BindingFlags.Static;
        Type session=typeof(OwnerContext.NativeImportSession),coordinator=session.GetNestedType("PublicationCoordinator",flags),stepEffects=typeof(NativeRetirementBackend).GetNestedType("StepEffects",flags);
        MethodInfo ready=session.GetMethod("AssertRuntimeKeyCopied",flags),closeCopy=session.GetMethod("CloseRuntimeKeyCopy",flags),require=typeof(NativeRetirementBackend).GetMethod("RequireRuntimeKeyCopy",flags),checkCopy=typeof(NativeRetirementBackend).GetMethod("CheckRuntimeKeyCopy",flags);
        Check(PublicationCallOffset(coordinator,"AssertRuntimeKeyCopied",ready)>=0);
        Check(PublicationCallOffset(typeof(GatewayImportPublicationCoordinator),"Run",typeof(IGatewayImportPublicationCoordinator).GetMethod("AssertRuntimeKeyCopied",flags))<PublicationCallOffset(typeof(GatewayImportPublicationCoordinator),"Run",typeof(IGatewayImportPublicationCoordinator).GetMethod("CloseForwardAdmission",flags)));
        int required=PublicationCallOffset(typeof(NativeRetirementBackend),"ExecuteStep",require),runStep=PublicationCallOffset(typeof(NativeRetirementBackend),"ExecuteStep",typeof(GatewayRetirementStep).GetMethod("Run",flags));Check(required>=0 && runStep>required);
        Check(PublicationCallOffset(stepEffects,"Fence",checkCopy)>=0);
        int auth=PublicationCallOffset(typeof(NativeRetirementBackend),"RequireRuntimeKeyCopy",typeof(GatewayRetirementPlan).GetMethod("AuthenticateWitness",flags)),heldCheck=PublicationCallOffset(typeof(NativeRetirementBackend),"RequireRuntimeKeyCopy",checkCopy);Check(auth>=0 && heldCheck>auth);
        int closeOffset=PublicationCallOffset(session,"CloseSources",closeCopy),closeKey=PublicationCallOffset(session,"CloseSources",typeof(GatewayInitializationKey).GetMethod("Dispose",flags));Check(closeOffset>=0 && closeKey>closeOffset);
        Check(PublicationCallOffset(typeof(NativeRetirementBackend),"Dispose",typeof(NativeRetirementBackend).GetMethod("CloseRuntimeKeyReader",flags))>=0);
        Type initialWriter=typeof(NativeRetirementBackend).GetNestedType("InitialWriter",flags);int preparedCopy=PublicationCallOffset(typeof(NativeRetirementBackend),"CreateInitial",require),created=PublicationCallOffset(typeof(NativeRetirementBackend),"CreateInitial",initialWriter.GetMethod("Create",flags));Check(preparedCopy>=0 && created>preparedCopy);Check(PublicationCallOffset(initialWriter,"Fence",checkCopy)>=0);
        Check(typeof(GatewayRuntimeKeyEnvelope).GetMethods(flags).All(m=>m.ReturnType!=typeof(GatewayRecord) && m.Name!="Unprotect"));
        Check(typeof(NativeRuntimeKeyReader).GetMethods(flags).All(m=>m.Name!="CreateNew" && m.Name!="Delete" && m.Name!="Unprotect"));
        foreach(Type type in new Type[]{typeof(NativeRuntimeKeyReader),session.GetNestedType("RuntimeCopyBackend",flags)})
        {Check(type.GetField("freshHandle",flags)!=null && type.GetField("freshStream",flags)!=null && type.GetField("freshDirectory",flags)!=null);Check(PublicationCallOffset(type,"Dispose",type.GetMethod("CloseFreshRead",flags))>=0);}
        // A buffer4096 stream can finish a failed copy during Dispose. Prove
        // the framework behavior on synthetic user-owned temporary files and
        // bind the actual dormant native writer to unbuffered buffer1.
        foreach(int bufferSize in new int[]{1,4096})
        {
            string temporary=Path.Combine(Path.GetTempPath(),"HyperWatch-RuntimeKey-Buffer-"+Guid.NewGuid().ToString("N")+".fixture");byte[] synthetic=Enumerable.Range(1,64).Select(i=>(byte)i).ToArray();
            try{FileStream output=new FileStream(temporary,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.ReadWrite,bufferSize,false);try{output.Write(synthetic,0,synthetic.Length);Check(new FileInfo(temporary).Length==(bufferSize==1?synthetic.Length:0));}finally{output.Dispose();}Check(GatewayImportAttemptLog.Equal(File.ReadAllBytes(temporary),synthetic));}finally{if(File.Exists(temporary))File.Delete(temporary);}
        }
        byte[] writerIl=session.GetNestedType("RuntimeCopyBackend",flags).GetMethod("CreateNew",flags).GetMethodBody().GetILAsByteArray();bool bufferOne=false;
        for(int index=3;index<writerIl.Length-4;index++)if(writerIl[index]==0x73)
        {ConstructorInfo ctor=null;try{ctor=session.Module.ResolveMethod(BitConverter.ToInt32(writerIl,index+1)) as ConstructorInfo;}catch{}if(ctor!=null && ctor.DeclaringType==typeof(FileStream) && writerIl[index-1]==0x16 && writerIl[index-2]==0x17 && writerIl[index-3]==0x19)bufferOne=true;}
        Check(bufferOne);
        Check(GatewayPublicationHold.HoldRoots().Contains(GatewayRuntimeKeyFiles.Root) && GatewayPublicationHold.HoldRoots().Contains(NativeGatewayVhdMountIntent.Root) && GatewayPublicationHold.HoldRoots().Distinct(StringComparer.OrdinalIgnoreCase).Count()==5);
        Check(PublicationCallOffset(typeof(GatewayPublicationHold),"AssertAbsent",typeof(GatewayPublicationHold).GetMethod("HoldRoots",flags))>=0);
        return checks-start;
    }
}
