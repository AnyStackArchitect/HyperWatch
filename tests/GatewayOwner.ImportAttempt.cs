// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private const string ImportDirectoryId="12345678:0000000000000001:0123456789abcdef";
    private const string ImportDiskId="12345678:0000000000000002:0123456789abcdef";
    private const string ImportRegistration="{55555555-5555-4555-8555-555555555555}";
    private sealed class ImportJournalStream : MemoryStream
    {
        internal string Fault="";
        public override void Write(byte[] bytes,int offset,int count)
        {
            if(Fault=="write-before")throw new IOException("SYNTHETIC_WRITE");
            if(Fault=="write-partial"){base.Write(bytes,offset,count/2);throw new IOException("SYNTHETIC_PARTIAL");}
            base.Write(bytes,offset,count);if(Fault=="write-after")throw new IOException("SYNTHETIC_WRITE_AFTER");
        }
        public override int Read(byte[] bytes,int offset,int count)
        {
            if(Fault=="read-before")throw new IOException("SYNTHETIC_READ");if(Fault=="read-zero")return 0;
            int read=base.Read(bytes,offset,count);if(Fault=="read-after")throw new IOException("SYNTHETIC_READ_AFTER");
            if(Fault=="read-tamper" && read>0)bytes[offset]^=1;return read;
        }
    }
    private sealed class ImportAttemptBackend : IGatewayImportAttemptBackend
    {
        internal readonly List<string> Calls=new List<string>();internal readonly ImportJournalStream File=new ImportJournalStream();
        internal GatewayRecord Current=InitializationRecord();internal bool Created,Closed,Drift,CorruptVerify;internal int FaultAt,CloseFailures;
        private void Step(string name){Calls.Add(name);if(FaultAt==Calls.Count)throw new OwnerFailure("GW_TEST_IMPORT_ATTEMPT_FAULT");}
        public void AssertIntent(GatewayImportAttemptPlan plan){Step("intent-before");plan.Assert(Current);Step("intent-after");}
        public Stream CreateNew(GatewayImportAttemptPlan plan){Step("create-before");Created=true;Step("create-after");return File;}
        public void Flush(){Step("flush-before");Step("flush-after");}
        public void Verify(byte[] expected)
        {
            Step("verify-before");if(CorruptVerify)throw new OwnerFailure("GW_TEST_IMPORT_ATTEMPT_VERIFY");Check(GatewayImportAttemptLog.Equal(expected,File.ToArray()));
            if(Drift)Current.Revision++;Step("verify-after");
        }
        public void Dispose(){Step("close-before");if(CloseFailures-->0)throw new OwnerFailure("GW_TEST_IMPORT_ATTEMPT_CLOSE");File.Dispose();Closed=true;Step("close-after");}
    }
    private static GatewayInitializationExchange.Receipt ImportInitializationReceipt()
    {
        using(GatewayInitializationExchange exchange=InitializationExchange(delegate{return 0;}))
        {byte[] frame=exchange.Start();Array.Clear(frame,0,frame.Length);return exchange.Accept(InitializationAck(),0,false);}
    }
    private static void ImportAttemptRun(GatewayImportAttempt attempt)
    {
        attempt.Begin();attempt.RecordStorage(ImportDirectoryId);attempt.BeforeImport();attempt.RecordRegistration(ImportRegistration,ImportDiskId);
        attempt.BeforeInitialization(InitializationGeneration,new string('d',64),new string('e',64));attempt.RecordInitialization(ImportInitializationReceipt());
    }
    private static GatewayImportAttemptFrame[] ImportAttemptFrames()
    {
        List<GatewayImportAttemptFrame> result=new List<GatewayImportAttemptFrame>();GatewayImportAttemptFrame frame=new GatewayImportAttemptFrame {Phase="intent"};result.Add(frame.Copy());
        frame.Phase="reserved";frame.StorageIdentity=ImportDirectoryId;result.Add(frame.Copy());frame.Phase="attempted";result.Add(frame.Copy());
        frame.Phase="registered";frame.Registration=ImportRegistration;frame.DiskIdentity=ImportDiskId;result.Add(frame.Copy());
        frame.Phase="initialize-intent";frame.KeyGeneration=InitializationGeneration;frame.Nonce=new string('d',64);frame.KeyEnvelopeSha256=new string('e',64);result.Add(frame.Copy());
        frame.Phase="initialized";result.Add(frame.Copy());return result.ToArray();
    }
    private static void ImportAttemptCases()
    {
        GatewayRecord record=InitializationRecord();GatewayImportAttemptPlan plan=new GatewayImportAttemptPlan(record);byte[] anchor=plan.Encode();
        Check(plan.Revision==record.Revision && plan.OperationId==record.OperationId && plan.RecordSha256==GatewayImportAttemptPlan.Hash(GatewayRecordCodec.Encode(record)));plan.Assert(record.Copy());checks++;
        foreach(Action<GatewayRecord> drift in new Action<GatewayRecord>[]{delegate(GatewayRecord r){r.Revision++;},delegate(GatewayRecord r){r.Credential=new byte[]{9,8,7};},delegate(GatewayRecord r){r.SourceTree=new string('e',40);},delegate(GatewayRecord r){r.OperationId=InitializationGeneration;},delegate(GatewayRecord r){r.Pending="";r.OperationId="";}})
        {GatewayRecord changed=record.Copy();drift(changed);Reject("GW_IMPORT_ATTEMPT_BINDING",delegate{plan.Assert(changed);});}
        Reject("GW_IMPORT_ATTEMPT_BINDING",delegate{plan.Assert(null);});Reject("GW_IMPORT_ATTEMPT_ARGUMENT",delegate{new GatewayImportAttemptPlan(null);});
        GatewayRecord credentialFixture=record.Copy();credentialFixture.Credential=Encoding.ASCII.GetBytes("SYNTHETIC-ENCRYPTED-WINDOWS-CREDENTIAL-DO-NOT-DUPLICATE");
        Check(!Encoding.UTF8.GetString(new GatewayImportAttemptPlan(credentialFixture).Encode()).Contains("SYNTHETIC-ENCRYPTED"));
        Check(!record.PossiblyRunning && GatewayInspection.Describe(record).PossiblyRunning && !GatewayInspection.Describe(record).SafeForOrdinarySetup);
        ImportAttemptBackend backend=new ImportAttemptBackend();GatewayImportAttempt attempt=new GatewayImportAttempt(record,backend);Check(attempt.State=="new" && !attempt.StopObligation);
        ImportAttemptRun(attempt);Check(attempt.State=="initialized" && attempt.StopObligation && backend.Created && !backend.Closed);
        byte[] complete=backend.File.ToArray();GatewayImportAttemptFrame observed=GatewayImportAttemptLog.Inspect(complete,plan);Check(observed.Phase=="initialized" && observed.StorageIdentity==ImportDirectoryId && observed.Registration==ImportRegistration && observed.DiskIdentity==ImportDiskId && observed.Nonce==new string('d',64));
        int positiveCalls=backend.Calls.Count;Reject("GW_IMPORT_ATTEMPT_USED",attempt.Begin);attempt.Dispose();Check(backend.Closed && attempt.StopObligation && attempt.State=="closed");attempt.Dispose();
        for(int fault=1;fault<=positiveCalls;fault++)
        {
            backend=new ImportAttemptBackend {FaultAt=fault};attempt=new GatewayImportAttempt(record,backend);
            try{ImportAttemptRun(attempt);throw new Exception("EXPECTED_IMPORT_ATTEMPT_FAULT_"+fault);}catch(OwnerFailure){checks++;}
            Check(attempt.State=="blocked");int calls=backend.Calls.Count;Reject("GW_IMPORT_ATTEMPT_USED",attempt.Begin);Check(backend.Calls.Count==calls);
            byte[] saved=backend.File.ToArray();bool obligation=attempt.StopObligation;backend.FaultAt=0;attempt.Dispose();Check(backend.Closed && GatewayImportAttemptLog.Equal(saved,backend.File.ToArray()) && attempt.StopObligation==obligation);
        }
        foreach(string fault in new string[]{"write-before","write-partial","write-after","read-before","read-zero","read-after","read-tamper","verify","drift"})
        {
            backend=new ImportAttemptBackend();attempt=new GatewayImportAttempt(record,backend);attempt.Begin();attempt.RecordStorage(ImportDirectoryId);
            if(fault=="verify")backend.CorruptVerify=true;else if(fault=="drift")backend.Drift=true;else backend.File.Fault=fault;
            try{attempt.BeforeImport();throw new Exception("EXPECTED_IMPORT_ATTEMPT_IO_"+fault);}catch(OwnerFailure){checks++;}catch(IOException){checks++;}
            Check(attempt.State=="blocked" && attempt.StopObligation);backend.File.Fault="";backend.CorruptVerify=false;backend.Drift=false;attempt.Dispose();Check(backend.Closed && attempt.StopObligation);
        }
        backend=new ImportAttemptBackend();attempt=new GatewayImportAttempt(record,backend);attempt.Begin();attempt.RecordStorage(ImportDirectoryId);backend.CloseFailures=1;
        Reject("GW_TEST_IMPORT_ATTEMPT_CLOSE",attempt.Dispose);Check(attempt.State=="closing" && !backend.Closed);Reject("GW_IMPORT_ATTEMPT_CLOSED",attempt.BeforeImport);Check(attempt.StopObligation);attempt.Dispose();Check(backend.Closed);
        // All complete crash prefixes decode, but none supplies Linux stop,
        // successful lifecycle completion, registration or process authority.
        List<int> boundaries=new List<int>();
        using(MemoryStream stream=new MemoryStream())
        {
            GatewayImportAttemptLog log=new GatewayImportAttemptLog(anchor,stream,delegate{});foreach(GatewayImportAttemptFrame frame in ImportAttemptFrames())
            {log.Append(frame);boundaries.Add((int)stream.Length);GatewayImportAttemptFrame prefix=GatewayImportAttemptLog.Inspect(stream.ToArray(),plan);Check(prefix.Phase==frame.Phase);}
            complete=stream.ToArray();
            Reject("GW_IMPORT_ATTEMPT_PHASE",delegate{log.Append(ImportAttemptFrames()[5]);});Reject("GW_IMPORT_ATTEMPT_POISONED",delegate{log.Append(ImportAttemptFrames()[5]);});
        }
        for(int length=0;length<complete.Length;length++)
        {
            byte[] bytes=new byte[length];Buffer.BlockCopy(complete,0,bytes,0,length);
            if(boundaries.Contains(length)){GatewayImportAttemptLog.Inspect(bytes,plan);checks++;}
            else Reject("GW_IMPORT_ATTEMPT_",delegate{GatewayImportAttemptLog.Inspect(bytes,plan);});
        }
        for(int index=0;index<complete.Length;index++)
        {byte[] changed=(byte[])complete.Clone();changed[index]^=128;Reject("GW_IMPORT_ATTEMPT_",delegate{GatewayImportAttemptLog.Inspect(changed,plan);});}
        GatewayRecord stale=record.Copy();stale.Revision++;Reject("GW_IMPORT_ATTEMPT_BINDING",delegate{GatewayImportAttemptLog.Inspect(complete,new GatewayImportAttemptPlan(stale));});
        foreach(byte[] bad in new byte[][]{null,new byte[0],new byte[GatewayImportAttemptLog.MaximumBytes+1],new byte[]{1},Join(complete,new byte[]{0}),Join(complete,complete)})Reject("GW_IMPORT_ATTEMPT_",delegate{GatewayImportAttemptLog.Inspect(bad,plan);});
        foreach(int target in new int[]{0,1,2,3,4,5})
        {
            using(MemoryStream stream=new MemoryStream())
            {
                GatewayImportAttemptLog log=new GatewayImportAttemptLog(anchor,stream,delegate{});GatewayImportAttemptFrame[] frames=ImportAttemptFrames();
                for(int i=0;i<target;i++)log.Append(frames[i]);GatewayImportAttemptFrame bad=frames[target].Copy();bad.StorageIdentity="foreign";
                Reject("GW_",delegate{log.Append(bad);});Reject("GW_IMPORT_ATTEMPT_POISONED",delegate{log.Append(frames[target]);});
            }
        }
        foreach(string invalid in new string[]{"",Guid.Empty.ToString("B"),"{55555555-5555-4555-8555-55555555555G}"})
        {
            backend=new ImportAttemptBackend();attempt=new GatewayImportAttempt(record,backend);attempt.Begin();attempt.RecordStorage(ImportDirectoryId);attempt.BeforeImport();
            Reject("GW_IMPORT_ATTEMPT_REGISTRATION",delegate{attempt.RecordRegistration(invalid,ImportDiskId);});Check(attempt.State=="blocked" && attempt.StopObligation);attempt.Dispose();
        }
        foreach(GatewayInitializationExchange.Receipt invalid in new GatewayInitializationExchange.Receipt[]{null,new GatewayInitializationExchange.Receipt(Binding(),InitializationGeneration,InitializationGeneration,new string('d',64)),new GatewayInitializationExchange.Receipt(Binding(),record.OperationId,InitializationGeneration,new string('e',64))})
        {
            backend=new ImportAttemptBackend();attempt=new GatewayImportAttempt(record,backend);attempt.Begin();attempt.RecordStorage(ImportDirectoryId);attempt.BeforeImport();attempt.RecordRegistration(ImportRegistration,ImportDiskId);attempt.BeforeInitialization(InitializationGeneration,new string('d',64),new string('e',64));
            Reject("GW_IMPORT_ATTEMPT_ACK",delegate{attempt.RecordInitialization(invalid);});Check(attempt.State=="blocked" && attempt.StopObligation);attempt.Dispose();
        }
        backend=new ImportAttemptBackend();attempt=new GatewayImportAttempt(record,backend);Reject("GW_IMPORT_ATTEMPT_CLOSED",attempt.BeforeImport);Check(attempt.State=="blocked" && attempt.StopObligation);int invalidCalls=backend.Calls.Count;Reject("GW_IMPORT_ATTEMPT_USED",attempt.Begin);Check(backend.Calls.Count==invalidCalls);attempt.Dispose();
        Reject("GW_IMPORT_ATTEMPT_STORE",delegate{GatewayImportAttempt.PrepareNative(null);});Reject("GW_IMPORT_ATTEMPT_ARGUMENT",delegate{new GatewayImportAttempt(record,null);});
        using(MemoryStream raw=new MemoryStream())
        {
            GatewayImportAttemptLog log=new GatewayImportAttemptLog(anchor,raw,delegate{});log.Append(ImportAttemptFrames()[0]);byte[] first=raw.ToArray();
            Reject("GW_IMPORT_ATTEMPT_PHASE",delegate{GatewayImportAttemptLog.Inspect(Join(first,first),plan);});
            GatewayImportAttemptFrame foreign=ImportAttemptFrames()[0].Copy();foreign.Phase="stopped";
            Reject("GW_IMPORT_ATTEMPT_PHASE",delegate{GatewayImportAttemptLog.Inspect(ForgeImportFrame(anchor,foreign,false),plan);});
            Reject("GW_IMPORT_ATTEMPT_ENCODING",delegate{GatewayImportAttemptLog.Inspect(ForgeImportFrame(anchor,ImportAttemptFrames()[0],true),plan);});
        }
        backend=new ImportAttemptBackend();attempt=new GatewayImportAttempt(record,backend);int successes=0,rejections=0;List<Exception> threadErrors=new List<Exception>();
        using(ManualResetEvent start=new ManualResetEvent(false))
        {
            ThreadStart work=delegate{start.WaitOne();try{attempt.Begin();Interlocked.Increment(ref successes);}catch(OwnerFailure){Interlocked.Increment(ref rejections);}catch(Exception error){lock(threadErrors)threadErrors.Add(error);}};
            Thread first=new Thread(work),second=new Thread(work);first.Start();second.Start();start.Set();Check(first.Join(5000) && second.Join(5000));
        }
        Check(successes==1 && rejections==1 && threadErrors.Count==0 && attempt.State=="intent" && attempt.StopObligation);
        attempt.Dispose();Reject("GW_IMPORT_ATTEMPT_CLOSED",attempt.BeforeImport);Check(attempt.State=="closed" && attempt.StopObligation);
        backend=new ImportAttemptBackend();attempt=new GatewayImportAttempt(record,backend);attempt.Dispose();Reject("GW_IMPORT_ATTEMPT_CLOSED",attempt.BeforeImport);Check(attempt.State=="closed" && !attempt.StopObligation && !backend.Created);
    }
    private static byte[] ForgeImportFrame(byte[] anchor,GatewayImportAttemptFrame frame,bool noncanonical)
    {
        using(MemoryStream body=new MemoryStream())
        using(BinaryWriter fields=new BinaryWriter(body,new UTF8Encoding(false,true)))
        {
            fields.Write(anchor.Length);fields.Write(anchor);
            if(noncanonical){fields.Write((byte)(128|frame.Phase.Length));fields.Write((byte)0);fields.Write(Encoding.UTF8.GetBytes(frame.Phase));}else fields.Write(frame.Phase);
            foreach(string field in new string[]{frame.StorageIdentity,frame.Registration,frame.DiskIdentity,frame.KeyGeneration,frame.Nonce,frame.KeyEnvelopeSha256})fields.Write(field);
            fields.Flush();byte[] payload=body.ToArray(),digest;using(System.Security.Cryptography.SHA256 hash=System.Security.Cryptography.SHA256.Create())digest=hash.ComputeHash(payload);
            using(MemoryStream output=new MemoryStream())using(BinaryWriter writer=new BinaryWriter(output)){writer.Write(payload.Length);writer.Write(payload);writer.Write(digest);writer.Flush();return output.ToArray();}
        }
    }
    private static byte[] Join(byte[] first,byte[] second)
    {byte[] joined=new byte[first.Length+second.Length];Buffer.BlockCopy(first,0,joined,0,first.Length);Buffer.BlockCopy(second,0,joined,first.Length,second.Length);return joined;}
}
