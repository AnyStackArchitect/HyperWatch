// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private sealed class OriginBackend : IGatewayImportOriginBackend
    {
        internal GatewayRecord Current=InitializationRecord();internal readonly ImportJournalStream File=new ImportJournalStream();internal readonly List<string> Calls=new List<string>();
        internal bool Created,Closed,Drift,VerifyBad;internal int FaultAt,CloseFailures,Reservation;
        internal OriginBackend(byte[] existing){if(existing!=null){File.Write(existing,0,existing.Length);File.Position=0;}}
        private void Step(string name){lock(Calls){Calls.Add(name);if(Calls.Count==FaultAt)throw new Exception("SYNTHETIC-ORIGIN-FAULT");}}
        public void AssertIntent(GatewayImportAttemptPlan plan){Step("intent-before");plan.Assert(Current);Step("intent-after");}
        private void Reserve(){if(Interlocked.CompareExchange(ref Reservation,1,0)!=0)throw new Exception("SYNTHETIC-ORIGIN-RESERVED");}
        public Stream CreateNew(GatewayImportAttemptPlan plan){Step("create-before");Reserve();if(File.Length!=0)throw new Exception("SYNTHETIC-ORIGIN-COLLISION");Created=true;Step("create-after");return File;}
        public byte[] OpenExisting(GatewayImportAttemptPlan plan){Step("open-before");Reserve();byte[] bytes=GatewayImportOriginImage.Read(File);Step("open-after");return bytes;}
        public void Flush(){Step("flush-before");Step("flush-after");}
        public void Verify(byte[] expected){Step("verify-before");if(VerifyBad || !GatewayImportAttemptLog.Equal(GatewayImportOriginImage.Read(File),expected))throw new Exception("SYNTHETIC-ORIGIN-READBACK");if(Drift)Current.Revision++;Step("verify-after");}
        public void Dispose(){if(Closed)return;Step("close-before");if(CloseFailures-->0)throw new Exception("SYNTHETIC-ORIGIN-CLOSE");File.Dispose();Closed=true;Step("close-after");}
    }
    private static void ImportOriginCases()
    {
        GatewayRecord record=InitializationRecord();byte[] canonical=GatewayImportOriginImage.Encode(record),original=GatewayRecordCodec.Encode(record);
        Check(GatewayImportAttemptLog.Equal(original,GatewayRecordCodec.Encode(GatewayImportOriginImage.Decode(canonical))));Check(ContainsBytes(canonical,record.Credential));Check(!ContainsBytes(canonical,InitializationKey()));
        foreach(bool recover in new bool[]{false,true})
        {
            OriginBackend backend=new OriginBackend(recover?canonical:null);GatewayImportOrigin lease=new GatewayImportOrigin(record,backend);
            if(recover)lease.RecoverPending();else lease.Preserve();Check(lease.State==(recover?"recovered":"preserved"));
            GatewayRecord read=lease.ReadOriginal();Check(GatewayImportAttemptLog.Equal(original,GatewayRecordCodec.Encode(read)));read.Credential[0]^=1;Check(GatewayImportAttemptLog.Equal(original,GatewayRecordCodec.Encode(lease.ReadOriginal())));
            Check(backend.Created!=recover && !backend.Closed);int calls=backend.Calls.Count;
            Reject("GW_ORIGIN_USED",lease.Preserve);Reject("GW_ORIGIN_USED",lease.RecoverPending);Check(calls==backend.Calls.Count);lease.Dispose();Check(backend.Closed && lease.State=="closed");
            Reject("GW_ORIGIN_REJECTED",delegate{lease.ReadOriginal();});lease.Dispose();
        }
        foreach(bool recover in new bool[]{false,true})
        {
            OriginBackend positive=new OriginBackend(recover?canonical:null);GatewayImportOrigin successful=new GatewayImportOrigin(record,positive);if(recover)successful.RecoverPending();else successful.Preserve();successful.ReadOriginal();int count=positive.Calls.Count;successful.Dispose();
            for(int fault=1;fault<=count;fault++)
            {
                OriginBackend backend=new OriginBackend(recover?canonical:null){FaultAt=fault};GatewayImportOrigin lease=new GatewayImportOrigin(record,backend);bool failed=false;
                try{if(recover)lease.RecoverPending();else lease.Preserve();lease.ReadOriginal();}catch(OwnerFailure error){Check(error.Message.StartsWith("GW_ORIGIN_",StringComparison.Ordinal));failed=true;}
                Check(failed && lease.State=="blocked");backend.FaultAt=0;Reject("GW_ORIGIN_USED",lease.Preserve);Reject("GW_ORIGIN_USED",lease.RecoverPending);lease.Dispose();Check(backend.Closed);
            }
        }
        foreach(string fault in new string[]{"write-before","write-partial","write-after","read-before","read-zero","read-after","read-tamper","drift","verify","source"})
        {
            OriginBackend backend=new OriginBackend(null);GatewayImportOrigin lease=new GatewayImportOrigin(record,backend);
            if(fault=="drift")backend.Drift=true;else if(fault=="verify")backend.VerifyBad=true;else if(fault=="source")backend.Current.SourceTree=new string('e',40);else backend.File.Fault=fault;
            Reject("GW_ORIGIN_PRESERVE_BLOCKED",lease.Preserve);Check(lease.State=="blocked");backend.File.Fault="";lease.Dispose();Check(backend.Closed);
        }
        foreach(string fault in new string[]{"read-before","read-zero","read-after","read-tamper"})
        {
            OriginBackend backend=new OriginBackend(canonical);backend.File.Fault=fault;GatewayImportOrigin lease=new GatewayImportOrigin(record,backend);Reject("GW_ORIGIN_RECOVERY_BLOCKED",lease.RecoverPending);Check(!backend.Created);backend.File.Fault="";lease.Dispose();
        }
        OriginBackend collision=new OriginBackend(canonical);GatewayImportOrigin wrongCreate=new GatewayImportOrigin(record,collision);Reject("GW_ORIGIN_PRESERVE_BLOCKED",wrongCreate.Preserve);Check(!collision.Created && GatewayImportAttemptLog.Equal(canonical,collision.File.ToArray()));wrongCreate.Dispose();
        foreach(byte[] missing in new byte[][]{null,new byte[0],new byte[65537],Join(canonical,new byte[]{0})})
        {OriginBackend backend=new OriginBackend(missing);GatewayImportOrigin lease=new GatewayImportOrigin(record,backend);Reject("GW_ORIGIN_RECOVERY_BLOCKED",lease.RecoverPending);Check(!backend.Created);lease.Dispose();}
        GatewayRecord foreign=record.Copy();foreign.Revision++;OriginBackend stale=new OriginBackend(GatewayImportOriginImage.Encode(foreign));GatewayImportOrigin staleLease=new GatewayImportOrigin(record,stale);Reject("GW_ORIGIN_RECOVERY_BLOCKED",staleLease.RecoverPending);staleLease.Dispose();
        for(int size=0;size<canonical.Length;size++){byte[] partial=new byte[size];Buffer.BlockCopy(canonical,0,partial,0,size);Reject("GW_",delegate{GatewayImportOriginImage.Decode(partial);});}
        for(int index=0;index<canonical.Length;index++){byte[] corrupt=(byte[])canonical.Clone();corrupt[index]^=128;Reject("GW_",delegate{GatewayImportOriginImage.Decode(corrupt);});}
        foreach(bool after in new bool[]{false,true})
        {
            OriginBackend backend=new OriginBackend(null);GatewayImportOrigin lease=new GatewayImportOrigin(record,backend);lease.Preserve();if(after)backend.FaultAt=backend.Calls.Count+2;else backend.CloseFailures=1;
            try{lease.Dispose();throw new Exception("EXPECTED_ORIGIN_CLOSE");}catch(Exception error){Check(error.Message==(after?"SYNTHETIC-ORIGIN-FAULT":"SYNTHETIC-ORIGIN-CLOSE"));}
            Check(lease.State=="closing" && backend.Closed==after);Reject("GW_ORIGIN_REJECTED",delegate{lease.ReadOriginal();});backend.FaultAt=0;lease.Dispose();Check(lease.State=="closed" && backend.Closed);
        }
        OriginBackend shared=new OriginBackend(null);GatewayImportOrigin first=new GatewayImportOrigin(record,shared),second=new GatewayImportOrigin(record,shared);int successes=0,rejected=0;List<Exception> errors=new List<Exception>();
        using(ManualResetEvent start=new ManualResetEvent(false))
        {
            ThreadStart a=delegate{start.WaitOne();try{first.Preserve();Interlocked.Increment(ref successes);}catch(OwnerFailure){Interlocked.Increment(ref rejected);}catch(Exception e){lock(errors)errors.Add(e);}};
            ThreadStart b=delegate{start.WaitOne();try{second.Preserve();Interlocked.Increment(ref successes);}catch(OwnerFailure){Interlocked.Increment(ref rejected);}catch(Exception e){lock(errors)errors.Add(e);}};
            Thread one=new Thread(a),two=new Thread(b);one.Start();two.Start();start.Set();Check(one.Join(5000) && two.Join(5000));
        }
        Check(successes==1 && rejected==1 && errors.Count==0);Check(GatewayImportAttemptLog.Equal(canonical,shared.File.ToArray()));first.Dispose();second.Dispose();
        foreach(long expected in new long[]{record.Revision,record.Revision+1,-1})Reject("GW_STATE_IMPORT_PUBLICATION_REQUIRED",delegate{GatewayOrdinaryStoreWrite.AssertCurrent(record,expected);});
        GatewayRecord ordinary=record.Copy();ordinary.Pending="";ordinary.OperationId="";GatewayOrdinaryStoreWrite.AssertCurrent(ordinary,ordinary.Revision);checks++;Reject("GW_STATE_REVISION",delegate{GatewayOrdinaryStoreWrite.AssertCurrent(ordinary,ordinary.Revision+1);});
        GatewayInspectionResult hold=GatewayInspection.RetainedOrigin();Check(!hold.SafeForOrdinarySetup && hold.PossiblyRunning && !hold.NativeQualified && !hold.LifecycleIntegrated && hold.State=="reconciliation-required");
        Reject("GW_ORIGIN_STORE",delegate{GatewayImportOrigin.OpenNative(null);});Reject("GW_ORIGIN_ARGUMENT",delegate{new GatewayImportOrigin(record,null);});Reject("GW_ORIGIN_ARGUMENT",delegate{GatewayImportOriginImage.Encode(null);});
    }
}
