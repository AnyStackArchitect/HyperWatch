// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.Threading;
using System.Security.Cryptography;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private sealed class PublicationRecoveryCrypto : IImportTransitionCrypto
    {
        internal int Protects,Unprotects;internal string Fault="";internal readonly List<byte[]> Clear=new List<byte[]>();
        public byte[] Protect(byte[] bytes,byte[] entropy)
        {Protects++;byte[] signed=Join(entropy,bytes);using(SHA256 h=SHA256.Create())return Join(h.ComputeHash(signed),bytes);}
        public byte[] Unprotect(byte[] bytes,byte[] entropy)
        {
            Unprotects++;if(Fault=="throw" || bytes.Length<33)throw new Exception("SYNTHETIC-AUTH");byte[] value=new byte[bytes.Length-32];Buffer.BlockCopy(bytes,32,value,0,value.Length);
            using(SHA256 h=SHA256.Create()){byte[] expected=h.ComputeHash(Join(entropy,value));for(int i=0;i<32;i++)if(bytes[i]!=expected[i])throw new Exception("SYNTHETIC-AUTH");}
            if(Fault=="null")return null;if(Fault=="big")value=new byte[4097];if(Fault=="wrong")value[0]^=1;Clear.Add(value);return value;
        }
        internal void Cleared(){foreach(byte[] value in Clear)Check(Array.TrueForAll(value,delegate(byte b){return b==0;}));}
    }
    private sealed class PublicationRecoveryBackend : IImportPublicationRecoveryBackend
    {
        internal const string Directory="12345678:0000000000000010:0123456789abcdef",MainDirectory="12345678:0000000000000020:0123456789abcdef",Staged="12345678:0000000000000001:0123456789abcdef",Before="12345678:0000000000000002:1123456789abcdef",After="12345678:0000000000000001:1123456789abcdef";
        internal readonly TransitionBackend Evidence=new TransitionBackend(null);internal GatewayImportTransitionPlan Plan;internal readonly PublicationRecoveryCrypto Crypto=new PublicationRecoveryCrypto();
        internal string Image=new string('e',64),DirectoryId=Directory,MainDirectoryId=MainDirectory,MainId=Before,StageId=Staged;
        internal byte[] Main,Stage,Wal;internal bool Closed;internal int Captures,Calls,FaultAt,DriftAt,CloseFailures,CloseAfterFailures;internal Action Drift;internal ManualResetEvent Entered,Release;
        internal PublicationRecoveryBackend(bool replaced)
        {Plan=Evidence.Capture();Main=GatewayRecordCodec.Encode(replaced?Plan.Completed:Plan.Original);Stage=replaced?null:GatewayRecordCodec.Encode(Plan.Completed);StageId=replaced?null:Staged;MainId=replaced?After:Before;Wal=Seal(Record());}
        internal GatewayPublicationAuthorizationRecord Record()
        {return new GatewayPublicationAuthorizationRecord(Plan.Digest,Plan.StopDigest,Image,"11111111-1111-4111-8111-111111111111",Directory,Staged,Before,MainDirectory,GatewayImportAttemptPlan.Hash(GatewayRecordCodec.Encode(Plan.Original)),GatewayImportAttemptPlan.Hash(GatewayRecordCodec.Encode(Plan.Completed)),1);}
        internal byte[] Seal(GatewayPublicationAuthorizationRecord r){return Crypto.Protect(r.Encode(),GatewayPublicationAuthorization.Entropy(Plan.Digest));}
        private void Step(){Calls++;if(Calls==FaultAt)throw new Exception("SYNTHETIC-RECOVERY-FAULT");}
        public GatewayPublicationRecoverySnapshot Capture()
        {
            if(Closed)throw new Exception("CLOSED");Step();if(++Captures==DriftAt && Drift!=null)Drift();
            if(Entered!=null){Entered.Set();if(!Release.WaitOne(5000))throw new Exception("RECOVERY_TEST_TIMEOUT");}
            GatewayPublicationRecoverySnapshot s=new GatewayPublicationRecoverySnapshot(Plan,Image,DirectoryId,MainDirectoryId,MainId,Main,StageId,Stage,Wal);Step();return s;
        }
        public void Dispose(){if(Closed)return;Step();if(CloseFailures-->0)throw new Exception("SYNTHETIC-CLOSE");Closed=true;Step();if(CloseAfterFailures-->0)throw new Exception("SYNTHETIC-CLOSE-AFTER");}
    }
    private static void RecoveryBlocked(PublicationRecoveryBackend b)
    {
        GatewayPublicationRecovery lease=new GatewayPublicationRecovery(b,b.Crypto);int seals=b.Crypto.Protects;Reject("GW_PUBLICATION_RECOVERY_BLOCKED",lease.Recover);Check(b.Crypto.Protects==seals);Reject("GW_PUBLICATION_RECOVERY_USED",lease.Recover);b.FaultAt=0;lease.Dispose();b.Crypto.Cleared();
    }
    private static void PublicationRecoveryCases()
    {
        foreach(bool replaced in new bool[]{false,true})
        {
            PublicationRecoveryBackend b=new PublicationRecoveryBackend(replaced);GatewayPublicationRecovery lease=new GatewayPublicationRecovery(b,b.Crypto);int seals=b.Crypto.Protects;lease.Recover();Check(lease.Classification==(replaced?"replaced-uncommitted-hold":"pending-authorized-hold") && b.Crypto.Protects==seals);int boundaries=b.Calls;
            Reject("GW_PUBLICATION_RECOVERY_USED",lease.Recover);lease.Dispose();b.Crypto.Cleared();Check(b.Closed);Reject("GW_PUBLICATION_RECOVERY_BLOCKED",delegate{string ignored=lease.Classification;});
            for(int fault=1;fault<=boundaries;fault++)
            {PublicationRecoveryBackend f=new PublicationRecoveryBackend(replaced){FaultAt=fault};GatewayPublicationRecovery r=new GatewayPublicationRecovery(f,f.Crypto);bool failed=false;try{r.Recover();string ignored=r.Classification;}catch(OwnerFailure){failed=true;}Check(failed);f.FaultAt=0;r.Dispose();f.Crypto.Cleared();}
        }
        PublicationRecoveryBackend fixture=new PublicationRecoveryBackend(false);byte[] wire=fixture.Record().Encode();
        using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s,new System.Text.UTF8Encoding(false,true)))
        {
            w.Write("HyperWatch/AUTHORIZED-REPLACE-ATTEMPT/1.3.7/schema9");foreach(string value in new string[]{fixture.Plan.Digest,fixture.Plan.StopDigest,fixture.Image,"11111111-1111-4111-8111-111111111111",PublicationRecoveryBackend.Directory,PublicationRecoveryBackend.Staged,PublicationRecoveryBackend.Before,PublicationRecoveryBackend.MainDirectory,GatewayImportAttemptPlan.Hash(GatewayRecordCodec.Encode(fixture.Plan.Original)),GatewayImportAttemptPlan.Hash(GatewayRecordCodec.Encode(fixture.Plan.Completed))})w.Write(value);w.Write(1L);w.Flush();Check(GatewayImportAttemptLog.Equal(wire,s.ToArray()));
        }
        Check(GatewayImportAttemptLog.Equal(GatewayPublicationAuthorizationRecord.Decode(wire).Encode(),wire));Check(!ContainsBytes(wire,fixture.Plan.Original.Credential) && !ContainsBytes(wire,InitializationKey()));
        foreach(int index in new int[]{0,1,wire.Length-1}){byte[] wrong=(byte[])wire.Clone();wrong[index]^=0x80;bool failed=false;try{GatewayPublicationAuthorizationRecord.Decode(wrong);}catch{failed=true;}Check(failed);}
        for(int size=0;size<wire.Length;size++){bool failed=false;try{GatewayPublicationAuthorizationRecord.Decode(new ArraySegment<byte>(wire,0,size).ToArray());}catch{failed=true;}Check(failed);}
        foreach(byte[] invalid in new byte[][]{null,new byte[4097],Join(wire,new byte[]{0}),new byte[]{0xff,0xff,0xff,0xff,0x7f}}){bool failed=false;try{GatewayPublicationAuthorizationRecord.Decode(invalid);}catch{failed=true;}Check(failed);}
        foreach(string field in new string[]{"uuid","digest","duplicate","volume","zero","negative"})
        {
            GatewayPublicationAuthorizationRecord value=fixture.Record();bool failed=false;
            try{new GatewayPublicationAuthorizationRecord(field=="digest"?new string('A',64):value.PlanDigest,value.StopDigest,value.PreparedImage,field=="uuid"?"11111111-1111-4111-8111-11111111111A":value.Attempt,value.DirectoryId,field=="duplicate"?value.DirectoryId:field=="volume"?"87654321:0000000000000001:0123456789abcdef":value.StageId,value.TargetId,value.MainDirectoryId,value.BeforeSha256,value.AfterSha256,field=="zero"?0:field=="negative"?-1:1);}catch{failed=true;}Check(failed);
        }
        foreach(string field in new string[]{"null-main","big-main","null-wal","big-wal","absent-id","absent-bytes","bad-id","bad-image"})
        {
            bool failed=false;try{new GatewayPublicationRecoverySnapshot(fixture.Plan,field=="bad-image"?"":fixture.Image,field=="bad-id"?"":fixture.DirectoryId,fixture.MainDirectoryId,fixture.MainId,field=="null-main"?null:field=="big-main"?new byte[32769]:fixture.Main,field=="absent-id"?null:fixture.StageId,field=="absent-bytes"?null:fixture.Stage,field=="null-wal"?null:field=="big-wal"?new byte[16321]:fixture.Wal);}catch{failed=true;}Check(failed);
        }
        PublicationRecoveryBackend foreignSource=new PublicationRecoveryBackend(false);foreignSource.Plan=new GatewayImportTransitionPlan(foreignSource.Evidence.Pending,foreignSource.Evidence.History,foreignSource.Evidence.Envelope,new GatewayBuildIdentity(foreignSource.Evidence.Pending.SourceCommit,foreignSource.Evidence.Pending.SourceTree,new string('d',64)));RecoveryBlocked(foreignSource);
        byte[] cipher=fixture.Wal;
        for(int i=0;i<cipher.Length;i++){PublicationRecoveryBackend b=new PublicationRecoveryBackend(false);b.Wal=(byte[])cipher.Clone();b.Wal[i]^=1;RecoveryBlocked(b);}
        for(int n=0;n<cipher.Length;n++){PublicationRecoveryBackend b=new PublicationRecoveryBackend(false);b.Wal=new ArraySegment<byte>(cipher,0,n).ToArray();RecoveryBlocked(b);}
        foreach(bool replaced in new bool[]{false,true})foreach(string field in new string[]{"main","main-id","main-root","publication-root","image","missing-stage","extra-stage","stage-bytes","stage-id","plan","stop","prepared","before-hash","after-hash","wal-directory","wal-target","wal-stage","wal-main"})
        {
            PublicationRecoveryBackend b=new PublicationRecoveryBackend(replaced);GatewayPublicationAuthorizationRecord r=b.Record();
            if(field=="main")b.Main[0]^=1;if(field=="main-id")b.MainId=PublicationRecoveryBackend.Directory;if(field=="main-root")b.MainDirectoryId=PublicationRecoveryBackend.Directory;if(field=="publication-root")b.DirectoryId=PublicationRecoveryBackend.MainDirectory;if(field=="image")b.Image=new string('d',64);
            if(field=="missing-stage"){if(replaced){b.MainId=PublicationRecoveryBackend.Before;}else{b.Stage=null;b.StageId=null;}}
            if(field=="extra-stage"){b.Stage=GatewayRecordCodec.Encode(b.Plan.Completed);b.StageId=PublicationRecoveryBackend.Staged;if(!replaced)b.Stage[0]^=1;}
            if(field=="stage-bytes"){b.Stage=GatewayRecordCodec.Encode(b.Plan.Original);b.StageId=PublicationRecoveryBackend.Staged;}
            if(field=="stage-id"){b.Stage=GatewayRecordCodec.Encode(b.Plan.Completed);b.StageId=PublicationRecoveryBackend.Before;}
            if(field.StartsWith("wal-",StringComparison.Ordinal) || field=="plan" || field=="stop" || field=="prepared" || field.EndsWith("-hash",StringComparison.Ordinal))
            {
                string other="12345678:0000000000000030:0123456789abcdef";
                b.Wal=b.Seal(new GatewayPublicationAuthorizationRecord(field=="plan"?new string('d',64):r.PlanDigest,field=="stop"?new string('d',64):r.StopDigest,field=="prepared"?new string('d',64):r.PreparedImage,r.Attempt,field=="wal-directory"?other:r.DirectoryId,field=="wal-stage"?other:r.StageId,field=="wal-target"?other:r.TargetId,field=="wal-main"?other:r.MainDirectoryId,field=="before-hash"?new string('d',64):r.BeforeSha256,field=="after-hash"?new string('d',64):r.AfterSha256,1));
            }
            RecoveryBlocked(b);
        }
        foreach(string fault in new string[]{"throw","null","big","wrong"}){PublicationRecoveryBackend b=new PublicationRecoveryBackend(false);b.Crypto.Fault=fault;RecoveryBlocked(b);}
        foreach(string field in new string[]{"main","wal","stage","identity","image"})foreach(int at in new int[]{2,3,4,5})
        {
            PublicationRecoveryBackend b=new PublicationRecoveryBackend(false){DriftAt=at};b.Drift=delegate{if(field=="main")b.Main[0]^=1;if(field=="wal")b.Wal[0]^=1;if(field=="stage")b.Stage[0]^=1;if(field=="identity")b.MainId=PublicationRecoveryBackend.Directory;if(field=="image")b.Image=new string('d',64);};
            GatewayPublicationRecovery r=new GatewayPublicationRecovery(b,b.Crypto);bool failed=false;try{r.Recover();string ignored=r.Classification;}catch(OwnerFailure){failed=true;}Check(failed);r.Dispose();b.Crypto.Cleared();
        }
        PublicationRecoveryBackend copy=new PublicationRecoveryBackend(false);GatewayPublicationRecoverySnapshot snap=copy.Capture();byte[] main=snap.Main,stage=snap.Stage,wal=snap.Wal;main[0]^=1;stage[0]^=1;wal[0]^=1;snap.AssertSame(copy.Capture());checks++;
        foreach(bool after in new bool[]{false,true})
        {
            PublicationRecoveryBackend b=new PublicationRecoveryBackend(false);GatewayPublicationRecovery r=new GatewayPublicationRecovery(b,b.Crypto);r.Recover();if(after)b.CloseAfterFailures=1;else b.CloseFailures=1;bool failed=false;try{r.Dispose();}catch{failed=true;}Check(failed);Reject("GW_PUBLICATION_RECOVERY_BLOCKED",delegate{string ignored=r.Classification;});r.Dispose();Check(b.Closed);b.Crypto.Cleared();
        }
        PublicationRecoveryBackend race=new PublicationRecoveryBackend(false);GatewayPublicationRecovery shared=new GatewayPublicationRecovery(race,race.Crypto);int successes=0,rejections=0;Exception raceError=null;
        using(ManualResetEvent start=new ManualResetEvent(false))
        {
            ThreadStart action=delegate{start.WaitOne();try{shared.Recover();Interlocked.Increment(ref successes);}catch(OwnerFailure e){if(e.Message=="GW_PUBLICATION_RECOVERY_USED")Interlocked.Increment(ref rejections);else raceError=e;}catch(Exception e){raceError=e;}};
            Thread a=new Thread(action),b=new Thread(action);a.Start();b.Start();start.Set();Check(a.Join(5000) && b.Join(5000) && raceError==null && successes==1 && rejections==1);shared.Dispose();race.Crypto.Cleared();
        }
        using(ManualResetEvent entered=new ManualResetEvent(false))using(ManualResetEvent release=new ManualResetEvent(false))using(ManualResetEvent done=new ManualResetEvent(false))
        {
            PublicationRecoveryBackend b=new PublicationRecoveryBackend(false){Entered=entered,Release=release};GatewayPublicationRecovery r=new GatewayPublicationRecovery(b,b.Crypto);Exception error=null;
            Thread reader=new Thread(delegate(){try{r.Recover();}catch(Exception e){error=e;}});reader.Start();Check(entered.WaitOne(5000));Thread closer=new Thread(delegate(){try{r.Dispose();}catch(Exception e){error=e;}finally{done.Set();}});closer.Start();Check(!done.WaitOne(20));release.Set();Check(reader.Join(5000) && closer.Join(5000) && error==null && b.Closed);b.Crypto.Cleared();
        }
    }
}
