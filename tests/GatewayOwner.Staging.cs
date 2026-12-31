// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private sealed class StageBackend : IGatewayStageBackend
    {
        internal readonly List<string> Calls=new List<string>();
        internal readonly Dictionary<string,StageFile> Files=new Dictionary<string,StageFile>();
        internal string Fail="";internal bool Created,Published,Closed,Collision,Journal,PublishIntent,Outcome;
        internal BundleSource Staged,Final;internal int CloseFailures;internal Action Begun;
        private void Step(string name){Calls.Add(name);if(Fail==name)throw new OwnerFailure("GW_TEST_STAGE_"+name);}
        public void Begin(GatewayStagePlan plan){Step("begin");Check(plan.Commit==Binding().SourceCommit);Journal=true;if(Begun!=null)Begun();}
        public void CreateDirectory(){Check(Journal);Step("create");Created=true;Step("created");}
        public IGatewayStageFile CreateFile(string name)
        {Check(Created);Step("file-"+name);Check(!Files.ContainsKey(name));StageFile file=new StageFile {Parent=this,Name=name};Files.Add(name,file);return file;}
        private BundleSource Snapshot()
        {
            BundleSource source=new BundleSource();foreach(KeyValuePair<string,StageFile> entry in Files){Check(entry.Value.Closed && entry.Value.Flushed);source.Files.Add(entry.Key,new BundleFile {Bytes=entry.Value.Bytes.ToArray()});}return source;
        }
        public IGatewayBundleSource OpenStaged()
        {
            Step("staged");Staged=Snapshot();if(Fail=="tamper")Staged.Files["rootfs.tar"].Bytes[0]^=1;
            if(Fail=="readback-close")Staged.Files["licenses.txt"].CloseFailures=1;return Staged;
        }
        public void RecordSealed(){Check(Staged!=null && !Staged.Closed);Step("sealed");}
        public void RecordPublishIntent(){Check(Staged.Closed);Step("publish-intent");PublishIntent=true;}
        public void Publish(){Check(PublishIntent && Staged.Closed);Step("publish");if(Collision)throw new OwnerFailure("GW_TEST_STAGE_COLLISION");Published=true;Step("moved");}
        public IGatewayBundleSource OpenPublished()
        {Check(Published);Step("final");Final=Snapshot();if(Fail=="final-tamper")Final.Files["rootfs.tar"].Bytes[0]^=1;return Final;}
        public void RecordPublished(){Check(Published && Final!=null && !Final.Closed);Step("published");Outcome=true;}
        public void Dispose(){Step("dispose");if(CloseFailures-->0)throw new OwnerFailure("GW_TEST_STAGE_BACKEND_CLOSE");Closed=true;}
    }
    private sealed class StageFile : IGatewayStageFile
    {
        internal StageBackend Parent;internal string Name;internal readonly MemoryStream Bytes=new MemoryStream();internal bool Flushed,Closed;internal int CloseFailures;
        public Stream Output{get{return Bytes;}}
        public void FlushAndCheck(long bytes){Parent.Calls.Add("flush-"+Name);if(Parent.Fail=="flush")throw new OwnerFailure("GW_TEST_STAGE_FLUSH");Check(Bytes.Length==bytes);Flushed=true;}
        public void Dispose(){Parent.Calls.Add("close-"+Name);if(CloseFailures-->0 || Parent.Fail=="writer-close")throw new OwnerFailure("GW_TEST_STAGE_WRITER_CLOSE");Closed=true;}
    }
    private static GatewayStagePlan StagePlan(GatewayRecord record)
    {return new GatewayStagePlan(record,"44444444-4444-4444-8444-444444444444");}
    private sealed class StageJournalStream : MemoryStream
    {
        internal string Fault="";
        public override void Write(byte[] buffer,int offset,int count)
        {if(Fault=="write-before")throw new IOException("synthetic-before");base.Write(buffer,offset,count);if(Fault=="write-after")throw new IOException("synthetic-after");}
        public override int Read(byte[] buffer,int offset,int count)
        {if(Fault=="read-eof")return 0;return base.Read(buffer,offset,count);}
        internal void DurableFlush()
        {
            if(Fault=="flush")throw new IOException("synthetic-flush");
            if(Fault=="corrupt"){long position=Position;Position=0;base.Write(new byte[]{0xff},0,1);Position=position;}
        }
    }
    private static void StageJournalCases(GatewayRecord record)
    {
        string identity="12345678:0000000000000001:0123456789abcdef";
        string[] phases={"reserved","created","sealed","publish-intent","published"};
        using(StageJournalStream file=new StageJournalStream())
        {
            GatewayStageLog log=new GatewayStageLog(StagePlan(record),file,file.DurableFlush);
            Reject("GW_STAGE_JOURNAL_PHASE",delegate {log.Append("published",identity);});Check(file.Length==0);
            for(int i=0;i<phases.Length;i++)log.Append(phases[i],i==0?"":identity);
            file.Position=0;using(BinaryReader reader=new BinaryReader(file,System.Text.Encoding.UTF8,true))
            {
                foreach(string phase in phases)
                {
                    Check(reader.ReadInt32()==0x48575331 && reader.ReadInt32()==1 && reader.ReadString()=="1.3.7" && reader.ReadInt32()==9);
                    Check(reader.ReadString()==record.InstallationId && reader.ReadString()==StagePlan(record).OperationId && reader.ReadString()==record.MachineSid);
                    Check(reader.ReadString()==record.SourceCommit && reader.ReadString()==record.SourceTree && reader.ReadString()==record.BundleSha256);
                    Check(reader.ReadString()==phase && reader.ReadString()==(phase=="reserved"?"":identity));
                }
                Check(file.Position==file.Length && file.Length<=8192);
            }
            Reject("GW_STAGE_JOURNAL_NOT_FRESH",delegate {new GatewayStageLog(StagePlan(record),file,file.DurableFlush);});
            Reject("GW_STAGE_JOURNAL_PHASE",delegate {log.Append("published",identity);});
        }
        foreach(string fault in new string[] {"write-before","write-after","flush","corrupt","read-eof"})
        for(int failedAt=0;failedAt<phases.Length;failedAt++)
        using(StageJournalStream file=new StageJournalStream())
        {
            GatewayStageLog log=new GatewayStageLog(StagePlan(record),file,file.DurableFlush);
            for(int i=0;i<failedAt;i++)log.Append(phases[i],i==0?"":identity);
            file.Fault=fault;
            try{log.Append(phases[failedAt],failedAt==0?"":identity);throw new Exception("EXPECTED_STAGE_LOG_FAILURE");}
            catch(OwnerFailure){checks++;}catch(IOException){checks++;}
            byte[] retained=file.ToArray();file.Fault="";
            Reject("GW_STAGE_JOURNAL_POISONED",delegate {log.Append(phases[failedAt],failedAt==0?"":identity);});
            Check(Convert.ToBase64String(retained)==Convert.ToBase64String(file.ToArray()));
        }
        using(StageJournalStream file=new StageJournalStream())
        {
            GatewayStageLog log=new GatewayStageLog(StagePlan(record),file,file.DurableFlush);log.Append("reserved","");log.Append("created",identity);long before=file.Length;
            Reject("GW_STAGE_DIRECTORY_DRIFT",delegate {log.Append("sealed","12345678:0000000000000002:0123456789abcdef");});Check(file.Length==before);
        }
    }
    private sealed class StageRecoveryFake : IGatewayStageRecovery
    {
        internal readonly List<string> Calls=new List<string>(),Journals=new List<string>(),Bundles=new List<string>();
        internal byte[] Bytes;internal string Fail="";
        private void Step(string phase){Calls.Add(phase);if(Fail==phase)throw new OwnerFailure("GW_TEST_RECOVERY_"+phase);}
        public void AcquireExclusive(){Step("lock");}
        public IEnumerable<string> JournalNames(){Check(Calls[0]=="lock");Step("journals");return Journals;}
        public byte[] ReadJournal(string name){Step("read");return Bytes;}
        public void VerifyPublished(GatewayStageHistory history){Check(history.Phase=="published");Step("verify");}
        public IEnumerable<string> BundleNames(){Step("bundles");return Bundles;}
    }
    private static void StageRecoveryCases(GatewayRecord record,GatewayBuildIdentity build,byte[] complete)
    {
        string journal=record.InstallationId+"."+StagePlan(record).OperationId+".state";
        Func<StageRecoveryFake> fixture=delegate {StageRecoveryFake fake=new StageRecoveryFake {Bytes=complete};fake.Journals.Add(journal);fake.Bundles.Add(".staging.lock");fake.Bundles.Add(record.BundleSha256);return fake;};
        StageRecoveryFake good=fixture();HashSet<string> existing=GatewayStageRecovery.Check(good,build,record.MachineSid);Check(existing.Count==1 && existing.Contains(record.BundleSha256));
        Check(String.Join(",",good.Calls.ToArray())=="lock,journals,read,verify,bundles");
        StageRecoveryFake empty=new StageRecoveryFake();empty.Bundles.Add(".staging.lock");GatewayStageRecovery.Check(empty,build,record.MachineSid);Check(!empty.Calls.Contains("read") && !empty.Calls.Contains("verify"));
        foreach(string fault in new string[]{"lock","journals","read","verify","bundles"})
        {StageRecoveryFake fake=fixture();fake.Fail=fault;Reject("GW_TEST_RECOVERY_"+fault,delegate {GatewayStageRecovery.Check(fake,build,record.MachineSid);});Check(fake.Calls[fake.Calls.Count-1]==fault);}
        foreach(string name in new string[]{"../escape.state","foreign.state",journal.ToUpperInvariant(),"",null})
        {StageRecoveryFake fake=fixture();fake.Journals[0]=name;Reject("GW_STAGE_HISTORY_NAMESPACE",delegate {GatewayStageRecovery.Check(fake,build,record.MachineSid);});Check(!fake.Calls.Contains("read"));}
        StageRecoveryFake duplicate=fixture();duplicate.Journals.Add(journal);Reject("GW_STAGE_HISTORY_NAMESPACE",delegate {GatewayStageRecovery.Check(duplicate,build,record.MachineSid);});
        foreach(string name in new string[]{"stage-44444444-4444-4444-8444-444444444444",new string('f',64),"unexpected"})
        {StageRecoveryFake fake=fixture();fake.Bundles.Add(name);Reject("GW_STAGE_RECONCILIATION_REQUIRED",delegate {GatewayStageRecovery.Check(fake,build,record.MachineSid);});}
        foreach(string missing in new string[]{".staging.lock",record.BundleSha256})
        {StageRecoveryFake fake=fixture();fake.Bundles.Remove(missing);Reject("GW_STAGE_RECONCILIATION_REQUIRED",delegate {GatewayStageRecovery.Check(fake,build,record.MachineSid);});}
        StageRecoveryFake repeated=fixture();repeated.Bundles.Add(record.BundleSha256);Reject("GW_STAGE_HISTORY_NAMESPACE",delegate {GatewayStageRecovery.Check(repeated,build,record.MachineSid);});
        StageRecoveryFake foreign=fixture();Reject("GW_STAGE_HISTORY_BINDING",delegate {GatewayStageRecovery.Check(foreign,new GatewayBuildIdentity(build.Commit,new string('f',40),build.SupervisorSha256),record.MachineSid);});Check(!foreign.Calls.Contains("verify"));
        using(MemoryStream file=new MemoryStream())
        {new GatewayStageLog(StagePlan(record),file,delegate {}).Append("reserved","");StageRecoveryFake partial=fixture();partial.Bytes=file.ToArray();Reject("GW_STAGE_RECONCILIATION_REQUIRED",delegate {GatewayStageRecovery.Check(partial,build,record.MachineSid);});Check(!partial.Calls.Contains("verify") && !partial.Calls.Contains("bundles"));}
    }
    private static void StageHistoryCases(GatewayRecord record,GatewayBuildIdentity build)
    {
        string identity="12345678:0000000000000001:0123456789abcdef";
        string[] phases={"reserved","created","sealed","publish-intent","published"};
        List<int> boundaries=new List<int>();byte[] complete;
        using(MemoryStream file=new MemoryStream())
        {
            GatewayStageLog log=new GatewayStageLog(StagePlan(record),file,delegate {});
            for(int i=0;i<phases.Length;i++)
            {
                log.Append(phases[i],i==0?"":identity);boundaries.Add((int)file.Length);
                GatewayStageHistory history=GatewayStageHistory.Inspect(file.ToArray());
                Check(history.Frames==i+1 && history.Phase==phases[i] && history.Plan.Commit==record.SourceCommit && history.Plan.Digest==record.BundleSha256);
                if(i<4)Reject("GW_STAGE_RECONCILIATION_REQUIRED",delegate {history.AssertPublished(build,record.MachineSid);});
                else
                {
                    history.AssertPublished(build,record.MachineSid);checks++;
                    Reject("GW_STAGE_HISTORY_BINDING",delegate {history.AssertPublished(new GatewayBuildIdentity(new string('f',40),build.Tree,build.SupervisorSha256),record.MachineSid);});
                    Reject("GW_STAGE_HISTORY_BINDING",delegate {history.AssertPublished(build,"S-1-5-21-9999-8888-7777");});
                }
            }
            complete=file.ToArray();
        }
        StageRecoveryCases(record,build,complete);
        Reject("GW_STAGE_HISTORY_BOUNDS",delegate {GatewayStageHistory.Inspect(null);});
        Reject("GW_STAGE_HISTORY_BOUNDS",delegate {GatewayStageHistory.Inspect(new byte[0]);});
        Reject("GW_STAGE_HISTORY_BOUNDS",delegate {GatewayStageHistory.Inspect(new byte[8193]);});
        for(int length=1;length<complete.Length;length++)
        {
            byte[] prefix=new byte[length];Array.Copy(complete,prefix,length);
            if(boundaries.Contains(length)){GatewayStageHistory history=GatewayStageHistory.Inspect(prefix);Reject("GW_STAGE_RECONCILIATION_REQUIRED",delegate {history.AssertPublished(build,record.MachineSid);});}
            else {try{GatewayStageHistory.Inspect(prefix);throw new Exception("EXPECTED_TRUNCATED_STAGE_HISTORY");}catch(OwnerFailure){checks++;}}
        }
        for(int i=0;i<complete.Length;i++)
        {
            byte[] changed=(byte[])complete.Clone();changed[i]^=1;
            try{GatewayStageHistory.Inspect(changed);throw new Exception("EXPECTED_CHANGED_STAGE_HISTORY_"+i);}catch(OwnerFailure){checks++;}
        }
        byte[] trailing=new byte[complete.Length+1];Array.Copy(complete,trailing,complete.Length);
        try{GatewayStageHistory.Inspect(trailing);throw new Exception("EXPECTED_TRAILING_STAGE_HISTORY");}catch(OwnerFailure){checks++;}
    }
    private static void StagingCases()
    {
        // Installed preparation verifies the inbox before its first directory
        // effect. Staging must reuse that still-held verified custody rather
        // than invoke its single-use verifier a second time.
        GatewayRecord verifiedRecord;GatewayBuildIdentity verifiedBuild;BundleSource verifiedSource=BundleFixture(out verifiedRecord,out verifiedBuild);
        GatewayBundleLease verifiedInput=new GatewayBundleLease(verifiedSource,verifiedBuild,verifiedRecord);verifiedInput.Verify();int opened=verifiedSource.Opened;
        StageBackend verifiedBackend=new StageBackend();GatewayBundleStaging verifiedStage=new GatewayBundleStaging(verifiedInput,verifiedRecord,verifiedBuild,StagePlan(verifiedRecord),verifiedBackend);
        verifiedStage.Run();Check(verifiedBackend.Outcome && verifiedSource.Opened==opened);verifiedStage.Dispose();
        foreach(string fault in new string[]{"failed-verify","invalidated","disposed"}){
            verifiedSource=BundleFixture(out verifiedRecord,out verifiedBuild);verifiedInput=new GatewayBundleLease(verifiedSource,verifiedBuild,verifiedRecord);
            if(fault=="failed-verify"){
                verifiedSource.Files["rootfs.tar"].Bad=true;Reject("GW_TEST_BUNDLE_FILE",verifiedInput.Verify);verifiedSource.Files["rootfs.tar"].Bad=false;
            }else{
                verifiedInput.Verify();
                if(fault=="disposed")verifiedInput.Dispose();
                else{verifiedSource.Bad=true;Reject("GW_TEST_BUNDLE_SOURCE",verifiedInput.Check);verifiedSource.Bad=false;}
            }
            opened=verifiedSource.Opened;verifiedBackend=new StageBackend();verifiedStage=new GatewayBundleStaging(verifiedInput,verifiedRecord,verifiedBuild,StagePlan(verifiedRecord),verifiedBackend);
            Reject("GW_BUNDLE_UNVERIFIED",verifiedStage.Run);Check(verifiedBackend.Calls.Count==0 && verifiedSource.Opened==opened);verifiedStage.Dispose();
        }
        GatewayRecord record;GatewayBuildIdentity build;BundleSource source=BundleFixture(out record,out build);
        StageJournalCases(record);
        StageHistoryCases(record,build);
        Reject("GW_BUNDLE_BUILD_IDENTITY",delegate {GatewayBundleStaging.PrepareNative(record);});
        GatewayStagePlan plan=StagePlan(record);Check(plan.Digest==record.BundleSha256 && plan.InstallationId==record.InstallationId);
        GatewayStagePaths paths=new GatewayStagePaths(@"C:\ProgramData\HyperWatch-HostHelper",plan);
        string longest=new string('a',101)+".json";GatewayBundleManifest.Name(longest);
        Check(Path.GetFileName(paths.Stage)=="stage-"+plan.OperationId && Path.GetDirectoryName(paths.Stage)==Path.GetDirectoryName(paths.Final));
        Check(Path.Combine(paths.Stage,longest).Length<=240 && Path.Combine(paths.Final,longest).Length<=240);
        Check(paths.Journal.EndsWith(plan.InstallationId+"."+plan.OperationId+".state",StringComparison.Ordinal));
        Reject("GW_STATE_PATH",delegate {new GatewayStagePaths(@"C:\"+new string('a',90),plan);});
        StageBackend unopened=new StageBackend();GatewayBundleLease mismatched=new GatewayBundleLease(source,build,record);
        Reject("GW_BUNDLE_BUILD_MISMATCH",delegate {new GatewayBundleStaging(mismatched,record,new GatewayBuildIdentity(build.Commit,build.Tree,new string('f',64)),plan,unopened);});
        Check(unopened.Calls.Count==0 && !unopened.Created && !unopened.Journal);mismatched.Dispose();
        source=BundleFixture(out record,out build);plan=StagePlan(record);
        foreach(string operation in new string[] {"",null,"44444444-4444-1444-8444-444444444444","44444444-4444-4444-7444-444444444444"})
            Reject("GW_STAGE_PLAN",delegate {new GatewayStagePlan(record,operation);});
        GatewayRecord foreign=record.Copy();foreign.SourceTree=new string('f',40);Reject("GW_STAGE_BINDING",delegate {plan.Assert(foreign);});
        StageBackend backend=new StageBackend();GatewayBundleLease input=new GatewayBundleLease(source,build,record);
        GatewayBundleStaging stage=new GatewayBundleStaging(input,record,build,plan,backend);
        stage.Run();Check(stage.State=="published" && backend.Outcome && backend.Files.Count==5 && !backend.Closed && !source.Closed);
        Check(backend.Calls.IndexOf("begin")<backend.Calls.IndexOf("create") && backend.Calls.IndexOf("staged")<backend.Calls.IndexOf("sealed") && backend.Calls.IndexOf("publish-intent")<backend.Calls.IndexOf("publish"));
        Check(backend.Calls.IndexOf("file-MANAGED-GATEWAY-BUNDLE.json")>backend.Calls.IndexOf("file-supervisor.py"));
        foreach(KeyValuePair<string,StageFile> file in backend.Files)Check(Convert.ToBase64String(file.Value.Bytes.ToArray())==Convert.ToBase64String(source.Files[file.Key].Bytes));
        Reject("GW_STAGE_ALREADY_USED",stage.Run);stage.Dispose();Check(backend.Closed && source.Closed && backend.Final.Closed);

        foreach(string fault in new string[] {"begin","create","created","file-rootfs.tar","flush","writer-close","staged","tamper","sealed","readback-close","publish-intent","publish","moved","final","final-tamper","published","collision","source-drift","source-before"})
        {
            source=BundleFixture(out record,out build);input=new GatewayBundleLease(source,build,record);backend=new StageBackend {Fail=fault,Collision=fault=="collision"};
            if(fault=="source-drift")backend.Begun=delegate {source.Files["rootfs.tar"].Bytes[0]^=1;};
            if(fault=="source-before")source.Bad=true;
            stage=new GatewayBundleStaging(input,record,build,StagePlan(record),backend);
            try
            {
                try{stage.Run();throw new Exception("EXPECTED_STAGE_FAULT_"+fault);}catch(OwnerFailure){checks++;}
                Check(stage.State=="blocked" && !backend.Outcome);int calls=backend.Calls.Count;Reject("GW_STAGE_ALREADY_USED",stage.Run);Check(calls==backend.Calls.Count);
                if(fault=="source-before")Check(!backend.Journal && !backend.Created);
                if(fault=="collision" || fault=="publish")Check(!backend.Published && backend.Created && backend.PublishIntent);
                if(fault=="moved" || fault=="final" || fault=="final-tamper" || fault=="published")Check(backend.Published && backend.PublishIntent);
                if(fault=="readback-close")Check(!backend.PublishIntent && !backend.Published);
            }
            finally {backend.Fail="";source.Bad=false;stage.Dispose();Check(backend.Closed && source.Closed);}
        }
        source=BundleFixture(out record,out build);backend=new StageBackend {CloseFailures=1};stage=new GatewayBundleStaging(new GatewayBundleLease(source,build,record),record,build,StagePlan(record),backend);
        stage.Run();Reject("GW_TEST_STAGE_BACKEND_CLOSE",stage.Dispose);Check(!backend.Closed && source.Closed);stage.Dispose();Check(backend.Closed);
        source=BundleFixture(out record,out build);backend=new StageBackend();stage=new GatewayBundleStaging(new GatewayBundleLease(source,build,record),record,build,StagePlan(record),backend);stage.Dispose();
        Check(backend.Closed && !backend.Created && !backend.Journal);Reject("GW_STAGE_ALREADY_USED",stage.Run);
    }
}
