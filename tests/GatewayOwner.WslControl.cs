// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Text;
using System.Threading;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private const string StorageRootFixture = @"C:\ProgramData\HyperWatch-GatewayData";
    private static GatewayRecord OwnedRecord()
    {
        GatewayRecord record = NewGatewayRecord(); record.OwnerSid = Sid; record.Credential = new byte[] {1,2,3};
        record.Profile = @"C:\Users\" + record.AccountName; record.Phase = "stopped";
        record.Storage = StorageRootFixture + "\\" + record.InstallationId;
        record.Registration = "{33333333-3333-4333-8333-333333333333}";
        record.StorageIdentity = "12345678:0000000000000001:0123456789abcdef";
        record.DiskIdentity = "12345678:0000000000000002:0123456789abcdef"; return record;
    }
    private static WslRegistrationFacts RegistrationFacts(GatewayRecord record)
    {
        return new WslRegistrationFacts {OwnerSid=record.OwnerSid,Registration=record.Registration,Name=record.DistributionName,
            BasePath=record.Storage,VhdName="ext4.vhdx",PackageFamily="",Version=2,DefaultUid=10001,Flags=0,State=1};
    }
    private sealed class OwnershipBackend : IWslOwnershipBackend
    {
        private readonly GatewayRecord record;
        internal readonly List<string> Calls = new List<string>();
        internal string Fail = "";
        internal int StorageChecks, StorageFailureAt, DisposeFailures, DisposeAfterFailures, ConfigChecks, ConfigFailureAt;
        internal bool Closed;
        internal Action<WslRegistrationFacts> OriginalDrift, FreshDrift;
        internal OwnershipBackend(GatewayRecord expected) {record=expected.Copy();}
        private void Step(string name) {Check(!Closed);Calls.Add(name);if(Fail==name)throw new OwnerFailure("GW_TEST_OWNERSHIP_BACKEND");}
        public string DirectoryIdentity {get {return record.StorageIdentity;}}
        public string DiskIdentity {get {return record.DiskIdentity;}}
        public void CheckOwner() {Step("owner");}
        public void CheckProfile() {Step("profile");}
        public void CheckConfig() {Step("config");if(++ConfigChecks==ConfigFailureAt)throw new OwnerFailure("GW_TEST_CONFIG_CHANGED");}
        public void CheckStorage() {Step("storage");if(++StorageChecks==StorageFailureAt)throw new OwnerFailure("GW_TEST_STORAGE_CHANGED");}
        public WslRegistrationFacts ReadRegistration(bool fresh)
        {Step(fresh?"fresh":"original");WslRegistrationFacts facts=RegistrationFacts(record);Action<WslRegistrationFacts> change=fresh?FreshDrift:OriginalDrift;if(change!=null)change(facts);return facts;}
        public void Dispose() {Calls.Add("dispose");if(DisposeFailures-- > 0)throw new OwnerFailure("GW_TEST_OWNERSHIP_CLOSE");Closed=true;if(DisposeAfterFailures-- > 0)throw new OwnerFailure("GW_TEST_OWNERSHIP_CLOSE_AFTER");}
    }
    private static byte[] Descriptor(string value)
    {
        System.Security.AccessControl.RawSecurityDescriptor descriptor = new System.Security.AccessControl.RawSecurityDescriptor(value);
        byte[] bytes = new byte[descriptor.BinaryLength];descriptor.GetBinaryForm(bytes,0);return bytes;
    }
    private sealed class ConfigFile : IOwnerConfigFile
    {
        internal OwnerConfigFacts Facts=new OwnerConfigFacts {Present=true,Identity="12345678:0000000000000003:0123456789abcdef",Length=OwnerConfigPolicy.Canonical.Length,Content=OwnerConfigPolicy.Canonical,Links=1,Acl=OwnerConfigPolicy.Security(Sid)};
        internal int Measurements,DeniedAt,DisposeFailures;
        internal bool Closed;
        public OwnerConfigFacts Measure() {Check(!Closed);if(++Measurements==DeniedAt)throw new OwnerFailure("GW_TEST_CONFIG_DENIED");return Facts;}
        public void Dispose() {if(DisposeFailures-- > 0)throw new OwnerFailure("GW_TEST_CONFIG_CLOSE");Closed=true;}
    }
    private sealed class ConfigCreation : IOwnerConfigCreation
    {
        internal readonly ConfigFile File=new ConfigFile();
        internal bool Exists,Denied;
        internal Action BeforeCreate;
        internal int Creations;
        public IOwnerConfigFile CreateNew()
        {
            Check(File.Measurements==0);Creations++;if(BeforeCreate!=null)BeforeCreate();
            if(Exists)throw new OwnerFailure("GW_OWNER_CONFIG_COLLISION");if(Denied)throw new OwnerFailure("GW_TEST_CONFIG_CREATE_DENIED");Exists=true;return File;
        }
    }
    private static void ConfigCases()
    {
        ConfigCreation good=new ConfigCreation();OwnerConfigLease.Create(good,Sid);Check(good.Creations==1 && good.Exists && good.File.Closed && good.File.Measurements==2);
        foreach(string fault in new string[] {"existing","concurrent-create","denied","measure-denied","reparse","directory","content","missing","links","acl"})
        {
            ConfigCreation creation=new ConfigCreation();
            if(fault=="existing")creation.Exists=true;
            if(fault=="concurrent-create")creation.BeforeCreate=delegate {creation.Exists=true;};
            if(fault=="denied")creation.Denied=true;
            if(fault=="measure-denied")creation.File.DeniedAt=1;
            if(fault=="reparse")creation.File.Facts.Reparse=true;
            if(fault=="directory")creation.File.Facts.Directory=true;
            if(fault=="content")creation.File.Facts.Length=1;
            if(fault=="missing")creation.File.Facts.Present=false;
            if(fault=="links")creation.File.Facts.Links=2;
            if(fault=="acl")creation.File.Facts.Acl=Descriptor("O:"+Sid+"D:P(A;;FA;;;"+Sid+")");
            Reject(fault=="measure-denied" || fault=="denied"?"GW_TEST_CONFIG_":"GW_OWNER_CONFIG_",delegate {OwnerConfigLease.Create(creation,Sid);});
            Check(creation.Creations==1);
            Check(creation.File.Closed==(fault!="existing" && fault!="concurrent-create" && fault!="denied"));
        }
        foreach(Action<OwnerConfigFacts> drift in new Action<OwnerConfigFacts>[] {
            delegate(OwnerConfigFacts f){f.Identity="12345678:0000000000000004:0123456789abcdef";},delegate(OwnerConfigFacts f){f.Length=4096;},
            delegate(OwnerConfigFacts f){f.Content[0]^=1;},delegate(OwnerConfigFacts f){f.Content=null;},
            delegate(OwnerConfigFacts f){f.Content=new byte[0];f.Length=0;},
            delegate(OwnerConfigFacts f){f.Content=System.Text.Encoding.ASCII.GetBytes("[wsl2]\r\nvmIdleTimeout=1000\r\nnetworkingMode=mirrored\r\n");f.Length=f.Content.Length;},
            delegate(OwnerConfigFacts f){f.Present=false;},delegate(OwnerConfigFacts f){f.Reparse=true;},delegate(OwnerConfigFacts f){f.Acl=Descriptor("O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;"+Sid+")");}})
        {
            ConfigFile file=new ConfigFile();OwnerConfigLease lease=new OwnerConfigLease(file,Sid);drift(file.Facts);
            Reject("GW_OWNER_CONFIG_",lease.Check);Check(!file.Closed);lease.Dispose();Check(file.Closed);
        }
        foreach(string extra in new string[] {"(A;IO;FR;;;WD)","(A;;FW;;;"+Sid+")","(A;IO;WD;;;"+Sid+")"})
        {
            ConfigFile file=new ConfigFile();file.Facts.Acl=Descriptor("O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x120089;;;"+Sid+")"+extra);
            Reject("GW_OWNER_CONFIG_ACL",delegate {new OwnerConfigLease(file,Sid);});file.Dispose();
        }
        ConfigFile denied=new ConfigFile();OwnerConfigLease retained=new OwnerConfigLease(denied,Sid);denied.DeniedAt=2;
        Reject("GW_TEST_CONFIG_DENIED",retained.Check);Check(!denied.Closed);denied.DisposeFailures=1;
        Reject("GW_TEST_CONFIG_CLOSE",retained.Dispose);Check(!denied.Closed);retained.Dispose();Reject("GW_OWNER_CONFIG_CLOSED",retained.Check);
        // A missing observation never becomes an authority receipt; a later
        // concurrently created file cannot make that failed lease usable.
        ConfigFile absent=new ConfigFile();absent.Facts.Present=false;
        Reject("GW_OWNER_CONFIG_REQUIRED",delegate {new OwnerConfigLease(absent,Sid);});Check(!absent.Closed);absent.Dispose();
    }
    private static void OwnershipCases()
    {
        ConfigCases();
        GatewayRecord record=OwnedRecord(); record.Validate();
        foreach(string value in new string[] {null,"","12345678:0000000000000001:0123456789ABCDEF","00000000:0000000000000001:0123456789abcdef",
            "12345678:0000000000000000:0123456789abcdef","12345678:0000000000000001:0000000000000000","12345678:0000000000000001:0123456789abcde"})
            Reject("GW_STATE_STORAGE_IDENTITY",delegate {GatewayObjectIdentity.Assert(value);});
        GatewayObjectIdentity.Assert(record.DiskIdentity);Check(true);
        foreach(string field in new string[] {"missing-disk","bad-directory","orphan"})
        {
            GatewayRecord bad=record.Copy();if(field=="missing-disk")bad.DiskIdentity="";if(field=="bad-directory")bad.StorageIdentity="bad";
            if(field=="orphan"){bad.Storage="";bad.Registration="";bad.Phase="profile";}
            Reject("GW_STATE_STORAGE_IDENTITY",delegate {bad.Validate();});
        }
        GatewayRecord copy=GatewayRecordCodec.Decode(GatewayRecordCodec.Encode(record));Check(copy.DiskIdentity==record.DiskIdentity && copy.StorageIdentity==record.StorageIdentity);
        WslOwnershipPolicy.Assert(record,RegistrationFacts(record),StorageRootFixture,record.StorageIdentity,record.DiskIdentity);Check(true);
        foreach(Action<WslRegistrationFacts> mutate in new Action<WslRegistrationFacts>[] {
            delegate(WslRegistrationFacts f){f.OwnerSid="S-1-5-21-1001-2002-3003-9999";},delegate(WslRegistrationFacts f){f.Registration="{44444444-4444-4444-8444-444444444444}";},
            delegate(WslRegistrationFacts f){f.Name="Foreign";},delegate(WslRegistrationFacts f){f.BasePath=@"C:\Foreign\"+record.InstallationId;},
            delegate(WslRegistrationFacts f){f.VhdName="foreign.vhdx";},delegate(WslRegistrationFacts f){f.PackageFamily="Foreign.Package";},
            delegate(WslRegistrationFacts f){f.Version=1;},delegate(WslRegistrationFacts f){f.DefaultUid=0;},delegate(WslRegistrationFacts f){f.Flags=7;},
            delegate(WslRegistrationFacts f){f.Flags=16;},delegate(WslRegistrationFacts f){f.State=3;},delegate(WslRegistrationFacts f){f.State=0;}})
        {
            WslRegistrationFacts facts=RegistrationFacts(record);mutate(facts);
            Reject("GW_WSL_",delegate {WslOwnershipPolicy.Assert(record,facts,StorageRootFixture,record.StorageIdentity,record.DiskIdentity);});
        }
        WslRegistrationFacts running=RegistrationFacts(record);running.Flags=8;running.State=2;
        WslOwnershipPolicy.Assert(record,running,StorageRootFixture,record.StorageIdentity,record.DiskIdentity);Check(true); // State is never Linux stop proof.
        Reject("GW_WSL_REGISTRATION",delegate {WslOwnershipPolicy.Assert(record,null,StorageRootFixture,record.StorageIdentity,record.DiskIdentity);});
        Reject("GW_WSL_STORAGE_NAMESPACE",delegate {WslOwnershipPolicy.Assert(record,RegistrationFacts(record),@"C:\Foreign",record.StorageIdentity,record.DiskIdentity);});
        Reject("GW_WSL_STORAGE_IDENTITY",delegate {WslOwnershipPolicy.Assert(record,RegistrationFacts(record),StorageRootFixture,record.DiskIdentity,record.StorageIdentity);});
        string acl="O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x12019f;;;"+Sid+")";
        WslOwnershipPolicy.AssertStorageAcl(Descriptor(acl),Sid,true);WslOwnershipPolicy.AssertStorageAcl(Descriptor(acl),Sid,false);Check(true);
        foreach(string bad in new string[] {
            acl.Replace("O:BA","O:"+Sid),acl.Replace("D:P","D:"),acl+"(A;OICIIO;FR;;;WD)",
            acl.Replace("0x12019f","FA"),acl.Replace("(A;OICI;FA;;;BA)",""),acl+"(D;;FW;;;WD)",
            acl.Replace("(A;OICI;FA;;;SY)","(A;OICIIO;FA;;;SY)"),acl+"(A;OICIIO;WD;;;"+Sid+")"})
            Reject("GW_WSL_STORAGE_ACL",delegate {WslOwnershipPolicy.AssertStorageAcl(Descriptor(bad),Sid,true);});
        byte[] text=Encoding.Unicode.GetBytes("ext4.vhdx\0");
        Check((string)WslRegistryValue.Decode(1,text,(uint)text.Length,Microsoft.Win32.RegistryValueKind.String)=="ext4.vhdx");
        Check((int)WslRegistryValue.Decode(4,new byte[] {0x11,0x27,0,0},4,Microsoft.Win32.RegistryValueKind.DWord)==10001);
        Check((string)WslRegistryValue.Decode(1,new byte[2],2,Microsoft.Win32.RegistryValueKind.String)=="");
        foreach(byte[] bytes in new byte[][] {null,new byte[0],new byte[1],new byte[2049],Encoding.Unicode.GetBytes("missing-terminator"),Encoding.Unicode.GetBytes("one\0two\0"),new byte[] {0,216,0,0}})
            Reject("GW_WSL_REGISTRATION_METADATA",delegate {WslRegistryValue.Decode(1,bytes,bytes==null?0u:(uint)bytes.Length,Microsoft.Win32.RegistryValueKind.String);});
        foreach(uint size in new uint[] {0,1,3,5,2049})
            Reject("GW_WSL_REGISTRATION_METADATA",delegate {WslRegistryValue.Decode(4,new byte[4],size,Microsoft.Win32.RegistryValueKind.DWord);});
        Reject("GW_WSL_REGISTRATION_METADATA",delegate {WslRegistryValue.Decode(2,text,(uint)text.Length,Microsoft.Win32.RegistryValueKind.String);});
        string[] layout={"DistributionName","BasePath","Version","Flags","DefaultUid","State"};WslRegistryLayout.AssertNames(layout);Check(true);
        WslRegistryLayout.AssertNames(new[]{"State","DistributionName","Version","BasePath","Flags","DefaultUid","RunOOBE","VhdFileName","Flavor","OsVersion","Modern","ShortcutPath","TerminalProfilePath"});Check(true);
        string metadataProfile=@"C:\Users\"+Binding().AccountName;
        string shortcut=System.IO.Path.Combine(metadataProfile,@"AppData\Roaming\Microsoft\Windows\Start Menu",Binding().DistributionName+".lnk");
        string terminal=System.IO.Path.Combine(metadataProfile,@"AppData\Local\Microsoft\Windows Terminal\Fragments\Microsoft.WSL",Guid.NewGuid().ToString("B")+".json");
        WslRegistryPresentationMetadata.Assert(Binding(),metadataProfile,0,0,"","","","","");Check(true);
        WslRegistryPresentationMetadata.Assert(Binding(),metadataProfile,0,1,"","ubuntu","24.04",shortcut,terminal);Check(true);
        foreach(string field in new[]{"oobe","modern","kernel","flavor","version","shortcut","terminal","missing-version","missing-flavor"})
            Reject("GW_WSL_CONFIGURATION",delegate{WslRegistryPresentationMetadata.Assert(Binding(),metadataProfile,field=="oobe"?1:0,field=="modern"?2:1,
                field=="kernel"?"init=/foreign":"",field=="flavor"?"foreign":field=="missing-flavor"?"":"ubuntu",field=="version"?"99.99":field=="missing-version"?"":"24.04",
                field=="shortcut"?@"C:\foreign\launch.lnk":shortcut,field=="terminal"?System.IO.Path.Combine(metadataProfile,"foreign.json"):terminal);});
        foreach(string[] bad in new string[][] {null,new string[0],new string[] {"DistributionName","BasePath","Version","Flags","DefaultUid","MissingState"},
            new string[] {"DistributionName","BasePath","Version","Flags","DefaultUid","State","DefaultEnvironment"},
            new string[] {"DistributionName","BasePath","Version","Flags","DefaultUid","State","VhdFilePath"},
            new string[] {"DistributionName","BasePath","Version","Flags","DefaultUid","State","STATE"},new string[12]})
            Reject("GW_WSL_REGISTRATION_LAYOUT",delegate {WslRegistryLayout.AssertNames(bad);});
        int enumerationCalls=0;
        // Exercise the native bounded enumerator before validating the actual
        // modern import layout; direct AssertNames alone misses stale caps.
        string[] modernLayout={"State","DistributionName","Version","BasePath","Flags","DefaultUid","RunOOBE","VhdFileName","Flavor","OsVersion","Modern","ShortcutPath","TerminalProfilePath"};
        string[] modernNames=BoundedRegistryNames.Read(delegate(uint index,int capacity){
            enumerationCalls++;Check(capacity==64);
            return index<modernLayout.Length?new RegistryNameResult {Status=0,Name=modernLayout[index],Length=(uint)modernLayout[index].Length}:new RegistryNameResult {Status=259};
        },WslRegistryLayout.MaximumValues,64);
        WslRegistryLayout.AssertNames(modernNames);Check(modernNames.Length==13 && enumerationCalls==14);
        enumerationCalls=0;
        Reject("GW_WSL_REGISTRATION_ENUMERATION",delegate {
            BoundedRegistryNames.Read(delegate(uint index,int capacity){enumerationCalls++;return new RegistryNameResult {Status=0,Name="growing",Length=7};},WslRegistryLayout.MaximumValues,64);
        });Check(enumerationCalls==WslRegistryLayout.MaximumValues+1);
        enumerationCalls=0;
        Reject("GW_WSL_REGISTRATION_ENUMERATION",delegate {
            BoundedRegistryNames.Read(delegate(uint index,int capacity){enumerationCalls++;return new RegistryNameResult {Status=259};},WslRegistryLayout.MaximumValues+1,64);
        });Check(enumerationCalls==0);
        enumerationCalls=0;
        Reject("GW_WSL_REGISTRATION_ENUMERATION",delegate {
            BoundedRegistryNames.Read(delegate(uint index,int capacity){enumerationCalls++;Check(capacity==40);return new RegistryNameResult {Status=0,Name="growing-after-count",Length=19};},1,40);
        });Check(enumerationCalls==2); // Initial native count can be1; growth cannot cause full allocation/enumeration.
        enumerationCalls=0;
        Reject("GW_WSL_REGISTRATION_ENUMERATION",delegate {
            BoundedRegistryNames.Read(delegate(uint index,int capacity){enumerationCalls++;return new RegistryNameResult {Status=0,Name="growing",Length=7};},11,64);
        });Check(enumerationCalls==12);
        foreach(RegistryNameResult bad in new RegistryNameResult[] {null,new RegistryNameResult {Status=234,Length=65536},new RegistryNameResult {Status=5},
            new RegistryNameResult {Status=0,Name="short",Length=63},new RegistryNameResult {Status=0,Name="",Length=0},new RegistryNameResult {Status=0,Name="bad\0",Length=4}})
            Reject("GW_WSL_REGISTRATION_ENUMERATION",delegate {BoundedRegistryNames.Read(delegate(uint index,int capacity){return bad;},1,40);});
        string[] enumerated=BoundedRegistryNames.Read(delegate(uint index,int capacity){return index==0?new RegistryNameResult {Status=0,Name=record.Registration,Length=(uint)record.Registration.Length}:new RegistryNameResult {Status=259};},1,40);
        Check(enumerated.Length==1 && enumerated[0]==record.Registration);
        foreach(string fault in new string[] {"owner","profile","config","storage","original","fresh"})
        {
            OwnershipBackend backend=new OwnershipBackend(record);backend.Fail=fault;
            Reject("GW_TEST_OWNERSHIP_BACKEND",delegate {new WslOwnershipLease(record,StorageRootFixture,backend);});
            Check(backend.Calls[backend.Calls.Count-1]==fault && !backend.Closed);backend.Dispose();
        }
        foreach(bool fresh in new bool[] {false,true})
        {
            OwnershipBackend backend=new OwnershipBackend(record);
            Action<WslRegistrationFacts> drift=delegate(WslRegistrationFacts f){f.Name="Foreign";};if(fresh)backend.FreshDrift=drift;else backend.OriginalDrift=drift;
            Reject("GW_WSL_REGISTRATION",delegate {new WslOwnershipLease(record,StorageRootFixture,backend);});backend.Dispose();
        }
        OwnershipBackend storageDrift=new OwnershipBackend(record);storageDrift.StorageFailureAt=2;
        Reject("GW_TEST_STORAGE_CHANGED",delegate {new WslOwnershipLease(record,StorageRootFixture,storageDrift);});Check(storageDrift.Calls.Contains("fresh"));storageDrift.Dispose();
        OwnershipBackend configDrift=new OwnershipBackend(record);configDrift.ConfigFailureAt=2;
        Reject("GW_TEST_CONFIG_CHANGED",delegate {new WslOwnershipLease(record,StorageRootFixture,configDrift);});Check(configDrift.Calls.Contains("fresh"));configDrift.Dispose();
        OwnershipBackend good=new OwnershipBackend(record);WslOwnershipLease lease=new WslOwnershipLease(record,StorageRootFixture,good);
        Check(String.Join(",",good.Calls)=="owner,profile,config,storage,original,fresh,storage,config");
        GatewayRecord foreign=record.Copy();foreign.SourceTree=new string('d',40);int prior=good.Calls.Count;
        Reject("GW_WSL_BINDING",delegate {lease.AssertBinding(foreign.Binding());});Check(good.Calls.Count==prior);
        GatewayRecord original=record.Copy();record.SourceCommit=new string('e',40);lease.AssertBinding(original.Binding()); // Captured ledger cannot be mutated by caller.
        good.DisposeFailures=1;Reject("GW_TEST_OWNERSHIP_CLOSE",lease.Dispose);Check(!good.Closed);lease.Dispose();Check(good.Closed);
        Reject("GW_WSL_OWNERSHIP_CLOSED",lease.Check);lease.Dispose();
        using(System.Security.SecureString password=FixturePassword())
        {
            FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);
            try
            {
                GatewayRecord stale=OwnedRecord();
                Reject("GW_WSL_START_INTENT",delegate {context.StartOwnedWorker(stale);});
                stale.Pending="start";stale.OperationId=Guid.NewGuid().ToString("D");stale.PossiblyRunning=true;stale.SourceCommit=new string('d',40);
                Reject("GW_WSL_BINDING",delegate {context.StartOwnedWorker(stale);});
                Check(!owner.Profile.Unloaded && !owner.Reduced.Closed);
            }
            finally {context.Dispose();}
        }
    }
    private sealed class FinitePlatform : IFiniteWslPlatform
    {
        internal readonly FakeWorker Inner;
        internal bool CollectBad;
        internal WslControlResult Result = Inventory("");
        internal WorkerPlan Plan;
        internal ManualResetEvent CollectEntered, ReleaseCollect;
        internal FinitePlatform(FakePlatform owner) { Inner = new FakeWorker(owner); }
        public void Authorize(OwnerBinding binding, IOwnerToken token) { Inner.Authorize(binding, token); }
        public void Prepare(WorkerPlan plan) { Plan = plan; /* list does not contain a distro */ }
        public void CreateSuspended(IOwnerToken token, WorkerPlan plan) { Inner.CreateSuspended(token, plan); }
        public TokenFacts MeasureChild() { return Inner.MeasureChild(); }
        public void AssignJob() { Inner.AssignJob(); }
        public void VerifyJob() { Inner.VerifyJob(); }
        public void CloseChildPipeEnds() { Inner.CloseChildPipeEnds(); }
        public void Resume() { Inner.Resume(); }
        public void Supervise(OwnerBinding binding, WaitHandle stop, Action<WorkerStartupReceipt> acknowledged) { throw new Exception("FINITE_CLIENT_MUST_NOT_SUPERVISE"); }
        public bool ConfirmLinuxStopped() { throw new Exception("CLIENT_EXIT_IS_NOT_LINUX_PROOF"); }
        public void StopWindowsAndConfirm() { Inner.StopWindowsAndConfirm(); }
        public void Close() { Inner.Close(); }
        public WslControlResult Collect(int milliseconds)
        { Check(milliseconds == 15000); if (CollectEntered != null) CollectEntered.Set(); if (ReleaseCollect != null) ReleaseCollect.WaitOne(); if (CollectBad) throw new OwnerFailure("GW_TEST_FINITE_COLLECT"); return Result; }
    }
    private sealed class RecoveryFactory : IFiniteWslFactory
    {
        private readonly FakePlatform owner;
        internal readonly List<FinitePlatform> Clients = new List<FinitePlatform>();
        internal readonly Queue<WslControlResult> Results = new Queue<WslControlResult>();
        internal Action<FinitePlatform> Configure;
        internal RecoveryFactory(FakePlatform platform) { owner = platform; }
        public IFiniteWslPlatform Create()
        {
            Check(!owner.Reduced.Closed && !owner.Profile.Unloaded && !owner.Custody.Closed);
            FinitePlatform client = new FinitePlatform(owner);
            if (Results.Count != 0) client.Result = Results.Dequeue();
            if (Configure != null) Configure(client);
            Clients.Add(client); return client;
        }
    }
    private sealed class RecoveryWorker : IWorkerPlatform, IRecoveryWorkerPlatform
    {
        internal readonly FakeWorker Inner;
        internal RecoveryControl Recovery;
        internal int OwnershipFailures;
        internal RecoveryWorker(FakePlatform owner) { Inner = new FakeWorker(owner); }
        public void BindRecovery(RecoveryControl control) { Check(Recovery == null); Recovery = control; }
        public void Authorize(OwnerBinding binding, IOwnerToken token) { Inner.Authorize(binding,token); }
        public void Prepare(WorkerPlan plan) { Inner.Prepare(plan); }
        public void CreateSuspended(IOwnerToken token, WorkerPlan plan) { Inner.CreateSuspended(token,plan); }
        public TokenFacts MeasureChild() { return Inner.MeasureChild(); }
        public void AssignJob() { Inner.AssignJob(); }
        public void VerifyJob() { Inner.VerifyJob(); }
        public void CloseChildPipeEnds() { Inner.CloseChildPipeEnds(); }
        public void Resume() { Inner.Resume(); }
        public void Supervise(OwnerBinding binding, WaitHandle stop, Action<WorkerStartupReceipt> acknowledged) { Inner.Supervise(binding,stop,acknowledged); }
        public void StopWindowsAndConfirm() { Inner.StopWindowsAndConfirm(); Recovery.ArmAfterWindowsStop(); }
        public bool ConfirmLinuxStopped()
        {
            Recovery.ConfirmStopped(delegate {if (OwnershipFailures-- > 0) throw new OwnerFailure("GW_TEST_OWNERSHIP_DRIFT");},delegate {Check(Inner.WindowsStopped);},delegate {Check(Inner.WindowsStopped);});
            return true;
        }
        public void Close() { Inner.Close(); }
    }
    private sealed class OwnedFactory : IOwnedWslFactory
    {
        private readonly FakePlatform owner;
        internal readonly RecoveryFactory ControlsFactory;
        internal OwnershipBackend Backend;
        internal RecoveryWorker CreatedWorker;
        internal int OpenFailures;
        internal string WorkerFault="";
        internal OwnedFactory(FakePlatform platform)
        {
            owner=platform;ControlsFactory=new RecoveryFactory(owner);
            RunningResults();
        }
        internal void RunningResults()
        {
            ControlsFactory.Results.Clear();ControlsFactory.Results.Enqueue(Inventory(Binding().DistributionName+"\r\n"));
            ControlsFactory.Results.Enqueue(Inventory(""));ControlsFactory.Results.Enqueue(Inventory(""));
        }
        public IWslOwnershipAuthority Open(GatewayRecord record)
        {
            if(OpenFailures-- > 0)throw new OwnerFailure("GW_TEST_OWNED_OPEN");
            Backend=new OwnershipBackend(record);Backend.OriginalDrift=delegate(WslRegistrationFacts facts){facts.State=2;};Backend.FreshDrift=Backend.OriginalDrift;
            return new WslOwnershipLease(record,StorageRootFixture,Backend);
        }
        public IWorkerPlatform Worker(IWslOwnershipAuthority authority,OwnerBinding binding)
        {authority.AssertBinding(binding);CreatedWorker=new RecoveryWorker(owner);CreatedWorker.Inner.FailAt=WorkerFault;return CreatedWorker;}
        public IFiniteWslFactory Controls(IWslOwnershipAuthority authority) {Check(authority!=null);return ControlsFactory;}
    }
    private static GatewayRecord StartRecord()
    {GatewayRecord record=OwnedRecord();record.Pending="start";record.OperationId=Guid.NewGuid().ToString("D");record.PossiblyRunning=true;return record;}
    private static void RecoveryCases()
    {
        // A completed finite client and an empty Linux inventory do not mean
        // every service-created Windows owner process has exited synchronously.
        long drainTime=0;int inspections=0,pauses=0;
        GatewayOwnerProcessQuiescence.Confirm(delegate{if(++inspections<4)throw new OwnerFailure("GW_PROVISION_PROCESS_RETAINED");},delegate{return drainTime;},delegate(int milliseconds){pauses++;drainTime+=milliseconds;},1000);
        Check(inspections==4 && pauses==3 && drainTime==300);
        drainTime=0;inspections=0;
        Reject("GW_PROVISION_PROCESS_DRAIN_TIMEOUT",delegate{GatewayOwnerProcessQuiescence.Confirm(delegate{inspections++;throw new OwnerFailure("GW_PROVISION_PROCESS_RETAINED");},delegate{return drainTime;},delegate(int milliseconds){drainTime+=milliseconds;},250);});
        Check(drainTime==250 && inspections==3);
        drainTime=0;pauses=0;
        Reject("GW_PROVISION_PROCESS_UNKNOWN",delegate{GatewayOwnerProcessQuiescence.Confirm(delegate{throw new OwnerFailure("GW_PROVISION_PROCESS_UNKNOWN");},delegate{return drainTime;},delegate(int milliseconds){pauses++;},1000);});Check(pauses==0);
        Reject("GW_PROVISION_PROCESS_DRAIN_TIMEOUT",delegate{GatewayOwnerProcessQuiescence.Confirm(delegate{drainTime=1000;},delegate{return drainTime;},delegate(int milliseconds){},1000);});
        drainTime=10;
        Reject("GW_PROVISION_PROCESS_DRAIN_CLOCK",delegate{GatewayOwnerProcessQuiescence.Confirm(delegate{drainTime=9;},delegate{return drainTime;},delegate(int milliseconds){},1000);});
        Reject("GW_PROVISION_PROCESS_DRAIN_ARGUMENT",delegate{GatewayOwnerProcessQuiescence.Confirm(delegate{},delegate{return 0;},delegate(int milliseconds){},65001);});
        using (System.Security.SecureString password = FixturePassword())
        {
            foreach(string fault in new string[] {"authorize","prepare","create","measure","assign","verify","pipes"})
            {
                FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);
                OwnedFactory factory=new OwnedFactory(owner);factory.WorkerFault=fault;
                Reject("GW_TEST_WORKER_",delegate {context.StartOwnedWorker(StartRecord(),factory);});
                Check(!factory.CreatedWorker.Inner.Resumed && factory.CreatedWorker.Inner.Closed && factory.ControlsFactory.Clients.Count==3);
                Check(!owner.Profile.Unloaded && !owner.Reduced.Closed && !factory.Backend.Closed);
                context.Dispose();Check(owner.Profile.Unloaded && owner.Reduced.Closed && factory.Backend.Closed);
            }
            // Native-running ownership plus a pre-resume failure must retain
            // the owner until independent Linux stop proof can be obtained.
            foreach(string fault in new string[] {"authorize","prepare","create","measure","assign","verify","pipes","open"})
            {
                FakePlatform owner=new FakePlatform();OwnerContext context=OwnerContext.Open(Binding(),password,owner);
                OwnedFactory factory=new OwnedFactory(owner);factory.WorkerFault=fault=="open"?"":fault;
                if(fault=="open")factory.OpenFailures=2;
                factory.ControlsFactory.Configure=delegate(FinitePlatform finite){finite.CollectBad=true;};
                try {context.StartOwnedWorker(StartRecord(),factory);throw new Exception("EXPECTED_OWNED_STOP_RETENTION");}
                catch(OwnerRecoveryRequired){Check(!owner.Profile.Unloaded && !owner.Reduced.Closed);}
                try {context.Dispose();throw new Exception("EXPECTED_OWNED_STOP_STILL_UNCONFIRMED");}
                catch(OwnerRecoveryRequired){Check(!owner.Profile.Unloaded && !owner.Reduced.Closed);}
                Check(factory.CreatedWorker==null || !factory.CreatedWorker.Inner.Resumed);
                factory.ControlsFactory.Configure=null;factory.WorkerFault="";factory.RunningResults();context.Dispose();
                Check(owner.Profile.Unloaded && owner.Reduced.Closed && factory.CreatedWorker.Inner.Closed && factory.Backend.Closed);
            }
            foreach (string fault in new string[] {"", "windows-stop", "client-stop", "client-close", "inventory", "identity", "ownership"})
            {
                FakePlatform owner = new FakePlatform(); OwnerContext context = OwnerContext.Open(Binding(),password,owner);
                RecoveryFactory factory = new RecoveryFactory(owner); RecoveryWorker worker = new RecoveryWorker(owner);
                int configured = 0;
                factory.Configure = delegate(FinitePlatform finite) {
                    if (configured++ != 0) return;
                    if (fault == "client-stop") finite.Inner.StopFailures = 1;
                    if (fault == "client-close") finite.Inner.CloseFailures = 1;
                    if (fault == "identity") finite.Inner.ChildBad = delegate(TokenFacts facts) {facts.Authentication = "0000000000654321";};
                };
                if (fault == "windows-stop") worker.Inner.StopFailures = 1;
                if (fault == "ownership") worker.OwnershipFailures = 1;
                factory.Results.Enqueue(fault == "inventory" ? Inventory("not-complete") : Inventory(Binding().DistributionName + "\r\n"));
                factory.Results.Enqueue(Inventory("")); factory.Results.Enqueue(Inventory(""));
                context.StartWorker(worker,@"C:\Windows\System32",2000,factory);
                AwaitLifetime(delegate {return worker.Inner.SupervisionEntered;});
                Reject("GW_RECOVERY_NOT_ARMED",delegate {worker.Recovery.ConfirmStopped(delegate {},delegate {},delegate {});});
                Reject("GW_WSL_OWNER_INACTIVE",delegate {context.RunControl(new FinitePlatform(owner),WslControlOperation.ListRunning,@"C:\Windows\System32");});
                Check(factory.Clients.Count == 0);
                worker.Inner.FailSupervision = true;
                if (fault == "") AwaitLifetime(delegate {return worker.Inner.Closed;});
                else AwaitLifetime(delegate {return context.WorkerFailureCode == "GW_WORKER_CLEANUP_UNCONFIRMED";});
                Check(!owner.Profile.Unloaded && !owner.Reduced.Closed && !owner.Custody.Closed);
                if (fault != "")
                {
                    int prior = factory.Clients.Count;
                    Thread.Sleep(20); Check(factory.Clients.Count == prior); // No automatic WSL replay.
                    try {context.Dispose();throw new Exception("EXPECTED_FIRST_CLEANUP_FAILURE");}
                    catch (OwnerRecoveryRequired) {Check(!owner.Profile.Unloaded && !owner.Reduced.Closed);}
                    try {OwnerContext.Open(Binding(),password,new FakePlatform());throw new Exception("EXPECTED_RECOVERY_ADMISSION_BLOCK");}
                    catch (OwnerRecoveryRequired) {Check(true);}
                }
                context.Dispose();
                Check(worker.Inner.Closed && owner.Profile.Unloaded && owner.Reduced.Closed && context.Closed);
                foreach (FinitePlatform client in factory.Clients) Check(client.Inner.Closed);
                Check(factory.Clients.Count >= 2);
                Reject("GW_RECOVERY_NOT_ARMED",delegate {worker.Recovery.ConfirmStopped(delegate {},delegate {},delegate {});});
            }
            // Dispose holds owner/context admission locks while joining the
            // worker. Its recovery client must still make progress and finish
            // before token/profile unload, with no reentry through RunControl.
            FakePlatform concurrentOwner = new FakePlatform(); OwnerContext concurrentContext = OwnerContext.Open(Binding(),password,concurrentOwner);
            RecoveryFactory concurrentFactory = new RecoveryFactory(concurrentOwner); RecoveryWorker concurrentWorker = new RecoveryWorker(concurrentOwner);
            using (ManualResetEvent entered = new ManualResetEvent(false))
            using (ManualResetEvent release = new ManualResetEvent(false))
            {
                concurrentFactory.Configure = delegate(FinitePlatform finite) {finite.CollectEntered = entered; finite.ReleaseCollect = release;};
                concurrentContext.StartWorker(concurrentWorker,@"C:\Windows\System32",2000,concurrentFactory);
                AwaitLifetime(delegate {return concurrentWorker.Inner.SupervisionEntered;}); Exception failure = null;
                Thread disposer = new Thread(delegate() {try {concurrentContext.Dispose();} catch (Exception error) {failure = error;}}); disposer.IsBackground = true;
                try
                {
                    disposer.Start(); Check(entered.WaitOne(2000));
                    Check(!concurrentOwner.Profile.Unloaded && !concurrentOwner.Reduced.Closed && concurrentWorker.Inner.WindowsStopped);
                    release.Set(); Check(disposer.Join(2500) && failure == null);
                    Check(concurrentOwner.Profile.Unloaded && concurrentWorker.Inner.Closed && concurrentFactory.Clients.Count == 2);
                }
                finally {release.Set(); Check(disposer.Join(2500)); concurrentContext.Dispose();}
            }
            // A hung injected finite collector cannot hold the context gate
            // indefinitely. The real native collector has its own 15s deadline;
            // this fault proves bounded caller retention and a later retry.
            FakePlatform stuckOwner = new FakePlatform(); OwnerContext stuckContext = OwnerContext.Open(Binding(),password,stuckOwner);
            RecoveryFactory stuckFactory = new RecoveryFactory(stuckOwner); RecoveryWorker stuckWorker = new RecoveryWorker(stuckOwner);
            using (ManualResetEvent entered = new ManualResetEvent(false))
            using (ManualResetEvent release = new ManualResetEvent(false))
            {
                stuckFactory.Configure = delegate(FinitePlatform finite) {finite.CollectEntered = entered; finite.ReleaseCollect = release;};
                stuckContext.StartWorker(stuckWorker,@"C:\Windows\System32",40,stuckFactory);
                AwaitLifetime(delegate {return stuckWorker.Inner.SupervisionEntered;}); stuckWorker.Inner.FailSupervision = true;
                try
                {
                    Check(entered.WaitOne(2000)); System.Diagnostics.Stopwatch clock = System.Diagnostics.Stopwatch.StartNew();
                    try {stuckContext.Dispose();throw new Exception("EXPECTED_BOUNDED_RECOVERY_BUSY");}
                    catch (OwnerRecoveryRequired) {Check(clock.ElapsedMilliseconds < 1000 && !stuckOwner.Profile.Unloaded && !stuckOwner.Reduced.Closed);}
                    release.Set(); AwaitLifetime(delegate {return stuckWorker.Inner.Closed;}); stuckContext.Dispose(); Check(stuckOwner.Profile.Unloaded);
                }
                finally {release.Set(); stuckContext.Dispose();}
            }
        }
    }
    private static WslControlResult Inventory(string text)
    { return new WslControlResult(0, Encoding.Unicode.GetBytes(text), false); }
    private sealed class StopBackend : IWslStopBackend
    {
        internal readonly List<string> Calls = new List<string>();
        internal readonly Queue<WslControlResult> Inventories = new Queue<WslControlResult>();
        internal bool LaunchesClosed;
        internal string Fail = "";
        internal int OwnershipCalls, FailOwnership;
        internal WslControlResult Termination = Inventory("");
        private void Step(string name)
        { Calls.Add(name); if (Fail == name) throw new OwnerFailure("GW_TEST_STOP_FAILURE"); }
        public void CloseLaunchAdmission() { LaunchesClosed = true; Step("close-admission"); }
        public void AssertOwnership()
        { Check(LaunchesClosed); Step("ownership"); if (++OwnershipCalls == FailOwnership) throw new OwnerFailure("GW_TEST_OWNERSHIP_DRIFT"); }
        public void StopWindowsWorkerAndConfirm() { Step("windows-stop"); }
        public void AssertNoWindowsClients() { Step("no-clients"); }
        public WslControlResult Control(WslControlOperation operation)
        {
            Check(LaunchesClosed && Calls.Contains("windows-stop"));
            if (operation == WslControlOperation.ListRunning) { Step("list"); return Inventories.Dequeue(); }
            Check(operation == WslControlOperation.Terminate); Step("terminate-owned-only"); return Termination;
        }
    }
    private static StopBackend StopFixture(bool running)
    {
        StopBackend backend = new StopBackend();
        backend.Inventories.Enqueue(Inventory((running ? Binding().DistributionName + "\r\n" : "") + "Foreign-Distro\r\n"));
        backend.Inventories.Enqueue(Inventory("Foreign-Distro\r\n")); return backend;
    }
    private static void WslControlCases()
    {
        foreach (WslControlOperation operation in new WslControlOperation[] {WslControlOperation.ListRunning, WslControlOperation.Terminate})
        {
            WorkerPlan plan = WorkerPlan.Control(Binding(), @"C:\Users\HWG2222222222224222", @"C:\Windows\System32", operation);
            Check(plan.Application == @"C:\Windows\System32\wsl.exe" && plan.CurrentDirectory == @"C:\Windows\System32");
            Check(plan.CommandLine == "\"C:\\Windows\\System32\\wsl.exe\" " + (operation == WslControlOperation.ListRunning ? "--list --running --quiet" : "--terminate " + Binding().DistributionName));
            Check(!plan.CommandLine.Contains("--shutdown") && !plan.EnvironmentBlock.Contains("WSLENV"));
        }
        Reject("GW_WSL_COMMAND", delegate { WorkerPlan.Control(Binding(), @"C:\Users\HWG2222222222224222", @"C:\Windows\System32", (WslControlOperation)99); });
        foreach (string good in new string[] {"", "\uFEFF", "Ubuntu\r\n", "\uFEFFUbuntu\r\nOther distro\r\n"})
            Check(WslControlOutput.Running(Inventory(good)).Count == (good.Length <= 1 ? 0 : good.Contains("Other") ? 2 : 1));
        foreach (string bad in new string[] {"Ubuntu", "Ubuntu\n", "\r\n", "Ubuntu\r\n\r\n", " Ubuntu\r\n", "Ubuntu \r\n", "Ubuntu\r\nubuntu\r\n", "bad\0name\r\n", "bad\nname\r\n", "\uFFFE\r\n", new string('x',257) + "\r\n"})
        {
            Reject("GW_WSL_INVENTORY", delegate { WslControlOutput.Running(Inventory(bad)); });
        }
        foreach (WslControlResult bad in new WslControlResult[] {
            null, new WslControlResult(1,new byte[0],false), new WslControlResult(0,new byte[0],true),
            new WslControlResult(0,null,false), new WslControlResult(0,new byte[1],false),
            new WslControlResult(0,new byte[65538],false), new WslControlResult(0,new byte[] {0,216},false)})
            Reject("GW_WSL_INVENTORY", delegate { WslControlOutput.Running(bad); });
        GatewayBuildIdentity numericBuild=new GatewayBuildIdentity(new string('a',40),new string('b',40),new string('c',64));
        Guid numericAudit=new Guid("11111111-2222-4333-8444-555555555555");
        byte[] privateOutput=Encoding.Unicode.GetBytes("private-output-not-for-events\r\n");
        WslControlResult numeric=new WslControlResult(UInt32.MaxValue,privateOutput,7);
        string diagnostic=GatewayNativeEvidence.FormatCommandFailure("list-running",numeric,numericAudit,numericBuild,17);
        Check(diagnostic.EndsWith("|list-running|exit=4294967295|stdoutBytes="+privateOutput.Length+"|stderrBytes=7|stdoutOdd=0",StringComparison.Ordinal));
        Check(!diagnostic.Contains("private-output") && !diagnostic.Contains("\\") && diagnostic.Length<350);
        Check(numeric.HasErrorOutput && numeric.ErrorByteCount==7);
        Check(GatewayNativeEvidence.FormatCommandFailure("import",new WslControlResult(3,new byte[1],0),numericAudit,numericBuild,17).EndsWith("|import|exit=3|stdoutBytes=1|stderrBytes=0|stdoutOdd=1",StringComparison.Ordinal));
        Check(GatewayNativeEvidence.FormatCommandFailure("import",null,numericAudit,numericBuild,17).EndsWith("|import|exit=unknown|stdoutBytes=-1|stderrBytes=-1|stdoutOdd=-1",StringComparison.Ordinal));
        Reject("GW_WSL_RESULT_ERROR_LENGTH",delegate{new WslControlResult(0,new byte[0],-1);});
        Reject("GW_NATIVE_EVIDENCE_FIELDS",delegate{GatewayNativeEvidence.FormatCommandFailure("bad|phase",numeric,numericAudit,numericBuild,17);});
        Reject("GW_NATIVE_EVIDENCE_FIELDS",delegate{GatewayNativeEvidence.FormatCommandFailure("import",numeric,Guid.Empty,numericBuild,17);});
        WslControlOutput.Terminated(Inventory(""));
        foreach (WslControlResult bad in new WslControlResult[] {null, Inventory("done"), new WslControlResult(1,new byte[0],false),new WslControlResult(0,new byte[0],true)})
            Reject("GW_WSL_TERMINATE_RESULT", delegate { WslControlOutput.Terminated(bad); });

        foreach (bool running in new bool[] {false,true})
        {
            StopBackend backend = StopFixture(running); WslStopProof.Confirm(Binding(),backend);
            Check(backend.LaunchesClosed && backend.Inventories.Count == 0 && backend.Calls[0] == "close-admission" && backend.Calls[backend.Calls.Count-1] == "no-clients");
            Check(backend.Calls.Contains("terminate-owned-only") == running && backend.OwnershipCalls == (running ? 5 : 4));
        }
        foreach (string step in new string[] {"close-admission","windows-stop","list","terminate-owned-only","no-clients"})
        {
            StopBackend backend = StopFixture(true); backend.Fail = step;
            Reject("GW_TEST_STOP_FAILURE", delegate { WslStopProof.Confirm(Binding(),backend); }); Check(backend.LaunchesClosed);
        }
        for (int drift = 1; drift <= 5; drift++)
        {
            StopBackend backend = StopFixture(true); backend.FailOwnership = drift;
            Reject("GW_TEST_OWNERSHIP_DRIFT", delegate { WslStopProof.Confirm(Binding(),backend); }); Check(backend.LaunchesClosed);
            Check(!backend.Calls.Contains("no-clients"));
        }
        StopBackend stillRunning = StopFixture(true); stillRunning.Inventories.Clear();
        stillRunning.Inventories.Enqueue(Inventory(Binding().DistributionName + "\r\n")); stillRunning.Inventories.Enqueue(Inventory(Binding().DistributionName + "\r\n"));
        Reject("GW_WSL_STILL_RUNNING", delegate { WslStopProof.Confirm(Binding(),stillRunning); }); Check(stillRunning.LaunchesClosed);
        StopBackend malformed = StopFixture(false); malformed.Inventories.Clear(); malformed.Inventories.Enqueue(Inventory("bad"));
        Reject("GW_WSL_INVENTORY", delegate { WslStopProof.Confirm(Binding(),malformed); }); Check(!malformed.Calls.Contains("terminate-owned-only"));
        StopBackend terminateFailed = StopFixture(true); terminateFailed.Termination = new WslControlResult(1,new byte[0],false);
        Reject("GW_WSL_TERMINATE_RESULT", delegate { WslStopProof.Confirm(Binding(),terminateFailed); }); Check(terminateFailed.Inventories.Count == 1);

        using (System.Security.SecureString password = FixturePassword())
        {
            foreach (string fault in new string[] {"", "authorize", "create", "measure", "assign", "verify", "pipes", "resume", "collect", "drift", "stop", "close"})
            {
                FakePlatform owner = new FakePlatform(); OwnerContext context = OwnerContext.Open(Binding(),password,owner);
                FinitePlatform finite = new FinitePlatform(owner);
                if (fault == "collect") finite.CollectBad = true;
                else if (fault == "drift") finite.Inner.ChildBad = delegate(TokenFacts facts) {facts.Authentication="0000000000654321";};
                else if (fault == "stop") finite.Inner.StopFailures = 1;
                else if (fault == "close") finite.Inner.CloseFailures = 1;
                else if (fault != "") finite.Inner.FailAt = fault;
                try
                {
                    if (fault == "") {Check(context.RunControl(finite,WslControlOperation.ListRunning,@"C:\Windows\System32").ExitCode == 0);Check(finite.Inner.Closed);}
                    else if (fault == "stop" || fault == "close")
                    {
                        try {context.RunControl(finite,WslControlOperation.Terminate,@"C:\Windows\System32");throw new Exception("EXPECTED_CONTROL_RETENTION");}
                        catch (OwnerRecoveryRequired) { Check(!owner.Profile.Unloaded && !owner.Reduced.Closed && !finite.Inner.Closed); }
                        try {OwnerContext.Open(Binding(),password,new FakePlatform());throw new Exception("EXPECTED_ADMISSION_BLOCK");}
                        catch (OwnerRecoveryRequired) { Check(true); }
                    }
                    else Reject(fault == "drift" ? "GW_WSL_TOKEN_DRIFT" : "GW_TEST_",delegate {context.RunControl(finite,WslControlOperation.ListRunning,@"C:\Windows\System32");});
                    Check(!owner.Profile.Unloaded && !owner.Reduced.Closed);
                }
                finally { context.Dispose(); }
                Check(owner.Profile.Unloaded && owner.Reduced.Closed && finite.Inner.Closed);
                Check(owner.Events.IndexOf("worker-close") < owner.Events.IndexOf("unload"));
                if (fault == "drift" || fault == "verify") Check(!owner.Events.Contains("worker-resume"));
            }
        }
        // Execute the real bounded drain on fake requests and actual test-owned
        // pipes. Neither case creates a Windows process or invokes WSL.
        int roots = BoundedPipe.RetainedCount;
        foreach (int size in new int[] {0,17,65536,65537})
        {
            FakePipe io = new FakePipe(); if (size != 0) io.Data.Enqueue(new byte[size]);
            BoundedPipe pipe = new BoundedPipe(io); WslOutputDrain drain = new WslOutputDrain(pipe);
            try { drain.Start(); if (size > 65536) Reject("GW_WSL_OUTPUT_UNCONFIRMED",delegate {drain.Finish(2000);}); else Check(drain.Finish(2000).Length == size); }
            finally { drain.CancelAndJoin(); pipe.CancelAndClose(); }
        }
        LocalPipePair silent = LocalPipePair.Open(false); WslOutputDrain idle = new WslOutputDrain(silent.Parent);
        try { idle.Start(); Reject("GW_WSL_OUTPUT_UNCONFIRMED",delegate {idle.Finish(20);}); idle.CancelAndJoin(); Check(!silent.Parent.Pending); }
        finally {idle.CancelAndJoin();silent.Close();}
        foreach (string fault in new string[] {"", "stderr", "exit", "wait", "timeout", "clock", "deadline", "late-finish", "overflow"})
        {
            FakePipe stdin = new FakePipe(), stdout = new FakePipe(), stderr = new FakePipe();
            stdout.Data.Enqueue(fault == "overflow" ? new byte[65537] : Encoding.Unicode.GetBytes("Ubuntu\r\n"));
            if (fault == "stderr") stderr.Data.Enqueue(new byte[] {1});
            BoundedPipe inPipe = new BoundedPipe(stdin), outPipe = new BoundedPipe(stdout), errPipe = new BoundedPipe(stderr);
            WslFiniteCapture capture = new WslFiniteCapture(inPipe,outPipe,errPipe); long time = 10; int clockReads = 0;
            try
            {
                Func<WslControlResult> collect = delegate {
                    return capture.Collect(15000,delegate(int timeout) {
                        Check(timeout == 15000 && stdin.Closed);
                        if (fault == "clock") time = 9; else if (fault == "deadline") time = 15010;
                        return fault == "timeout" ? 258u : fault == "wait" ? 0xFFFFFFFFu : 0u;
                    },delegate {return fault == "exit" ? 7u : 0u;},delegate {if (++clockReads == 5 && fault == "late-finish") time = 15010; return time;});
                };
                if (fault == "wait" || fault == "timeout" || fault == "clock" || fault == "deadline" || fault == "late-finish" || fault == "overflow")
                    Reject(fault == "overflow" ? "GW_WSL_OUTPUT_UNCONFIRMED" : "GW_WSL_COMMAND_",delegate {collect();});
                else
                {
                    WslControlResult result = collect();
                    Check(Encoding.Unicode.GetString(result.Output) == "Ubuntu\r\n" && result.HasErrorOutput == (fault == "stderr") && result.ExitCode == (fault == "exit" ? 7u : 0u));
                }
                Reject("GW_WSL_COLLECT_INPUT",delegate {capture.Collect(15000,delegate(int timeout) {return 0u;},delegate {return 0u;},delegate {return time;});});
            }
            finally {capture.CancelAndJoin();inPipe.CancelAndClose();outPipe.CancelAndClose();errPipe.CancelAndClose();}
        }
        Check(BoundedPipe.RetainedCount == roots && LocalPipePair.RetainedCount == 0);
    }

    private static void WslTerminateOutputCases()
    {
        foreach(string message in new string[]{"","The operation completed successfully.\r\n","Der Vorgang wurde erfolgreich beendet.\r\n","\uFEFF操作は正常に完了しました。\r\n"})
        {
            WslControlOutput.Terminated(Inventory(message));
            StopBackend stopped=StopFixture(true);stopped.Termination=Inventory(message);WslStopProof.Confirm(Binding(),stopped);
            Check(stopped.Inventories.Count==0 && stopped.Calls.Contains("no-clients"));
            StopBackend running=StopFixture(true);running.Termination=Inventory(message);running.Inventories.Clear();
            running.Inventories.Enqueue(Inventory(Binding().DistributionName+"\r\n"));running.Inventories.Enqueue(Inventory(Binding().DistributionName+"\r\n"));
            Reject("GW_WSL_STILL_RUNNING",delegate{WslStopProof.Confirm(Binding(),running);});
        }
        foreach(WslControlResult bad in new WslControlResult[]{null,Inventory("done"),Inventory("bad\0text\r\n"),Inventory("bad\u001btext\r\n"),
            new WslControlResult(1,System.Text.Encoding.Unicode.GetBytes("The operation completed successfully.\r\n"),false),
            new WslControlResult(0,new byte[0],true),new WslControlResult(0,null,false),new WslControlResult(0,new byte[1],false),
            new WslControlResult(0,new byte[65538],false),new WslControlResult(0,new byte[]{0,216},false)})
            Reject("GW_WSL_TERMINATE_RESULT",delegate{WslControlOutput.Terminated(bad);});
        Console.WriteLine("{\"verdict\":\"PASS_TERMINATE_ACK_AND_INDEPENDENT_STOP_PROOF_ONLY\",\"wslInvoked\":false,\"nativeStateMutationsPerformed\":false}");
    }
}
