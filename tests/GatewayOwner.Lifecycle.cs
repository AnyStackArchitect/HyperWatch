// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private sealed class RemovalOrderingBackend:IGatewayRemovalTransaction
    {
        internal readonly List<string> Calls=new List<string>();internal string Fault="";internal bool After;
        internal Action CloseObservation;
        private bool intent,captured,released,submitted,closed,registration,diskDisposition,disk,storage,profile,context,ownerIntent,owner,removed,archived;
        private void Step(string stage,Action effect){Calls.Add(stage);if(Fault==stage && !After)throw new OwnerFailure("GW_REMOVAL_SYNTHETIC");effect();if(Fault==stage && After)throw new OwnerFailure("GW_REMOVAL_SYNTHETIC");}
        public void AssertExclusiveInstalledSource(){Step("source",delegate{});}
        public void ConfirmActualOwnedStop(){Step("stop",delegate{});}
        public void PersistUnregisterIntent(){Step("unregister-intent",delegate{intent=true;});}
        public void CaptureDeletionCustody(){Step("capture",delegate{Check(intent && !released);captured=true;});}
        public void ReleaseOriginalOwnership(){Step("handoff",delegate{Check(intent && captured);released=true;});}
        public void SubmitExactUnregister(){Step("unregister",delegate{Check(intent && captured && released && !submitted);submitted=true;});}
        public void CloseWindowsClient(){Step("close-client",delegate{Check(submitted);if(CloseObservation!=null)CloseObservation();closed=true;});}
        public void ConfirmOriginalRegistrationDeleted(){Step("registration",delegate{Check(closed);registration=true;});}
        public void RetireOriginalDisk(){Step("delete-original-disk",delegate{Check(closed && registration);diskDisposition=true;});}
        public void ConfirmOriginalDiskDeleted(){Step("disk",delegate{Check(closed && registration && diskDisposition);disk=true;});}
        public void RetireExactEmptyStorage(){Step("storage",delegate{Check(disk && registration);storage=true;});}
        public void PersistProfileOnly(){Step("profile-only",delegate{Check(storage && registration && disk && closed);profile=true;});}
        public void CloseOwnerContext(){Step("close-context",delegate{Check(profile);context=true;});}
        public void PersistOwnerRemovalIntent(){Step("owner-intent",delegate{Check(context && profile);ownerIntent=true;});}
        public void RemoveExactOwnerAndProfile(){Step("owner",delegate{Check(ownerIntent && context);owner=true;});}
        public void PersistRemovedTombstone(){Step("removed",delegate{Check(owner && storage);removed=true;});}
        public void ArchiveOwnedMetadata(){Step("archive",delegate{Check(removed && context && closed);archived=true;});}
        internal bool Archived{get{return archived;}}
    }
    private static void RemovalTransactionCases()
    {
        RemovalProcessDrainCases();
        string target=@"C:\ProgramData\HyperWatch-GatewayArchives\fixture";byte[] rename=GatewayRemovalRenameImage.Create(target);
        Check(rename.Length==22+target.Length*2 && BitConverter.ToInt32(rename,16)==target.Length*2);
        for(int i=0;i<16;i++)Check(rename[i]==0);Check(rename[rename.Length-1]==0 && rename[rename.Length-2]==0);
        Check(System.Text.Encoding.Unicode.GetString(rename,20,target.Length*2)==target);
        foreach(string badPath in new string[]{null,"relative",@"C:\archive:stream",@"\\server\archive"})Reject("GW_STATE_PATH",delegate{GatewayRemovalRenameImage.Create(badPath);});
        GatewayWslRemovalObservation.Registration(1018);Check(true);
        foreach(int status in new int[]{0,2,3,5,6,234,259,1017})Reject("GW_WSL_REMOVAL_ORIGINAL_REGISTRATION",delegate{GatewayWslRemovalObservation.Registration(status);});
        foreach(uint links in new uint[]{0,1,2}){GatewayWslRemovalObservation.Deleted(1,links);Check(true);}
        GatewayWslRemovalObservation.Deleted(0,0);Check(true);
        foreach(uint links in new uint[]{1,2,UInt32.MaxValue})Reject("GW_WSL_REMOVAL_ORIGINAL_FILE",delegate{GatewayWslRemovalObservation.Deleted(0,links);});
        foreach(byte pending in new byte[]{2,255})Reject("GW_WSL_REMOVAL_ORIGINAL_FILE",delegate{GatewayWslRemovalObservation.Deleted(pending,0);});
        Check(GatewayWslRemovalObservation.NeedsDisposition(0,1));
        foreach(uint links in new uint[]{0,1,2})Check(!GatewayWslRemovalObservation.NeedsDisposition(1,links));
        Check(!GatewayWslRemovalObservation.NeedsDisposition(0,0));
        foreach(uint links in new uint[]{2,UInt32.MaxValue})Reject("GW_WSL_REMOVAL_ORIGINAL_FILE",delegate{GatewayWslRemovalObservation.NeedsDisposition(0,links);});
        foreach(byte pending in new byte[]{2,255})Reject("GW_WSL_REMOVAL_ORIGINAL_FILE",delegate{GatewayWslRemovalObservation.NeedsDisposition(pending,0);});
        RemovalOrderingBackend good=new RemovalOrderingBackend();GatewayRemovalTransaction transaction=new GatewayRemovalTransaction();transaction.Run(good);Check(transaction.Completed && good.Archived && good.Calls.Count==17);
        string[] order=good.Calls.ToArray();Reject("GW_REMOVAL_TRANSACTION_USED",delegate{transaction.Run(good);});Check(good.Calls.Count==17);
        foreach(string fault in order)foreach(bool after in new bool[]{false,true}){
            RemovalOrderingBackend fake=new RemovalOrderingBackend{Fault=fault,After=after};transaction=new GatewayRemovalTransaction();
            Reject("GW_REMOVAL_SYNTHETIC",delegate{transaction.Run(fake);});Check(!transaction.Completed);
            Check(fake.Calls.SequenceEqual(order.Take(Array.IndexOf(order,fault)+1)));
            if(fault!="archive")Check(!fake.Archived);
            int count=fake.Calls.Count;fake.Fault="";Reject("GW_REMOVAL_TRANSACTION_USED",delegate{transaction.Run(fake);});Check(fake.Calls.Count==count);
        }
        transaction=new GatewayRemovalTransaction();Reject("GW_REMOVAL_TRANSACTION_ARGUMENT",delegate{transaction.Run(null);});Reject("GW_REMOVAL_TRANSACTION_USED",delegate{transaction.Run(good);});
        GatewayRecord before=ControllerStore().Read();
        Reject("GW_REMOVAL_INITIAL_STATE",delegate{GatewayRemovalOpening.Assert(null);});
        foreach(string phase in new string[]{"stopped","imported"})foreach(string pending in new string[]{"","stop"}){
            GatewayRecord candidate=before.Copy();candidate.Phase=phase;candidate.PossiblyRunning=phase=="imported";candidate.Pending=pending;candidate.OperationId=pending==""?"":Guid.NewGuid().ToString("D");
            GatewayRemovalOpening.Assert(candidate);Check(true);
        }
        GatewayRecord starting=before.Copy();starting.Phase="stopped";starting.PossiblyRunning=true;starting.Pending="start";starting.OperationId=Guid.NewGuid().ToString("D");GatewayRemovalOpening.Assert(starting);Check(true);
        GatewayRecord removing=before.Copy();removing.Phase="stopped";removing.PossiblyRunning=false;removing.Pending="unregister";removing.OperationId=Guid.NewGuid().ToString("D");
        Reject("GW_REMOVAL_INITIAL_STATE",delegate{GatewayRemovalOpening.Assert(removing);});
        for(int step=0;step<6;step++){
            GatewayRecord next=before.Copy();next.Revision++;
            if(step%2==0){next.Pending=step==0?"stop":step==2?"unregister":"remove-owner";next.OperationId=Guid.NewGuid().ToString("D");}
            else{next.Pending="";next.OperationId="";if(step==1){next.Phase="stopped";next.PossiblyRunning=false;}else if(step==3){next.Phase="profile";next.Registration="";next.Storage="";next.StorageIdentity="";next.DiskIdentity="";}else{next.Phase="removed";next.Credential=new byte[0];}}
            bool stopped=step>=1,unregistered=step>=3,ownerRemoved=step==5;
            GatewayRemovalWritePolicy.Assert(before,next,stopped,unregistered,ownerRemoved);Check(true);
            GatewayRecord drift=next.Copy();drift.SourceCommit=new string('f',40);Reject("GW_REMOVAL_WRITE",delegate{GatewayRemovalWritePolicy.Assert(before,drift,stopped,unregistered,ownerRemoved);});
            drift=next.Copy();drift.Revision++;Reject("GW_REMOVAL_WRITE",delegate{GatewayRemovalWritePolicy.Assert(before,drift,stopped,unregistered,ownerRemoved);});
            if(stopped)Reject("GW_REMOVAL_WRITE",delegate{GatewayRemovalWritePolicy.Assert(before,next,false,unregistered,ownerRemoved);});
            if(unregistered)Reject("GW_REMOVAL_WRITE",delegate{GatewayRemovalWritePolicy.Assert(before,next,stopped,false,ownerRemoved);});
            if(ownerRemoved)Reject("GW_REMOVAL_WRITE",delegate{GatewayRemovalWritePolicy.Assert(before,next,stopped,unregistered,false);});
            before=next;
        }
    }
    private static void RemovalProcessDrainCases()
    {
        foreach(string fault in new[]{"","unknown","fence","unregister-time","late-absence","persistent"}){
            long elapsed=0;int scans=0,checksOfAuthority=0;
            List<int> sleeps=new List<int>();
            GatewayImportDeadline unregisterAge=new GatewayImportDeadline(delegate{return 179750+elapsed;});
            RemovalOrderingBackend native=new RemovalOrderingBackend{
                CloseObservation=delegate{
                    GatewayOwnerProcessQuiescence.Confirm(delegate{
                        scans++;
                        if(fault=="unknown")throw new OwnerFailure("GW_PROVISION_PROCESS_UNKNOWN");
                        if(fault=="late-absence"){elapsed=250;return;}
                        if(fault!="" || scans<3)throw new OwnerFailure("GW_PROVISION_PROCESS_RETAINED");
                    },delegate{return elapsed;},delegate(int milliseconds){
                        sleeps.Add(milliseconds);elapsed+=milliseconds;
                    },65000,delegate{
                        checksOfAuthority++;
                        if(fault=="fence" && checksOfAuthority==2)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");
                        return fault=="persistent"?Int32.MaxValue:unregisterAge.Remaining();
                    });
                }
            };
            GatewayRemovalTransaction transaction=new GatewayRemovalTransaction();
            if(fault==""){
                transaction.Run(native);
                Check(transaction.Completed && native.Archived && scans==3 && checksOfAuthority==6);
                Check(sleeps.SequenceEqual(new[]{100,100}));
            }else{
                string failure=fault=="unknown"?"GW_PROVISION_PROCESS_UNKNOWN":
                    fault=="fence"?"GW_CORE_LIFETIME_NATIVE_CLAIM":
                    fault=="persistent"?"GW_PROVISION_PROCESS_DRAIN_TIMEOUT":"GW_IMPORT_TIMEOUT";
                Reject(failure,delegate{transaction.Run(native);});
                Check(!transaction.Completed && !native.Archived && native.Calls.Last()=="close-client");
                int calls=native.Calls.Count;
                Reject("GW_REMOVAL_TRANSACTION_USED",delegate{transaction.Run(native);});
                Check(native.Calls.Count==calls);
                if(fault=="unknown")Check(scans==1 && checksOfAuthority==1 && sleeps.Count==0);
                if(fault=="fence")Check(scans==1 && checksOfAuthority==2 && sleeps.Count==0);
                if(fault=="late-absence")Check(scans==1 && elapsed==250 && sleeps.Count==0);
                if(fault=="unregister-time")Check(scans==3 && elapsed==250 && sleeps.SequenceEqual(new[]{100,100,50}));
                if(fault=="persistent")Check(scans==650 && elapsed==65000 && sleeps.All(delegate(int ms){return ms==100;}));
            }
            Check(native.Calls.Count(delegate(string step){return step=="unregister";})==1);
        }
    }
    [System.Runtime.InteropServices.DllImport("kernel32.dll",EntryPoint="GetFileAttributesW",CharSet=System.Runtime.InteropServices.CharSet.Unicode,SetLastError=true)]
    private static extern uint RemovalTestGetFileAttributes(string path);
    private static string RemovalTestIdentity(string path)
    {using(Microsoft.Win32.SafeHandles.SafeFileHandle handle=GatewayStageNative.CreateFileW(path,0x20080,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero))return GatewayStageNative.Identity(handle,true);}
    // A large file is read once while it stays the same file with the same times,
    // also after its folder moved. Every change reads it again.
    private static void StoredDigestNativeCases()
    {
        string root=Path.Combine(Path.GetFullPath(Path.GetTempPath()),"hw-stored-digest-"+Guid.NewGuid().ToString("N")),source=Path.Combine(root,"source"),moved=Path.Combine(root,"moved");
        Directory.CreateDirectory(source);string large=Path.Combine(source,"rootfs.tar"),small=Path.Combine(source,"small.bin");
        try{
            byte[] content=new byte[GatewayStoredDigests.Minimum+1];content[5]=7;File.WriteAllBytes(large,content);File.WriteAllBytes(small,new byte[]{1});
            Func<byte[],string> hash=delegate(byte[] value){using(System.Security.Cryptography.SHA256 sha=System.Security.Cryptography.SHA256.Create())return BitConverter.ToString(sha.ComputeHash(value)).Replace("-","").ToLowerInvariant();};
            string expected=hash(content);GatewayStoredDigests digests=new GatewayStoredDigests();int fences=0;Action fence=delegate{fences++;};
            for(int i=0;i<3;i++)GatewayRemovedMetadataArchive.AssertStoredFile(large,content.Length,expected,digests,fence);
            Check(digests.Reads==1 && fences==6);
            Directory.Move(source,moved);large=Path.Combine(moved,"rootfs.tar");small=Path.Combine(moved,"small.bin");
            GatewayRemovedMetadataArchive.AssertStoredFile(large,content.Length,expected,digests,fence);Check(digests.Reads==1);
            Reject("GW_REMOVAL_ARCHIVE_CONTENT",delegate{GatewayRemovedMetadataArchive.AssertStoredFile(large,content.Length,new string('0',64),digests,fence);});
            // The same size and the old write time do not hide other content.
            DateTime written=File.GetLastWriteTimeUtc(large);content[5]=8;File.WriteAllBytes(large,content);File.SetLastWriteTimeUtc(large,written);
            Reject("GW_REMOVAL_ARCHIVE_CONTENT",delegate{GatewayRemovedMetadataArchive.AssertStoredFile(large,content.Length,expected,digests,fence);});
            Check(digests.Reads==2 && File.GetLastWriteTimeUtc(large)==written);
            GatewayRemovedMetadataArchive.AssertStoredFile(large,content.Length,hash(content),digests,fence);Check(digests.Reads==2);
            // Another file at the same path is read as well.
            File.Delete(large);File.WriteAllBytes(large,content);GatewayRemovedMetadataArchive.AssertStoredFile(large,content.Length,hash(content),digests,fence);Check(digests.Reads==3);
            // Small files are always read.
            GatewayRemovedMetadataArchive.AssertStoredFile(small,1,hash(new byte[]{1}),digests,fence);File.WriteAllBytes(small,new byte[]{2});
            Reject("GW_REMOVAL_ARCHIVE_CONTENT",delegate{GatewayRemovedMetadataArchive.AssertStoredFile(small,1,hash(new byte[]{1}),digests,fence);});
            // A program that may still write keeps the file from being accepted.
            using(FileStream writer=new FileStream(large,FileMode.Open,FileAccess.Write,FileShare.ReadWrite))
                Reject("GW_STAGE_INFORMATION",delegate{GatewayRemovedMetadataArchive.AssertStoredFile(large,content.Length,hash(content),digests,fence);});
        }finally{foreach(string file in new string[]{large,small})File.Delete(file);foreach(string directory in new string[]{source,moved})if(Directory.Exists(directory))Directory.Delete(directory,false);Directory.Delete(root,false);}
    }
    private static int RemovalRenameNativeCases()
    {
        int start=checks;StoredDigestNativeCases();string temporary=Path.GetFullPath(Path.GetTempPath()),root=Path.Combine(temporary,"hw-removal-rename-"+Guid.NewGuid().ToString("N"));
        if(!root.StartsWith(temporary,StringComparison.OrdinalIgnoreCase) || Directory.Exists(root) || File.Exists(root))throw new Exception("NATIVE_RENAME_FIXTURE_SCOPE");Directory.CreateDirectory(root);
        Type type=typeof(GatewayRemovedMetadataArchive).GetNestedType("RetainedRename",System.Reflection.BindingFlags.NonPublic);
        System.Reflection.BindingFlags flags=System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic;
        Dictionary<string,string> cleanup=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);List<string> trials=new List<string>();
        // Another program can hold a file for a moment. Only then is a step tried again, and never without the fence.
        int waits=0,asked=0;Action count=delegate{asked++;};Check(GatewayBusyFile.Wait(5,ref waits,count) && GatewayBusyFile.Wait(32,ref waits,count) && waits==2 && asked==4);
        Check(!GatewayBusyFile.Wait(183,ref waits,count) && !GatewayBusyFile.Wait(2,ref waits,count));waits=40;Check(!GatewayBusyFile.Wait(5,ref waits,count) && waits==40 && asked==4);
        foreach(string fault in new string[]{"success","busy","held","collision","identity","fence"}){
            bool moves=fault=="success" || fault=="busy";int fences=0;
            string trial=Path.Combine(root,fault),source=Path.Combine(trial,"source"),destination=Path.Combine(trial,"destination"),foreign=Path.Combine(trial,"foreign");
            Directory.CreateDirectory(source);Directory.CreateDirectory(foreign);File.WriteAllBytes(Path.Combine(source,"content.bin"),new byte[]{1,2,3,4});
            string original=RemovalTestIdentity(source),foreignId=RemovalTestIdentity(foreign),destinationId=null;
            cleanup.Add(source,original);cleanup.Add(foreign,foreignId);trials.Add(trial);
            if(fault=="collision"){Directory.CreateDirectory(destination);File.WriteAllBytes(Path.Combine(destination,"collision.bin"),new byte[]{9});destinationId=RemovalTestIdentity(destination);cleanup.Add(destination,destinationId);}
            object move=Activator.CreateInstance(type,flags,null,new object[]{source,destination,fault=="identity"?foreignId:original},null);
            Action<string,object[]> invoke=delegate(string name,object[] arguments){try{type.GetMethod(name,flags).Invoke(move,arguments);}catch(System.Reflection.TargetInvocationException error){throw error.InnerException;}};
            try{
                if(fault=="identity")Reject("GW_REMOVAL_ARCHIVE_MOVE_IDENTITY",delegate{invoke("OpenRead",new object[0]);});
                else{
                    invoke("OpenRead",new object[0]);
                    using(Microsoft.Win32.SafeHandles.SafeFileHandle parent=GatewayStageNative.CreateFileW(trial,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){
                        GatewayStageNative.Identity(parent,true);
                        Action fence=delegate{fences++;if(fault=="fence" || (fault=="held" && fences>6))throw new OwnerFailure("GW_REMOVAL_RENAME_EXPIRED");};
                        // Windows does not rename a folder while a file in it is open.
                        FileStream open=fault=="busy" || fault=="held"?new FileStream(Path.Combine(source,"content.bin"),FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete):null;
                        try{
                        if(fault=="busy"){System.Threading.Thread release=new System.Threading.Thread(delegate(){System.Threading.Thread.Sleep(600);open.Dispose();});release.Start();invoke("Move",new object[]{fence});release.Join();Check(fences>=5);}
                        else if(fault=="success"){invoke("Move",new object[]{fence});Check(fences==1);}
                        else Reject(fault=="collision"?"GW_REMOVAL_ARCHIVE_MOVE_WIN32_":"GW_REMOVAL_RENAME_EXPIRED",delegate{invoke("Move",new object[]{fence});});
                        }finally{if(open!=null)open.Dispose();}
                        if(fault=="held")Check(fences==7);
                    }
                }
                if(moves){
                    Check(RemovalTestGetFileAttributes(source)==UInt32.MaxValue && System.Runtime.InteropServices.Marshal.GetLastWin32Error()==2);
                    Check(RemovalTestIdentity(destination)==original && File.ReadAllBytes(Path.Combine(destination,"content.bin")).SequenceEqual(new byte[]{1,2,3,4}));
                    invoke("AssertIdentity",new object[0]);Reject("GW_REMOVAL_ARCHIVE_MOVE_USED",delegate{invoke("Move",new object[]{(Action)delegate{}});});
                    cleanup.Remove(source);cleanup.Add(destination,original);
                }else{
                    Check(RemovalTestIdentity(source)==original && File.ReadAllBytes(Path.Combine(source,"content.bin")).SequenceEqual(new byte[]{1,2,3,4}));
                    if(fault=="collision")Check(RemovalTestIdentity(destination)==destinationId && File.ReadAllBytes(Path.Combine(destination,"collision.bin")).SequenceEqual(new byte[]{9}));
                    else Check(!Directory.Exists(destination));
                }
                Check(RemovalTestIdentity(foreign)==foreignId);
            }finally{((IDisposable)move).Dispose();}
        }
        // Retain unexpected fixture content instead of deleting recursively.
        foreach(KeyValuePair<string,string> item in cleanup){
            string directory=Path.GetFullPath(item.Key);if(!directory.StartsWith(root+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase) || RemovalTestIdentity(directory)!=item.Value)throw new Exception("NATIVE_RENAME_FIXTURE_CLEANUP_SCOPE");
            foreach(string name in new string[]{"content.bin","collision.bin"}){
                string file=Path.Combine(directory,name);if(!File.Exists(file))continue;
                byte[] value=name=="content.bin"?new byte[]{1,2,3,4}:new byte[]{9};
                if((File.GetAttributes(file)&FileAttributes.ReparsePoint)!=0 || !File.ReadAllBytes(file).SequenceEqual(value))throw new Exception("NATIVE_RENAME_FIXTURE_CLEANUP_CONTENT");File.Delete(file);
            }Directory.Delete(directory,false);
        }
        foreach(string trial in trials)Directory.Delete(trial,false);Directory.Delete(root,false);return checks-start;
    }
    private sealed class CreationPlatform : IAccountCreation
    {
        internal bool Exists, Disabled = true;
        internal string Fail = "";
        internal System.Security.SecureString Secret;
        internal readonly List<string> Calls = new List<string>();
        private void Step(string name) { Calls.Add(name); if (Fail == name) throw new OwnerFailure("GW_SYNTHETIC_NATIVE"); }
        public void AssertHelper() { Step("helper"); }
        public string MachineSid() { Step("machine"); return "S-1-5-21-1001-2002-3003"; }
        public void AssertFresh(string name) { Step("fresh"); if (Exists) throw new OwnerFailure("GW_PROVISION_COLLISION"); }
        public System.Security.SecureString NewPassword() { Step("secret"); Secret = FixturePassword(); return Secret; }
        public void CreateDisabled(string name, string installation, System.Security.SecureString password)
        { Check(password == Secret && name == "HWG2222222222224222"); Exists = true; Disabled = true; Step("created"); }
        public string ResolveSid(string name) { Step("sid"); return Sid; }
        public void AssertDisabled(string name) { Step("disabled"); if (!Disabled) throw new OwnerFailure("GW_PROVISION_OWNER"); }
        public void SetAndVerifyRights(string sid) { Step("rights"); }
        public byte[] Protect(GatewayRecord record, System.Security.SecureString password) { Step("protect"); Check(password == Secret && record.OwnerSid == Sid); return new byte[] {1,2,3}; }
    }
    private sealed class MemoryGatewayStore : IGatewayStore
    {
        internal byte[] Bytes;
        internal string Fail = "";
        internal readonly List<string> Writes = new List<string>();
        internal readonly List<byte[]> Archives = new List<byte[]>();
        internal MemoryGatewayStore() { Bytes = GatewayRecordCodec.Encode(NewGatewayRecord()); }
        public GatewayRecord Read() { return GatewayRecordCodec.Decode(Bytes); }
        public void Write(long expected, GatewayRecord record)
        {
            Check(Read().Revision == expected && record.Revision == expected + 1);
            if (Fail == "before") throw new IOException("synthetic-before-write");
            Bytes = GatewayRecordCodec.Encode(record); Writes.Add(record.Pending + ":" + record.Phase + ":" + record.PossiblyRunning);
            if (Fail == "after") throw new IOException("synthetic-after-write");
        }
        public void Dispose() { }
        public void ArchiveRemoved(GatewayRecord record)
        { if (Fail == "archive") throw new IOException("synthetic-archive-failure"); Archives.Add(GatewayRecordCodec.Encode(record)); }
    }
    private static GatewayRecord NewGatewayRecord()
    {
        OwnerBinding binding = Binding();
        return new GatewayRecord {InstallationId = binding.InstallationId, MachineSid = "S-1-5-21-1001-2002-3003", SourceCommit = binding.SourceCommit,
            SourceTree = binding.SourceTree, BundleSha256 = binding.BundleSha256};
    }
    private sealed class ControlledRun : IGatewayOwnedRun,IGatewayOwnedRunFactory
    {
        internal MemoryGatewayStore Store;
        internal string Fail="";
        internal int Creates,Starts,Acknowledgements,Stops;
        internal bool Started,Stopped;
        internal GatewayRecord Intent;
        public IGatewayOwnedRun Create() {Creates++;if(Fail=="factory")throw new OwnerFailure("GW_TEST_FACTORY");return this;}
        public void Start(GatewayRecord intent)
        {
            Starts++;Intent=intent.Copy();GatewayRecord durable=Store.Read();
            Check(durable.Pending=="start" && durable.PossiblyRunning && durable.Revision==intent.Revision && durable.OperationId==intent.OperationId);
            Started=true;if(Fail=="start")throw new OwnerFailure("GW_TEST_START");
        }
        public WorkerStartupReceipt WaitForStartup(int milliseconds)
        {
            Acknowledgements++;Check(milliseconds==WorkerProtocol.StartupMilliseconds && Started && Store.Read().Pending=="start");
            if(Fail=="ack")throw new OwnerFailure("GW_STARTUP_TIMEOUT");
            if(Fail=="commit")Store.Fail="after";
            OwnerBinding binding=Intent.Binding();
            if(Fail=="foreign")binding=new OwnerBinding(binding.InstallationId,binding.OwnerSid,new string('f',40),binding.SourceTree,binding.BundleSha256);
            return new WorkerStartupReceipt(binding,new string('d',64),new string('f',64));
        }
        public void StopAndConfirm(GatewayRecord intent)
        {
            Stops++;Check(Started);GatewayRunIdentity.Assert(Intent,intent);
            if(Fail=="stop")throw new OwnerFailure("GW_TEST_STOP_UNCONFIRMED");Stopped=true;
        }
    }
    private static MemoryGatewayStore ControllerStore()
    {
        MemoryGatewayStore store=new MemoryGatewayStore();GatewayLifecycle setup=new GatewayLifecycle(store,new GatewayEffects(store));setup.Install();return store;
    }
    private static void ControllerCases()
    {
        MemoryGatewayStore store=ControllerStore();ControlledRun run=new ControlledRun {Store=store};int verified=0;
        GatewayRunController controller=new GatewayRunController(store,Binding(),delegate(GatewayRecord record) {verified++;Check(record.SourceCommit==Binding().SourceCommit);},run);
        try
        {
            Reject("GW_CONTROLLER_ACTIVE",delegate {new GatewayRunController(ControllerStore(),Binding(),delegate {},new ControlledRun());});
            Check(controller.Status().State=="stopped" && !controller.Status().NativeQualified && !controller.Status().LifecycleIntegrated);
            controller.Stop();Check(run.Creates==0);
            WorkerStartupReceipt receipt=controller.Start();Check(receipt.Session==new string('d',64) && verified==1 && run.Starts==1 && run.Acknowledgements==1);
            Check(store.Read().Phase=="imported" && store.Read().PossiblyRunning && store.Read().Pending=="" && controller.Status().State=="imported");
            Reject("GW_CONTROLLER_RECONCILIATION_REQUIRED",controller.Dispose);
            Reject("GW_CONTROLLER_RETAINED_RUN",controller.CloseForReconciliation);
            Reject("GW_CONTROLLER_RECONCILIATION_REQUIRED",delegate {controller.Start();});
            controller.Stop();Check(run.Stopped && store.Read().Phase=="stopped" && !store.Read().PossiblyRunning);
            Check(verified==1);
            int stops=run.Stops;controller.Stop();Check(run.Stops==stops);
        }
        finally {controller.Dispose();}
        Reject("GW_CONTROLLER_CLOSED",delegate {controller.Status();});
        foreach(string failure in new string[] {"factory","start","ack","foreign","stop","commit"})
        {
            store=ControllerStore();run=new ControlledRun {Store=store,Fail=failure};controller=new GatewayRunController(store,Binding(),delegate {},run);
            try
            {
                if(failure=="stop") {controller.Start();Reject("GW_TEST_STOP_UNCONFIRMED",controller.Stop);}
                else
                {
                    try {controller.Start();throw new Exception("EXPECTED_CONTROLLER_FAILURE");}
                    catch(OwnerFailure) {Check(store.Read().PossiblyRunning);}
                }
                Check(run.Creates==1);
                Reject("GW_CONTROLLER_RECONCILIATION_REQUIRED",controller.Dispose);
                Reject("GW_CONTROLLER_RECONCILIATION_REQUIRED",delegate {controller.Start();});
                if(failure=="factory")
                {
                    Reject("GW_CONTROLLER_NO_RETAINED_RUN",controller.RecoverHeldRun);
                    controller.CloseForReconciliation();Check(store.Read().Pending=="start" && store.Read().PossiblyRunning);
                }
                else if(failure=="commit")
                {
                    byte[] before=(byte[])store.Bytes.Clone();int writes=store.Writes.Count;store.Fail="";run.Fail="";
                    Reject("GW_STATE_REOPEN_REQUIRED",controller.Stop);
                    controller.RecoverHeldRun();Check(run.Stopped && run.Stops==1 && store.Writes.Count==writes && Convert.ToBase64String(before)==Convert.ToBase64String(store.Bytes));
                    Reject("GW_CONTROLLER_RECONCILIATION_REQUIRED",controller.Dispose);controller.CloseForReconciliation();
                }
                else {run.Fail="";controller.Stop();Check(run.Stopped && store.Read().Pending=="" && !store.Read().PossiblyRunning);controller.Dispose();}
            }
            finally {run.Fail="";store.Fail="";controller.CloseForReconciliation();}
        }
        foreach(Action<GatewayRecord> drift in new Action<GatewayRecord>[] {
            delegate(GatewayRecord r) {r.SourceCommit=new string('f',40);},delegate(GatewayRecord r) {r.SourceTree=new string('f',40);},
            delegate(GatewayRecord r) {r.BundleSha256=new string('f',64);},delegate(GatewayRecord r) {r.Credential=new byte[] {9};},
            delegate(GatewayRecord r) {r.DiskIdentity="12345678:0000000000000003:0123456789abcdef";}
        })
        {
            store=ControllerStore();run=new ControlledRun {Store=store};controller=new GatewayRunController(store,Binding(),delegate {},run);
            try
            {
                GatewayRecord changed=store.Read();drift(changed);store.Bytes=GatewayRecordCodec.Encode(changed);
                Reject("GW_CONTROLLER_IDENTITY",delegate {controller.Start();});Check(run.Creates==0 && store.Read().Pending=="");
            }
            finally {controller.CloseForReconciliation();}
        }
    }
    private sealed class GatewayEffects : IGatewayEffects
    {
        internal readonly MemoryGatewayStore Store;
        internal readonly List<string> Calls = new List<string>();
        internal string Fail = "", Drift = "";
        internal GatewayEffects(MemoryGatewayStore store) { Store = store; }
        private void Effect(string name, GatewayRecord record)
        {
            Calls.Add(name);
            GatewayRecord durable = Store.Read();
            Check(durable.Pending == name && durable.OperationId == record.OperationId && durable.Revision == record.Revision);
            if (name == "start") Check(durable.PossiblyRunning);
            if (name == Fail) throw new OwnerFailure("GW_SYNTHETIC_EFFECT");
        }
        public void VerifyPackageAndBundle(GatewayRecord record)
        { Calls.Add("verify"); if (Fail == "verify") throw new OwnerFailure("GW_SYNTHETIC_VERIFY"); }
        public void AssertOwnership(GatewayRecord record)
        { Calls.Add("ownership"); if (Fail == "ownership") throw new OwnerFailure("GW_SYNTHETIC_OWNERSHIP"); }
        public void CreateOwner(GatewayRecord record)
        {
            Effect("create-owner", record); record.OwnerSid = Sid; record.Credential = new byte[] {1,2,3};
            if (Drift == "source") record.SourceCommit = new string('d', 40);
            if (Drift == "profile") record.Profile = @"C:\Users\unexpected";
        }
        public void PrepareProfile(GatewayRecord record)
        { Effect("prepare-profile", record); record.Profile = @"C:\Users\" + record.AccountName; }
        public void Import(GatewayRecord record)
        { Effect("import", record); record.Registration = "{33333333-3333-4333-8333-333333333333}"; record.Storage = @"C:\ProgramData\HyperWatch-GatewayData\" + record.InstallationId;
            record.StorageIdentity = "12345678:0000000000000001:0123456789abcdef"; record.DiskIdentity = "12345678:0000000000000002:0123456789abcdef"; }
        public void Start(GatewayRecord record) { Effect("start", record); }
        public void EnableOwner(GatewayRecord record)
        { Effect("enable-owner", record); Check(Store.Read().OwnerSid == Sid && Store.Read().Credential.Length > 0 && Store.Read().Phase == "owner-disabled"); }
        public void StopAndConfirm(GatewayRecord record) { Effect("stop", record); }
        public void UnregisterAndConfirm(GatewayRecord record) { Effect("unregister", record); Check(!record.PossiblyRunning); }
        public void RemoveOwnerAndConfirm(GatewayRecord record) { Effect("remove-owner", record); Check(record.Registration == "" && !record.PossiblyRunning); }
    }
    private static void GatewayStateCases()
    {
        GatewayRecord original = NewGatewayRecord(); byte[] encoded = GatewayRecordCodec.Encode(original);
        Check(GatewayRecordCodec.Decode(encoded).InstallationId == original.InstallationId);
        // Every truncated byte prefix, malformed length/UTF8, trailing data and
        // unsupported version fail instead of becoming an empty/new ledger.
        for (int size = 0; size < encoded.Length; size++)
        {
            byte[] truncated = new byte[size]; Array.Copy(encoded, truncated, size);
            Reject("GW_STATE_", delegate { GatewayRecordCodec.Decode(truncated); });
        }
        byte[] extra = new byte[encoded.Length + 1]; Array.Copy(encoded, extra, encoded.Length);
        Reject("GW_STATE_TRAILING", delegate { GatewayRecordCodec.Decode(extra); });
        byte[] changed = (byte[])encoded.Clone(); changed[4] = 1;
        Reject("GW_STATE_VERSION", delegate { GatewayRecordCodec.Decode(changed); });
        changed = (byte[])encoded.Clone(); changed[12] = 255;
        Reject("GW_STATE_", delegate { GatewayRecordCodec.Decode(changed); });
        foreach (string path in new string[] {@"C:\data\..\outside", @"C:\data\thing:stream", @"C:\data\NUL.txt", @"C:\data\COM1", @"C:\data\trailing.", @"C:\data\trailing ", @"\\host\share\state", @"C:\data\\state", @"C:\data\%TEMP%"})
            Reject("GW_STATE_PATH", delegate { GatewayPath.AssertAbsolute(path); });
        GatewayPath.AssertAbsolute(@"C:\ProgramData\HyperWatch-HostHelper\gateway"); Check(true);
        foreach (string descriptor in new string[] {
            "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;FR;;;WD)",
            "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;FW;;;WD)",
            "O:SYG:SYD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
            "O:SYG:SYD:P(A;OICI;FA;;;SY)",
            "O:SYG:SYD:P(A;IO;FA;;;SY)(A;IO;FA;;;BA)"})
        {
            System.Security.AccessControl.RawSecurityDescriptor raw = new System.Security.AccessControl.RawSecurityDescriptor(descriptor);
            byte[] acl = new byte[raw.BinaryLength]; raw.GetBinaryForm(acl, 0);
            Reject("GW_STATE_PRIVATE_ACL", delegate { GatewayPathCustody.AssertPrivate(acl, true); });
        }
        System.Security.AccessControl.RawSecurityDescriptor privateAcl = new System.Security.AccessControl.RawSecurityDescriptor("O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        byte[] privateBytes = new byte[privateAcl.BinaryLength]; privateAcl.GetBinaryForm(privateBytes, 0);
        GatewayPathCustody.AssertPrivate(privateBytes, true); Check(true);
        ProfileMapping.AssertValue(Microsoft.Win32.RegistryValueKind.ExpandString, @"C:\Users\fixture", @"C:\Users\fixture", privateBytes); Check(true);
        Reject("GW_OWNER_PROFILE_MAPPING", delegate { ProfileMapping.AssertValue(Microsoft.Win32.RegistryValueKind.ExpandString, @"%SystemDrive%\Users\fixture", @"C:\Users\fixture", privateBytes); });
        Reject("GW_OWNER_PROFILE_MAPPING", delegate { ProfileMapping.AssertValue(Microsoft.Win32.RegistryValueKind.String, @"C:\Users\fixture", @"C:\Users\fixture", privateBytes); });
        Check(GatewayInspection.Describe(null).SafeForOrdinarySetup);
        GatewayInspectionResult reservedView = GatewayInspection.Describe(NewGatewayRecord());
        Check(!reservedView.SafeForOrdinarySetup && !reservedView.NativeQualified && !reservedView.LifecycleIntegrated);
        foreach (System.Reflection.PropertyInfo property in typeof(GatewayInspectionResult).GetProperties())
            Check(property.Name != "Credential" && property.Name != "Password" && property.Name != "Profile" && property.Name != "Storage");
        foreach (string failure in new string[] {"helper", "machine", "fresh", "secret", "created", "sid", "disabled", "rights", "protect", ""})
        {
            GatewayRecord creating = NewGatewayRecord(); creating.Pending = "create-owner"; creating.OperationId = Guid.NewGuid().ToString("D");
            CreationPlatform platform = new CreationPlatform(); platform.Fail = failure;
            if (failure == "") GatewayProvision.CreateOwner(creating, platform);
            else Reject("GW_SYNTHETIC_NATIVE", delegate { GatewayProvision.CreateOwner(creating, platform); });
            Check(platform.Disabled); // No path in create can enable the owner.
            if (platform.Secret != null)
            {
                try { int unused = platform.Secret.Length; throw new Exception("SECRET_NOT_DISPOSED_" + unused); }
                catch (ObjectDisposedException) { Check(true); }
            }
            if (failure == "") Check(creating.OwnerSid == Sid && creating.Credential.Length == 3 && platform.Exists);
            else Check(creating.Pending == "create-owner");
        }
        CreationPlatform collision = new CreationPlatform(); collision.Exists = true;
        GatewayRecord colliding = NewGatewayRecord(); colliding.Pending = "create-owner"; colliding.OperationId = Guid.NewGuid().ToString("D");
        Reject("GW_PROVISION_COLLISION", delegate { GatewayProvision.CreateOwner(colliding, collision); });
        Check(!collision.Calls.Contains("secret") && !collision.Calls.Contains("created"));
        using (IDisposable teardown = OwnerContext.ReserveTeardown())
        using (System.Security.SecureString password = FixturePassword())
        {
            Reject("GW_OWNER_CONTEXT_ACTIVE", delegate { OwnerContext.ReserveTeardown(); });
            Reject("GW_OWNER_TEARDOWN_ACTIVE", delegate { OwnerContext.Open(Binding(), password, new FakePlatform()); });
        }
        GatewayRecord bad = original.Copy(); bad.Pending = "import";
        Reject("GW_STATE_OPERATION", delegate { bad.Validate(); });
        bad = original.Copy(); bad.PossiblyRunning = true;
        Reject("GW_STATE_RUNNING", delegate { bad.Validate(); });
        bad = original.Copy(); bad.Phase = "stopped";
        Reject("GW_STATE_OWNER", delegate { bad.Validate(); });
        bad = original.Copy(); bad.Revision = Int64.MaxValue;
        Reject("GW_STATE_BOUNDS", delegate { bad.Validate(); });
        MemoryGatewayStore store = new MemoryGatewayStore(); GatewayEffects effects = new GatewayEffects(store);
        GatewayLifecycle lifecycle = new GatewayLifecycle(store, effects);
        lifecycle.Install(); Check(store.Read().Phase == "stopped" && store.Read().Revision == 8);
        lifecycle.Start(); Check(store.Read().Phase == "imported" && store.Read().PossiblyRunning && store.Read().Pending == "");
        Reject("GW_STATE_START_PHASE", lifecycle.Start);
        lifecycle.Stop(); Check(store.Read().Phase == "stopped" && !store.Read().PossiblyRunning);
        lifecycle.Remove(); Check(store.Read().Phase == "removed" && store.Read().Credential.Length == 0);
        Check(!GatewayInspection.Describe(store.Read()).SafeForOrdinarySetup);
        int calls = effects.Calls.Count; lifecycle.Remove(); Check(effects.Calls.Count == calls);
        GatewayRecord replacement = NewGatewayRecord(); replacement.InstallationId = "44444444-4444-4444-8444-444444444444";
        lifecycle.ReserveReplacement(replacement); Check(store.Archives.Count == 1 && store.Read().InstallationId == replacement.InstallationId && store.Read().Phase == "reserved");
        Reject("GW_STATE_REPLACEMENT", delegate { lifecycle.ReserveReplacement(NewGatewayRecord()); });
        lifecycle.Install(); lifecycle.Remove(); store.Fail = "archive";
        Reject("GW_STATE_ARCHIVE_UNCONFIRMED", delegate { lifecycle.ReserveReplacement(NewGatewayRecord()); });
        Check(store.Read().Phase == "removed"); Reject("GW_STATE_REOPEN_REQUIRED", lifecycle.Start);
        foreach (string failure in new string[] {"create-owner", "enable-owner", "prepare-profile", "import"})
        {
            store = new MemoryGatewayStore(); effects = new GatewayEffects(store); effects.Fail = failure;
            lifecycle = new GatewayLifecycle(store, effects);
            Reject("GW_SYNTHETIC_EFFECT", lifecycle.Install);
            Check(store.Read().Pending == failure); calls = effects.Calls.Count;
            // Simulate a new service process reading the same durable bytes.
            lifecycle = new GatewayLifecycle(store, effects);
            Reject("GW_STATE_RECONCILE_REQUIRED", lifecycle.Install); Check(effects.Calls.Count == calls);
            Reject("GW_STATE_RECONCILE_REQUIRED", lifecycle.Stop); Check(effects.Calls.Count == calls);
        }
        foreach (string writeFailure in new string[] {"before", "after"})
        {
            store = new MemoryGatewayStore(); effects = new GatewayEffects(store); store.Fail = writeFailure;
            lifecycle = new GatewayLifecycle(store, effects);
            Reject("GW_STATE_WRITE_UNCONFIRMED", lifecycle.Install);
            Check(!effects.Calls.Contains("create-owner"));
            Reject("GW_STATE_REOPEN_REQUIRED", lifecycle.Install);
            if (writeFailure == "after") { store.Fail = ""; lifecycle = new GatewayLifecycle(store, effects); Reject("GW_STATE_RECONCILE_REQUIRED", lifecycle.Install); }
        }
        foreach (string drift in new string[] {"source", "profile"})
        {
            store = new MemoryGatewayStore(); effects = new GatewayEffects(store); effects.Drift = drift;
            lifecycle = new GatewayLifecycle(store, effects);
            Reject("GW_STATE_EFFECT_DRIFT", lifecycle.Install); Check(store.Read().Pending == "create-owner");
        }
        store = new MemoryGatewayStore(); effects = new GatewayEffects(store); lifecycle = new GatewayLifecycle(store, effects); lifecycle.Install();
        effects.Fail = "start"; Reject("GW_SYNTHETIC_EFFECT", lifecycle.Start);
        Check(store.Read().Pending == "start" && store.Read().PossiblyRunning);
        // A crashed/expired ordinary launch cannot disable recovery authority.
        effects.Fail = "stop"; lifecycle = new GatewayLifecycle(store, effects);
        Reject("GW_SYNTHETIC_EFFECT", lifecycle.Stop); Check(store.Read().Pending == "stop" && store.Read().PossiblyRunning);
        Reject("GW_STATE_RECONCILE_REQUIRED", lifecycle.Remove);
        effects.Fail = ""; lifecycle = new GatewayLifecycle(store, effects); lifecycle.Stop();
        Check(store.Read().Pending == "" && !store.Read().PossiblyRunning && store.Read().Phase == "stopped");
        foreach (string failure in new string[] {"unregister", "remove-owner"})
        {
            store = new MemoryGatewayStore(); effects = new GatewayEffects(store); lifecycle = new GatewayLifecycle(store, effects); lifecycle.Install(); effects.Fail = failure;
            Reject("GW_SYNTHETIC_EFFECT", lifecycle.Remove);
            Check(store.Read().Pending == failure); calls = effects.Calls.Count;
            lifecycle = new GatewayLifecycle(store, effects); Reject("GW_STATE_RECONCILE_REQUIRED", lifecycle.Remove); Check(effects.Calls.Count == calls);
        }
        store = new MemoryGatewayStore(); effects = new GatewayEffects(store); effects.Fail = "verify"; lifecycle = new GatewayLifecycle(store, effects);
        Reject("GW_SYNTHETIC_VERIFY", lifecycle.Install); Check(store.Read().Revision == 0 && effects.Calls.Count == 1);
        // Secret read/native creation remain SYSTEM-only and are never exercised
        // by this unelevated offline harness.
        using (System.Security.Principal.WindowsIdentity identity = System.Security.Principal.WindowsIdentity.GetCurrent())
        {
            if (identity.User.Value != "S-1-5-18")
            {
                Reject("GW_HELPER_", delegate { NativeGatewayStore.OpenExisting(); });
                Reject("GW_HELPER_", delegate { GatewayProvision.CreateOwner(original); });
            }
        }
    }
}
