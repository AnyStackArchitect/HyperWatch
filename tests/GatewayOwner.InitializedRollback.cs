// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private static void InitializedRollbackCases()
    {
        // Exercise the actual installed selector/dispatcher used by HostRuntime,
        // not a test-only "missing caller" probe. Selection is still metadata;
        // only its third native callback may authenticate initialized history.
        GatewayRecord pending=InitializationRecord();GatewayBuildIdentity build=new GatewayBuildIdentity(pending.SourceCommit,pending.SourceTree,new string('a',64));
        GatewayInstalledSelection install=new GatewayInstalledSelection("https://gateway.example","LocalManagedWsl",pending.BundleSha256,"install");
        GatewayInstalledSelection selected=install.ForExisting(pending,build,pending.MachineSid);
        Check(selected.Operation=="rollback-initialized");int opened=0,fresh=0,rolledBack=0;
        selected.RunInstallationRequest(pending.BundleSha256,delegate{opened++;},delegate{fresh++;},delegate{rolledBack++;});
        Check(opened==0 && fresh==0 && rolledBack==1);
        try{selected.RunInstallationRequest(pending.BundleSha256,delegate{opened++;},delegate{fresh++;},delegate{throw new Exception("SYNTHETIC-ROLLBACK-HOLD");});throw new Exception("EXPECTED-HOLD");}
        catch(Exception held){Check(held.Message=="SYNTHETIC-ROLLBACK-HOLD");}Check(opened==0 && fresh==0);
        Reject("GW_INSTALLED_SELECTION",delegate{selected.RunInstallationRequest(pending.BundleSha256,delegate{opened++;},delegate{fresh++;});});
        GatewayRecord foreign=pending.Copy();foreign.SourceTree=new string('f',40);
        Reject("GW_INSTALLED_EXISTING_SELECTION",delegate{install.ForExisting(foreign,build,pending.MachineSid);});
        foreach(string phase in new string[]{"registered","initialize-intent"}){
            KeyRecoveryEffects earlier=RecoveryFixture(phase);
            Reject("GW_IMPORT_STOP_PHASE",delegate{new GatewayImportStopPlan(pending,earlier.History);});
        }
        // Removal also takes a build that stopped inside the initialization
        // step: the same record, registration and disk, never an earlier one.
        Reject("GW_IMPORT_STOP_PHASE",delegate{GatewayImportStopPlan.ForRemoval(pending,RecoveryFixture("registered").History);});
        KeyRecoveryEffects halted=RecoveryFixture("initialize-intent");GatewayImportStopPlan interrupted=GatewayImportStopPlan.ForRemoval(pending,halted.History);
        Check(interrupted.HistorySha256==GatewayImportAttemptPlan.Hash(halted.History) && interrupted.Generation==InitializationGeneration && interrupted.Candidate.Phase=="stopped");
        Reject("GW_IMPORT_STOP_BINDING",delegate{interrupted.AssertSame(GatewayImportStopPlan.ForRemoval(pending,RecoveryFixture("initialized").History));});
        GatewayInitializedRollbackPlan interruptedPlan=new GatewayInitializedRollbackPlan(interrupted,"11223344:0000000000000001:0000000000000002",new string('b',64),"11223344:0000000000000003:0000000000000004",new string('d',64),new string('c',32),100,DateTime.UtcNow.Ticks);
        Check(GatewayInitializedRollbackPlan.Decode(interruptedPlan.Encode(),pending).HistorySha256==interrupted.HistorySha256 && interruptedPlan.Registration==interrupted.Candidate.Registration);
        foreach(string phase in new string[]{"","intent","reserved","attempted","observed-raw","storage-hardening-intent","storage-hardened","configure-intent","registered","committed"})Check(!GatewayImportStopPlan.RemovablePhase(phase));
        Check(GatewayImportStopPlan.RemovablePhase("initialize-intent") && GatewayImportStopPlan.RemovablePhase("initialized"));
        // Removal finds that build by the installed selection and the record of
        // exactly this package. Everything else stays with the normal removal.
        GatewayInstalledSelection remove=new GatewayInstalledSelection("https://gateway.example","LocalManagedWsl",pending.BundleSha256,"remove");
        Check(remove.UnfinishedBuild(pending,build,pending.MachineSid));
        foreach(Action<GatewayRecord> other in new Action<GatewayRecord>[] {
            delegate(GatewayRecord x){x.SourceCommit=new string('f',40);},delegate(GatewayRecord x){x.SourceTree=new string('f',40);},
            delegate(GatewayRecord x){x.BundleSha256=new string('f',64);},delegate(GatewayRecord x){x.Pending="";x.OperationId="";}
        }){GatewayRecord foreignBuild=pending.Copy();other(foreignBuild);Check(!remove.UnfinishedBuild(foreignBuild,build,pending.MachineSid));}
        Check(!remove.UnfinishedBuild(pending,build,pending.MachineSid+"-1"));
        Check(!remove.UnfinishedBuild(interrupted.Candidate,build,pending.MachineSid));
        KeyRecoveryEffects initialized=RecoveryFixture("initialized");GatewayImportStopPlan stop=new GatewayImportStopPlan(pending,initialized.History);
        GatewayInitializedRollbackPlan plan=new GatewayInitializedRollbackPlan(stop,"11223344:0000000000000001:0000000000000002",new string('b',64),"11223344:0000000000000003:0000000000000004",new string('d',64),new string('c',32),100,DateTime.UtcNow.Ticks);
        byte[] before=GatewayRecordCodec.Encode(pending),image=plan.Encode();GatewayInitializedRollbackPlan decoded=GatewayInitializedRollbackPlan.Decode(image,pending);
        Check(plan.Digest==decoded.Digest && decoded.Registration==stop.Candidate.Registration && decoded.Generation==InitializationGeneration);
        Check(decoded.ProfileHiveIdentity==plan.ProfileHiveIdentity && decoded.ProfileHiveAclSha256==plan.ProfileHiveAclSha256);
        Reject("GW_INITIALIZED_ROLLBACK_PROFILE_IDENTITY",delegate{new GatewayInitializedRollbackPlan(stop,plan.ProfileIdentity,plan.ProfileAclSha256,plan.ProfileIdentity,plan.ProfileHiveAclSha256,plan.Nonce,plan.HelperPid,plan.HelperBorn);});
        GatewayInitializedRollbackPlan otherHive=new GatewayInitializedRollbackPlan(stop,plan.ProfileIdentity,plan.ProfileAclSha256,"11223344:0000000000000005:0000000000000006",plan.ProfileHiveAclSha256,plan.Nonce,plan.HelperPid,plan.HelperBorn);
        Check(otherHive.Digest!=plan.Digest);
        Check(GatewayImportAttemptLog.Equal(before,GatewayRecordCodec.Encode(plan.Original)));
        GatewayRecord privateCleanup=plan.DeletionRecord();Check(privateCleanup.Pending=="unregister" && privateCleanup.Phase=="stopped");
        Check(GatewayImportAttemptLog.Equal(before,GatewayRecordCodec.Encode(pending)));
        GatewayRecord removed=plan.RemovedRecord();GatewayInitializedRollbackWritePolicy.Assert(plan,pending,removed);
        InitializedArchiveCases(plan);
        // Installation creates the state folders empty; their lock files appear
        // at the first use. Empty is accepted, anything else must match exactly.
        Check(NativeInitializedRollbackArchive.StateNames(new string[0],".publication.lock").Length==0);
        string[] used=NativeInitializedRollbackArchive.StateNames(new string[]{"foreign"},".runtime-key.lock","member.key");Check(used.Length==2 && used[0]==".runtime-key.lock" && used[1]=="member.key");
        Reject("GW_INITIALIZED_ROLLBACK_ARGUMENT",delegate{NativeInitializedRollbackArchive.StateNames(null,".publication.lock");});
        Reject("GW_INITIALIZED_ROLLBACK_ARGUMENT",delegate{NativeInitializedRollbackArchive.StateNames(new string[0]);});
        // The slot for the disk is made after "initialize-intent" is recorded. A
        // build that stopped in between has none, or one without its lock file,
        // and its removal must still finish. A used slot must be settled.
        string slotSteps="";Func<string,bool,Func<bool>> slotStep=delegate(string name,bool answer){return delegate{slotSteps+=name;return answer;};};Action settled=delegate{slotSteps+="settled";};
        Check(!NativeInitializedRollbackArchive.MountSlot(slotStep("made ",false),slotStep("used ",true),settled) && slotSteps=="made ");slotSteps="";
        Check(NativeInitializedRollbackArchive.MountSlot(slotStep("made ",true),slotStep("used ",false),settled) && slotSteps=="made used ");slotSteps="";
        Check(NativeInitializedRollbackArchive.MountSlot(slotStep("made ",true),slotStep("used ",true),settled) && slotSteps=="made used settled");
        Reject("GW_VHD_SLOT_PENDING_ARCHIVE_REFUSED",delegate{NativeInitializedRollbackArchive.MountSlot(slotStep("",true),slotStep("",true),delegate{throw new OwnerFailure("GW_VHD_SLOT_PENDING_ARCHIVE_REFUSED");});});
        Reject("GW_INITIALIZED_ROLLBACK_ARGUMENT",delegate{NativeInitializedRollbackArchive.MountSlot(slotStep("",true),slotStep("",true),null);});
        // An archive attempt that stopped before its receipt leaves at most
        // the inventory in its own folder. The next attempt continues there.
        foreach(string[] entries in new string[][]{new string[0],new string[]{@"C:\archive\ARCHIVE-INTENT.bin"}}){NativeInitializedRollbackArchive.UnsealedOutput(entries);Check(true);}
        foreach(string[] entries in new string[][]{new string[]{@"C:\archive\gateway"},new string[]{@"C:\archive\archive-intent.bin"},new string[]{@"C:\archive\ARCHIVE-INTENT.bin",@"C:\archive\00-before.bin"}})Reject("GW_INITIALIZED_ARCHIVE_FOREIGN_NAMESPACE",delegate{NativeInitializedRollbackArchive.UnsealedOutput(entries);});
        Reject("GW_INITIALIZED_ROLLBACK_ARGUMENT",delegate{NativeInitializedRollbackArchive.UnsealedOutput(null);});
        TransitionCrypto codec=new TransitionCrypto();byte[] sealedPlan=NativeInitializedRollbackJournal.SealPrepared(plan,codec);
        Check(NativeInitializedRollbackJournal.OpenPlan(sealedPlan,codec,pending).Digest==plan.Digest);
        Check(NativeInitializedRollbackJournal.OpenPlan(sealedPlan,codec,removed).Digest==plan.Digest);codec.Cleared();
        foreach(string fault in new[]{"unprotect","oversize","wrong"}){
            TransitionCrypto damaged=new TransitionCrypto{Fault=fault};bool refused=false;try{NativeInitializedRollbackJournal.OpenPlan(sealedPlan,damaged,pending);}catch(OwnerFailure){refused=true;}Check(refused);damaged.Cleared();
        }
        foreach(string fault in new[]{"empty","big"})Reject("GW_INITIALIZED_ROLLBACK_BOUNDS",delegate{NativeInitializedRollbackJournal.SealPrepared(plan,new TransitionCrypto{Fault=fault});});
        Check(removed.Phase=="removed" && removed.Pending=="" && removed.OperationId=="" && removed.Credential.Length==0 && removed.Revision==pending.Revision+1);
        Reject("GW_STATE_IMPORT_PUBLICATION_REQUIRED",delegate{GatewayOrdinaryStoreWrite.AssertCurrent(pending,pending.Revision);});
        GatewayRecord fakePublished=stop.Candidate;fakePublished.Revision=pending.Revision+1;
        Reject("GW_INITIALIZED_ROLLBACK_WRITE",delegate{GatewayInitializedRollbackWritePolicy.Assert(plan,pending,fakePublished);});
        foreach(Action<GatewayRecord> drift in new Action<GatewayRecord>[] {
            delegate(GatewayRecord x){x.Revision++;},delegate(GatewayRecord x){x.OperationId=Guid.NewGuid().ToString("D");},
            delegate(GatewayRecord x){x.SourceCommit=new string('d',40);},delegate(GatewayRecord x){x.BundleSha256=new string('e',64);}
        }){GatewayRecord changed=pending.Copy();drift(changed);Reject("GW_INITIALIZED_ROLLBACK_MAIN_DRIFT",delegate{GatewayInitializedRollbackPlan.Decode(image,changed);});}
        byte[] trailing=new byte[image.Length+1];Array.Copy(image,trailing,image.Length);
        Reject("GW_INITIALIZED_ROLLBACK_ENCODING",delegate{GatewayInitializedRollbackPlan.Decode(trailing,pending);});
        Reject("GW_INITIALIZED_ROLLBACK_BOUNDS",delegate{GatewayInitializedRollbackPlan.Decode(new byte[4097],pending);});
        byte[] altered=(byte[])image.Clone();altered[0]^=1;
        Reject("GW_INITIALIZED_ROLLBACK_HEADER",delegate{GatewayInitializedRollbackPlan.Decode(altered,pending);});

        // Finite destructive-prefix policy: intent is not completion and an
        // uncertain submission cannot turn into another destructive command.
        foreach(GatewayInitializedRollbackPrefix.Observation observation in new[]{GatewayInitializedRollbackPrefix.Observation.OriginalPresent,GatewayInitializedRollbackPrefix.Observation.Unknown})
            Reject("GW_INITIALIZED_ROLLBACK_UNCERTAIN_NO_REPLAY",delegate{GatewayInitializedRollbackPrefix.AfterSubmitted(observation);});
        Reject("GW_INITIALIZED_ROLLBACK_FOREIGN_REPLACEMENT",delegate{GatewayInitializedRollbackPrefix.AfterSubmitted(GatewayInitializedRollbackPrefix.Observation.Foreign);});
        GatewayInitializedRollbackPrefix.AfterSubmitted(GatewayInitializedRollbackPrefix.Observation.OriginalAbsent);
        Reject("GW_INITIALIZED_ROLLBACK_PHASE_ORDER",delegate{GatewayInitializedRollbackPrefix.Next(GatewayInitializedRollbackPhase.Prepared,GatewayInitializedRollbackPhase.OwnerRemoved);});
        GatewayInitializedRollbackPrefix.Next(GatewayInitializedRollbackPhase.UnregisterIntent,GatewayInitializedRollbackPhase.Unregistered);
        foreach(GatewayInitializedRollbackPhase phase in Enum.GetValues(typeof(GatewayInitializedRollbackPhase))){
            if(phase>=GatewayInitializedRollbackPhase.StorageRemoved && phase<=GatewayInitializedRollbackPhase.MainRemoved)GatewayInitializedRollbackPrefix.AssertContinuation(phase);
            else Reject("GW_INITIALIZED_ROLLBACK_UNCERTAIN_NO_REPLAY",delegate{GatewayInitializedRollbackPrefix.AssertContinuation(phase);});
            if(phase==GatewayInitializedRollbackPhase.StorageRemoved || phase==GatewayInitializedRollbackPhase.OwnerRemovalIntent)GatewayInitializedRollbackPrefix.AssertOwnerPresentContinuation(phase);
            else Reject("GW_INITIALIZED_ROLLBACK_OWNER_PRESENT_PREFIX",delegate{GatewayInitializedRollbackPrefix.AssertOwnerPresentContinuation(phase);});
        }

        // Where each recorded phase continues. Before the storage is gone the
        // account must be complete, because only it can stop its Linux. After
        // that Windows may have ended anywhere in the deletion of the account.
        foreach(GatewayInitializedRollbackPhase phase in Enum.GetValues(typeof(GatewayInitializedRollbackPhase)))foreach(bool removal in new[]{false,true})foreach(bool completeOwner in new[]{false,true})
        {
            int asked=0;Func<bool> owner=delegate{asked++;return completeOwner;};bool storage=phase==GatewayInitializedRollbackPhase.UnregisterIntent || phase==GatewayInitializedRollbackPhase.Unregistered;
            bool account=phase==GatewayInitializedRollbackPhase.StorageRemoved || phase==GatewayInitializedRollbackPhase.OwnerRemovalIntent,later=phase>=GatewayInitializedRollbackPhase.ProfileRemoved && phase<=GatewayInitializedRollbackPhase.MainRemoved;
            Check(GatewayInitializedRollbackPrefix.StorageMayRemain(phase)==storage);
            // Core's own startup never continues a deletion of the storage.
            if((storage && !removal) || (!storage && !account && !later))Reject("GW_INITIALIZED_ROLLBACK_UNCERTAIN_NO_REPLAY",delegate{GatewayInitializedRollbackPrefix.OwnerPresent(phase,removal,owner);});
            else Check(GatewayInitializedRollbackPrefix.OwnerPresent(phase,removal,owner)==(storage || (account && (!removal || completeOwner))));
            Check(asked==(account && removal?1:0));
        }
        Reject("GW_INITIALIZED_ROLLBACK_ARGUMENT",delegate{GatewayInitializedRollbackPrefix.OwnerPresent(GatewayInitializedRollbackPhase.StorageRemoved,true,null);});
        // The account to delete comes from the sealed plan, never from a name.
        GatewayRecordedOwner recorded=plan.Owner;GatewayRecord removing=recorded.Record;
        Check(recorded.ProfileIdentity==plan.ProfileIdentity && recorded.HiveIdentity==plan.ProfileHiveIdentity && removing.OwnerSid==pending.OwnerSid && removing.AccountName==pending.AccountName && removing.Profile==pending.Profile);
        Check(removing.Phase=="profile" && removing.Pending=="remove-owner" && !removing.PossiblyRunning && removing.Registration=="" && removing.Storage=="" && removing.InstallationId==pending.InstallationId);
        removing.OwnerSid="";Check(recorded.Record.OwnerSid==pending.OwnerSid);
        foreach(GatewayRecord wrong in new GatewayRecord[]{null,pending,removed,plan.DeletionRecord()})Reject("GW_REMOVAL_RESUME_OWNER",delegate{new GatewayRecordedOwner(wrong,plan.ProfileIdentity,plan.ProfileHiveIdentity);});
        foreach(string identity in new string[]{null,"","x"}){Check(ImportV2Fails(delegate{new GatewayRecordedOwner(recorded.Record,identity,plan.ProfileHiveIdentity);}));Check(ImportV2Fails(delegate{new GatewayRecordedOwner(recorded.Record,plan.ProfileIdentity,identity);}));}
        Check(interruptedPlan.Owner.Record.OwnerSid==pending.OwnerSid);
        // The disk of a rollback that continues is the recorded one or gone.
        Check(NativeInterruptedImportStorage.ForRemoval(plan.DeletionRecord()).DiskIdentity=="");
        foreach(string phase in InterruptedPhases)
        {
            GatewayInterruptedImportPlan source=InterruptedPlan(phase);GatewayInitializedRollbackPlan early=InterruptedRemoval(source,source.Registration,source.DiskIdentity);
            Check(NativeInterruptedImportStorage.ForRollback(source,early).DiskIdentity=="" && early.Owner.Record.OwnerSid==pending.OwnerSid && early.Owner.HiveIdentity==early.ProfileHiveIdentity);
            GatewayInterruptedRemovalPolicy.AssertDisk(early.DiskIdentity,"");GatewayInterruptedRemovalPolicy.AssertDisk(early.DiskIdentity,early.DiskIdentity);checks+=2;
            foreach(string disk in new string[]{null,"11223344:0000000000000000:0000000000000077"})Reject("GW_REMOVAL_RESUME_DISK",delegate{GatewayInterruptedRemovalPolicy.AssertDisk(early.DiskIdentity,disk);});
            foreach(GatewayInitializedRollbackPlan other in new GatewayInitializedRollbackPlan[]{null,plan,InterruptedRemoval(InterruptedPlan(phase=="intent"?"reserved":"intent"),"","")})Reject("GW_INITIALIZED_ROLLBACK_NATIVE_SOURCES",delegate{NativeInterruptedImportStorage.ForRollback(source,other);});
        }
        Reject("GW_INTERRUPTED_IMPORT_ARGUMENT",delegate{NativeInterruptedImportStorage.ForRollback(null,plan);});
        // The SAME production ordering class drives installed runtime removal
        // and the initialized rollback owner. Inject every effect boundary:
        // no later removal/archive can occur after a stop/custody/prefix fault.
        InitializedRollbackOrder baseline=new InitializedRollbackOrder();new GatewayRemovalTransaction().Run(baseline);Check(baseline.Calls.Count==17);
        for(int fault=1;fault<=baseline.Calls.Count;fault++){
            InitializedRollbackOrder effects=new InitializedRollbackOrder{FaultAt=fault};GatewayRemovalTransaction transaction=new GatewayRemovalTransaction();
            try{transaction.Run(effects);throw new Exception("EXPECTED-PREFIX-FAULT");}catch(Exception failed){Check(failed.Message=="SYNTHETIC-INITIALIZED-ROLLBACK-FAULT");}
            Check(!transaction.Completed && effects.Calls.Count==fault);
            Reject("GW_REMOVAL_TRANSACTION_USED",delegate{transaction.Run(effects);});Check(effects.Calls.Count==fault);
        }
    }
    private static byte[] ArchiveSnapshotImage(string identity)
    {using(MemoryStream bytes=new MemoryStream())using(BinaryWriter writer=new BinaryWriter(bytes,new UTF8Encoding(false,true))){writer.Write(1);writer.Write("D|.|"+identity+"|"+new string('a',64)+"||");writer.Flush();return bytes.ToArray();}}
    private static GatewayRemovedMetadataArchive.Snapshot ArchiveSnapshot(byte[] bytes)
    {using(MemoryStream stream=new MemoryStream(bytes,false))using(BinaryReader reader=new BinaryReader(stream,new UTF8Encoding(false,true))){GatewayRemovedMetadataArchive.Snapshot result=GatewayRemovedMetadataArchive.Snapshot.Decode(reader);Check(stream.Position==stream.Length);return result;}}
    private static void InitializedArchiveCases(GatewayInitializedRollbackPlan plan)
    {
        string identity="11223344:0000000000000007:0000000000000008",journal="11223344:0000000000000009:000000000000000a";byte[] snapshot=ArchiveSnapshotImage(identity);
        GatewayRemovedMetadataArchive.Snapshot original=ArchiveSnapshot(snapshot);Check(original.IsEmptyDirectory && original.RootIdentity==identity);original.AssertSame(ArchiveSnapshot(snapshot));
        Reject("GW_REMOVAL_ARCHIVE_DRIFT",delegate{original.AssertSame(ArchiveSnapshot(ArchiveSnapshotImage(journal)));});
        foreach(string bad in new[]{"D|../escape|"+identity+"|"+new string('a',64)+"||","D|.|bad|"+new string('a',64)+"||","F|.|"+identity+"|"+new string('a',64)+"|1|"+new string('b',64)}){
            using(MemoryStream bytes=new MemoryStream())using(BinaryWriter writer=new BinaryWriter(bytes,new UTF8Encoding(false,true))){writer.Write(1);writer.Write(bad);writer.Flush();bool refused=false;try{ArchiveSnapshot(bytes.ToArray());}catch(OwnerFailure){refused=true;}Check(refused);}
        }
        GatewayInitializedArchiveReceipt receipt=new GatewayInitializedArchiveReceipt(plan,GatewayInitializedArchiveReceipt.ExpectedOutput(plan),identity,GatewayImportAttemptPlan.Hash(snapshot),journal);
        TransitionCrypto crypto=new TransitionCrypto();byte[] sealedReceipt=receipt.Seal(crypto);GatewayInitializedArchiveReceipt reopened=GatewayInitializedArchiveReceipt.Open(sealedReceipt,plan,crypto);Check(reopened.Digest==receipt.Digest && reopened.JournalIdentity==journal);
        byte[] marker=receipt.SealJournal(snapshot,crypto);reopened.AssertJournal(snapshot,marker,crypto);crypto.Cleared();
        Reject("GW_INITIALIZED_ARCHIVE_BINDING",delegate{receipt.AssertJournal(ArchiveSnapshotImage(journal),marker,new TransitionCrypto());});
        Reject("GW_INITIALIZED_ARCHIVE_BINDING",delegate{new GatewayInitializedArchiveReceipt(plan,receipt.OutputPath+"-foreign",identity,receipt.InventorySha256,journal);});
        GatewayInitializedArchiveReceipt other=new GatewayInitializedArchiveReceipt(plan,receipt.OutputPath,journal,receipt.InventorySha256,identity);Check(other.Digest!=receipt.Digest);
        byte[] corrupt=(byte[])sealedReceipt.Clone();corrupt[0]^=128;Reject("GW_INITIALIZED_ARCHIVE_AUTH",delegate{GatewayInitializedArchiveReceipt.Open(corrupt,plan,new TransitionCrypto());});
        foreach(string fault in new[]{"unprotect","wrong","oversize"}){
            TransitionCrypto failing=new TransitionCrypto{Fault=fault};bool refused=false;try{GatewayInitializedArchiveReceipt.Open(sealedReceipt,plan,failing);}catch(OwnerFailure){refused=true;}Check(refused);failing.Cleared();
        }
        foreach(string fault in new[]{"empty","big"}){Reject("GW_INITIALIZED_ARCHIVE_BOUNDS",delegate{receipt.Seal(new TransitionCrypto{Fault=fault});});Reject("GW_INITIALIZED_ARCHIVE_BOUNDS",delegate{receipt.SealJournal(snapshot,new TransitionCrypto{Fault=fault});});}
        Check(GatewayInitializedArchiveLocationPolicy.Select(true,false)==GatewayInitializedArchiveLocation.Original);
        Check(GatewayInitializedArchiveLocationPolicy.Select(false,true)==GatewayInitializedArchiveLocation.Archived);
        Reject("GW_INITIALIZED_ARCHIVE_LOCATION",delegate{GatewayInitializedArchiveLocationPolicy.Select(false,false);});Reject("GW_INITIALIZED_ARCHIVE_LOCATION",delegate{GatewayInitializedArchiveLocationPolicy.Select(true,true);});

        // The actual production move step, reopened after each COMPLETE known
        // callback prefix. A rename which happened before an exception is read
        // back on retry; it must never be submitted a second time. These are
        // synthetic I/O boundaries, not native custody or a real crash claim.
        ArchiveMoveEffects baseline=new ArchiveMoveEffects(identity,journal);new GatewayInitializedArchiveMoveStep().Run(baseline);Check(baseline.Moves==1 && baseline.Steps==5);
        for(int fault=1;fault<=5;fault++){
            ArchiveMoveEffects effects=new ArchiveMoveEffects(identity,journal){FaultAt=fault};GatewayInitializedArchiveMoveStep first=new GatewayInitializedArchiveMoveStep();
            try{first.Run(effects);throw new Exception("EXPECTED-ARCHIVE-PREFIX-FAULT");}catch(Exception failed){Check(failed.Message=="SYNTHETIC-ARCHIVE-PREFIX-FAULT");}
            Reject("GW_INITIALIZED_ARCHIVE_STEP",delegate{first.Run(effects);});effects.FaultAt=0;new GatewayInitializedArchiveMoveStep().Run(effects);Check(effects.Moves==1 && !effects.Original && effects.Archived);
        }
        foreach(bool both in new[]{false,true}){ArchiveMoveEffects invalid=new ArchiveMoveEffects(identity,journal){Original=both,Archived=both};Reject("GW_INITIALIZED_ARCHIVE_LOCATION",delegate{new GatewayInitializedArchiveMoveStep().Run(invalid);});Check(invalid.Moves==0 && invalid.Steps==1);}
        ArchiveMoveEffects replaced=new ArchiveMoveEffects(identity,journal){Original=false,Archived=true,Foreign=true};Reject("GW_REMOVAL_ARCHIVE_DRIFT",delegate{new GatewayInitializedArchiveMoveStep().Run(replaced);});Check(replaced.Moves==0 && replaced.Steps==1);
        ArchiveHoldSharingCase();
    }
    [DllImport("kernel32.dll",EntryPoint="SetFileInformationByHandle",SetLastError=true)][return:MarshalAs(UnmanagedType.Bool)]private static extern bool SetArchiveTestDisposition(SafeFileHandle handle,int kind,ref GatewayRetirementDisposition disposition,uint size);
    private static void ArchiveHoldSharingCase()
    {
        // Real Windows filesystem primitive, confined to a fresh public-data
        // temp leaf. This is NOT a gateway/native-authority or VM acceptance.
        string directory=Path.Combine(Path.GetTempPath(),"HWArchiveHold-"+Guid.NewGuid().ToString("N")),path=Path.Combine(directory,"public.hold");Directory.CreateDirectory(directory);FileStream held=null;
        try{
            held=new FileStream(path,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.Delete);held.WriteByte(81);held.Flush(true);string identity=GatewayStageNative.Identity(held.SafeFileHandle,false);bool denied=false;
            try{using(FileStream second=new FileStream(path,FileMode.Open,FileAccess.ReadWrite,FileShare.Delete)){} }catch(IOException error){if((error.HResult&65535)!=32)throw;denied=true;}Check(denied);
            using(SafeFileHandle deleting=GatewayStageNative.CreateFileW(path,0x30080,7,IntPtr.Zero,3,0x00200000,IntPtr.Zero)){
                Check(!deleting.IsInvalid && GatewayStageNative.Identity(deleting,false)==identity);GatewayRetirementDisposition disposition=new GatewayRetirementDisposition{Delete=1};
                Check(SetArchiveTestDisposition(deleting,4,ref disposition,(uint)Marshal.SizeOf(typeof(GatewayRetirementDisposition))));
            }
            held.Position=0;Check(held.ReadByte()==81);held.Dispose();held=null;
            uint attributes=NativeInitializedRollbackAbsence.GetFileAttributesW(path);int native=Marshal.GetLastWin32Error();Check(attributes==UInt32.MaxValue && native==2);
        }finally{if(held!=null)held.Dispose();if(File.Exists(path))File.Delete(path);Directory.Delete(directory,false);}
    }
    private sealed class ArchiveMoveEffects:IInitializedArchiveMove
    {
        private readonly GatewayRemovedMetadataArchive.Snapshot expected;private readonly byte[] original,replacement;
        internal bool Original=true,Archived,Foreign;internal int Moves,Steps,FaultAt;
        internal ArchiveMoveEffects(string identity,string other){original=ArchiveSnapshotImage(identity);replacement=ArchiveSnapshotImage(other);expected=ArchiveSnapshot(original);}
        private void Step(){if(++Steps==FaultAt)throw new Exception("SYNTHETIC-ARCHIVE-PREFIX-FAULT");}
        public GatewayInitializedArchiveLocation Capture(){Step();GatewayInitializedArchiveLocation location=GatewayInitializedArchiveLocationPolicy.Select(Original,Archived);expected.AssertSame(ArchiveSnapshot(Foreign?replacement:original));return location;}
        public void Before(){Step();}
        public void Move(){Moves++;Original=false;Archived=true;Step();}
        public void AssertArchived(){if(Original || !Archived)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_LOCATION");expected.AssertSame(ArchiveSnapshot(Foreign?replacement:original));Step();}
        public void After(){Step();}
    }
    private sealed class InitializedRollbackOrder:IGatewayRemovalTransaction
    {
        internal readonly List<string> Calls=new List<string>();internal int FaultAt;
        private void Step(string name){Calls.Add(name);if(Calls.Count==FaultAt)throw new Exception("SYNTHETIC-INITIALIZED-ROLLBACK-FAULT");}
        public void AssertExclusiveInstalledSource(){Step("original-native-custody");}public void ConfirmActualOwnedStop(){Step("native-stop-and-initialize-mount-restore");}
        public void PersistUnregisterIntent(){Step("durable-unregister-intent");}public void CaptureDeletionCustody(){Step("deletion-sharing-capture");}public void ReleaseOriginalOwnership(){Step("release");}
        public void SubmitExactUnregister(){Step("submit-once");}public void CloseWindowsClient(){Step("windows-closed");}public void ConfirmOriginalRegistrationDeleted(){Step("original-registration-deleted");}
        public void RetireOriginalDisk(){Step("disk-retire");}public void ConfirmOriginalDiskDeleted(){Step("original-disk-deleted");}public void RetireExactEmptyStorage(){Step("original-directory-deleted");}
        public void PersistProfileOnly(){Step("private-profile-cleanup-record");}public void CloseOwnerContext(){Step("context-closed");}public void PersistOwnerRemovalIntent(){Step("durable-owner-intent");}
        public void RemoveExactOwnerAndProfile(){Step("exact-owner-profile-deleted");}public void PersistRemovedTombstone(){Step("typed-original-pending-to-removed");}public void ArchiveOwnedMetadata(){Step("typed-pending-evidence-archive");}
    }
}
