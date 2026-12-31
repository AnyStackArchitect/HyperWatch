// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Collections.Generic;
using HyperWatch.GatewayOwner;
internal static partial class GatewayOwnerOffline
{
    private sealed class MountRestoreBackend:IGatewayVhdMountRestoreBackend
    {
        internal bool Stopped=true,Known=true,Baseline,RestoreIntent,Restored,Consumed,BadReadback,After;
        internal int FaultAt,Calls,Effects;internal readonly List<string> Order=new List<string>();
        private void Step(string name,Action effect)
        {Calls++;Order.Add(name);if(FaultAt==Calls && !After)throw new OwnerFailure("GW_TEST_MOUNT_CRASH");if(effect!=null)effect();if(FaultAt==Calls && After)throw new OwnerFailure("GW_TEST_MOUNT_CRASH");}
        public void AssertStopped(){Step("stopped",delegate{if(!Stopped)throw new OwnerFailure("GW_TEST_MOUNT_NOT_STOPPED");});}
        public void AssertRecorded(){Step("recorded",delegate{if(!Known || Consumed)throw new OwnerFailure("GW_TEST_MOUNT_UNAUTHENTICATED");});}
        public void WriteRestoreIntent(){Step("intent",delegate{RestoreIntent=true;});}
        public void RestoreBaseline(){Step("restore",delegate{if(!RestoreIntent || !Stopped)throw new Exception("UNSAFE_RESTORE_ORDER");Effects++;Baseline=true;});}
        public void AssertBaseline(){Step("readback",delegate{if(!Baseline || BadReadback)throw new OwnerFailure("GW_TEST_MOUNT_READBACK");});}
        public void WriteRestored(){Step("restored",delegate{if(!RestoreIntent || !Baseline)throw new Exception("UNSAFE_COMPLETION_ORDER");Restored=true;});}
        public void ConsumeIntent(){Step("consume",delegate{if(!Stopped || !Baseline || !RestoreIntent || !Restored)throw new Exception("UNSAFE_CONSUME_ORDER");Consumed=true;});}
    }
    private static void MountRestoreCases()
    {
        MountRestoreBackend good=new MountRestoreBackend();GatewayVhdMountRestoreStep once=new GatewayVhdMountRestoreStep();once.Run(good);
        Check(good.Consumed && good.Baseline && good.Effects==1);
        Check(String.Join(",",good.Order.ToArray())=="stopped,recorded,intent,stopped,restore,readback,restored,stopped,readback,consume,readback");
        Reject("GW_VHD_RESTORE_ARGUMENT",delegate{once.Run(good);});
        // Every interrupted prefix preserves its obligation until validated
        // baseline plus durable completion. Reopen is idempotent after restore.
        foreach(bool after in new bool[]{false,true})for(int fault=1;fault<=11;fault++)
        {
            MountRestoreBackend crash=new MountRestoreBackend{FaultAt=fault,After=after};
            Reject("GW_TEST_MOUNT_CRASH",delegate{new GatewayVhdMountRestoreStep().Run(crash);});
            if(crash.Effects>0)Check(crash.RestoreIntent);
            if(crash.Consumed)Check(crash.Baseline && crash.Restored);
            else{crash.FaultAt=0;new GatewayVhdMountRestoreStep().Run(crash);Check(crash.Consumed && crash.Baseline);}
        }
        MountRestoreBackend notGranted=new MountRestoreBackend{Baseline=true};new GatewayVhdMountRestoreStep().Run(notGranted);Check(notGranted.Consumed);
        MountRestoreBackend live=new MountRestoreBackend{Stopped=false};Reject("GW_TEST_MOUNT_NOT_STOPPED",delegate{new GatewayVhdMountRestoreStep().Run(live);});Check(live.Effects==0 && !live.RestoreIntent);
        MountRestoreBackend foreign=new MountRestoreBackend{Known=false};Reject("GW_TEST_MOUNT_UNAUTHENTICATED",delegate{new GatewayVhdMountRestoreStep().Run(foreign);});Check(foreign.Effects==0 && !foreign.RestoreIntent);
        MountRestoreBackend drift=new MountRestoreBackend{BadReadback=true};Reject("GW_TEST_MOUNT_READBACK",delegate{new GatewayVhdMountRestoreStep().Run(drift);});Check(drift.RestoreIntent && !drift.Restored && !drift.Consumed);
        byte[] baseline=GatewayVhdAclPolicy.Security(Sid);string logon="S-1-5-5-0-12345";GatewayVhdMountAcl.AssertRecorded(baseline,baseline,Sid,logon);
        byte[] grant=GatewayVhdMountAcl.Grant(baseline,Sid,logon);GatewayVhdMountAcl.AssertRecorded(grant,baseline,Sid,logon);checks++;
        Check(ImportV2Fails(delegate{GatewayVhdMountAcl.AssertRecorded(grant,baseline,Sid,"S-1-5-5-0-54321");}));
        // A descriptor/restore marker remains insufficient to create active
        // mount authority. Native held-file and audit tests remain separate.
        Check(Object.ReferenceEquals(GatewayVhdMountLease.BaselineIfActive(@"C:\no-recorded-lease.vhdx",grant,Sid),grant));
    }
    // A forward-claim fault seam, NOT Windows DPAPI or native claim proof.
    private sealed class MountImageCrypto:IImportTransitionCrypto
    {
        internal readonly PublicationRecoveryCrypto Inner=new PublicationRecoveryCrypto();
        internal bool Forward=true;internal int Protects,Blocked;internal int RevokeAfter;
        public byte[] Protect(byte[] bytes,byte[] entropy)
        {
            if(!Forward){Blocked++;throw new OwnerFailure("GW_TEST_MOUNT_FORWARD_REVOKED");}
            Protects++;byte[] result=Inner.Protect(bytes,entropy);if(RevokeAfter==Protects)Forward=false;return result;
        }
        public byte[] Unprotect(byte[] bytes,byte[] entropy){return Inner.Unprotect(bytes,entropy);}
    }
    private static GatewayVhdMountIntentImage OpenMountImage(byte[] bytes,GatewayRecord record,MountImageCrypto crypto,string purpose="runtime")
    {return GatewayVhdMountIntentImage.Open(bytes,record,purpose,ImportRegistration,ImportDirectoryId,ImportDiskId,crypto);}
    // Locate actual producer cipher frames; no synthetic replacement producer.
    private static int[] MountImageCipherOffsets(byte[] bytes)
    {
        using(MemoryStream s=new MemoryStream(bytes,false))using(BinaryReader r=new BinaryReader(s))
        {r.ReadInt32();r.ReadInt32();r.ReadString();int[] offsets=new int[3];for(int i=0;i<3;i++){int n=r.ReadInt32();Check(n>0 && n<=16320 && n<=s.Length-s.Position);offsets[i]=(int)s.Position;s.Position+=n;}Check(s.Position==s.Length);return offsets;}
    }
    private static byte[] SwapMountImageMarkers(byte[] bytes)
    {
        using(MemoryStream input=new MemoryStream(bytes,false))using(BinaryReader r=new BinaryReader(input))using(MemoryStream output=new MemoryStream())using(BinaryWriter w=new BinaryWriter(output))
        {
            r.ReadInt32();r.ReadInt32();r.ReadString();int header=(int)input.Position;w.Write(bytes,0,header);byte[][] c=new byte[3][];
            for(int i=0;i<3;i++)c[i]=r.ReadBytes(r.ReadInt32());
            foreach(int i in new int[]{0,2,1}){w.Write(c[i].Length);w.Write(c[i]);}w.Flush();return output.ToArray();
        }
    }
    private static void MountIntentImageCases()
    {
        GatewayRecord record=MountIntentRuntimeRecord();GatewayVhdMountIntentPlan plan=MountIntentPlan(record);MountImageCrypto crypto=new MountImageCrypto();
        GatewayVhdMountIntentImage image=GatewayVhdMountIntentImage.Prepare(plan,crypto);byte[] original=image.Encode();
        Check(crypto.Protects==3 && crypto.Inner.Protects==3 && crypto.Inner.Unprotects==3 && original.Length<65536);
        Check(!GatewayImportAttemptLog.Equal(image.RestoreMarker,image.RestoredMarker));
        crypto.Inner.Cleared();
        // Every preparatory seal requires the live forward seam. A partial
        // preparation never returns a usable image or publishes native state.
        foreach(int allowed in new int[]{0,1,2})
        {
            MountImageCrypto revoked=new MountImageCrypto{Forward=allowed!=0,RevokeAfter=allowed};bool returned=false;
            Reject("GW_TEST_MOUNT_FORWARD_REVOKED",delegate{GatewayVhdMountIntentImage.Prepare(plan,revoked);returned=true;});
            Check(!returned && revoked.Protects==allowed && revoked.Blocked==1);
        }
        // Once all three are presealed, recovery never calls Protect.
        crypto.Forward=false;int protectedBefore=crypto.Protects;
        GatewayVhdMountIntentImage opened=OpenMountImage(original,record,crypto);
        Check(opened.Plan.Digest==plan.Digest && GatewayImportAttemptLog.Equal(opened.Encode(),original));
        opened.AssertMarker(opened.RestoreMarker,false);opened.AssertMarker(opened.RestoredMarker,true);checks++;
        Check(crypto.Protects==protectedBefore && crypto.Blocked==0 && crypto.Inner.Unprotects==6);crypto.Inner.Cleared();
        Reject("GW_VHD_IMAGE_MARKER",delegate{opened.AssertMarker(opened.RestoreMarker,true);});
        Reject("GW_VHD_IMAGE_MARKER",delegate{opened.AssertMarker(opened.RestoredMarker,false);});
        Reject("GW_VHD_IMAGE_MARKER",delegate{opened.AssertMarker(null,false);});
        byte[] before=image.RestoreMarker,after=image.RestoredMarker,encoded=image.Encode();before[0]^=1;after[0]^=1;encoded[0]^=1;
        Check(!GatewayImportAttemptLog.Equal(before,image.RestoreMarker) && !GatewayImportAttemptLog.Equal(after,image.RestoredMarker) && GatewayImportAttemptLog.Equal(original,image.Encode()));
        Reject("GW_VHD_IMAGE_MARKER",delegate{image.AssertMarker(before,false);});
        Reject("GW_VHD_IMAGE_MARKER",delegate{image.AssertMarker(after,true);});
        int[] offsets=MountImageCipherOffsets(original);
        // Each of grant, restore-intent and restored is authenticated. Opening
        // an image with even an unused bad marker must fail before returning.
        foreach(int offset in offsets){byte[] bad=(byte[])original.Clone();bad[offset]^=1;Check(ImportV2Fails(delegate{OpenMountImage(bad,record,new MountImageCrypto());}));}
        Check(ImportV2Fails(delegate{OpenMountImage(SwapMountImageMarkers(original),record,new MountImageCrypto());}));
        foreach(string fault in new string[]{"throw","null","big","wrong"})
        {MountImageCrypto bad=new MountImageCrypto();bad.Inner.Fault=fault;Check(ImportV2Fails(delegate{OpenMountImage(original,record,bad);}));Check(bad.Protects==0);}
        Check(ImportV2Fails(delegate{OpenMountImage(original,record,new MountImageCrypto(),"initialize");}));
        Check(ImportV2Fails(delegate{OpenMountImage(original,record,new MountImageCrypto(),"Runtime");}));
        GatewayRecord different=record.Copy();different.SourceCommit=new string('e',40);
        Check(ImportV2Fails(delegate{OpenMountImage(original,different,new MountImageCrypto());}));
        Check(ImportV2Fails(delegate{GatewayVhdMountIntentImage.Open(original,record,"runtime","{99999999-9999-4999-8999-999999999999}",ImportDirectoryId,ImportDiskId,new MountImageCrypto());}));
        Check(ImportV2Fails(delegate{GatewayVhdMountIntentImage.Open(original,record,"runtime",ImportRegistration,"12345678:0000000000000003:0123456789abcdef",ImportDiskId,new MountImageCrypto());}));
        Check(ImportV2Fails(delegate{GatewayVhdMountIntentImage.Open(original,record,"runtime",ImportRegistration,ImportDirectoryId,"12345678:0000000000000004:0123456789abcdef",new MountImageCrypto());}));
        GatewayRecord initializing=InitializationRecord();MountImageCrypto initCrypto=new MountImageCrypto();GatewayVhdMountIntentImage initialized=GatewayVhdMountIntentImage.Prepare(MountIntentPlan(initializing,"initialize"),initCrypto);
        initCrypto.Forward=false;Check(OpenMountImage(initialized.Encode(),initializing,initCrypto,"initialize").Plan.Purpose=="initialize");Check(initCrypto.Protects==3);
        Check(ImportV2Fails(delegate{OpenMountImage(initialized.Encode(),record,new MountImageCrypto(),"runtime");}));
        byte[] header=(byte[])original.Clone();header[0]^=1;Reject("GW_VHD_IMAGE_HEADER",delegate{OpenMountImage(header,record,new MountImageCrypto());});
        byte[] trailing=new byte[original.Length+1];Array.Copy(original,trailing,original.Length);Reject("GW_VHD_IMAGE_TRAILING",delegate{OpenMountImage(trailing,record,new MountImageCrypto());});
        foreach(byte[] shortImage in new byte[][]{null,new byte[0],new byte[16],new byte[65537]})Reject("GW_VHD_IMAGE_BOUNDS",delegate{OpenMountImage(shortImage,record,new MountImageCrypto());});
        byte[] cut=new byte[original.Length-1];Array.Copy(original,cut,cut.Length);Check(ImportV2Fails(delegate{OpenMountImage(cut,record,new MountImageCrypto());}));
        // Marker comparison proves only equality with preauthorized bytes. It
        // has no file handle, stop proof, ACL effect, or mount-window issuer.
        byte[] mount=GatewayVhdMountAcl.Grant(opened.Plan.Baseline,Sid,opened.Plan.LogonSid);
        opened.AssertMarker(opened.RestoredMarker,true);
        Check(Object.ReferenceEquals(GatewayVhdMountLease.BaselineIfActive(@"C:\no-native-authority-from-marker.vhdx",mount,Sid),mount));
        Check(crypto.Protects==protectedBefore);
    }

    private static GatewayRecord MountIntentRuntimeRecord()
    {
        GatewayRecord record=InitializationRecord();record.Phase="stopped";record.Pending="";record.OperationId="";record.PossiblyRunning=false;
        record.Registration=ImportRegistration;record.Storage=Path.Combine(NativeWslOwnership.StorageRoot,record.InstallationId);
        record.StorageIdentity=ImportDirectoryId;record.DiskIdentity=ImportDiskId;record.Validate();return record;
    }
    private static GatewayVhdMountIntentPlan MountIntentPlan(GatewayRecord record,string purpose="runtime",string logon="S-1-5-5-0-12345",string nonce="0123456789abcdef0123456789abcdef")
    {return new GatewayVhdMountIntentPlan(record,purpose,ImportRegistration,ImportDirectoryId,ImportDiskId,GatewayVhdAclPolicy.Security(record.OwnerSid),logon,nonce,4321,638999999999999999L);}
    private static void MountIntentCases()
    {
        GatewayRecord runtime=MountIntentRuntimeRecord();GatewayVhdMountIntentPlan plan=MountIntentPlan(runtime);
        byte[] image=plan.Encode();GatewayVhdMountIntentPlan decoded=GatewayVhdMountIntentPlan.Decode(image,runtime);
        Check(image.Length<GatewayVhdMountIntentPlan.MaximumBytes && GatewayImportAttemptLog.Equal(image,decoded.Encode()));
        Check(decoded.Purpose=="runtime" && decoded.InstallationId==runtime.InstallationId && decoded.MachineSid==runtime.MachineSid && decoded.SourceCommit==runtime.SourceCommit && decoded.SourceTree==runtime.SourceTree);
        Check(decoded.BundleSha256==runtime.BundleSha256 && decoded.OwnerSid==runtime.OwnerSid && decoded.Registration==ImportRegistration && decoded.Storage==runtime.Storage);
        Check(decoded.DirectoryIdentity==ImportDirectoryId && decoded.DiskIdentity==ImportDiskId && decoded.LogonSid=="S-1-5-5-0-12345" && decoded.Nonce=="0123456789abcdef0123456789abcdef" && decoded.HelperProcessId==4321 && decoded.HelperStartedUtcTicks==638999999999999999L);
        Check(decoded.Digest==GatewayImportAttemptPlan.Hash(image));decoded.AssertCurrent(runtime);checks++;
        plan.AssertPurpose("runtime");Check(GatewayVhdMountIntentPlan.Decode(image,runtime,"runtime").Digest==plan.Digest);
        Check(ImportV2Fails(delegate{plan.AssertPurpose("initialize");}));
        Check(ImportV2Fails(delegate{GatewayVhdMountIntentPlan.Decode(image,runtime,"initialize");}));
        GatewayRecord initialize=InitializationRecord();GatewayVhdMountIntentPlan initialization=MountIntentPlan(initialize,"initialize");
        Check(GatewayVhdMountIntentPlan.Decode(initialization.Encode(),initialize,"initialize").Purpose=="initialize");
        initialization.AssertPurpose("initialize");checks++;
        Check(ImportV2Fails(delegate{initialization.AssertPurpose("runtime");}));
        Check(ImportV2Fails(delegate{GatewayVhdMountIntentPlan.Decode(initialization.Encode(),runtime,"runtime");}));
        // Empty pending-import authority cannot satisfy a runtime grant, even
        // when the historical installation/source/owner fields match.
        Check(ImportV2Fails(delegate{plan.AssertCurrent(initialize);}));
        Check(ImportV2Fails(delegate{GatewayVhdMountIntentPlan.Decode(image,initialize,"runtime");}));
        // Constructor and accessor must both copy the descriptor.
        byte[] supplied=GatewayVhdAclPolicy.Security(Sid),expected=(byte[])supplied.Clone();
        GatewayVhdMountIntentPlan copied=new GatewayVhdMountIntentPlan(runtime,"runtime",ImportRegistration,ImportDirectoryId,ImportDiskId,supplied,"S-1-5-5-0-12345",new string('d',32),4321,638999999999999999L);
        supplied[0]^=1;byte[] exposed=copied.Baseline;exposed[0]^=1;
        Check(GatewayImportAttemptLog.Equal(copied.Baseline,expected));
        Check(GatewayVhdAclPolicy.Hash(copied.Baseline,Sid)==GatewayVhdAclPolicy.Hash(expected,Sid));
        // A different current authority must reject the old serialized plan.
        foreach(Action<GatewayRecord> mutation in new Action<GatewayRecord>[] {
            delegate(GatewayRecord r){r.SourceCommit=new string('e',40);},
            delegate(GatewayRecord r){r.SourceTree=new string('e',40);},
            delegate(GatewayRecord r){r.BundleSha256=new string('e',64);},
            delegate(GatewayRecord r){r.MachineSid="S-1-5-21-1001-2002-3004";r.OwnerSid=r.MachineSid+"-1004";},
            delegate(GatewayRecord r){r.OwnerSid=r.MachineSid+"-1005";},
            delegate(GatewayRecord r){r.InstallationId="66666666-6666-4666-8666-666666666666";r.Profile=@"C:\Users\"+r.AccountName;r.Storage=Path.Combine(NativeWslOwnership.StorageRoot,r.InstallationId);},
            delegate(GatewayRecord r){r.Registration="{99999999-9999-4999-8999-999999999999}";},
            delegate(GatewayRecord r){r.StorageIdentity="12345678:0000000000000003:0123456789abcdef";},
            delegate(GatewayRecord r){r.DiskIdentity="12345678:0000000000000004:0123456789abcdef";},
            delegate(GatewayRecord r){r.Storage=Path.Combine(@"C:\foreign",r.InstallationId);}})
        {
            GatewayRecord other=runtime.Copy();mutation(other);other.Validate();
            Check(ImportV2Fails(delegate{GatewayVhdMountIntentPlan.Decode(image,other);}));
            Check(ImportV2Fails(delegate{plan.AssertCurrent(other);}));
        }
        foreach(string purpose in new string[]{null,"","Runtime","INITIALIZE","import","stop","runtime\0"})
            Reject("GW_VHD_INTENT_PURPOSE",delegate{MountIntentPlan(runtime,purpose);});
        foreach(string nonce in new string[]{null,"",new string('d',31),new string('d',33),new string('D',32),new string('g',32)})
            Reject("GW_VHD_INTENT_INCARNATION",delegate{MountIntentPlan(runtime,"runtime","S-1-5-5-0-12345",nonce);});
        foreach(string logon in new string[]{null,"",Sid,"S-1-5-18","S-1-5-5-0-0","S-1-5-5-00-12345","S-1-5-5-0-12345x"})
            Reject("GW_VHD_MOUNT_LOGON",delegate{MountIntentPlan(runtime,"runtime",logon);});
        foreach(string registration in new string[]{null,"",Guid.Empty.ToString("B"),ImportRegistration.Trim('{','}')})
            Reject("GW_VHD_INTENT_REGISTRATION",delegate{new GatewayVhdMountIntentPlan(runtime,"runtime",registration,ImportDirectoryId,ImportDiskId,expected,"S-1-5-5-0-12345",new string('d',32),4321,638999999999999999L);});
        foreach(byte[] acl in new byte[][]{null,new byte[19],new byte[1025]})
            Reject("GW_VHD_INTENT_BASELINE",delegate{new GatewayVhdMountIntentPlan(runtime,"runtime",ImportRegistration,ImportDirectoryId,ImportDiskId,acl,"S-1-5-5-0-12345",new string('d',32),4321,638999999999999999L);});
        byte[] foreignBaseline=Descriptor("O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;"+Sid+")");
        Reject("GW_HARDENING_ACL",delegate{new GatewayVhdMountIntentPlan(runtime,"runtime",ImportRegistration,ImportDirectoryId,ImportDiskId,foreignBaseline,"S-1-5-5-0-12345",new string('d',32),4321,638999999999999999L);});
        Reject("GW_VHD_INTENT_IDENTITY",delegate{new GatewayVhdMountIntentPlan(runtime,"runtime",ImportRegistration,ImportDirectoryId,ImportDirectoryId,expected,"S-1-5-5-0-12345",new string('d',32),4321,638999999999999999L);});
        Reject("GW_VHD_INTENT_IDENTITY",delegate{new GatewayVhdMountIntentPlan(runtime,"runtime",ImportRegistration,ImportDirectoryId,"87654321:0000000000000002:0123456789abcdef",expected,"S-1-5-5-0-12345",new string('d',32),4321,638999999999999999L);});
        foreach(int pid in new int[]{0,-1})Reject("GW_VHD_INTENT_INCARNATION",delegate{new GatewayVhdMountIntentPlan(runtime,"runtime",ImportRegistration,ImportDirectoryId,ImportDiskId,expected,"S-1-5-5-0-12345",new string('d',32),pid,638999999999999999L);});
        foreach(long born in new long[]{0,-1,DateTime.MaxValue.Ticks+1})Reject("GW_VHD_INTENT_INCARNATION",delegate{new GatewayVhdMountIntentPlan(runtime,"runtime",ImportRegistration,ImportDirectoryId,ImportDiskId,expected,"S-1-5-5-0-12345",new string('d',32),4321,born);});
        byte[] badHeader=(byte[])image.Clone();badHeader[0]^=1;Reject("GW_VHD_INTENT_HEADER",delegate{GatewayVhdMountIntentPlan.Decode(badHeader,runtime);});
        byte[] badVersion=(byte[])image.Clone();badVersion[4]^=1;Reject("GW_VHD_INTENT_HEADER",delegate{GatewayVhdMountIntentPlan.Decode(badVersion,runtime);});
        byte[] trailing=new byte[image.Length+1];Array.Copy(image,trailing,image.Length);Check(ImportV2Fails(delegate{GatewayVhdMountIntentPlan.Decode(trailing,runtime);}));
        byte[] tamperedAcl=(byte[])image.Clone();tamperedAcl[tamperedAcl.Length-1]^=1;Check(ImportV2Fails(delegate{GatewayVhdMountIntentPlan.Decode(tamperedAcl,runtime);}));
        foreach(int length in new int[]{0,31,image.Length-1}){byte[] cut=new byte[length];Array.Copy(image,cut,length);Check(ImportV2Fails(delegate{GatewayVhdMountIntentPlan.Decode(cut,runtime);}));}
        Reject("GW_VHD_INTENT_BOUNDS",delegate{GatewayVhdMountIntentPlan.Decode(new byte[GatewayVhdMountIntentPlan.MaximumBytes+1],runtime);});
        foreach(Action<GatewayRecord> mutation in new Action<GatewayRecord>[] {
            delegate(GatewayRecord r){r.SourceCommit=new string('e',40);},delegate(GatewayRecord r){r.SourceTree=new string('e',40);},delegate(GatewayRecord r){r.BundleSha256=new string('e',64);},
            delegate(GatewayRecord r){r.MachineSid="S-1-5-21-1001-2002-3004";r.OwnerSid=r.MachineSid+"-1004";},delegate(GatewayRecord r){r.OwnerSid=r.MachineSid+"-1005";},
            delegate(GatewayRecord r){r.InstallationId="66666666-6666-4666-8666-666666666666";r.Profile=@"C:\Users\"+r.AccountName;r.Storage=Path.Combine(NativeWslOwnership.StorageRoot,r.InstallationId);}})
        {GatewayRecord other=runtime.Copy();mutation(other);Check(!GatewayImportAttemptLog.Equal(plan.Entropy(),MountIntentPlan(other).Entropy()));}
        // A valid raw codec is NOT authentication or a native grant. These
        // altered but structurally valid plans require sealed-byte and native
        // caller-purpose/nonce/custody tests in the production backend suite.
        GatewayVhdMountIntentPlan otherNonce=MountIntentPlan(runtime,"runtime","S-1-5-5-0-12345",new string('e',32));
        Check(otherNonce.Digest!=plan.Digest && GatewayImportAttemptLog.Equal(otherNonce.Entropy(),plan.Entropy()));
        GatewayVhdMountIntentPlan otherPurpose=MountIntentPlan(initialize,"initialize");
        Check(otherPurpose.Digest!=plan.Digest && !GatewayImportAttemptLog.Equal(otherPurpose.Entropy(),plan.Entropy()));
        Check(ImportV2Fails(delegate{GatewayVhdMountIntentPlan.Decode(otherPurpose.Encode(),runtime,"runtime");}));
        foreach(Action<GatewayRecord> mutation in new Action<GatewayRecord>[] {
            delegate(GatewayRecord r){r.Registration="{99999999-9999-4999-8999-999999999999}";},
            delegate(GatewayRecord r){r.StorageIdentity="12345678:0000000000000003:0123456789abcdef";},
            delegate(GatewayRecord r){r.DiskIdentity="12345678:0000000000000004:0123456789abcdef";}})
        {
            GatewayRecord other=runtime.Copy();mutation(other);other.Validate();
            GatewayVhdMountIntentPlan changed=new GatewayVhdMountIntentPlan(other,"runtime",other.Registration,other.StorageIdentity,other.DiskIdentity,GatewayVhdAclPolicy.Security(other.OwnerSid),plan.LogonSid,plan.Nonce,plan.HelperProcessId,plan.HelperStartedUtcTicks);
            Check(!GatewayImportAttemptLog.Equal(plan.Entropy(),changed.Entropy()));
        }
        byte[] mounted=GatewayVhdMountAcl.Grant(plan.Baseline,Sid,plan.LogonSid);
        Check(Object.ReferenceEquals(GatewayVhdMountLease.BaselineIfActive(@"C:\not-owned-by-this-test.vhdx",mounted,Sid),mounted));
    }

    private sealed class HardeningBackend : IImportHardeningBackend
    {
        internal readonly List<string> Calls=new List<string>();internal string Fault="";internal bool After;internal int Effects;internal Action<string> OnStep;
        internal GatewayRawImportSnapshot Raw;internal string Readback;
        internal HardeningBackend(){Raw=RawHardeningSnapshot(ConfigurationFacts(ConfigurationRequest()));Readback=Raw.AfterAcl;}
        private void Step(string name,Action effect)
        {Calls.Add(name);if(Fault==name && !After)throw new OwnerFailure("GW_TEST_HARDENING");if(effect!=null)effect();if(OnStep!=null)OnStep(name);if(Fault==name && After)throw new OwnerFailure("GW_TEST_HARDENING_AFTER");}
        public void AssertCompletedImport(){Step("completed",null);}public void ConfirmStopped(){Step("stop",null);}public void Fence(){Step("fence",null);}
        public GatewayRawImportSnapshot CaptureRaw(){Step("capture",null);return Raw;}
        public void RecordRaw(GatewayRawImportSnapshot raw){Step("record-raw",null);}
        public void BeforeHardening(GatewayRawImportSnapshot raw){Step("intent",null);}
        public void AssertRaw(GatewayRawImportSnapshot raw){Step("assert",null);}
        public void Apply(GatewayRawImportSnapshot raw,GatewayHardeningDeadline age){Step("apply-before",null);age.Check();Step("apply",delegate{Effects++;});age.Check();}
        public string ReadHardened(GatewayRawImportSnapshot raw){Step("readback",null);return Readback;}
        public void RecordHardened(GatewayRawImportSnapshot raw,string measured){Step("record-hardened",null);}
    }
    private static GatewayRawImportSnapshot RawHardeningSnapshot(WslRegistrationFacts raw)
    {return new GatewayRawImportSnapshot(InitializationRecord(),raw,ImportDirectoryId,ImportDiskId,new string('a',64),new string('b',64),new string('c',64));}
    private static string MountPublicationFileIdentity(string path)
    {using(FileStream read=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read|FileShare.Delete))return GatewayStageNative.Identity(read.SafeFileHandle,false);}
    private static Microsoft.Win32.SafeHandles.SafeFileHandle OpenReleasedStage(string stage)
    {
        System.Diagnostics.Stopwatch age=System.Diagnostics.Stopwatch.StartNew();
        while(true)
        {
            Microsoft.Win32.SafeHandles.SafeFileHandle handle=GatewayStageNative.CreateFileW(stage,0x80030080,0,IntPtr.Zero,3,0x08200000,IntPtr.Zero);
            int error=System.Runtime.InteropServices.Marshal.GetLastWin32Error();
            if(!handle.IsInvalid || error!=32 || age.ElapsedMilliseconds>5000)return handle;
            handle.Dispose();System.Threading.Thread.Sleep(10);
        }
    }
    private static void MountPublicationNativeCases()
    {
        // Exact production retained-publication primitive on harmless temp bytes.
        // No Helper admission, DPAPI, VHD, profile or installed state is invoked.
        string parent=Path.GetFullPath(Path.GetTempPath()).TrimEnd(Path.DirectorySeparatorChar),root=Path.Combine(parent,"HWVhdPublication-"+Guid.NewGuid().ToString("N"));
        if(Directory.Exists(root) || File.Exists(root))throw new Exception("Mount publication fixture collision");Directory.CreateDirectory(root);
        byte[] bytes=new byte[]{81,117,97,108,105,102,105,99,97,116,105,111,110};
        try
        {
            foreach(string leaf in new string[]{"intent","restore","restored"})for(int cycle=0;cycle<2;cycle++)
            {
                string stage=Path.Combine(root,leaf+".stage"),final=Path.Combine(root,leaf);File.WriteAllBytes(stage,bytes);string original=MountPublicationFileIdentity(stage);
                using(GatewayVhdSlotPublication publication=new GatewayVhdSlotPublication())
                {
                    publication.Prepare(root,leaf,original,bytes);GatewayVhdSlotPublication.Observation before=publication.Observe();Check(before.Name==leaf+".stage" && before.Id==original);
                    bool writerDenied=false;try{using(FileStream writer=new FileStream(stage,FileMode.Open,FileAccess.Write,FileShare.Read|FileShare.Delete)){} }catch(IOException error){if((error.HResult&65535)!=32)throw;writerDenied=true;}Check(writerDenied);
                    publication.Move();GatewayVhdSlotPublication.Observation after=publication.Observe();
                    Check(after.Name==leaf && after.Id==MountPublicationFileIdentity(final) && GatewayImportAttemptLog.Equal(after.Bytes,bytes));
                    string[] oldParts=original.Split(':'),newParts=after.Id.Split(':');Check(oldParts[0]==newParts[0] && oldParts[1]==newParts[1]);
                    // Creation time may tunnel when this same final name is reused.
                    // Requiring the old composite identity here was the defect.
                    Check(publication.FinalObserved);Reject("GW_VHD_SLOT_PUBLICATION_ARGUMENT",publication.Move);
                }
                File.Delete(final);
            }
            // Throw after the actual native rename, retain the original handle,
            // then use the same production observer used by slot reconciliation.
            string intentStage=Path.Combine(root,"intent.stage"),intent=Path.Combine(root,"intent");File.WriteAllBytes(intentStage,bytes);string beforeFault=MountPublicationFileIdentity(intentStage);
            using(GatewayVhdSlotPublication publication=new GatewayVhdSlotPublication())
            {
                publication.Prepare(root,"intent",beforeFault,bytes);bool fault=false;
                try{publication.Move();throw new OwnerFailure("GW_TEST_PUBLICATION_AFTER_RENAME");}catch(OwnerFailure error){if(error.Message!="GW_TEST_PUBLICATION_AFTER_RENAME")throw;fault=true;}
                Check(fault && publication.Ready);GatewayVhdSlotPublication.Observation recovered=publication.Observe();Check(recovered.Name=="intent" && recovered.Id==MountPublicationFileIdentity(intent) && GatewayImportAttemptLog.Equal(recovered.Bytes,bytes));
            }
            File.Delete(intent);
            // Same bytes at the expected name cannot replace the retained object.
            File.WriteAllBytes(intentStage,bytes);string originalId=MountPublicationFileIdentity(intentStage);string displaced=Path.Combine(root,"displaced");
            using(GatewayVhdSlotPublication publication=new GatewayVhdSlotPublication())
            {
                publication.Prepare(root,"intent",originalId,bytes);publication.Move();File.Move(intent,displaced);File.WriteAllBytes(intent,bytes);
                Check(MountPublicationFileIdentity(intent)!=MountPublicationFileIdentity(displaced));Reject("GW_VHD_SLOT_PUBLICATION_READBACK",delegate{publication.Observe();});
            }
            File.Delete(intent);File.Delete(displaced);
            // The original file ID alone cannot admit changed content.
            File.WriteAllBytes(intentStage,bytes);string sameId=MountPublicationFileIdentity(intentStage);byte[] changed=(byte[])bytes.Clone();changed[0]^=1;File.WriteAllBytes(intentStage,changed);Check(MountPublicationFileIdentity(intentStage)==sameId);
            using(GatewayVhdSlotPublication publication=new GatewayVhdSlotPublication())Reject("GW_VHD_SLOT_PUBLICATION_READBACK",delegate{publication.Prepare(root,"intent",sameId,bytes);});
            File.Delete(intentStage);
            // Initial intent and both marker retries must release a positively
            // re-observed original stage before their exclusive cleanup open.
            foreach(string leaf in new string[]{"intent","restore","restored"})
            {
                string stage=Path.Combine(root,leaf+".stage"),final=Path.Combine(root,leaf);File.WriteAllBytes(stage,bytes);string pendingId=MountPublicationFileIdentity(stage);
                using(GatewayVhdSlotPublication publication=new GatewayVhdSlotPublication())
                {
                    publication.Prepare(root,leaf,pendingId,bytes);File.WriteAllBytes(final,bytes);string foreignId=MountPublicationFileIdentity(final);
                    Reject("GW_VHD_SLOT_PUBLICATION_LOCATION",publication.Move);Check(MountPublicationFileIdentity(final)==foreignId && MountPublicationFileIdentity(stage)==pendingId);
                    // The fixture owns the unexpected leaf; production retains
                    // its HOLD until the foreign/unknown state is resolved.
                    File.Delete(final);GatewayVhdSlotPublication.Observation unchanged=publication.Observe();Check(unchanged.Name==leaf+".stage" && unchanged.Id==pendingId);
                    bool blocked=false;using(Microsoft.Win32.SafeHandles.SafeFileHandle conflict=GatewayStageNative.CreateFileW(stage,0x80030080,0,IntPtr.Zero,3,0x08200000,IntPtr.Zero)){blocked=conflict.IsInvalid;}Check(blocked);
                }
                // A virus scanner can hold a new file for a moment. A handle that the
                // publication itself kept would stay until this process ends.
                using(Microsoft.Win32.SafeHandles.SafeFileHandle exclusive=OpenReleasedStage(stage)){Check(!exclusive.IsInvalid && GatewayStageNative.Identity(exclusive,false)==pendingId);}
                File.Delete(stage);Check(!File.Exists(stage));
            }
        }
        finally
        {
            if(Path.GetDirectoryName(Path.GetFullPath(root))!=parent || !Path.GetFileName(root).StartsWith("HWVhdPublication-",StringComparison.Ordinal))throw new Exception("Mount publication fixture cleanup binding");
            foreach(string leaf in new string[]{"intent","restore","restored","intent.stage","restore.stage","restored.stage","displaced"}){string path=Path.Combine(root,leaf);if(File.Exists(path))File.Delete(path);}
            Directory.Delete(root,false);
        }
    }
    private static void ImportHardeningCases()
    {
        MountIntentCases();
        MountIntentImageCases();
        MountRestoreCases();
        MountPublicationNativeCases();
        long now=0;bool running=true;HardeningBackend good=new HardeningBackend();GatewayImportHardeningStep step=new GatewayImportHardeningStep();step.Run(good,delegate{return now;},delegate{return running;});
        Check(good.Effects==1 && String.Join(",",good.Calls.ToArray())=="completed,stop,fence,capture,record-raw,intent,assert,apply-before,apply,fence,readback,record-hardened,fence");
        Reject("GW_HARDENING_USED",delegate{step.Run(good,delegate{return now;},delegate{return running;});});Check(good.Effects==1);
        foreach(bool after in new bool[]{false,true})foreach(string fault in new string[]{"completed","stop","fence","capture","record-raw","intent","assert","apply-before","apply","readback","record-hardened"})
        {
            HardeningBackend backend=new HardeningBackend{Fault=fault,After=after};GatewayImportHardeningStep once=new GatewayImportHardeningStep();
            Reject("GW_TEST_HARDENING",delegate{once.Run(backend,delegate{return now;},delegate{return running;});});
            Check(backend.Effects==(fault=="apply"?after?1:0:fault=="readback" || fault=="record-hardened"?1:0));
            if(fault!="record-hardened")Check(!backend.Calls.Contains("record-hardened"));
            int calls=backend.Calls.Count;Reject("GW_HARDENING_USED",delegate{once.Run(backend,delegate{return now;},delegate{return running;});});Check(calls==backend.Calls.Count);
        }
        foreach(string phase in new string[]{"fence","capture","record-raw","intent","assert","apply-before","apply","readback","record-hardened"})foreach(string clockFault in new string[]{"late","backwards","stopped"})
        {
            now=10;running=true;HardeningBackend backend=new HardeningBackend();backend.OnStep=delegate(string where){if(where==phase){if(clockFault=="stopped")running=false;else now=clockFault=="late"?5010:0;}};
            Check(ImportV2Fails(delegate{new GatewayImportHardeningStep().Run(backend,delegate{return now;},delegate{return running;});}));
            if(phase=="fence" || phase=="capture" || phase=="record-raw" || phase=="intent" || phase=="assert" || phase=="apply-before")Check(backend.Effects==0);
        }
        now=0;running=true;HardeningBackend lateStop=new HardeningBackend();lateStop.OnStep=delegate(string name){if(name=="stop")now=20000;};new GatewayImportHardeningStep().Run(lateStop,delegate{return now;},delegate{return running;});Check(lateStop.Effects==1);
        HardeningBackend mismatch=new HardeningBackend{Readback=new string('d',64)};Reject("GW_HARDENING_ACL",delegate{new GatewayImportHardeningStep().Run(mismatch,delegate{return now;},delegate{return running;});});Check(mismatch.Effects==1 && !mismatch.Calls.Contains("record-hardened"));
        GatewayRawImportSnapshot original=RawHardeningSnapshot(ConfigurationFacts(ConfigurationRequest()));
        foreach(Action<WslRegistrationFacts> mutate in new Action<WslRegistrationFacts>[] {
            delegate(WslRegistrationFacts f){f.State=2;},delegate(WslRegistrationFacts f){f.Registration="{99999999-9999-4999-8999-999999999999}";},delegate(WslRegistrationFacts f){f.DefaultUid=10001;},delegate(WslRegistrationFacts f){f.Flags=0;},
            delegate(WslRegistrationFacts f){f.OwnerSid="S-1-5-21-1001-2002-3003-1005";},delegate(WslRegistrationFacts f){f.BasePath=@"C:\foreign";},delegate(WslRegistrationFacts f){f.Version=1;}})
        {WslRegistrationFacts raw=ConfigurationFacts(ConfigurationRequest());mutate(raw);Check(ImportV2Fails(delegate{original.AssertSame(RawHardeningSnapshot(raw));}));}
        WslRegistrationFacts mutable=ConfigurationFacts(ConfigurationRequest());GatewayRawImportSnapshot snapshot=RawHardeningSnapshot(mutable);string hash=snapshot.Digest;mutable.Flags=0;Check(snapshot.Digest==hash);original.AssertSame(snapshot);checks++;
        foreach(string fault in new string[]{"late","backwards","stopped"})
        {
            now=10;running=true;bool forward=false;HardeningBackend finalFence=new HardeningBackend();
            finalFence.OnStep=delegate(string name){if(name=="fence" && finalFence.Calls.FindAll(delegate(string x){return x=="fence";}).Count==3){if(fault=="stopped")running=false;else now=fault=="late"?5010:0;}};
            Check(ImportV2Fails(delegate{new GatewayImportHardeningStep().Run(finalFence,delegate{return now;},delegate{return running;});forward=true;}));
            Check(!forward && finalFence.Effects==1 && finalFence.Calls.Contains("record-hardened"));
        }
        now=0;running=true;
        GatewayRecord pending=InitializationRecord();int heldReads=0,freshReads=0;
        WslRegistrationFacts originalFacts=ConfigurationFacts(ConfigurationRequest());
        WslRegistrationFacts pair=GatewayRetainedRawRegistration.Read(pending,delegate{heldReads++;return originalFacts;},delegate{freshReads++;return ConfigurationFacts(ConfigurationRequest());});
        Check(heldReads==2 && freshReads==1 && !Object.ReferenceEquals(pair,originalFacts));originalFacts.Flags=0;Check(pair.Flags==15);
        foreach(string fault in new string[]{"held-deleted","held-deleted-after-fresh","fresh-denied","fresh-recreated-other-guid","fresh-changed-flags","held-changed-uid","held-null","fresh-null"})
        {
            heldReads=0;bool effect=false;
            Func<WslRegistrationFacts> retained=delegate{heldReads++;if(fault=="held-deleted" || (fault=="held-deleted-after-fresh" && heldReads==2))throw new System.IO.IOException("DELETED_ORIGINAL_KEY");if(fault=="held-null")return null;WslRegistrationFacts f=ConfigurationFacts(ConfigurationRequest());if(fault=="held-changed-uid" && heldReads==2)f.DefaultUid=10001;return f;};
            Func<WslRegistrationFacts> fresh=delegate{if(fault=="fresh-denied")throw new System.IO.IOException("FRESH_DENIED");if(fault=="fresh-null")return null;WslRegistrationFacts f=ConfigurationFacts(ConfigurationRequest());if(fault=="fresh-recreated-other-guid")f.Registration="{99999999-9999-4999-8999-999999999999}";if(fault=="fresh-changed-flags")f.Flags=0;return f;};
            Check(ImportV2Fails(delegate{GatewayRetainedRawRegistration.Read(pending,retained,fresh);effect=true;}));Check(!effect);
        }
        NativeWslRegistration deferred=NativeWslRegistration.PrepareRetained(Binding(),ImportRegistration);
        Reject("GW_WSL_REGISTRATION_CLOSED",delegate{deferred.Read();});deferred.Dispose();Reject("GW_WSL_REGISTRATION_USED",deferred.OpenRetained);
        Reject("GW_WSL_REGISTRATION",delegate{NativeWslRegistration.PrepareRetained(Binding(),"foreign");});
        Type storageType=typeof(OwnerContext.NativeImportSession).GetNestedType("NativeImportStorage",System.Reflection.BindingFlags.NonPublic);Check(storageType!=null && storageType.IsNestedPrivate);
        byte[] canonical=GatewayVhdAclPolicy.Security(Sid);string canonicalHash=GatewayVhdAclPolicy.Hash(canonical,Sid);
        string mountLogon="S-1-5-5-0-12345";
        byte[] mount=GatewayVhdMountAcl.Grant(canonical,Sid,mountLogon);
        Check(GatewayVhdAclPolicy.Hash(GatewayVhdMountAcl.Baseline(mount,Sid,mountLogon),Sid)==canonicalHash);
        string mountedSddl=new System.Security.AccessControl.RawSecurityDescriptor(mount,0).GetSddlForm(System.Security.AccessControl.AccessControlSections.All);
        Check(mountedSddl.Contains("(A;;WD;;;"+mountLogon+")") || mountedSddl.Contains("(A;;0x40000;;;"+mountLogon+")"));
        Check(mountedSddl.Contains("(A;;0x12019f;;;"+Sid+")"));
        string hcs="(A;;FA;;;S-1-5-83-1-1707121769-1277805892-2121747897-2811180206)(A;;FA;;;S-1-15-3-1024-2268835264-3721307629-241982045-173645152-1490879176-104643441-2915960892-1612460704)";
        byte[] duringMount=Descriptor(mountedSddl+hcs);
        Check(GatewayVhdAclPolicy.Hash(GatewayVhdMountAcl.Baseline(duringMount,Sid,mountLogon),Sid)==canonicalHash);
        // Descriptor text alone cannot open the native authorization window.
        Check(Object.ReferenceEquals(GatewayVhdMountLease.BaselineIfActive("C:\\not-an-owned-vhd.bin",duringMount,Sid),duringMount));
        foreach(byte[] badMount in new byte[][]{canonical,Descriptor(mountedSddl.Replace(mountLogon,"S-1-5-5-0-12346")),
            Descriptor(mountedSddl.Replace("0x12019f","FA")),Descriptor(mountedSddl+"(A;;FR;;;WD)"),
            Descriptor(mountedSddl+hcs+hcs),Descriptor(mountedSddl+hcs.Replace("S-1-5-83-1-","S-1-5-84-1-")),
            Descriptor(mountedSddl+hcs.Replace("2268835264","2268835265"))})
            Check(ImportV2Fails(delegate{GatewayVhdMountAcl.Baseline(badMount,Sid,mountLogon);}));
        Check(ImportV2Fails(delegate{GatewayVhdMountAcl.Grant(canonical,Sid,"S-1-5-5-0-0");}));
        Check(ImportV2Fails(delegate{GatewayVhdMountAcl.Grant(canonical,Sid,Sid);}));
        byte[] inheritedRepresentation=Descriptor("O:SYG:SYD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019f;;;"+Sid+")");
        Check(GatewayVhdAclPolicy.Hash(inheritedRepresentation,Sid)==canonicalHash && GatewayImportAttemptPlan.Hash(inheritedRepresentation)!=GatewayImportAttemptPlan.Hash(canonical));
        GatewayVhdAclPolicy.AssertPinned(inheritedRepresentation,Sid,canonicalHash,GatewayImportAttemptPlan.Hash(inheritedRepresentation));checks++;
        Reject("GW_HARDENING_ACL_DRIFT",delegate{GatewayVhdAclPolicy.AssertPinned(inheritedRepresentation,Sid,canonicalHash,GatewayImportAttemptPlan.Hash(canonical));});
        foreach(string acl in new string[]{
            "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019f;;;"+Sid+")",
            "O:SYG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019f;;;"+Sid+")",
            "O:SYG:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019f;;;"+Sid+")",
            "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;"+Sid+")",
            "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;ID;0x12019f;;;"+Sid+")",
            "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019f;;;"+Sid+")(A;;FR;;;WD)",
            "O:SYG:SYD:P(A;;FR;;;SY)(A;;FA;;;BA)(A;;0x12019f;;;"+Sid+")"})
            Reject("GW_HARDENING_ACL",delegate{GatewayVhdAclPolicy.Hash(Descriptor(acl),Sid);});

    }
}
