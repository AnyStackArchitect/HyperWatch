// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private static readonly string[] InterruptedPhases={"intent","reserved","attempted","observed-raw","storage-hardening-intent","storage-hardened","configure-intent","registered"};
    private static byte[] InterruptedHistory(GatewayRecord record,string phase)
    {
        using(MemoryStream file=new MemoryStream())
        {
            GatewayImportHistoryV2Log log=new GatewayImportHistoryV2Log(new GatewayImportAttemptPlan(record),file,delegate{});
            foreach(GatewayImportHistoryV2Frame frame in ImportV2Frames()){log.Append(frame);if(frame.Common.Phase==phase)return file.ToArray();}
        }
        throw new Exception("NO-SUCH-PHASE");
    }
    private static byte[] InterruptedEnvelope(GatewayRecord record)
    {KeyEffects effects=new KeyEffects();using(GatewayInitializationKey key=new GatewayInitializationKey(record,InitializationGeneration,effects,effects)){key.Prepare();return effects.File.ToArray();}}
    private static GatewayInterruptedImportPlan InterruptedPlan(string phase)
    {GatewayRecord record=InitializationRecord();return new GatewayInterruptedImportPlan(record,InterruptedHistory(record,phase),InitializationGeneration,InterruptedEnvelope(record));}
    private static GatewayInitializedRollbackPlan InterruptedRemoval(GatewayInterruptedImportPlan plan,string registration,string disk)
    {return new GatewayInitializedRollbackPlan(plan,registration,disk,"11223344:0000000000000001:0000000000000002",new string('b',64),"11223344:0000000000000003:0000000000000004",new string('d',64),new string('c',32),100,DateTime.UtcNow.Ticks);}
    private static byte[] DiskDescriptor(string owner,params CommonAce[] entries)
    {
        RawAcl acl=new RawAcl(RawAcl.AclRevision,entries.Length);foreach(CommonAce entry in entries)acl.InsertAce(acl.Count,entry);
        RawSecurityDescriptor raw=new RawSecurityDescriptor(ControlFlags.DiscretionaryAclPresent|ControlFlags.SelfRelative,owner==null?null:new SecurityIdentifier(owner),null,null,acl);
        byte[] bytes=new byte[raw.BinaryLength];raw.GetBinaryForm(bytes,0);return bytes;
    }
    private static CommonAce Allow(string sid){return new CommonAce(AceFlags.None,AceQualifier.AccessAllowed,0x1f01ff,new SecurityIdentifier(sid),false,null);}
    private static void InterruptedImportCases()
    {
        GatewayRecord pending=InitializationRecord();byte[] envelope=InterruptedEnvelope(pending);
        foreach(string phase in InterruptedPhases)Check(GatewayInterruptedImportPlan.RemovablePhase(phase) && !GatewayImportStopPlan.RemovablePhase(phase));
        foreach(string phase in new string[]{null,"","initialize-intent","initialized","committed","Intent"})Check(!GatewayInterruptedImportPlan.RemovablePhase(phase));
        const string otherDisk="11223344:0000000000000000:0000000000000077",otherRegistration="{99999999-9999-4999-8999-999999999999}";
        for(int step=0;step<InterruptedPhases.Length;step++)
        {
            string phase=InterruptedPhases[step];GatewayInterruptedImportPlan plan=InterruptedPlan(phase);bool folder=step>0,ran=step>1,recorded=step>2;
            Check(plan.Phase==phase && plan.WslMayHaveRun==ran && plan.ImportRecorded==recorded && plan.Generation==InitializationGeneration);
            Check(plan.DirectoryIdentity==(folder?ImportDirectoryId:"") && plan.DirectoryAclSha256==(folder?new string('a',64):""));
            Check(plan.Registration==(recorded?ImportRegistration:"") && plan.DiskIdentity==(recorded?ImportDiskId:""));
            Check(plan.HistorySha256==GatewayImportAttemptPlan.Hash(InterruptedHistory(pending,phase)) && plan.EnvelopeSha256==GatewayImportAttemptPlan.Hash(envelope));
            // What may exist follows from the recorded step alone.
            if(recorded)
            {
                plan.AssertRegistration(ImportRegistration);plan.AssertDisk(ImportDiskId);checks+=2;
                foreach(string value in new string[]{null,"",otherRegistration})Reject("GW_INTERRUPTED_IMPORT_REGISTRATION",delegate{plan.AssertRegistration(value);});
                foreach(string value in new string[]{null,"",otherDisk})Reject("GW_INTERRUPTED_IMPORT_DISK",delegate{plan.AssertDisk(value);});
            }
            else
            {
                plan.AssertRegistration("");plan.AssertDisk("");checks+=2;
                if(ran){plan.AssertRegistration(ImportRegistration);plan.AssertDisk(ImportDiskId);checks+=2;Reject("GW_INTERRUPTED_IMPORT_OBJECTS",delegate{plan.AssertDisk(ImportDirectoryId);});}
                else{Reject("GW_INTERRUPTED_IMPORT_REGISTRATION",delegate{plan.AssertRegistration(ImportRegistration);});Reject("GW_INTERRUPTED_IMPORT_DISK",delegate{plan.AssertDisk(ImportDiskId);});}
            }
            // The sealed removal plan names exactly these objects, reads back
            // unchanged and is accepted only for the same history and key.
            GatewayInitializedRollbackPlan removal=InterruptedRemoval(plan,recorded?ImportRegistration:"",recorded?ImportDiskId:"");byte[] image=removal.Encode();
            GatewayInitializedRollbackPlan read=GatewayInitializedRollbackPlan.Decode(image,pending);Check(read.Digest==removal.Digest && read.Interrupted && read.InterruptedPhase==phase && read.DirectoryIdentity==plan.DirectoryIdentity);
            plan.AssertPlan(read);checks++;Check(read.RemovedRecord().Phase=="removed");GatewayInitializedRollbackWritePolicy.Assert(read,pending,read.RemovedRecord());checks++;
            Reject("GW_INITIALIZED_ROLLBACK_PHASE",delegate{read.DeletionRecord();});
            Reject("GW_INITIALIZED_ROLLBACK_NATIVE_SOURCES",delegate{InterruptedPlan(InterruptedPhases[(Array.IndexOf(InterruptedPhases,phase)+1)%InterruptedPhases.Length]).AssertPlan(read);});
            for(int length=0;length<image.Length;length++){byte[] cut=image.Take(length).ToArray();Check(ImportV2Fails(delegate{GatewayInitializedRollbackPlan.Decode(cut,pending);}));}
            Check(ImportV2Fails(delegate{GatewayInitializedRollbackPlan.Decode(image.Concat(new byte[]{0}).ToArray(),pending);}));
            if(ran && !recorded){GatewayInitializedRollbackPlan both=InterruptedRemoval(plan,ImportRegistration,ImportDiskId);Check(both.Digest!=removal.Digest && both.Registration==ImportRegistration && both.DiskIdentity==ImportDiskId);plan.AssertPlan(both);checks++;}
            else Check(ImportV2Fails(delegate{InterruptedRemoval(plan,recorded?"":ImportRegistration,recorded?ImportDiskId:"");}));
        }
        // A build that reached its key step belongs to the existing removal.
        foreach(string phase in new string[]{"initialize-intent","initialized"})Reject("GW_INTERRUPTED_IMPORT_PHASE",delegate{InterruptedPlan(phase);});
        Reject("GW_INTERRUPTED_IMPORT_ARGUMENT",delegate{new GatewayInterruptedImportPlan(null,envelope,InitializationGeneration,envelope);});
        Reject("GW_INTERRUPTED_IMPORT_ARGUMENT",delegate{new GatewayInterruptedImportPlan(pending,InterruptedHistory(pending,"attempted"),InitializationGeneration,null);});
        // History and key must belong to this record, and to each other.
        GatewayRecord other=InitializationRecord();other.Revision++;byte[] attempted=InterruptedHistory(pending,"attempted");
        Check(ImportV2Fails(delegate{new GatewayInterruptedImportPlan(other,attempted,InitializationGeneration,envelope);}));
        Check(ImportV2Fails(delegate{new GatewayInterruptedImportPlan(pending,attempted,InitializationGeneration,InterruptedEnvelope(other));}));
        Check(ImportV2Fails(delegate{new GatewayInterruptedImportPlan(pending,attempted,"55555555-5555-4555-8555-555555555555",envelope);}));
        Check(ImportV2Fails(delegate{new GatewayInterruptedImportPlan(pending,attempted.Take(attempted.Length-1).ToArray(),InitializationGeneration,envelope);}));
        Check(ImportV2Fails(delegate{new GatewayInterruptedImportPlan(pending,attempted,InitializationGeneration,envelope.Take(envelope.Length-1).ToArray());}));
        GatewayRecord finished=InitializationRecord();finished.Pending="";finished.OperationId="";Check(ImportV2Fails(delegate{new GatewayInterruptedImportPlan(finished,attempted,InitializationGeneration,envelope);}));
        // Exactly one key of this installation, next to its lock.
        string id=pending.InstallationId,member=@"C:\keys\"+id+"."+InitializationGeneration+".key";
        Check(GatewayInterruptedImportPlan.GenerationOf(new string[]{@"C:\keys\.key.lock",member},id)==InitializationGeneration);
        foreach(string[] entries in new string[][]{new string[0],new string[]{@"C:\keys\.key.lock"},new string[]{member},new string[]{@"C:\keys\.key.lock",member,member},new string[]{@"C:\keys\.key.lock",member,@"C:\keys\note.txt"},
            new string[]{@"C:\keys\.key.lock",@"C:\keys\"+InitializationGeneration+"."+InitializationGeneration+".key"},new string[]{@"C:\keys\.key.lock",member+".old"}})
            {Reject("GW_INTERRUPTED_IMPORT_KEY",delegate{GatewayInterruptedImportPlan.GenerationOf(entries,id);});
             // Setup asks this before it changes anything, so it must not promise a removal that always stops here.
             foreach(string phase in new string[]{"intent","registered","initialize-intent","initialized"})Check(!GatewayInspection.RemovableBuild(phase,entries,id));}
        foreach(string phase in new string[]{"intent","reserved","attempted","observed-raw","storage-hardening-intent","storage-hardened","configure-intent","registered","initialize-intent","initialized"})Check(GatewayInspection.RemovableBuild(phase,new string[]{member,@"C:\keys\.key.lock"},id));
        foreach(string phase in new string[]{"","committed","Intent"})Check(!GatewayInspection.RemovableBuild(phase,new string[]{@"C:\keys\.key.lock",member},id));
        // The folder may hold the import's own disk and nothing else.
        Check(GatewayInterruptedImportPlan.DiskName(new string[0])=="" && GatewayInterruptedImportPlan.DiskName(new string[]{@"C:\data\ext4.vhdx"})==@"C:\data\ext4.vhdx");
        foreach(string[] entries in new string[][]{null,new string[]{@"C:\data\notes.txt"},new string[]{@"C:\data\EXT4.vhdx"},new string[]{@"C:\data\ext4.vhdx",@"C:\data\notes.txt"}})
            Reject("GW_INTERRUPTED_IMPORT_STORAGE",delegate{GatewayInterruptedImportPlan.DiskName(entries);});
        const string system="S-1-5-18",administrators="S-1-5-32-544",machine="S-1-5-83-1-1234567890-1234567890-1234567890-1234567890",users="S-1-5-32-545";
        foreach(string owner in new string[]{Sid,system,administrators}){GatewayInterruptedImportPlan.AssertDiskAcl(DiskDescriptor(owner,Allow(Sid),Allow(system),Allow(administrators),Allow(machine)),Sid);checks++;}
        CommonAce denied=new CommonAce(AceFlags.None,AceQualifier.AccessDenied,1,new SecurityIdentifier(system),false,null);
        foreach(byte[] descriptor in new byte[][]{new byte[0],DiskDescriptor(null,Allow(system)),DiskDescriptor(users,Allow(system)),DiskDescriptor(Sid,Allow(users)),DiskDescriptor(Sid,Allow("S-1-1-0")),DiskDescriptor(Sid,Allow("S-1-5-83-0")),DiskDescriptor(Sid,denied)})
            Reject("GW_INTERRUPTED_IMPORT_DISK_ACL",delegate{GatewayInterruptedImportPlan.AssertDiskAcl(descriptor,Sid);});
        // WSL can leave its registration marked as still installing. It must
        // match this gateway in every other value; a live import stays strict.
        GatewayImportNamespacePlan expected=new GatewayImportNamespacePlan(pending);OwnerBinding binding=pending.Binding();
        Func<WslRegistrationFacts> facts=delegate{return new WslRegistrationFacts{OwnerSid=binding.OwnerSid,Registration=ImportRegistration,Name=binding.DistributionName,BasePath=Path.Combine(NativeWslOwnership.StorageRoot,binding.InstallationId),VhdName="ext4.vhdx",PackageFamily="",Version=2,DefaultUid=0,Flags=15,State=3};};
        foreach(uint state in new uint[]{1,2,3}){WslRegistrationFacts actual=facts();actual.State=state;expected.AssertInterrupted(actual,ImportRegistration);checks++;Check(actual.State==state);}
        Reject("GW_IMPORT_NAMESPACE_FOREIGN",delegate{expected.AssertRaw(facts(),ImportRegistration);});Reject("GW_IMPORT_NAMESPACE_FOREIGN",delegate{expected.AssertInterrupted(null,ImportRegistration);});
        foreach(Action<WslRegistrationFacts> change in new Action<WslRegistrationFacts>[] {
            delegate(WslRegistrationFacts x){x.Name="Ubuntu";},delegate(WslRegistrationFacts x){x.BasePath=@"C:\Users\Public";},delegate(WslRegistrationFacts x){x.VhdName="data.vhdx";},delegate(WslRegistrationFacts x){x.Version=1;},
            delegate(WslRegistrationFacts x){x.State=4;},delegate(WslRegistrationFacts x){x.State=0;},delegate(WslRegistrationFacts x){x.DefaultUid=1000;},delegate(WslRegistrationFacts x){x.Flags=16;},delegate(WslRegistrationFacts x){x.OwnerSid=system;},delegate(WslRegistrationFacts x){x.Registration=otherRegistration;}
        }){WslRegistrationFacts actual=facts();change(actual);Reject("GW_IMPORT_NAMESPACE_FOREIGN",delegate{expected.AssertInterrupted(actual,ImportRegistration);});}
        Check(WslRegistryLayout.AssertKnown(new string[0]).Count==0 && WslRegistryLayout.AssertKnown(new string[]{"State","DistributionName"}).Count==2);
        foreach(string[] names in new string[][]{null,new string[]{"State","State"},new string[]{"Unknown"}})Reject("GW_WSL_REGISTRATION_LAYOUT",delegate{WslRegistryLayout.AssertKnown(names);});
        Reject("GW_WSL_REGISTRATION_LAYOUT",delegate{WslRegistryLayout.AssertNames(new string[]{"State","DistributionName"});});
    }
}
