// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    // What a removal is about to delete, written down before the first deletion.
    // The original record, both operation ids and the archive folder are fixed
    // here, so every record that the removal can leave behind is known in
    // advance, byte for byte:
    //   0  stopped                  nothing is deleted yet
    //   1  stopped, unregister      Linux registration, disk and folder
    //   2  profile                  all of those are gone
    //   3  profile, remove-owner    Windows profile and account
    //   4  removed                  both are gone; the records are archived
    // A later removal continues only from one of these records. The plan alone
    // grants nothing: the Host Helper checks its seal, the running Setup and
    // every object again.
    internal sealed class GatewayRemovalPlan
    {
        internal const int MaximumBytes=65536,FirstDeletionStep=1,RemovedStep=4;
        private const string Domain="HyperWatch/gateway-removal-plan/v1",FileMagic="HWRP/v1";
        private readonly byte[] original;private readonly string[] fields;private readonly GatewayBundleEntry[] bundle;private readonly byte[][] images;
        internal readonly int HelperPid;internal readonly long HelperBorn;
        internal string UnregisterOperation{get{return fields[0];}}
        internal string OwnerOperation{get{return fields[1];}}
        internal string ArchiveId{get{return fields[2];}}
        internal string AuditDigest{get{return fields[3];}}
        internal string JournalSha256{get{return fields[4];}}
        internal string WitnessOperation{get{return fields[5];}}
        internal string KeyGeneration{get{return fields[6];}}
        internal string ProfileIdentity{get{return fields[7];}}
        internal string HiveIdentity{get{return fields[8];}}
        internal GatewayRecord Original{get{return Image(0);}}
        internal GatewayRecordedOwner Owner{get{return new GatewayRecordedOwner(Image(3),ProfileIdentity,HiveIdentity);}}
        internal GatewayBundleEntry[] Bundle{get{return Copy(bundle);}}
        internal string TombstoneName{get{GatewayRecord removed=Image(RemovedStep);return "removed-"+removed.InstallationId+"-"+removed.Revision.ToString(System.Globalization.CultureInfo.InvariantCulture)+".state";}}
        internal GatewayRemovalPlan(GatewayRecord stopped,string[] facts,GatewayBundleEntry[] entries,int helperPid,long helperBorn)
        {
            if(stopped==null || facts==null || facts.Length!=9 || entries==null || entries.Length<1 || entries.Length>16)throw new OwnerFailure("GW_REMOVAL_PLAN");
            original=GatewayRecordCodec.Encode(stopped);fields=(string[])facts.Clone();bundle=Copy(entries);HelperPid=helperPid;HelperBorn=helperBorn;
            if(stopped.Phase!="stopped" || stopped.Pending!="" || stopped.PossiblyRunning)throw new OwnerFailure("GW_REMOVAL_PLAN");
            foreach(int id in new int[]{0,1,2,5,6})GatewayImportAttemptPlan.Uuid(fields[id]);if(fields[0]==fields[1])throw new OwnerFailure("GW_REMOVAL_PLAN");
            GatewayBundleManifest.Digest(AuditDigest);GatewayBundleManifest.Digest(JournalSha256);GatewayObjectIdentity.Assert(ProfileIdentity);GatewayObjectIdentity.Assert(HiveIdentity);
            if(HiveIdentity==ProfileIdentity || HiveIdentity.Substring(0,8)!=ProfileIdentity.Substring(0,8) || HelperPid<1 || HelperBorn<1 || HelperBorn>DateTime.MaxValue.Ticks)throw new OwnerFailure("GW_REMOVAL_PLAN");
            HashSet<string> names=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach(GatewayBundleEntry item in bundle)
            {
                if(item==null || String.IsNullOrEmpty(item.Role) || item.Role.Length>64 || item.Bytes<1 || item.Bytes>8589934592L || !names.Add(item.Name??""))throw new OwnerFailure("GW_REMOVAL_PLAN");
                GatewayBundleManifest.Name(item.Name);GatewayBundleManifest.Digest(item.Sha256);
            }
            images=Images(GatewayRecordCodec.Decode(original));
        }
        private static GatewayBundleEntry[] Copy(GatewayBundleEntry[] entries)
        {
            GatewayBundleEntry[] result=new GatewayBundleEntry[entries.Length];
            for(int i=0;i<entries.Length;i++)if(entries[i]!=null)result[i]=new GatewayBundleEntry{Role=entries[i].Role,Name=entries[i].Name,Sha256=entries[i].Sha256,Bytes=entries[i].Bytes};
            return result;
        }
        // The same rule that admits each write of a live removal admits each of
        // these records, so the two can never describe different removals.
        private byte[][] Images(GatewayRecord record)
        {
            byte[][] result=new byte[RemovedStep+1][];result[0]=(byte[])original.Clone();
            for(int step=1;step<=RemovedStep;step++)
            {
                GatewayRecord next=record.Copy();next.Revision=checked(record.Revision+1);
                if(step==1){next.Pending="unregister";next.OperationId=UnregisterOperation;}
                else if(step==2){next.Phase="profile";next.Pending="";next.OperationId="";next.Registration="";next.Storage="";next.StorageIdentity="";next.DiskIdentity="";}
                else if(step==3){next.Pending="remove-owner";next.OperationId=OwnerOperation;}
                else{next.Phase="removed";next.Pending="";next.OperationId="";next.Credential=new byte[0];}
                GatewayRemovalWritePolicy.Assert(record,next,true,step>1,step>3);result[step]=GatewayRecordCodec.Encode(next);record=next;
            }
            return result;
        }
        internal byte[] ImageBytes(int step){if(step<0 || step>RemovedStep)throw new OwnerFailure("GW_REMOVAL_PLAN");return (byte[])images[step].Clone();}
        internal GatewayRecord Image(int step){return GatewayRecordCodec.Decode(ImageBytes(step));}
        // The step whose record this is, or -1 for any other record.
        internal int Find(GatewayRecord actual)
        {
            if(actual==null)throw new OwnerFailure("GW_REMOVAL_RESUME_STATE");byte[] bytes=GatewayRecordCodec.Encode(actual);
            for(int step=0;step<=RemovedStep;step++)if(GatewayImportAttemptLog.Equal(bytes,images[step]))return step;return -1;
        }
        // A plan outlives a removal that ended before its first deletion. The
        // gateway may have run since then, and such a plan means nothing. A
        // record of a removal that this plan does not describe is refused.
        internal bool Started(GatewayRecord actual)
        {
            int step=Find(actual);if(step>=0)return step>=FirstDeletionStep;
            if(actual.Pending=="unregister" || actual.Pending=="remove-owner" || actual.Phase=="removed")throw new OwnerFailure("GW_REMOVAL_RESUME_STATE");
            return false;
        }
        private byte[] Header()
        {
            using(MemoryStream bytes=new MemoryStream())using(BinaryWriter writer=new BinaryWriter(bytes,new UTF8Encoding(false,true)))
            {
                writer.Write(Domain);writer.Write(original.Length);writer.Write(original);foreach(string field in fields)writer.Write(field);
                writer.Write(bundle.Length);foreach(GatewayBundleEntry item in bundle){writer.Write(item.Role);writer.Write(item.Name);writer.Write(item.Sha256);writer.Write(item.Bytes);}
                writer.Write(HelperPid);writer.Write(HelperBorn);writer.Flush();return bytes.ToArray();
            }
        }
        private static GatewayRemovalPlan DecodeHeader(byte[] header)
        {
            using(MemoryStream bytes=new MemoryStream(header,false))using(BinaryReader reader=new BinaryReader(bytes,new UTF8Encoding(false,true)))
            {
                if(reader.ReadString()!=Domain)throw new OwnerFailure("GW_REMOVAL_PLAN_FORMAT");int length=reader.ReadInt32();if(length<1 || length>32768)throw new OwnerFailure("GW_REMOVAL_PLAN_FORMAT");
                GatewayRecord record=GatewayRecordCodec.Decode(reader.ReadBytes(length));string[] facts=new string[9];for(int i=0;i<facts.Length;i++)facts[i]=reader.ReadString();
                int count=reader.ReadInt32();if(count<1 || count>16)throw new OwnerFailure("GW_REMOVAL_PLAN_FORMAT");GatewayBundleEntry[] entries=new GatewayBundleEntry[count];
                for(int i=0;i<count;i++)entries[i]=new GatewayBundleEntry{Role=reader.ReadString(),Name=reader.ReadString(),Sha256=reader.ReadString(),Bytes=reader.ReadInt64()};
                GatewayRemovalPlan plan=new GatewayRemovalPlan(record,facts,entries,reader.ReadInt32(),reader.ReadInt64());
                if(bytes.Position!=bytes.Length || !GatewayImportAttemptLog.Equal(plan.Header(),header))throw new OwnerFailure("GW_REMOVAL_PLAN_FORMAT");return plan;
            }
        }
        internal bool Same(GatewayRemovalPlan other){return other!=null && GatewayImportAttemptLog.Equal(Header(),other.Header());}
        private static byte[] SealText(byte[] header){return Encoding.UTF8.GetBytes(Domain+"\n"+GatewayImportAttemptPlan.Hash(header));}
        private static byte[] SealEntropy(byte[] header){using(SHA256 hash=SHA256.Create())return hash.ComputeHash(Encoding.UTF8.GetBytes(Domain+"\nseal\n"+GatewayImportAttemptPlan.Hash(header)));}
        internal byte[] Seal(IImportTransitionCrypto crypto)
        {
            if(crypto==null)throw new OwnerFailure("GW_REMOVAL_PLAN");byte[] header=Header(),cipher=crypto.Protect(SealText(header),SealEntropy(header));
            if(cipher==null || cipher.Length<1 || cipher.Length>8192)throw new OwnerFailure("GW_REMOVAL_PLAN_SEAL");
            using(MemoryStream bytes=new MemoryStream())using(BinaryWriter writer=new BinaryWriter(bytes,new UTF8Encoding(false,true)))
            {writer.Write(FileMagic);writer.Write(header.Length);writer.Write(header);writer.Write(cipher.Length);writer.Write(cipher);writer.Flush();if(bytes.Length>MaximumBytes)throw new OwnerFailure("GW_REMOVAL_PLAN_FORMAT");return bytes.ToArray();}
        }
        // Without crypto this only describes the file, for a diagnosis or a
        // refusal. Everything that deletes reads the plan with its seal.
        internal static GatewayRemovalPlan Read(byte[] file,IImportTransitionCrypto crypto)
        {
            if(file==null || file.Length<32 || file.Length>MaximumBytes)throw new OwnerFailure("GW_REMOVAL_PLAN_FORMAT");
            try
            {
                using(MemoryStream bytes=new MemoryStream(file,false))using(BinaryReader reader=new BinaryReader(bytes,new UTF8Encoding(false,true)))
                {
                    if(reader.ReadString()!=FileMagic)throw new OwnerFailure("GW_REMOVAL_PLAN_FORMAT");
                    int length=reader.ReadInt32();if(length<1 || length>bytes.Length-bytes.Position)throw new OwnerFailure("GW_REMOVAL_PLAN_FORMAT");byte[] header=reader.ReadBytes(length);
                    length=reader.ReadInt32();if(length<1 || length>8192 || length!=bytes.Length-bytes.Position)throw new OwnerFailure("GW_REMOVAL_PLAN_FORMAT");byte[] cipher=reader.ReadBytes(length);
                    if(crypto!=null && !GatewayImportAttemptLog.Equal(crypto.Unprotect(cipher,SealEntropy(header)),SealText(header)))throw new OwnerFailure("GW_REMOVAL_PLAN_SEAL");
                    return DecodeHeader(header);
                }
            }
            catch(OwnerFailure){throw;}catch{throw new OwnerFailure("GW_REMOVAL_PLAN_FORMAT");}
        }
        internal void AssertInstallation(GatewayBuildIdentity build,string machine,string bundleDigest)
        {
            GatewayRecord record=Original;if(build==null || record.SourceCommit!=build.Commit || record.SourceTree!=build.Tree)throw new OwnerFailure("GW_REMOVAL_RESUME_BUILD");
            if(record.MachineSid!=machine)throw new OwnerFailure("GW_STATE_MACHINE");if(record.BundleSha256!=bundleDigest)throw new OwnerFailure("GW_REMOVAL_RESUME_BUNDLE");
        }
        // The helper that began the removal must be gone. This helper may be the
        // same one, after it closed everything it had opened.
        internal void AssertPriorHelperGone()
        {
            Process previous=null;
            try
            {
                using(Process own=Process.GetCurrentProcess())if(own.Id==HelperPid && own.StartTime.ToUniversalTime().Ticks==HelperBorn)return;
                try{previous=Process.GetProcessById(HelperPid);}catch(ArgumentException){return;}
                if(!previous.HasExited && previous.StartTime.ToUniversalTime().Ticks==HelperBorn)throw new OwnerFailure("GW_REMOVAL_RESUME_HELPER_LIVE");
            }
            catch(OwnerFailure){throw;}catch{throw new OwnerFailure("GW_REMOVAL_RESUME_HELPER_UNKNOWN");}finally{if(previous!=null)previous.Dispose();}
        }
    }

    // The gateway account and its profile as a removal recorded them before it
    // deleted anything. A name alone never selects what is deleted.
    internal sealed class GatewayRecordedOwner
    {
        private readonly GatewayRecord record;internal readonly string ProfileIdentity,HiveIdentity;
        internal GatewayRecord Record{get{return record.Copy();}}
        internal GatewayRecordedOwner(GatewayRecord removing,string profile,string hive)
        {
            if(removing==null || removing.Phase!="profile" || removing.Pending!="remove-owner")throw new OwnerFailure("GW_REMOVAL_RESUME_OWNER");
            removing.Validate();GatewayObjectIdentity.Assert(profile);GatewayObjectIdentity.Assert(hive);record=removing.Copy();ProfileIdentity=profile;HiveIdentity=hive;
        }
    }

    // The decisions of a continued removal, apart from anything that performs
    // them. None of these grants a permission.
    internal static class GatewayInterruptedRemovalPolicy
    {
        // A write that was cut off leaves the beginning of the expected bytes,
        // or zeros where Windows had not stored them yet. Anything else was
        // written by something else, and is kept.
        internal static bool Unfinished(byte[] actual,byte[] expected)
        {
            if(actual==null || expected==null || actual.Length>expected.Length)return false;
            for(int i=0;i<actual.Length;i++)if(actual[i]!=expected[i] && actual[i]!=0)return false;return true;
        }
        // The state folder of an interrupted removal: the record, its lock and
        // at most one unfinished next record. Returns that file's name or null.
        internal static string Leftover(string[] names,int step,string tombstone)
        {
            string result=null;bool record=false,held=false;if(names==null)throw new OwnerFailure("GW_REMOVAL_RESUME_STATE");
            foreach(string name in names)
            {
                if(name=="installation.state" && !record){record=true;continue;}if(name=="installation.lock" && !held){held=true;continue;}
                if(step==GatewayRemovalPlan.RemovedStep && name==tombstone)continue;
                if(result!=null || step>=GatewayRemovalPlan.RemovedStep || !Regex.IsMatch(name??"","\\A[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\\.pending\\z"))throw new OwnerFailure("GW_REMOVAL_RESUME_STATE");
                result=name;
            }
            if(!record || !held)throw new OwnerFailure("GW_REMOVAL_RESUME_STATE");return result;
        }
        internal static void AssertDisk(GatewayRecord record,string identity)
        {if(record==null)throw new OwnerFailure("GW_REMOVAL_RESUME_DISK");AssertDisk(record.DiskIdentity,identity);}
        internal static void AssertDisk(string recorded,string identity)
        {if(recorded==null || identity==null || (identity!="" && identity!=recorded))throw new OwnerFailure("GW_REMOVAL_RESUME_DISK");}
        // WSL may have stopped between any two of its own steps, so its state
        // and missing values prove nothing. Another registration does.
        internal static void AssertRegistration(GatewayRecord record,string[] found)
        {
            if(record==null || found==null || found.Length>1)throw new OwnerFailure("GW_REMOVAL_RESUME_REGISTRATION");
            if(found.Length==1 && !String.Equals(found[0],record.Registration,StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_REMOVAL_RESUME_REGISTRATION");
        }
        internal static void AssertRegistrationFacts(GatewayRecord record,string name,string path)
        {
            if(path!=null && path.StartsWith(@"\\?\",StringComparison.Ordinal))path=path.Substring(4);
            if(record==null || (name!=null && name!=record.DistributionName) || (path!=null && !String.Equals(path,record.Storage,StringComparison.OrdinalIgnoreCase)))throw new OwnerFailure("GW_REMOVAL_RESUME_REGISTRATION");
        }
        internal enum OwnerStep{RemoveOwner,FinishProfile,RemoveAccount,Complete}
        // Windows deletes the profile only after the account is disabled, and
        // the account only after the profile is gone. Any other combination was
        // not left by this removal.
        internal static OwnerStep Owner(bool account,bool enabled,bool mapping,bool folder,bool hive)
        {
            if(!account)
            {
                if(enabled || mapping || folder || hive)throw new OwnerFailure("GW_REMOVAL_RESUME_OWNER");return OwnerStep.Complete;
            }
            if(hive && !folder)throw new OwnerFailure("GW_REMOVAL_RESUME_OWNER");
            if(enabled){if(!mapping || !folder || !hive)throw new OwnerFailure("GW_REMOVAL_RESUME_OWNER");return OwnerStep.RemoveOwner;}
            return mapping || folder?OwnerStep.FinishProfile:OwnerStep.RemoveAccount;
        }
        // The folders move in a fixed order, and each one is in exactly one of
        // two places. Returns how many have moved.
        internal static int Archived(bool[] atSource,bool[] atTarget)
        {
            if(atSource==null || atTarget==null || atSource.Length<1 || atSource.Length!=atTarget.Length)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_LOCATION");int moved=0;
            for(int i=0;i<atSource.Length;i++)
            {
                if(atSource[i]==atTarget[i] || (atTarget[i] && moved!=i))throw new OwnerFailure("GW_REMOVAL_ARCHIVE_LOCATION");if(atTarget[i])moved++;
            }
            return moved;
        }
    }

    // One private folder beside the gateway state. It holds the plan while a
    // removal runs, and moves into the archive as the removal's last step.
    internal static class NativeGatewayRemovalPlan
    {
        internal const string FolderName="gateway-removal";private const string FileName="removal.plan",StageName="removal.plan.new";
        internal static string Root{get{return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"HyperWatch-HostHelper",FolderName);}}
        internal static GatewayRemovalPlan Capture(GatewayRecord stopped,GatewayRuntimeAudit audit,GatewayBundleEntry[] bundle)
        {
            if(audit==null)throw new OwnerFailure("GW_REMOVAL_PLAN");string folder,folderAcl,hive,hiveAcl;
            using(ProfileRemovalCustody profile=new ProfileRemovalCustody(stopped))profile.CaptureRollbackFacts(out folder,out folderAcl,out hive,out hiveAcl);
            using(Process helper=Process.GetCurrentProcess())
                return new GatewayRemovalPlan(stopped,new string[]{Guid.NewGuid().ToString("D"),Guid.NewGuid().ToString("D"),Guid.NewGuid().ToString("D"),audit.Plan.Digest,audit.JournalSha256,
                    audit.Plan.Witness.Operation,audit.Plan.Witness.Fields()[20],folder,hive},bundle,helper.Id,helper.StartTime.ToUniversalTime().Ticks);
        }
        internal static bool Present(string path)
        {
            if(NativeInitializedRollbackAbsence.GetFileAttributesW(path)!=UInt32.MaxValue)return true;
            int error=Marshal.GetLastWin32Error();if(error!=2 && error!=3)throw new OwnerFailure("GW_REMOVAL_RESUME_UNKNOWN");return false;
        }
        internal static byte[] ReadPrivate(string path,int maximum)
        {
            using(new GatewayPathCustody(path,false,true))using(SafeFileHandle held=GatewayStageNative.CreateFileW(path,0x80020080,1,IntPtr.Zero,3,0x08200000,IntPtr.Zero))
            {
                GatewayStageNative.Identity(held,false);using(FileStream file=new FileStream(held,FileAccess.Read,4096,false))
                {
                    if(file.Length>maximum)throw new OwnerFailure("GW_REMOVAL_RESUME_BOUNDS");byte[] bytes=new byte[(int)file.Length];int offset=0;
                    while(offset<bytes.Length){int count=file.Read(bytes,offset,bytes.Length-offset);if(count<1)throw new OwnerFailure("GW_REMOVAL_RESUME_READ");offset+=count;}
                    if(file.ReadByte()!=-1)throw new OwnerFailure("GW_REMOVAL_RESUME_READ");return bytes;
                }
            }
        }
        // Only for a file whose name and content this removal determined.
        internal static void DeletePrivate(string path,Action fence)
        {using(new GatewayPathCustody(path,false,true)){}fence();File.Delete(path);if(Present(path))throw new OwnerFailure("GW_REMOVAL_RESUME_FILE_REMAINS");}
        private static void AssertNames()
        {foreach(string entry in Directory.GetFileSystemEntries(Root)){string name=Path.GetFileName(entry);if(name!=FileName && name!=StageName)throw new OwnerFailure("GW_REMOVAL_PLAN_NAMESPACE");}}
        internal static void Write(GatewayRemovalPlan plan,GatewayCoreLifetimeChannel.NativeClaim core,Action fence)
        {
            if(plan==null || core==null || fence==null)throw new OwnerFailure("GW_REMOVAL_PLAN");fence();byte[] bytes=plan.Seal(new NativeImportTransitionCrypto(core));
            using(new GatewayPathCustody(Path.GetDirectoryName(Root),true,true))
            {
                if(!Present(Root))GatewayStageNative.WithSecurity(true,delegate(WorkerNative.SecurityAttributes security){fence();OwnerNative.Check(GatewayStageNative.CreateDirectoryW(Root,ref security),"GW_REMOVAL_PLAN_CREATE");return true;});
                using(new GatewayPathCustody(Root,true,true))
                {
                    AssertNames();string path=Path.Combine(Root,FileName),stage=Path.Combine(Root,StageName);if(Present(stage))DeletePrivate(stage,fence);
                    using(SafeFileHandle handle=GatewayStageNative.NewFile(stage,fence))using(FileStream file=new FileStream(handle,FileAccess.ReadWrite,4096,false)){file.Write(bytes,0,bytes.Length);file.Flush(true);}
                    fence();for(int attempt=0;!GatewayStageNative.MoveFileExW(stage,path,9);)if(!GatewayBusyFile.Wait(Marshal.GetLastWin32Error(),ref attempt,fence))throw new OwnerFailure("GW_REMOVAL_PLAN_PUBLISH");
                    if(!GatewayImportAttemptLog.Equal(ReadPrivate(path,GatewayRemovalPlan.MaximumBytes),bytes))throw new OwnerFailure("GW_REMOVAL_PLAN_READBACK");fence();
                }
            }
        }
        // Null when no plan was completed. A folder without one is what a stop
        // before the first deletion leaves behind.
        internal static GatewayRemovalPlan Read(IImportTransitionCrypto crypto)
        {
            if(!Present(Root))return null;
            using(new GatewayPathCustody(Root,true,true)){AssertNames();string path=Path.Combine(Root,FileName);return Present(path)?GatewayRemovalPlan.Read(ReadPrivate(path,GatewayRemovalPlan.MaximumBytes),crypto):null;}
        }
        // Called when the archive is complete. One rename puts the plan beside
        // the records it describes, and nothing of the gateway is left.
        internal static void Archive(GatewayRemovalPlan plan,string output,Action fence)
        {
            string target=Path.Combine(output,FolderName),identity;fence();GatewayRemovalPlan actual=Read(null);if(plan==null || actual==null || !plan.Same(actual))throw new OwnerFailure("GW_REMOVAL_PLAN_READBACK");
            using(SafeFileHandle held=GatewayStageNative.CreateFileW(Root,0x20080,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero))identity=GatewayStageNative.Identity(held,true);
            using(GatewayRemovedMetadataArchive.RetainedRename move=new GatewayRemovedMetadataArchive.RetainedRename(Root,target,identity)){move.OpenRead();move.Move(fence);move.AssertIdentity();}
            if(Present(Root) || !Present(target))throw new OwnerFailure("GW_REMOVAL_ARCHIVE_SOURCE_REMAINS");
        }
        // The plan of a removal that has begun to delete, or null. Callers hold
        // the shared runtime lease or only describe what they find.
        internal static GatewayRemovalPlan FindInterrupted()
        {
            GatewayRemovalPlan plan=Read(null);if(plan==null)return null;
            // The state folder is the first one that moves into the archive.
            if(!Present(NativeGatewayStore.StateRoot))return plan;
            GatewayRecord actual=NativeInterruptedRemovalState.ReadRecord();return plan.Started(actual) || Unstarted(plan,actual)?plan:null;
        }
        // The very first record of the removal was still being written. Nothing
        // is deleted, but the unfinished file keeps the gateway from opening.
        internal static bool Unstarted(GatewayRemovalPlan plan,GatewayRecord actual)
        {return plan.Find(actual)==0 && Directory.GetFiles(NativeGatewayStore.StateRoot,"*.pending").Length!=0;}
    }

    // The gateway's record and lock during a continued removal. The ordinary
    // store refuses the files that an interrupted write leaves behind. This one
    // accepts exactly those, and writes only the records of the plan.
    internal sealed class NativeInterruptedRemovalState:IDisposable
    {
        private readonly GatewayRemovalPlan plan;private readonly Action fence;private GatewayPathCustody custody;private FileStream reservation;private int step=-1;private bool used,closed;
        private static string Main{get{return Path.Combine(NativeGatewayStore.StateRoot,"installation.state");}}
        internal static GatewayRecord ReadRecord(){return GatewayRecordCodec.Decode(NativeGatewayRemovalPlan.ReadPrivate(Main,32768));}
        // Fails while a gateway owner is active in the Host Helper.
        internal static void AssertUnowned()
        {
            if(!NativeGatewayRemovalPlan.Present(NativeGatewayStore.StateRoot))return;
            using(new FileStream(Path.Combine(NativeGatewayStore.StateRoot,"installation.lock"),FileMode.Open,FileAccess.ReadWrite,FileShare.None)){}
        }
        // The folder that holds the storage moves into the archive like the
        // others. Without it there is no storage either.
        internal static void AssertStorageAbsent(GatewayRecord record)
        {
            string root=NativeWslOwnership.StorageRoot;if(record==null)throw new OwnerFailure("GW_REMOVAL_RESUME_STORAGE");
            using(new GatewayPathCustody(Path.GetDirectoryName(root),true,false))
            {
                if(!NativeGatewayRemovalPlan.Present(root))return;
                using(new GatewayPathCustody(root,true,true))if(NativeGatewayRemovalPlan.Present(Path.Combine(root,record.InstallationId)))throw new OwnerFailure("GW_REMOVAL_RESUME_STORAGE");
            }
        }
        internal NativeInterruptedRemovalState(GatewayRemovalPlan actual,Action check){if(actual==null || check==null)throw new OwnerFailure("GW_REMOVAL_RESUME_STATE");plan=actual;fence=check;}
        internal int Step{get{if(closed || step<0)throw new OwnerFailure("GW_REMOVAL_RESUME_STATE");return step;}}
        internal void Open()
        {
            if(used || closed)throw new OwnerFailure("GW_REMOVAL_RESUME_STATE");used=true;fence();custody=new GatewayPathCustody(NativeGatewayStore.StateRoot,true,true);
            string held=Path.Combine(NativeGatewayStore.StateRoot,"installation.lock");using(new GatewayPathCustody(held,false,true)){}
            reservation=new FileStream(held,FileMode.Open,FileAccess.ReadWrite,FileShare.None);if(reservation.Length!=0)throw new OwnerFailure("GW_STATE_LOCK_CONTENT");
            step=plan.Find(ReadRecord());if(step<0)throw new OwnerFailure("GW_REMOVAL_RESUME_STATE");DiscardUnfinished();
        }
        private void DiscardUnfinished()
        {
            List<string> names=new List<string>();foreach(string entry in Directory.GetFileSystemEntries(NativeGatewayStore.StateRoot))names.Add(Path.GetFileName(entry));
            string left=GatewayInterruptedRemovalPolicy.Leftover(names.ToArray(),step,plan.TombstoneName);if(left==null)return;string path=Path.Combine(NativeGatewayStore.StateRoot,left);
            if(!GatewayInterruptedRemovalPolicy.Unfinished(NativeGatewayRemovalPlan.ReadPrivate(path,32768),plan.ImageBytes(step+1)))throw new OwnerFailure("GW_REMOVAL_RESUME_STATE");
            NativeGatewayRemovalPlan.DeletePrivate(path,fence);
        }
        private void Assert(int expected){fence();if(Step!=expected || plan.Find(ReadRecord())!=expected)throw new OwnerFailure("GW_REMOVAL_RESUME_STATE");}
        private void WriteNew(string path,byte[] bytes)
        {
            fence();using(FileStream stream=new FileStream(path,FileMode.CreateNew,FileSystemRights.Write,FileShare.None,1,FileOptions.WriteThrough,NativeGatewayStore.FileAcl())){stream.Write(bytes,0,bytes.Length);stream.Flush(true);}
            if(!GatewayImportAttemptLog.Equal(NativeGatewayRemovalPlan.ReadPrivate(path,32768),bytes))throw new OwnerFailure("GW_STATE_READBACK");
        }
        internal void Advance()
        {
            int from=Step;if(from<GatewayRemovalPlan.FirstDeletionStep || from>=GatewayRemovalPlan.RemovedStep)throw new OwnerFailure("GW_REMOVAL_RESUME_STATE");Assert(from);
            string temporary=Path.Combine(NativeGatewayStore.StateRoot,Guid.NewGuid().ToString("D")+".pending");WriteNew(temporary,plan.ImageBytes(from+1));
            fence();NativeGatewayStore.ReplaceRecord(temporary,Main);step=from+1;Assert(from+1);
        }
        internal void PersistTombstone()
        {
            Assert(GatewayRemovalPlan.RemovedStep);string path=Path.Combine(NativeGatewayStore.StateRoot,plan.TombstoneName);byte[] bytes=plan.ImageBytes(GatewayRemovalPlan.RemovedStep);
            if(NativeGatewayRemovalPlan.Present(path))
            {
                byte[] actual=NativeGatewayRemovalPlan.ReadPrivate(path,32768);if(GatewayImportAttemptLog.Equal(actual,bytes))return;
                if(!GatewayInterruptedRemovalPolicy.Unfinished(actual,bytes))throw new OwnerFailure("GW_STATE_TOMBSTONE_COLLISION");NativeGatewayRemovalPlan.DeletePrivate(path,fence);
            }
            WriteNew(path,bytes);
        }
        public void Dispose(){if(closed)return;if(reservation!=null){reservation.Dispose();reservation=null;}if(custody!=null){custody.Dispose();custody=null;}closed=true;}
    }

    // Deletes one folder that is still the recorded one, with everything in it.
    // A link inside it is deleted itself and never followed.
    internal static class NativeRecordedTree
    {
        [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] private struct Entry
        {
            internal uint Attributes;internal System.Runtime.InteropServices.ComTypes.FILETIME Created,Accessed,Written;internal uint SizeHigh,SizeLow,Reserved0,Reserved1;
            [MarshalAs(UnmanagedType.ByValTStr,SizeConst=260)] internal string Name;[MarshalAs(UnmanagedType.ByValTStr,SizeConst=14)] internal string Alternate;
        }
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] private static extern IntPtr FindFirstFileW(string pattern,out Entry entry);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] private static extern bool FindNextFileW(IntPtr find,out Entry entry);
        [DllImport("kernel32.dll")] [return:MarshalAs(UnmanagedType.Bool)] private static extern bool FindClose(IntPtr find);
        [DllImport("kernel32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] private static extern bool SetFileInformationByHandle(SafeFileHandle handle,int kind,ref uint flags,uint length);
        private const int MaximumEntries=200000,MaximumDepth=64;
        internal static void Delete(string path,string identity,Action fence)
        {
            GatewayPath.AssertAbsolute(path);GatewayObjectIdentity.Assert(identity);if(fence==null)throw new OwnerFailure("GW_REMOVAL_RESUME_PROFILE");
            string root=@"\\?\"+path;int count=0;
            using(SafeFileHandle held=Open(root,fence))
            {
                if(held==null)return;if(GatewayStageNative.Identity(held,true)!=identity)throw new OwnerFailure("GW_REMOVAL_RESUME_PROFILE");
                Contents(root,1,ref count,fence);fence();Mark(held);
            }
        }
        private static SafeFileHandle Open(string path,Action fence)
        {
            for(int attempt=0;;)
            {
                // Without delete sharing, nobody can replace a folder while its
                // contents are deleted by name.
                SafeFileHandle handle=GatewayStageNative.CreateFileW(path,0x10080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);if(!handle.IsInvalid)return handle;
                int error=Marshal.GetLastWin32Error();handle.Dispose();if(error==2 || error==3)return null;
                if(!GatewayBusyFile.Wait(error,ref attempt,fence))throw new OwnerFailure("GW_REMOVAL_RESUME_PROFILE_WIN32_"+error.ToString(System.Globalization.CultureInfo.InvariantCulture));
            }
        }
        private static void Mark(SafeFileHandle handle)
        {
            // Delete, take the name away now, and ignore a read-only attribute.
            uint flags=0x13;if(!SetFileInformationByHandle(handle,21,ref flags,4))throw new OwnerFailure("GW_REMOVAL_RESUME_PROFILE_WIN32_"+Marshal.GetLastWin32Error().ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        private static List<string> Names(string folder)
        {
            List<string> result=new List<string>();Entry entry;IntPtr find=FindFirstFileW(folder+@"\*",out entry);int error=Marshal.GetLastWin32Error();
            if(find==new IntPtr(-1)){if(error==2 || error==3)return result;throw new OwnerFailure("GW_REMOVAL_RESUME_PROFILE");}
            try
            {
                do{if(entry.Name!="." && entry.Name!="..")result.Add(entry.Name);if(result.Count>MaximumEntries)throw new OwnerFailure("GW_REMOVAL_RESUME_PROFILE");}while(FindNextFileW(find,out entry));
                if(Marshal.GetLastWin32Error()!=18)throw new OwnerFailure("GW_REMOVAL_RESUME_PROFILE");return result;
            }
            finally{FindClose(find);}
        }
        private static void Contents(string folder,int depth,ref int count,Action fence)
        {
            if(depth>MaximumDepth)throw new OwnerFailure("GW_REMOVAL_RESUME_PROFILE");
            foreach(string name in Names(folder))
            {
                if(++count>MaximumEntries)throw new OwnerFailure("GW_REMOVAL_RESUME_PROFILE");if((count&63)==0)fence();
                using(SafeFileHandle held=Open(folder+@"\"+name,fence))
                {
                    if(held==null)continue;WorkerNative.FileInformation facts;if(!GatewayStageNative.GetFileInformationByHandle(held,out facts))throw new OwnerFailure("GW_REMOVAL_RESUME_PROFILE");
                    if((facts.Attributes&0x10)!=0 && (facts.Attributes&0x400)==0)Contents(folder+@"\"+name,depth+1,ref count,fence);
                    Mark(held);
                }
            }
        }
    }

    internal sealed partial class NativeWslRegistration
    {
        // Reads what an interrupted unregister left in the gateway account's own
        // registry. It is not deleted here. It goes with the account's profile.
        internal static void AssertInterruptedRemoval(GatewayRecord record)
        {
            if(record==null)throw new OwnerFailure("GW_REMOVAL_RESUME_REGISTRATION");
            using(NativeWslRegistration reader=new NativeWslRegistration(record.Binding(),true))
            {
                if(!reader.OpenImportNamespace())return;reader.CheckImportKeys();RegistryKey root=reader.keys[reader.keys.Count-1];string[] found=Names(root,false);
                GatewayInterruptedRemovalPolicy.AssertRegistration(record,found);if(found.Length==0)return;
                SafeRegistryHandle handle;int status=RegOpenKeyExW(root.Handle,found[0],8,0x20119,out handle);
                if(status!=0){if(handle!=null)handle.Dispose();if(status==2)return;throw new OwnerFailure("GW_REMOVAL_RESUME_REGISTRATION");}
                using(RegistryKey leaf=RegistryKey.FromHandle(handle,RegistryView.Registry64))
                {
                    reader.ValidateKey(leaf,false);
                    GatewayInterruptedRemovalPolicy.AssertRegistrationFacts(record,(string)Value(leaf,"DistributionName",RegistryValueKind.String,true,null),(string)Value(leaf,"BasePath",RegistryValueKind.String,true,null));
                }
            }
        }
    }

    internal static partial class GatewayProvision
    {
        private const string ProfileList=@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
        // Continues the deletion of the gateway account and its profile. What is
        // left is compared with the plan first. An account, folder or registry
        // entry that is not the recorded one stops the removal.
        internal static void RemoveInterruptedOwner(GatewayRecordedOwner owner,Action fence)
        {
            if(owner==null || fence==null)throw new OwnerFailure("GW_REMOVAL_RESUME_OWNER");fence();GatewayRecord record=owner.Record;
            switch(ObserveOwner(owner))
            {
                case GatewayInterruptedRemovalPolicy.OwnerStep.RemoveOwner:RemoveOwner(record);break;
                case GatewayInterruptedRemovalPolicy.OwnerStep.FinishProfile:using(OwnerContext.ReserveTeardown()){FinishProfile(owner,record,fence);RemoveDisabledAccount(record,fence);}break;
                case GatewayInterruptedRemovalPolicy.OwnerStep.RemoveAccount:using(OwnerContext.ReserveTeardown())RemoveDisabledAccount(record,fence);break;
            }
            AssertInterruptedOwnerAbsent(owner);fence();
        }
        internal static void AssertInterruptedOwnerAbsent(GatewayRecordedOwner owner)
        {
            string sid=owner.Record.OwnerSid;if(ObserveOwner(owner)!=GatewayInterruptedRemovalPolicy.OwnerStep.Complete || HiveLoaded(sid))throw new OwnerFailure("GW_REMOVAL_RESUME_OWNER");
            AssertNoOwnerProcesses(sid);
        }
        internal static GatewayInterruptedRemovalPolicy.OwnerStep ObserveOwner(GatewayRecordedOwner owner)
        {
            new NativeOwnerPlatform().AssertHelper();GatewayRecord record=owner.Record;bool account,enabled=false,mapping,folder,hive=false;
            switch(NativeInitializedRollbackAbsence.Account(record))
            {
                case GatewayInitializedRollbackPrefix.Observation.OriginalPresent:account=true;uint flags=Flags(record.AccountName,false);AssertRemovalFlags(flags);enabled=flags==EnabledFlags;break;
                case GatewayInitializedRollbackPrefix.Observation.OriginalAbsent:account=false;break;
                default:throw new OwnerFailure("GW_REMOVAL_RESUME_OWNER");
            }
            mapping=ProfileMapped(record);StringBuilder profiles=new StringBuilder(32768);uint size=(uint)profiles.Capacity;OwnerNative.Check(OwnerNative.GetProfilesDirectoryW(profiles,ref size),"GW_PROVISION_PROFILES");
            if(!String.Equals(Path.Combine(profiles.ToString(),record.AccountName),record.Profile,StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_PROVISION_PROFILE_DRIFT");
            using(new GatewayPathCustody(profiles.ToString(),true,false))
            {
                switch(NativeInitializedRollbackAbsence.DirectoryObservation(record.Profile,owner.ProfileIdentity))
                {
                    case GatewayInitializedRollbackPrefix.Observation.OriginalPresent:folder=true;break;
                    case GatewayInitializedRollbackPrefix.Observation.OriginalAbsent:folder=false;break;
                    default:throw new OwnerFailure("GW_REMOVAL_RESUME_PROFILE");
                }
                string file=Path.Combine(record.Profile,"NTUSER.DAT");
                if(folder && NativeGatewayRemovalPlan.Present(file))using(SafeFileHandle held=GatewayStageNative.CreateFileW(file,0x20080,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero))
                {if(held.IsInvalid || GatewayStageNative.Identity(held,false)!=owner.HiveIdentity)throw new OwnerFailure("GW_REMOVAL_RESUME_PROFILE");hive=true;}
            }
            return GatewayInterruptedRemovalPolicy.Owner(account,enabled,mapping,folder,hive);
        }
        private static bool ProfileMapped(GatewayRecord record)
        {
            using(RegistryKey mapping=Registry.LocalMachine.OpenSubKey(ProfileList+"\\"+record.OwnerSid,false))
            {
                if(mapping==null)return false;using(ProfileMapping.Open(record.OwnerSid)){}
                // The value can be the first thing that an interrupted deletion
                // removed. A value for another folder is somebody else's.
                if(mapping.GetValue("ProfileImagePath",null,RegistryValueOptions.DoNotExpandEnvironmentNames)!=null)ProfileMapping.Assert(mapping,record.Profile);return true;
            }
        }
        private static void FinishProfile(GatewayRecordedOwner owner,GatewayRecord record,Action fence)
        {
            OwnerContext.AssertNoOwnerContext();AssertNoOwnerProcesses(record.OwnerSid);if(Flags(record.AccountName,false)!=DisabledFlags)throw new OwnerFailure("GW_REMOVAL_RESUME_OWNER");
            // A loaded profile has no process that could still close it. The
            // load ends when Windows restarts.
            if(HiveLoaded(record.OwnerSid))throw new OwnerFailure("GW_PROVISION_PROFILE_LOADED");
            // Windows removes the rest of a profile when its mapping is still
            // there. Its answer is not used: what is left decides.
            fence();if(ProfileMapped(record))DeleteProfileW(record.OwnerSid,record.Profile,null);
            fence();if(NativeGatewayRemovalPlan.Present(record.Profile))NativeRecordedTree.Delete(record.Profile,owner.ProfileIdentity,fence);
            ProfileRemovalCustody.AssertAbsent(record.Profile);
            if(ProfileMapped(record))using(RegistryKey list=Registry.LocalMachine.OpenSubKey(ProfileList,true)){fence();list.DeleteSubKeyTree(record.OwnerSid,false);}
            if(ProfileMapped(record))throw new OwnerFailure("GW_PROVISION_PROFILE_REMOVE");
        }
        private static void RemoveDisabledAccount(GatewayRecord record,Action fence)
        {
            OwnerContext.AssertNoOwnerContext();AssertNoOwnerProcesses(record.OwnerSid);ProfileRemovalCustody.AssertAbsent(record.Profile);
            if(new NativeOwnerPlatform().ResolveLocalAccount(record.AccountName)!=record.OwnerSid || Flags(record.AccountName,false)!=DisabledFlags)throw new OwnerFailure("GW_REMOVAL_RESUME_OWNER");
            fence();RemoveRights(record.OwnerSid,true);fence();if(NetUserDel(null,record.AccountName)!=0)throw new OwnerFailure("GW_PROVISION_REMOVE");Flags(record.AccountName,true);
        }
    }

    public sealed partial class OwnerContext
    {
        // The owner of a continued removal. It is separate from a running
        // gateway: it never starts Linux and never sends a second unregister.
        // The Host Helper keeps it before Run opens or changes anything.
        internal sealed class NativeInterruptedRemoval:IDisposable,IGatewayRemovedArchiveClaim
        {
            private static NativeInterruptedRemoval current;
            private readonly GatewayCoreLifetimeChannel.NativeClaim core;private readonly string bundleDigest;private readonly Stopwatch clock=Stopwatch.StartNew();
            private readonly GatewayStoredDigests digests=new GatewayStoredDigests();
            private GatewayRemovalPlan plan;private NativeInterruptedRemovalState state;private OwnerContext context;private NativeInterruptedImportStorage storage;private GatewayRemovedMetadataArchive archive;
            private bool used,ownerRemoved,allowOwnerTeardown,closed;
            internal static bool BlocksOrdinaryAdmission{get{return current!=null && !current.allowOwnerTeardown;}}
            private NativeInterruptedRemoval(GatewayCoreLifetimeChannel.NativeClaim actual,string digest){core=actual;bundleDigest=digest;}
            internal static NativeInterruptedRemoval Reserve(GatewayCoreLifetimeChannel.NativeClaim actual,string digest)
            {
                if(actual==null)throw new OwnerFailure("GW_REMOVAL_RESUME_CLAIM");actual.Check();GatewayBundleManifest.Digest(digest);
                lock(admission)
                {
                    new NativeOwnerPlatform().AssertHelper();AssertNoOwnerContext();if(current!=null || tearingDown)throw new OwnerFailure("GW_REMOVAL_RESUME_CLAIM");
                    NativeInterruptedRemoval owner=new NativeInterruptedRemoval(actual,digest);current=owner;return owner;
                }
            }
            private void Fence()
            {new NativeOwnerPlatform().AssertHelper();if(closed || !Object.ReferenceEquals(current,this) || !clock.IsRunning || clock.ElapsedMilliseconds>=660000)throw new OwnerFailure("GW_REMOVAL_RESUME_CLAIM");core.Check();}
            private int Remaining(){Fence();return Math.Max(1,660000-(int)clock.ElapsedMilliseconds);}
            // Removes the unfinished first record of a removal that had not
            // begun to delete. The complete gateway then goes the normal way.
            internal static void DiscardUnstarted(GatewayCoreLifetimeChannel.NativeClaim actual,string digest)
            {
                using(NativeInterruptedRemoval owner=Reserve(actual,digest))
                {
                    owner.Admit();using(NativeInterruptedRemovalState original=new NativeInterruptedRemovalState(owner.plan,owner.Fence)){original.Open();if(original.Step!=0)throw new OwnerFailure("GW_REMOVAL_RESUME_STATE");}
                }
            }
            private void Admit()
            {
                Fence();GatewayRemovalAuthority.Assert();plan=NativeGatewayRemovalPlan.Read(new NativeImportTransitionCrypto(core));if(plan==null)throw new OwnerFailure("GW_REMOVAL_RESUME_PLAN");
                plan.AssertInstallation(GatewayBuildIdentity.Current(),new NativeOwnerPlatform().MachineSid(),bundleDigest);plan.AssertPriorHelperGone();Fence();
            }
            internal void Run()
            {
                using(core.Enter())lock(admission)
                {
                    if(used)throw new OwnerFailure("GW_REMOVAL_RESUME_CLAIM");used=true;Admit();
                    if(NativeGatewayRemovalPlan.Present(NativeGatewayStore.StateRoot))
                    {
                        state=new NativeInterruptedRemovalState(plan,Fence);state.Open();if(state.Step<GatewayRemovalPlan.FirstDeletionStep)throw new OwnerFailure("GW_REMOVAL_RESUME_STATE");
                        if(state.Step==1){RemoveLinux();state.Advance();}
                        if(state.Step==2){AssertStorageAbsent();GatewayProvision.AssertOwner(plan.Image(2));state.Advance();}
                        RemoveOwner();if(state.Step==3)state.Advance();
                        state.PersistTombstone();state.Dispose();state=null;
                    }
                    else RemoveOwner();
                    ownerRemoved=true;archive=new GatewayRemovedMetadataArchive(this);archive.Run();
                }
            }
            // Also runs when the record says that the account is gone. After a
            // power failure Windows can have kept the record and lost the last
            // changes to its accounts.
            private void RemoveOwner()
            {AssertStorageAbsent();allowOwnerTeardown=true;try{GatewayProvision.RemoveInterruptedOwner(plan.Owner,Fence);}finally{allowOwnerTeardown=false;}}
            private void AssertStorageAbsent(){NativeInterruptedRemovalState.AssertStorageAbsent(plan.Original);}
            // The unregister may have ended anywhere. Prove that Linux is
            // stopped, then delete exactly the recorded disk and folder.
            private void RemoveLinux()
            {
                GatewayRecord record=plan.Image(1);GatewayProvision.AssertOwner(record);
                using(SecureString password=GatewayCredential.Unprotect(record,Fence))
                {try{context=OpenCore(record.Binding(),password,new NativeOwnerPlatform(core),core);}catch(OwnerRecoveryRequired held){context=held.RetainedContext;throw;}}
                context.AssertCoreClaim(core);context.ConfirmInterruptedRemovalStop(this);GatewayProvision.WaitForNoOwnerProcesses(record.OwnerSid,Remaining);
                NativeWslRegistration.AssertInterruptedRemoval(record);storage=NativeInterruptedImportStorage.ForRemoval(record);storage.Capture();
                storage.RetireDisk(Fence);storage.RetireDirectory(Fence);storage.Dispose();storage=null;
                context.Dispose();context=null;AssertStorageAbsent();
            }
            internal void AssertStop(OwnerContext actual)
            {Fence();if(!used || plan==null || state==null || state.Step!=1 || storage!=null || context==null || !Object.ReferenceEquals(context,actual))throw new OwnerFailure("GW_REMOVAL_RESUME_CLAIM");context.AssertCoreClaim(core);}
            public void AssertArchiveReady()
            {Fence();if(!used || plan==null || !ownerRemoved || state!=null || context!=null || storage!=null)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_CLAIM");}
            public GatewayRemovalPlan ArchivePlan{get{AssertArchiveReady();return plan;}}
            public GatewayStoredDigests ArchiveDigests{get{AssertArchiveReady();return digests;}}
            public void Dispose()
            {
                lock(admission)
                {
                    new NativeOwnerPlatform().AssertHelper();if(closed)return;if(archive!=null)archive.CloseKnownHandles();
                    if(context!=null){context.Dispose();context=null;}if(storage!=null){storage.Dispose();storage=null;}if(state!=null){state.Dispose();state=null;}
                    closed=true;if(Object.ReferenceEquals(current,this))current=null;
                }
            }
        }
        internal void ConfirmInterruptedRemovalStop(NativeInterruptedRemoval claim)
        {if(claim==null)throw new OwnerFailure("GW_REMOVAL_RESUME_CLAIM");lock(admission)lock(sync){claim.AssertStop(this);ConfirmInterruptedStop("GW_REMOVAL_RESUME_CONTEXT");}}
    }
}
