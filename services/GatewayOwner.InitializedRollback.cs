// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Text;
using System.Diagnostics;
using System.Security;
using System.Security.AccessControl;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    // A transaction image, not a launch/stop/removal capability. The original
    // schema9 main stays pending import until exact native removal is complete.
    // No imported/stopped main or committed/runtime-key witness is synthesized.
    internal sealed class GatewayInitializedRollbackPlan
    {
        internal const int MaximumBytes=4096;
        private const string Domain="HyperWatch/initialized-rollback/v2";
        private readonly byte[] original;
        internal readonly string HistorySha256,EnvelopeSha256,Generation;
        internal readonly string Registration,DirectoryIdentity,DiskIdentity,ProfileIdentity,ProfileAclSha256,ProfileHiveIdentity,ProfileHiveAclSha256,Nonce;
        internal readonly int HelperPid;internal readonly long HelperBorn;
        // Set only for a build that stopped before its initialization step. The
        // registration, folder and disk are then empty when they did not exist.
        internal readonly string InterruptedPhase="";
        internal bool Interrupted{get{return InterruptedPhase!="";}}
        internal GatewayRecord Original {get{return GatewayRecordCodec.Decode((byte[])original.Clone());}}
        internal string Digest{get{return GatewayImportAttemptPlan.Hash(Encode());}}
        internal GatewayInitializedRollbackPlan(GatewayImportStopPlan stopped,string profileIdentity,string profileAcl,string profileHiveIdentity,string profileHiveAcl,string nonce,int helperPid,long helperBorn)
        {
            if(stopped==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_ARGUMENT");
            GatewayRecord pending=stopped.Original,candidate=stopped.Candidate;
            if(pending.Pending!="import" || pending.Phase!="profile")throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_PHASE");
            original=GatewayRecordCodec.Encode(pending);HistorySha256=stopped.HistorySha256;EnvelopeSha256=stopped.EnvelopeSha256;Generation=stopped.Generation;
            Registration=candidate.Registration;DirectoryIdentity=candidate.StorageIdentity;DiskIdentity=candidate.DiskIdentity;
            ProfileIdentity=profileIdentity;ProfileAclSha256=profileAcl;ProfileHiveIdentity=profileHiveIdentity;ProfileHiveAclSha256=profileHiveAcl;Nonce=nonce;HelperPid=helperPid;HelperBorn=helperBorn;AssertFields();
        }
        internal GatewayInitializedRollbackPlan(GatewayInterruptedImportPlan stopped,string registration,string disk,string profileIdentity,string profileAcl,string profileHiveIdentity,string profileHiveAcl,string nonce,int helperPid,long helperBorn)
        {
            if(stopped==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_ARGUMENT");
            original=GatewayRecordCodec.Encode(stopped.Original);InterruptedPhase=stopped.Phase;HistorySha256=stopped.HistorySha256;EnvelopeSha256=stopped.EnvelopeSha256;Generation=stopped.Generation;
            Registration=registration;DirectoryIdentity=stopped.DirectoryIdentity;DiskIdentity=disk;
            ProfileIdentity=profileIdentity;ProfileAclSha256=profileAcl;ProfileHiveIdentity=profileHiveIdentity;ProfileHiveAclSha256=profileHiveAcl;Nonce=nonce;HelperPid=helperPid;HelperBorn=helperBorn;AssertFields();stopped.AssertPlan(this);
        }
        private GatewayInitializedRollbackPlan(byte[] record,string[] fields,int pid,long born,string interrupted)
        {InterruptedPhase=interrupted;original=(byte[])record.Clone();HistorySha256=fields[0];EnvelopeSha256=fields[1];Generation=fields[2];Registration=fields[3];DirectoryIdentity=fields[4];DiskIdentity=fields[5];ProfileIdentity=fields[6];ProfileAclSha256=fields[7];ProfileHiveIdentity=fields[8];ProfileHiveAclSha256=fields[9];Nonce=fields[10];HelperPid=pid;HelperBorn=born;AssertFields();}
        private void AssertFields()
        {
            if(original==null || original.Length<1 || original.Length>2048)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_BOUNDS");
            GatewayRecord pending=Original;new GatewayImportInputPlan(pending);
            if(pending.Phase!="profile" || pending.Pending!="import")throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_PHASE");
            GatewayBundleManifest.Digest(HistorySha256);GatewayBundleManifest.Digest(EnvelopeSha256);GatewayBundleManifest.Digest(ProfileAclSha256);GatewayBundleManifest.Digest(ProfileHiveAclSha256);
            GatewayImportAttemptPlan.Uuid(Generation);GatewayObjectIdentity.Assert(ProfileIdentity);
            if(Interrupted)GatewayInterruptedImportPlan.AssertShape(InterruptedPhase,Registration,DirectoryIdentity,DiskIdentity);
            else{GatewayObjectIdentity.Assert(DirectoryIdentity);GatewayObjectIdentity.Assert(DiskIdentity);}
            GatewayObjectIdentity.Assert(ProfileHiveIdentity);if(ProfileHiveIdentity==ProfileIdentity || ProfileHiveIdentity.Substring(0,8)!=ProfileIdentity.Substring(0,8))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_PROFILE_IDENTITY");
            Guid id;if(!Interrupted && (!Guid.TryParseExact(Registration,"B",out id) || id==Guid.Empty || id.ToString("B")!=Registration))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_REGISTRATION");
            if(!System.Text.RegularExpressions.Regex.IsMatch(Nonce??"","\\A[0-9a-f]{32}\\z") || HelperPid<1 || HelperBorn<1 || HelperBorn>DateTime.MaxValue.Ticks)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_INCARNATION");
        }
        private string[] Fields(){return new string[]{HistorySha256,EnvelopeSha256,Generation,Registration,DirectoryIdentity,DiskIdentity,ProfileIdentity,ProfileAclSha256,ProfileHiveIdentity,ProfileHiveAclSha256,Nonce};}
        internal byte[] Encode()
        {
            using(MemoryStream bytes=new MemoryStream())using(BinaryWriter writer=new BinaryWriter(bytes,new UTF8Encoding(false,true))){
                writer.Write(Domain);writer.Write(Interrupted?3:2);writer.Write(original.Length);writer.Write(original);
                foreach(string field in Fields()){if(field==null || field.Length>1024)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_BOUNDS");writer.Write(field);}
                writer.Write(HelperPid);writer.Write(HelperBorn);if(Interrupted)writer.Write(InterruptedPhase);writer.Flush();if(bytes.Length>MaximumBytes)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_BOUNDS");return bytes.ToArray();
            }
        }
        internal static GatewayInitializedRollbackPlan Decode(byte[] image,GatewayRecord expected)
        {
            if(image==null || image.Length<32 || image.Length>MaximumBytes || expected==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_BOUNDS");
            try{using(MemoryStream bytes=new MemoryStream(image,false))using(BinaryReader reader=new BinaryReader(bytes,new UTF8Encoding(false,true))){
                if(reader.ReadString()!=Domain)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_HEADER");int version=reader.ReadInt32();if(version!=2 && version!=3)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_HEADER");
                int count=reader.ReadInt32();if(count<1 || count>2048 || count>bytes.Length-bytes.Position)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_BOUNDS");byte[] record=reader.ReadBytes(count);
                string[] fields=new string[11];for(int i=0;i<fields.Length;i++){fields[i]=reader.ReadString();if(fields[i].Length>1024)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_BOUNDS");}
                int pid=reader.ReadInt32();long born=reader.ReadInt64();GatewayInitializedRollbackPlan result=new GatewayInitializedRollbackPlan(record,fields,pid,born,version==3?reader.ReadString():"");
                if(bytes.Position!=bytes.Length || !GatewayImportAttemptLog.Equal(result.Encode(),image))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_ENCODING");
                result.AssertOriginal(expected);return result;
            }}catch(OwnerFailure){throw;}catch{throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_CORRUPT");}
        }
        internal void AssertOriginal(GatewayRecord current)
        {if(current==null || !GatewayImportAttemptLog.Equal(original,GatewayRecordCodec.Encode(current)))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_MAIN_DRIFT");}
        internal byte[] Entropy()
        {return Entropy(Original);}
        internal static byte[] Entropy(GatewayRecord original)
        {
            new GatewayImportInputPlan(original);
            using(System.Security.Cryptography.SHA256 hash=System.Security.Cryptography.SHA256.Create())return hash.ComputeHash(Encoding.UTF8.GetBytes(Domain+"\n"+GatewayImportAttemptPlan.Hash(GatewayRecordCodec.Encode(original))));
        }
        // PRIVATE cleanup compatibility image only. Never persist or pass this
        // to normal runtime opening/publication or runtime mount admission.
        internal GatewayRecord DeletionRecord()
        {
            if(Interrupted)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_PHASE");
            GatewayRecord record=Original;record.Phase="stopped";record.Pending="unregister";record.PossiblyRunning=false;
            record.Registration=Registration;record.Storage=Path.Combine(NativeWslOwnership.StorageRoot,record.InstallationId);record.StorageIdentity=DirectoryIdentity;record.DiskIdentity=DiskIdentity;record.Validate();return record;
        }
        internal GatewayRecord RemovedRecord()
        {
            GatewayRecord record=Original;record.Revision=checked(record.Revision+1);record.Phase="removed";record.Pending="";record.OperationId="";record.PossiblyRunning=false;
            record.Registration="";record.Storage="";record.StorageIdentity="";record.DiskIdentity="";record.Credential=new byte[0];record.Validate();return record;
        }
        // Admits only the deletion of the gateway account and its profile.
        // Never written to the main state.
        internal GatewayRecordedOwner Owner
        {get{GatewayRecord record=Original;record.Pending="remove-owner";record.PossiblyRunning=false;return new GatewayRecordedOwner(record,ProfileIdentity,ProfileHiveIdentity);}}
        // The same Host Helper may continue what it could not finish: its
        // earlier owner is closed, or it would still hold the journal.
        internal void AssertPriorHelperGone()
        {
            using(Process self=Process.GetCurrentProcess())if(self.Id==HelperPid && self.StartTime.ToUniversalTime().Ticks==HelperBorn)return;
            Process previous=null;try{try{previous=Process.GetProcessById(HelperPid);}catch(ArgumentException){return;}
                if(!previous.HasExited && previous.StartTime.ToUniversalTime().Ticks==HelperBorn)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_PRIOR_HELPER_LIVE");
            }catch(OwnerFailure){throw;}catch{throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_PRIOR_HELPER_UNKNOWN");}finally{if(previous!=null)previous.Dispose();}
        }
    }

    internal enum GatewayInitializedRollbackPhase { Prepared,UnregisterIntent,Unregistered,StorageRemoved,OwnerRemovalIntent,ProfileRemoved,OwnerRemoved,MainRemoved,ArchiveIntent,Archived }
    internal static class GatewayInitializedRollbackPrefix
    {
        // Absence is a typed native observation, never File.Exists=false or a
        // caller-provided success flag. These values are only finite policy.
        internal enum Observation { OriginalPresent,OriginalAbsent,Foreign,Unknown }
        internal static void AfterSubmitted(Observation original)
        {
            if(original==Observation.Foreign)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_FOREIGN_REPLACEMENT");
            if(original!=Observation.OriginalAbsent)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_UNCERTAIN_NO_REPLAY");
        }
        internal static void Next(GatewayInitializedRollbackPhase before,GatewayInitializedRollbackPhase after)
        {if((int)after!=(int)before+1)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_PHASE_ORDER");}
        // The storage is gone, and the account may be: only the recorded
        // account and profile, the main record and the archive are left.
        internal static void AssertContinuation(GatewayInitializedRollbackPhase phase)
        {if((int)phase<(int)GatewayInitializedRollbackPhase.StorageRemoved || (int)phase>(int)GatewayInitializedRollbackPhase.MainRemoved)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_UNCERTAIN_NO_REPLAY");}
        internal static void AssertOwnerPresentContinuation(GatewayInitializedRollbackPhase phase)
        {if(phase!=GatewayInitializedRollbackPhase.StorageRemoved && phase!=GatewayInitializedRollbackPhase.OwnerRemovalIntent)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_OWNER_PRESENT_PREFIX");}
        // An unregister that was submitted may have ended anywhere. It is not
        // sent again: what is left of the recorded disk and folder is deleted.
        internal static bool StorageMayRemain(GatewayInitializedRollbackPhase phase)
        {return phase==GatewayInitializedRollbackPhase.UnregisterIntent || phase==GatewayInitializedRollbackPhase.Unregistered;}
        // Whether the original account and profile must still be complete after
        // the last recorded phase. Only a removal that Setup asked for may
        // continue from a phase that leaves this open. `complete` is read only
        // when the answer depends on it.
        internal static bool OwnerPresent(GatewayInitializedRollbackPhase phase,bool removal,Func<bool> complete)
        {
            if(complete==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_ARGUMENT");
            if(StorageMayRemain(phase)){if(!removal)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_UNCERTAIN_NO_REPLAY");return true;}
            AssertContinuation(phase);if((int)phase>=(int)GatewayInitializedRollbackPhase.ProfileRemoved)return false;return !removal || complete();
        }
    }

    // Fixed product namespace; every phase is independently DPAPI-authenticated,
    // immutable, domain-separated, flushed and read back before its next effect.
    // A stage/unknown name is HOLD. No overwritten or speculative phase replay.
    internal sealed class NativeInitializedRollbackJournal:IDisposable
    {
        private readonly GatewayCoreLifetimeChannel.NativeClaim core;private readonly GatewayInitializedRollbackPlan plan;
        private readonly IImportTransitionCrypto crypto;private readonly string path;private GatewayPathCustody parent,directoryCustody;
        private SafeFileHandle directory,reservation;private string directoryId;private bool closed;
        private readonly List<byte[]> images=new List<byte[]>();
        private string holdPath,holdId;private byte[] holdBytes;
        private byte[] archiveBytes;private string archiveId;private GatewayInitializedArchiveReceipt archiveReceipt;
        private SafeFileHandle holdHandle;private FileStream holdStream;private GatewayPathCustody holdParent;
        private bool movingClosed,holdConsumed,holdDeleteSubmitted;
        [DllImport("advapi32.dll",SetLastError=true)]private static extern uint GetSecurityInfo(SafeFileHandle handle,int type,uint information,out IntPtr owner,out IntPtr group,out IntPtr dacl,out IntPtr sacl,out IntPtr descriptor);
        [DllImport("advapi32.dll")]private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
        [DllImport("kernel32.dll")]private static extern IntPtr LocalFree(IntPtr memory);
        [DllImport("kernel32.dll",SetLastError=true)][return:MarshalAs(UnmanagedType.Bool)]private static extern bool SetFileInformationByHandle(SafeFileHandle handle,int kind,ref GatewayRetirementDisposition disposition,uint size);
        internal static string Root{get{return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"HyperWatch-HostHelper","gateway-initialized-rollback");}}
        internal GatewayInitializedRollbackPhase Phase{get{Check();if(images.Count<1)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_NO_INTENT");return (GatewayInitializedRollbackPhase)(images.Count-1);}}
        internal GatewayInitializedRollbackPlan Plan{get{Check();return plan;}}
        internal NativeInitializedRollbackJournal(GatewayInitializedRollbackPlan original,GatewayCoreLifetimeChannel.NativeClaim current)
            :this(original,current,Path.Combine(Root,original==null?"":original.Original.InstallationId)){}
        private NativeInitializedRollbackJournal(GatewayInitializedRollbackPlan original,GatewayCoreLifetimeChannel.NativeClaim current,string directoryPath)
        {if(original==null || current==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_NATIVE_CLAIM");plan=original;core=current;crypto=new NativeImportTransitionCrypto(current);path=directoryPath;if(path!=Path.Combine(Root,plan.Original.InstallationId) && path!=Path.Combine(GatewayInitializedArchiveReceipt.ExpectedOutput(plan),"initialized-rollback"))throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");}
        private static bool Present(string path)
        {uint attributes=NativeInitializedRollbackAbsence.GetFileAttributesW(path);if(attributes!=UInt32.MaxValue)return true;int error=Marshal.GetLastWin32Error();if(error!=2 && error!=3)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_NAMESPACE_UNKNOWN");return false;}
        private void Forward(){new NativeOwnerPlatform().AssertHelper();if(closed)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_CLOSED");core.Check();}
        private void CreateDirectory(string name)
        {Forward();GatewayStageNative.WithSecurity(true,delegate(WorkerNative.SecurityAttributes security){Forward();OwnerNative.Check(GatewayStageNative.CreateDirectoryW(name,ref security),"GW_INITIALIZED_ROLLBACK_CREATE_NEW");return true;});}
        internal void Create()
        {
            Forward();parent=new GatewayPathCustody(Path.GetDirectoryName(Root),true,true);
            if(!Present(Root))CreateDirectory(Root);using(new GatewayPathCustody(Root,true,true)){
                if(Present(path))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_EXISTING_NO_REPLAY");
                holdPath=Path.Combine(Root,"pending-"+plan.Original.InstallationId+".hold");holdBytes=Image(GatewayInitializedRollbackPhase.Prepared);OpenHold(true);
                holdStream.Write(holdBytes,0,holdBytes.Length);holdStream.Flush(true);AssertHoldReservation();CreateDirectory(path);
                directoryCustody=new GatewayPathCustody(path,true,true);
                directory=GatewayStageNative.CreateFileW(path,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);directoryId=GatewayStageNative.Identity(directory,true);
                reservation=GatewayStageNative.NewFile(Path.Combine(path,"lock"));GatewayStageNative.Identity(reservation,false);
                Check();Publish(GatewayInitializedRollbackPhase.Prepared);
            }
        }
        private void OpenHold(bool create)
        {
            HelperHold();if(holdHandle!=null || holdStream!=null)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_HOLD_USED");holdParent=new GatewayPathCustody(Root,true,true);
            // READ+WRITE with DELETE sharing denies every second data reader/
            // writer claim. A final DELETE-only handle may mark this exact
            // object, then this retained data handle is the LAST writer close.
            if(create)holdHandle=GatewayStageNative.WithSecurity(false,delegate(WorkerNative.SecurityAttributes security){IntPtr pointer=Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WorkerNative.SecurityAttributes)));try{Marshal.StructureToPtr(security,pointer,false);Forward();return GatewayStageNative.CreateFileW(holdPath,0xc0020080,4,pointer,1,0x80200000,IntPtr.Zero);}finally{Marshal.FreeHGlobal(pointer);}});
            else holdHandle=GatewayStageNative.CreateFileW(holdPath,0xc0020080,4,IntPtr.Zero,3,0x08200000,IntPtr.Zero);
            if(holdHandle.IsInvalid)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_HOLD_OWNED_OR_DENIED");holdId=GatewayStageNative.Identity(holdHandle,false);holdStream=new FileStream(holdHandle,FileAccess.ReadWrite,4096,false);HoldAcl();
        }
        private static void HelperHold(){new NativeOwnerPlatform().AssertHelper();}
        private void HoldAcl()
        {
            IntPtr owner,group,dacl,sacl,descriptor;uint status=GetSecurityInfo(holdHandle,1,5,out owner,out group,out dacl,out sacl,out descriptor);
            if(status!=0){if(descriptor!=IntPtr.Zero)LocalFree(descriptor);throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_HOLD_ACL");}
            try{if(descriptor==IntPtr.Zero)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_HOLD_ACL");uint size=GetSecurityDescriptorLength(descriptor);if(size<20 || size>65536)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_HOLD_ACL");byte[] bytes=new byte[(int)size];Marshal.Copy(descriptor,bytes,0,bytes.Length);GatewayPathCustody.AssertPrivate(bytes,false);if((new RawSecurityDescriptor(bytes,0).ControlFlags&ControlFlags.DiscretionaryAclProtected)==0)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_HOLD_ACL");}finally{if(descriptor!=IntPtr.Zero)LocalFree(descriptor);}
        }
        private byte[] ReadHold()
        {
            if(holdStream==null || holdHandle==null || holdHandle.IsClosed || holdHandle.IsInvalid || holdStream.Length<1 || holdStream.Length>16384)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_HOLD_CUSTODY");byte[] bytes=new byte[(int)holdStream.Length];holdStream.Position=0;int offset=0;while(offset<bytes.Length){int count=holdStream.Read(bytes,offset,bytes.Length-offset);if(count<1)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_HOLD_READBACK");offset+=count;}if(holdStream.ReadByte()!=-1)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_HOLD_READBACK");return bytes;
        }
        internal void AssertHoldReservation()
        {HelperHold();if(closed || holdConsumed || holdDeleteSubmitted || holdParent==null || holdHandle==null || holdHandle.IsClosed || holdHandle.IsInvalid || GatewayStageNative.Identity(holdHandle,false)!=holdId || !GatewayImportAttemptLog.Equal(ReadHold(),holdBytes))throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_HOLD_CUSTODY");HoldAcl();GatewayPathCustody.AssertPrivate(Directory.GetAccessControl(Root,AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),true);}
        private byte[] Clear(GatewayInitializedRollbackPhase phase)
        {using(MemoryStream bytes=new MemoryStream())using(BinaryWriter writer=new BinaryWriter(bytes,new UTF8Encoding(false,true))){writer.Write("HyperWatch/initialized-rollback-phase/v2");writer.Write((int)phase);writer.Write(plan.Digest);writer.Flush();return bytes.ToArray();}}
        private byte[] PhaseEntropy(GatewayInitializedRollbackPhase phase)
        {using(System.Security.Cryptography.SHA256 hash=System.Security.Cryptography.SHA256.Create())return hash.ComputeHash(Encoding.UTF8.GetBytes("HyperWatch/initialized-rollback-phase/v2\n"+plan.Digest+"\n"+((int)phase).ToString(System.Globalization.CultureInfo.InvariantCulture)));}
        private byte[] Image(GatewayInitializedRollbackPhase phase)
        {
            if(phase==GatewayInitializedRollbackPhase.Prepared)return SealPrepared(plan,crypto);
            byte[] plain=phase==GatewayInitializedRollbackPhase.Prepared?plan.Encode():Clear(phase);
            try{return crypto.Protect(plain,PhaseEntropy(phase));}finally{Array.Clear(plain,0,plain.Length);}
        }
        // Pure image producer/consumer shared by the native journal and its
        // existing fixture. These functions grant no native claim or effect.
        internal static byte[] SealPrepared(GatewayInitializedRollbackPlan plan,IImportTransitionCrypto crypto)
        {
            if(plan==null || crypto==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_ARGUMENT");byte[] plain=plan.Encode();
            try{byte[] sealedBytes=crypto.Protect(plain,plan.Entropy());
                if(sealedBytes==null || sealedBytes.Length<1 || sealedBytes.Length>8192)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_BOUNDS");
                // The private header carries only the ORIGINAL record, whose
                // credential is already machine-DPAPI ciphertext. It permits
                // exact entropy reconstruction after the typed main tombstone;
                // authentication of the whole plan is still mandatory.
                using(MemoryStream bytes=new MemoryStream())using(BinaryWriter writer=new BinaryWriter(bytes,new UTF8Encoding(false,true))){byte[] original=GatewayRecordCodec.Encode(plan.Original);writer.Write("HWIR/v2");writer.Write(original.Length);writer.Write(original);writer.Write(sealedBytes.Length);writer.Write(sealedBytes);writer.Flush();return bytes.ToArray();}
            }finally{Array.Clear(plain,0,plain.Length);}
        }
        private static byte[] ReadPrivate(string path,int maximum)
        {
            using(new GatewayPathCustody(path,false,true))using(SafeFileHandle held=GatewayStageNative.CreateFileW(path,0x80020080,1,IntPtr.Zero,3,0x08200000,IntPtr.Zero))using(FileStream file=new FileStream(held,FileAccess.Read,4096,false)){
                GatewayStageNative.Identity(held,false);if(file.Length<1 || file.Length>maximum)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_BOUNDS");byte[] bytes=new byte[(int)file.Length];int offset=0;
                while(offset<bytes.Length){int count=file.Read(bytes,offset,bytes.Length-offset);if(count<1)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_READBACK");offset+=count;}if(file.ReadByte()!=-1)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_READBACK");return bytes;
            }
        }
        internal static GatewayInitializedRollbackPlan OpenPlan(byte[] image,IImportTransitionCrypto crypto,GatewayRecord actual)
        {
            if(image==null || image.Length<32 || image.Length>16384)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_BOUNDS");byte[] clear=null;
            try{using(MemoryStream bytes=new MemoryStream(image,false))using(BinaryReader reader=new BinaryReader(bytes,new UTF8Encoding(false,true))){
                if(reader.ReadString()!="HWIR/v2")throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_HEADER");int count=reader.ReadInt32();if(count<1 || count>2048 || count>bytes.Length-bytes.Position)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_BOUNDS");GatewayRecord original=GatewayRecordCodec.Decode(reader.ReadBytes(count));
                count=reader.ReadInt32();if(count<1 || count>8192 || count!=bytes.Length-bytes.Position)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_BOUNDS");
                clear=crypto.Unprotect(reader.ReadBytes(count),GatewayInitializedRollbackPlan.Entropy(original));GatewayInitializedRollbackPlan plan=GatewayInitializedRollbackPlan.Decode(clear,original);
                byte[] current=GatewayRecordCodec.Encode(actual);if(!GatewayImportAttemptLog.Equal(current,GatewayRecordCodec.Encode(original)) && !GatewayImportAttemptLog.Equal(current,GatewayRecordCodec.Encode(plan.RemovedRecord())))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_MAIN_DRIFT");return plan;
            }}catch(OwnerFailure){throw;}catch{throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_AUTH");}finally{if(clear!=null)Array.Clear(clear,0,clear.Length);}
        }
        internal static NativeInitializedRollbackJournal OpenExisting(GatewayRecord actual,GatewayCoreLifetimeChannel.NativeClaim current)
        {
            if(actual==null || current==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_NATIVE_CLAIM");current.Check();new NativeOwnerPlatform().AssertHelper();actual.Validate();
            GatewayBuildIdentity build=GatewayBuildIdentity.Current();if(actual.SourceCommit!=build.Commit || actual.SourceTree!=build.Tree || actual.MachineSid!=new NativeOwnerPlatform().MachineSid())throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_BUILD");
            return OpenFromDirectory(actual,current,Path.Combine(Root,actual.InstallationId));
        }
        private static NativeInitializedRollbackJournal OpenFromDirectory(GatewayRecord actual,GatewayCoreLifetimeChannel.NativeClaim current,string path)
        {
            using(new GatewayPathCustody(Root,true,true)){
                // Observe the external hold first; do not open the moving tree
                // before exclusive data custody has been acquired. An active
                // archive writer denies this read rather than having its last
                // rename blocked by a competing cold reader's tree handles.
                string holdPath=Path.Combine(Root,"pending-"+actual.InstallationId+".hold");byte[] observedHold=ReadPrivate(holdPath,16384);GatewayInitializedRollbackPlan plan=OpenPlan(observedHold,new NativeImportTransitionCrypto(current),actual);
                NativeInitializedRollbackJournal owner=new NativeInitializedRollbackJournal(plan,current,path);
                try{
                    owner.holdPath=holdPath;owner.OpenHold(false);owner.holdBytes=owner.ReadHold();
                    if(OpenPlan(owner.holdBytes,owner.crypto,actual).Digest!=plan.Digest)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_HOLD_DRIFT");
                    byte[] first=ReadPrivate(Path.Combine(path,"00.state"),16384);if(OpenPlan(first,owner.crypto,actual).Digest!=plan.Digest)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_MAIN_DRIFT");owner.parent=new GatewayPathCustody(Path.GetDirectoryName(path),true,true);
                    owner.directory=GatewayStageNative.CreateFileW(path,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);owner.directoryId=GatewayStageNative.Identity(owner.directory,true);
                    owner.directoryCustody=new GatewayPathCustody(path,true,true);
                    owner.reservation=GatewayStageNative.CreateFileW(Path.Combine(path,"lock"),0xc0020080,0,IntPtr.Zero,3,0x08200000,IntPtr.Zero);GatewayStageNative.Identity(owner.reservation,false);
                    WorkerNative.FileInformation lockInfo;if(!GatewayStageNative.GetFileInformationByHandle(owner.reservation,out lockInfo) || lockInfo.SizeHigh!=0 || lockInfo.SizeLow!=0)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_LOCK");
                    for(int i=0;i<=9;i++){
                        string member=Path.Combine(path,i.ToString("D2",System.Globalization.CultureInfo.InvariantCulture)+".state");if(!Present(member))break;byte[] image=ReadPrivate(member,16384);
                        if(i==0){if(!GatewayImportAttemptLog.Equal(image,first) || OpenPlan(image,owner.crypto,actual).Digest!=plan.Digest)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_MAIN_DRIFT");}
                        else{byte[] plain=owner.crypto.Unprotect(image,owner.PhaseEntropy((GatewayInitializedRollbackPhase)i));try{if(!GatewayImportAttemptLog.Equal(plain,owner.Clear((GatewayInitializedRollbackPhase)i)))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_AUTH");}finally{if(plain!=null)Array.Clear(plain,0,plain.Length);}}
                        owner.images.Add(image);
                    }
                    if(Present(Path.Combine(path,"archive.plan"))){owner.archiveBytes=ReadPrivate(Path.Combine(path,"archive.plan"),16320);owner.archiveReceipt=GatewayInitializedArchiveReceipt.Open(owner.archiveBytes,plan,owner.crypto);using(SafeFileHandle member=GatewayStageNative.CreateFileW(Path.Combine(path,"archive.plan"),0x80020080,1,IntPtr.Zero,3,0x08200000,IntPtr.Zero))owner.archiveId=GatewayStageNative.Identity(member,false);if(owner.archiveReceipt.JournalIdentity!=owner.directoryId)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");}
                    if(owner.images.Count>=(int)GatewayInitializedRollbackPhase.ArchiveIntent+1 && owner.archiveReceipt==null)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_MISSING_BINDING");
                    owner.DiscardStage();owner.Check();plan.AssertPriorHelperGone();current.Check();return owner;
                }catch{owner.Dispose();throw;}
            }
        }
        internal static bool HasPending(string installation)
        {GatewayImportAttemptPlan.Uuid(installation);new NativeOwnerPlatform().AssertHelper();using(new GatewayPathCustody(Path.GetDirectoryName(Root),true,true)){if(!Present(Root))return false;using(new GatewayPathCustody(Root,true,true))return Present(Path.Combine(Root,installation)) || Present(Path.Combine(Root,"pending-"+installation+".hold"));}}
        // A phase counts only after its rename. A file that was still being
        // written has no effect, and only this owner can have written it.
        private void DiscardStage()
        {
            string stage=Path.Combine(path,images.Count.ToString("D2",System.Globalization.CultureInfo.InvariantCulture)+".state.stage");if(Present(stage))NativeGatewayRemovalPlan.DeletePrivate(stage,Forward);
            stage=Path.Combine(path,"archive.plan.stage");if(archiveReceipt==null && images.Count==(int)GatewayInitializedRollbackPhase.MainRemoved+1 && Present(stage))NativeGatewayRemovalPlan.DeletePrivate(stage,Forward);
        }
        private static string HoldOf(string installation){GatewayImportAttemptPlan.Uuid(installation);return Path.Combine(Root,"pending-"+installation+".hold");}
        // Nothing is deleted before the unregister intent is recorded. Until
        // then, and while the main record still shows the pending import, the
        // journal describes a rollback that has not begun.
        private static bool Unstarted(GatewayRecord actual)
        {return actual.Phase=="profile" && actual.Pending=="import" && !Present(Path.Combine(Root,actual.InstallationId,"01.state"));}
        // The caller holds the exclusive store. A new rollback then checks every
        // object again, so nothing depends on the discarded files.
        internal static bool DiscardUnstarted(GatewayRecord actual,Action fence)
        {
            if(actual==null || fence==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_ARGUMENT");fence();if(!HasPending(actual.InstallationId) || !Unstarted(actual))return false;
            string folder=Path.Combine(Root,actual.InstallationId),hold=HoldOf(actual.InstallationId);
            using(new GatewayPathCustody(Root,true,true))
            {
                if(Present(folder))
                {
                    List<string> known=new List<string>(new string[]{"lock","00.state","00.state.stage","01.state.stage"}),found=new List<string>();
                    using(new GatewayPathCustody(folder,true,true))foreach(string entry in Directory.GetFileSystemEntries(folder)){if(!known.Contains(Path.GetFileName(entry)))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_UNCERTAIN_PREFIX");found.Add(entry);}
                    foreach(string entry in found)NativeGatewayRemovalPlan.DeletePrivate(entry,fence);
                    fence();Directory.Delete(folder,false);if(Present(folder))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_UNCERTAIN_PREFIX");
                }
                if(Present(hold))NativeGatewayRemovalPlan.DeletePrivate(hold,fence);
            }
            return true;
        }
        private static GatewayRecord HeldOriginal(byte[] bytes)
        {
            try{using(MemoryStream stream=new MemoryStream(bytes,false))using(BinaryReader reader=new BinaryReader(stream,new UTF8Encoding(false,true))){if(reader.ReadString()!="HWIR/v2")throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");int size=reader.ReadInt32();if(size<1 || size>2048 || size>stream.Length-stream.Position)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BOUNDS");return GatewayRecordCodec.Decode(reader.ReadBytes(size));}}
            catch(OwnerFailure){throw;}catch{throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");}
        }
        // The original record of a rollback that has begun to delete, or null.
        // Setup and the Host Helper only select the removal with it. The
        // rollback owner proves the sealed plan and every object again.
        internal static GatewayRecord FindInterrupted()
        {
            string hold=Hold();if(hold==null)return null;GatewayRecord actual=Present(NativeGatewayStore.StateRoot)?NativeInterruptedRemovalState.ReadRecord():null;
            if(actual!=null && Unstarted(actual))return null;GatewayRecord original=HeldOriginal(ReadPrivate(hold,16384));
            if(hold!=HoldOf(original.InstallationId) || (actual!=null && (actual.InstallationId!=original.InstallationId || (actual.Phase!="removed" && !GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(actual),GatewayRecordCodec.Encode(original))))))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_MAIN_DRIFT");
            return original;
        }
        // The rollback's one write to the main record was cut off. The ordinary
        // store refuses the file that this leaves. Only the beginning of exactly
        // that record is deleted, and the rollback writes it again.
        internal static void DiscardUnfinishedRecord(GatewayCoreLifetimeChannel.NativeClaim current,Action fence)
        {
            if(current==null || fence==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_ARGUMENT");fence();string root=NativeGatewayStore.StateRoot;
            using(new GatewayPathCustody(root,true,true))
            {
                if(Directory.GetFiles(root,"*.pending").Length==0)return;GatewayRecord actual=NativeInterruptedRemovalState.ReadRecord();if(!HasPending(actual.InstallationId))return;
                GatewayInitializedRollbackPlan plan=OpenPlan(ReadPrivate(HoldOf(actual.InstallationId),16384),new NativeImportTransitionCrypto(current),actual);
                using(new FileStream(Path.Combine(root,"installation.lock"),FileMode.Open,FileAccess.ReadWrite,FileShare.None))
                {
                    List<string> names=new List<string>();foreach(string entry in Directory.GetFileSystemEntries(root))names.Add(Path.GetFileName(entry));
                    string left=GatewayInterruptedRemovalPolicy.Leftover(names.ToArray(),0,null);if(left==null)return;string path=Path.Combine(root,left);
                    if(!GatewayInterruptedRemovalPolicy.Unfinished(NativeGatewayRemovalPlan.ReadPrivate(path,32768),GatewayRecordCodec.Encode(plan.RemovedRecord())))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_MAIN_DRIFT");
                    NativeGatewayRemovalPlan.DeletePrivate(path,fence);
                }
            }
        }
        private static string ArchiveHold(){new NativeOwnerPlatform().AssertHelper();return Hold();}
        private static string Hold()
        {
            using(new GatewayPathCustody(Path.GetDirectoryName(Root),true,true)){
                if(!Present(Root))return null;using(new GatewayPathCustody(Root,true,true)){
                    string hold=null,id=null;List<string> directories=new List<string>();int count=0;
                    foreach(string entry in Directory.EnumerateFileSystemEntries(Root)){
                        if(++count>2)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_FOREIGN_NAMESPACE");string name=Path.GetFileName(entry);Guid parsed;
                        if(name.StartsWith("pending-",StringComparison.Ordinal) && name.EndsWith(".hold",StringComparison.Ordinal) && name.Length==49){string value=name.Substring(8,36);GatewayImportAttemptPlan.Uuid(value);if(hold!=null)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_FOREIGN_NAMESPACE");hold=entry;id=value;}
                        else if(Guid.TryParseExact(name,"D",out parsed) && parsed.ToString("D")==name)directories.Add(name);else throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_FOREIGN_NAMESPACE");
                    }
                    if(count==0)return null;if(hold==null || directories.Count>1 || (directories.Count==1 && directories[0]!=id))throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_FOREIGN_NAMESPACE");return hold;
                }
            }
        }
        internal static bool HasArchiveHoldForSelection(){return ArchiveHold()!=null;}
        internal static bool ActiveMainAbsent()
        {using(new GatewayPathCustody(Path.GetDirectoryName(NativeGatewayStore.StateRoot),true,true))return !Present(NativeGatewayStore.StateRoot);}
        internal static NativeInitializedRollbackJournal OpenArchiveWithoutMain(GatewayCoreLifetimeChannel.NativeClaim current,string bundle)
        {
            if(current==null || !ActiveMainAbsent())throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_NATIVE_CLAIM");current.Check();string hold=ArchiveHold();if(hold==null)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_MISSING_BINDING");byte[] bytes=ReadPrivate(hold,16384);GatewayRecord original=HeldOriginal(bytes);
            GatewayInitializedRollbackPlan plan=OpenPlan(bytes,new NativeImportTransitionCrypto(current),original);GatewayBuildIdentity build=GatewayBuildIdentity.Current();
            if(original.SourceCommit!=build.Commit || original.SourceTree!=build.Tree || original.MachineSid!=new NativeOwnerPlatform().MachineSid() || original.BundleSha256!=bundle || Path.GetFileName(hold)!="pending-"+original.InstallationId+".hold")throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");
            string source=Path.Combine(Root,original.InstallationId),target=Path.Combine(GatewayInitializedArchiveReceipt.ExpectedOutput(plan),"initialized-rollback");bool atSource=Present(source),atTarget=Present(target);
            if(atSource==atTarget)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_JOURNAL_LOCATION");NativeInitializedRollbackJournal owner=OpenFromDirectory(original,current,atSource?source:target);
            if(!owner.HasArchiveReceipt || (owner.Phase!=GatewayInitializedRollbackPhase.MainRemoved && owner.Phase!=GatewayInitializedRollbackPhase.ArchiveIntent && owner.Phase!=GatewayInitializedRollbackPhase.Archived)){owner.Dispose();throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_MISSING_BINDING");}return owner;
        }
        internal bool HasArchiveReceipt{get{Check();return archiveReceipt!=null;}}
        internal GatewayInitializedArchiveReceipt ArchiveReceipt{get{Check();if(archiveReceipt==null)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_MISSING_BINDING");return archiveReceipt;}}
        internal string DirectoryIdentity{get{Check();return directoryId;}}
        internal void PrepareArchive(GatewayInitializedArchiveReceipt receipt)
        {
            Forward();Check();if(receipt==null || receipt.Plan.Digest!=plan.Digest || receipt.JournalIdentity!=directoryId || Phase!=GatewayInitializedRollbackPhase.MainRemoved || archiveReceipt!=null)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");byte[] bytes=receipt.Seal(crypto);string stage=Path.Combine(path,"archive.plan.stage"),target=Path.Combine(path,"archive.plan");
            using(NativeGatewayStageFile writer=new NativeGatewayStageFile(stage)){writer.Output.Write(bytes,0,bytes.Length);writer.FlushAndCheck(bytes.Length);}
            if(!GatewayImportAttemptLog.Equal(ReadPrivate(stage,16320),bytes))throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_READBACK");Forward();if(!GatewayStageNative.MoveFileExW(stage,target,8))throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_PUBLICATION");
            archiveBytes=ReadPrivate(target,16320);if(!GatewayImportAttemptLog.Equal(archiveBytes,bytes))throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_READBACK");archiveReceipt=GatewayInitializedArchiveReceipt.Open(bytes,plan,crypto);using(SafeFileHandle member=GatewayStageNative.CreateFileW(target,0x80020080,1,IntPtr.Zero,3,0x08200000,IntPtr.Zero))archiveId=GatewayStageNative.Identity(member,false);Check();Forward();Publish(GatewayInitializedRollbackPhase.ArchiveIntent);
        }
        internal void Publish(GatewayInitializedRollbackPhase phase)
        {
            Forward();Check();if((int)phase!=images.Count)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_PHASE_ORDER");
            byte[] bytes=Image(phase);string name=((int)phase).ToString("D2",System.Globalization.CultureInfo.InvariantCulture)+".state",stage=Path.Combine(path,name+".stage"),target=Path.Combine(path,name);
            using(NativeGatewayStageFile writer=new NativeGatewayStageFile(stage)){
                writer.Output.Write(bytes,0,bytes.Length);writer.FlushAndCheck(bytes.Length);writer.Output.Position=0;byte[] check=new byte[bytes.Length];int offset=0;while(offset<check.Length){int count=writer.Output.Read(check,offset,check.Length-offset);if(count<1)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_STAGE_READBACK");offset+=count;}
                if(writer.Output.ReadByte()!=-1 || !GatewayImportAttemptLog.Equal(check,bytes))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_STAGE_READBACK");
            }
            Forward();if(!GatewayStageNative.MoveFileExW(stage,target,8))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_ATOMIC_PUBLICATION");
            using(new GatewayPathCustody(target,false,true))if(!GatewayImportAttemptLog.Equal(File.ReadAllBytes(target),bytes))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_READBACK");
            images.Add(bytes);Check();Forward();
        }
        internal void Check()
        {
            new NativeOwnerPlatform().AssertHelper();if(closed || directory==null || reservation==null || directory.IsInvalid || reservation.IsInvalid)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_CUSTODY");
            GatewayPathCustody.AssertPrivate(Directory.GetAccessControl(Root,AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),true);
            GatewayPathCustody.AssertPrivate(File.GetAccessControl(Path.Combine(path,"lock"),AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),false);
            if(GatewayStageNative.Identity(directory,true)!=directoryId)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_DIRECTORY_DRIFT");
            using(new GatewayPathCustody(path,true,true))using(SafeFileHandle fresh=GatewayStageNative.CreateFileW(path,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero))if(GatewayStageNative.Identity(fresh,true)!=directoryId)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_DIRECTORY_DRIFT");
            HashSet<string> names=new HashSet<string>(StringComparer.Ordinal);names.Add("lock");
            if(archiveReceipt!=null){names.Add("archive.plan");using(SafeFileHandle member=GatewayStageNative.CreateFileW(Path.Combine(path,"archive.plan"),0x80020080,1,IntPtr.Zero,3,0x08200000,IntPtr.Zero)){if(GatewayStageNative.Identity(member,false)!=archiveId || !GatewayImportAttemptLog.Equal(ReadPrivate(Path.Combine(path,"archive.plan"),16320),archiveBytes) || archiveReceipt.JournalIdentity!=directoryId)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");}}
            for(int i=0;i<images.Count;i++){string name=i.ToString("D2",System.Globalization.CultureInfo.InvariantCulture)+".state";names.Add(name);using(new GatewayPathCustody(Path.Combine(path,name),false,true))if(!GatewayImportAttemptLog.Equal(File.ReadAllBytes(Path.Combine(path,name)),images[i]))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_READBACK");}
            foreach(string entry in Directory.EnumerateFileSystemEntries(path))if(!names.Remove(Path.GetFileName(entry)))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_UNCERTAIN_PREFIX");
            if(names.Count!=0)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_MISSING_PREFIX");
            AssertHoldReservation();
        }
        internal string DirectoryPath{get{Check();return path;}}
        internal string HoldPath{get{Check();return holdPath;}}
        internal string HoldIdentity{get{Check();return holdId;}}
        internal byte[] HoldImage{get{Check();return (byte[])holdBytes.Clone();}}
        internal static void AssertFreshInstallEligible()
        {
            new NativeOwnerPlatform().AssertHelper();string parent=Path.GetDirectoryName(Root);using(new GatewayPathCustody(parent,true,true)){
                if(!Present(Root))return;using(new GatewayPathCustody(Root,true,true))using(IEnumerator<string> entries=Directory.EnumerateFileSystemEntries(Root).GetEnumerator())
                    if(entries.MoveNext())throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_PENDING_NO_FRESH_INSTALL");
            }
        }
        internal void CloseMovingNamespace()
        {HelperHold();if(movingClosed)return;if(reservation!=null)reservation.Dispose();if(directory!=null)directory.Dispose();if(directoryCustody!=null)directoryCustody.Dispose();if(parent!=null)parent.Dispose();movingClosed=true;}
        internal void ConsumeArchiveHold(OwnerContext.NativeInitializedRollback claim)
        {
            HelperHold();if(claim==null)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_NATIVE_CLAIM");claim.AssertArchiveHoldConsumption(this);AssertHoldReservation();
            using(SafeFileHandle deleting=GatewayStageNative.CreateFileW(holdPath,0x30080,7,IntPtr.Zero,3,0x08200000,IntPtr.Zero)){
                if(deleting.IsInvalid || GatewayStageNative.Identity(deleting,false)!=holdId)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_HOLD_DRIFT");claim.AssertArchiveHoldConsumption(this);
                GatewayRetirementDisposition disposition=new GatewayRetirementDisposition{Delete=1};holdDeleteSubmitted=true;
                if(!SetFileInformationByHandle(deleting,4,ref disposition,(uint)Marshal.SizeOf(typeof(GatewayRetirementDisposition))))throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_HOLD_REMOVE");
            }
            // Final authorized close, even if Core dies after disposition. No
            // second writer can acquire the already delete-pending name.
            holdStream.Dispose();holdStream=null;holdHandle.Dispose();holdHandle=null;holdConsumed=true;
            if(Present(holdPath))throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_HOLD_REMAINS");
        }
        public void Dispose(){if(closed)return;CloseMovingNamespace();if(holdStream!=null){holdStream.Dispose();holdStream=null;}if(holdHandle!=null){holdHandle.Dispose();holdHandle=null;}if(holdParent!=null)holdParent.Dispose();closed=true;}
    }

    internal static class NativeInitializedRollbackAbsence
    {
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]internal static extern uint GetFileAttributesW(string path);
        [DllImport("Netapi32.dll",CharSet=CharSet.Unicode)]private static extern uint NetUserGetInfo(string server,string name,uint level,out IntPtr result);
        [DllImport("Netapi32.dll")]private static extern uint NetApiBufferFree(IntPtr result);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)][return:MarshalAs(UnmanagedType.Bool)]private static extern bool LookupAccountSidW(string system,byte[] sid,StringBuilder name,ref uint nameLength,StringBuilder domain,ref uint domainLength,out int use);
        // Called only behind the concrete live claim + sealed removal intent.
        // No absent/denied conflation and no name-only deletion inference.
        internal static GatewayInitializedRollbackPrefix.Observation Account(GatewayInitializedRollbackPlan plan){return Account(plan.Original);}
        internal static GatewayInitializedRollbackPrefix.Observation Account(GatewayRecord record)
        {
            IntPtr data=IntPtr.Zero;
            try{uint result=NetUserGetInfo(null,record.AccountName,0,out data);if(result==2221){
                    // Name absence alone misses an account renamed after the
                    // intent. Also require authoritative absence of its SID.
                    System.Security.Principal.SecurityIdentifier identity=new System.Security.Principal.SecurityIdentifier(record.OwnerSid);byte[] sid=new byte[identity.BinaryLength];identity.GetBinaryForm(sid,0);
                    StringBuilder name=new StringBuilder(257),domain=new StringBuilder(257);uint n=257,d=257;int use;
                    if(LookupAccountSidW(null,sid,name,ref n,domain,ref d,out use))return GatewayInitializedRollbackPrefix.Observation.OriginalPresent;
                    return Marshal.GetLastWin32Error()==1332?GatewayInitializedRollbackPrefix.Observation.OriginalAbsent:GatewayInitializedRollbackPrefix.Observation.Unknown;
                }
                if(result!=0)return GatewayInitializedRollbackPrefix.Observation.Unknown;
                string resolvedSid=new NativeOwnerPlatform().ResolveLocalAccount(record.AccountName);return resolvedSid==record.OwnerSid?GatewayInitializedRollbackPrefix.Observation.OriginalPresent:GatewayInitializedRollbackPrefix.Observation.Foreign;
            }catch{return GatewayInitializedRollbackPrefix.Observation.Unknown;}finally{if(data!=IntPtr.Zero)NetApiBufferFree(data);}
        }
        internal static void RemovedOwner(GatewayInitializedRollbackPlan plan)
        {
            new NativeOwnerPlatform().AssertHelper();GatewayInitializedRollbackPrefix.AfterSubmitted(Account(plan));GatewayRecord record=plan.Original;
            using(RegistryKey hive=Registry.Users.OpenSubKey(record.OwnerSid,false))if(hive!=null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_PROFILE_LOADED");
            using(RegistryKey mapping=Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\"+record.OwnerSid,false))if(mapping!=null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_PROFILE_MAPPING_REMAINS");
            using(new GatewayPathCustody(Path.GetDirectoryName(record.Profile),true,false))GatewayInitializedRollbackPrefix.AfterSubmitted(DirectoryObservation(record.Profile,plan.ProfileIdentity));GatewayProvision.AssertNoOwnerProcesses(record.OwnerSid);
        }
        internal static GatewayInitializedRollbackPrefix.Observation DirectoryObservation(string path,string originalIdentity)
        {
            uint attr=GetFileAttributesW(path);if(attr==UInt32.MaxValue){int code=Marshal.GetLastWin32Error();return code==2 || code==3?GatewayInitializedRollbackPrefix.Observation.OriginalAbsent:GatewayInitializedRollbackPrefix.Observation.Unknown;}
            if((attr&0x400)!=0 || (attr&0x10)==0)return GatewayInitializedRollbackPrefix.Observation.Foreign;
            try{using(SafeFileHandle held=GatewayStageNative.CreateFileW(path,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero))return GatewayStageNative.Identity(held,true)==originalIdentity?GatewayInitializedRollbackPrefix.Observation.OriginalPresent:GatewayInitializedRollbackPrefix.Observation.Foreign;}
            catch{return GatewayInitializedRollbackPrefix.Observation.Unknown;}
        }
        internal static void RemovedStorage(GatewayInitializedRollbackPlan plan)
        {
            new NativeOwnerPlatform().AssertHelper();GatewayRecord original=plan.Original;
            using(new GatewayPathCustody(NativeWslOwnership.StorageRoot,true,true))GatewayInitializedRollbackPrefix.AfterSubmitted(DirectoryObservation(Path.Combine(NativeWslOwnership.StorageRoot,original.InstallationId),plan.DirectoryIdentity));
        }
    }
}
