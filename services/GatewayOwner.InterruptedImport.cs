// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    // A build that stopped before the gateway was registered. Nothing in it is
    // adopted, started or repaired. An administrator's removal may delete the
    // objects this plan names, and only while each one is still the object that
    // the authenticated history of this very import recorded or enclosed:
    //   intent      no storage folder may exist yet;
    //   reserved    the recorded folder, empty;
    //   attempted   the recorded folder with at most the import's own disk, and
    //               at most one registration of the gateway's own account;
    //   later       exactly the recorded folder, disk and registration.
    // Anything else stops the removal before it changes anything.
    internal sealed class GatewayInterruptedImportPlan
    {
        private static readonly string[] Phases={"intent","reserved","attempted","observed-raw","storage-hardening-intent","storage-hardened","configure-intent","registered"};
        private readonly GatewayRecord original;private readonly int index;
        internal readonly string Phase,HistorySha256,EnvelopeSha256,Generation,DirectoryIdentity,DirectoryAclSha256,Registration,DiskIdentity;
        internal static bool RemovablePhase(string phase){return Array.IndexOf(Phases,phase)>=0;}
        internal GatewayRecord Original{get{return original.Copy();}}
        // The history records "attempted" before the WSL client may run.
        internal bool WslMayHaveRun{get{return index>=2;}}
        internal bool ImportRecorded{get{return index>=3;}}
        internal GatewayInterruptedImportPlan(GatewayRecord pending,byte[] history,string generation,byte[] envelope)
        {
            if(pending==null || history==null || envelope==null)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_ARGUMENT");
            original=new GatewayImportInputPlan(pending).Record;if(original.Phase!="profile" || original.Pending!="import")throw new OwnerFailure("GW_INTERRUPTED_IMPORT_PHASE");
            GatewayImportHistoryV2Frame frame=GatewayImportHistoryV2Log.Inspect(history,new GatewayImportAttemptPlan(original));
            index=Array.IndexOf(Phases,frame.Common.Phase);if(index<0)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_PHASE");
            GatewayInitializationKeyEnvelope.Decode(new GatewayInitializationKeyPlan(original,generation),envelope);
            Phase=frame.Common.Phase;Generation=generation;HistorySha256=GatewayImportAttemptPlan.Hash(history);EnvelopeSha256=GatewayImportAttemptPlan.Hash(envelope);
            DirectoryIdentity=frame.Common.StorageIdentity;DirectoryAclSha256=frame.StorageAcl;Registration=frame.Common.Registration;DiskIdentity=frame.Common.DiskIdentity;
            // These fields belong to the later initialization step.
            if(frame.Common.KeyGeneration!="" || frame.Common.KeyEnvelopeSha256!="")throw new OwnerFailure("GW_INTERRUPTED_IMPORT_PHASE");
        }
        internal static string GenerationOf(string[] entries,string installation)
        {
            // Exactly the lock and the one key file of this installation.
            if(entries==null)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_ARGUMENT");GatewayImportAttemptPlan.Uuid(installation);string generation=null;bool locked=false;
            foreach(string entry in entries)
            {
                string name=Path.GetFileName(entry);if(name==".key.lock" && !locked){locked=true;continue;}
                Match key=Regex.Match(name,"\\A"+installation+"\\.([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\\.key\\z");
                if(!key.Success || generation!=null)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_KEY");generation=key.Groups[1].Value;
            }
            if(generation==null || !locked)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_KEY");GatewayImportAttemptPlan.Uuid(generation);return generation;
        }
        // Which objects may exist in a phase at all. The sealed removal plan
        // applies the same rule again when it is read back after a restart.
        internal static void AssertShape(string phase,string registration,string directory,string disk)
        {
            int step=Array.IndexOf(Phases,phase);if(step<0 || registration==null || directory==null || disk==null)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_PHASE");
            if((step==0)!=(directory=="") || (step<2 && (registration!="" || disk!="")) || (step>=3 && (registration=="" || disk=="")))throw new OwnerFailure("GW_INTERRUPTED_IMPORT_OBJECTS");
            if(directory!="")GatewayObjectIdentity.Assert(directory);
            if(disk!=""){GatewayObjectIdentity.Assert(disk);if(disk.Substring(0,8)!=directory.Substring(0,8) || disk.Substring(0,26)==directory.Substring(0,26))throw new OwnerFailure("GW_INTERRUPTED_IMPORT_OBJECTS");}
            Guid id;if(registration!="" && (!Guid.TryParseExact(registration,"B",out id) || id==Guid.Empty || id.ToString("B")!=registration))throw new OwnerFailure("GW_INTERRUPTED_IMPORT_OBJECTS");
        }
        internal void AssertRegistration(string observed)
        {if(observed==null || (!WslMayHaveRun && observed!="") || (ImportRecorded && observed!=Registration))throw new OwnerFailure("GW_INTERRUPTED_IMPORT_REGISTRATION");}
        internal void AssertDisk(string observed)
        {if(observed==null || (!WslMayHaveRun && observed!="") || (ImportRecorded && observed!=DiskIdentity))throw new OwnerFailure("GW_INTERRUPTED_IMPORT_DISK");AssertShape(Phase,ImportRecorded?Registration:"",DirectoryIdentity,observed);}
        internal void AssertPlan(GatewayInitializedRollbackPlan plan)
        {
            if(plan==null || plan.InterruptedPhase!=Phase || plan.HistorySha256!=HistorySha256 || plan.EnvelopeSha256!=EnvelopeSha256 || plan.Generation!=Generation || plan.DirectoryIdentity!=DirectoryIdentity)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_NATIVE_SOURCES");
            plan.AssertOriginal(original);AssertRegistration(plan.Registration);AssertDisk(plan.DiskIdentity);
        }
        internal static string DiskName(string[] entries)
        {
            if(entries==null || entries.Length>1)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_STORAGE");if(entries.Length==0)return "";
            if(Path.GetFileName(entries[0])!="ext4.vhdx")throw new OwnerFailure("GW_INTERRUPTED_IMPORT_STORAGE");return entries[0];
        }
        // WSL creates the disk as the gateway account in a folder that no one
        // else but Windows and administrators can write to. A mounted disk also
        // names its virtual machine and the fixed Hyper-V capability.
        internal static void AssertDiskAcl(byte[] descriptor,string owner)
        {
            RawSecurityDescriptor raw;try{raw=new RawSecurityDescriptor(descriptor,0);}catch{throw new OwnerFailure("GW_INTERRUPTED_IMPORT_DISK_ACL");}
            HashSet<string> known=new HashSet<string>(StringComparer.Ordinal){"S-1-5-18","S-1-5-32-544",owner};
            if(raw.Owner==null || !known.Contains(raw.Owner.Value) || raw.DiscretionaryAcl==null)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_DISK_ACL");
            foreach(GenericAce item in raw.DiscretionaryAcl)
            {
                CommonAce ace=item as CommonAce;if(ace==null || ace.IsCallback || ace.AceQualifier!=AceQualifier.AccessAllowed)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_DISK_ACL");
                if(!known.Contains(ace.SecurityIdentifier.Value) && !GatewayVhdMountAcl.HyperVAccess(ace.SecurityIdentifier.Value))throw new OwnerFailure("GW_INTERRUPTED_IMPORT_DISK_ACL");
            }
        }
    }

    // Holds the history and the key file of the interrupted import open and
    // unchanged. Both are read only; the removal archives them later.
    internal sealed class NativeInterruptedImportSources:IDisposable
    {
        private readonly NativeGatewayStore store;private NativeInitializationKeyRecoveryBackend.RecoveryFile history,envelope;
        private byte[] historyBytes,envelopeBytes;private GatewayRecord original;private bool used,closed;
        internal GatewayInterruptedImportPlan Plan{get;private set;}
        internal NativeInterruptedImportSources(NativeGatewayStore state){if(state==null)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_ARGUMENT");store=state;}
        internal void Open()
        {
            if(used || closed)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_USED");used=true;original=store.Read();Intent();
            history=new NativeInitializationKeyRecoveryBackend.RecoveryFile(NativeGatewayImportAttemptBackend.Root,".attempt.lock",original.InstallationId+"."+original.OperationId+".attempt",GatewayImportAttemptLog.MaximumBytes);historyBytes=history.Open();
            string generation=GatewayInterruptedImportPlan.GenerationOf(Directory.GetFileSystemEntries(NativeInitializationKeyBackend.Root),original.InstallationId);
            envelope=new NativeInitializationKeyRecoveryBackend.RecoveryFile(NativeInitializationKeyBackend.Root,".key.lock",original.InstallationId+"."+generation+".key",GatewayInitializationKeyEnvelope.MaximumBytes);envelopeBytes=envelope.Open();
            Plan=new GatewayInterruptedImportPlan(original,historyBytes,generation,envelopeBytes);Check();
            // Windows data protection binds the key to this computer, this
            // record and this import, so a copied key file is not accepted.
            GatewayInitializationKeyPlan sealing=new GatewayInitializationKeyPlan(original,generation);byte[] key=null;
            try{key=new NativeInitializationKeyCrypto().Unprotect(GatewayInitializationKeyEnvelope.Decode(sealing,envelopeBytes),sealing.Entropy());if(key==null || key.Length!=16)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_KEY");}
            finally{if(key!=null)Array.Clear(key,0,key.Length);}
            Check();
        }
        private void Intent()
        {
            if(closed)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_CLOSED");new NativeOwnerPlatform().AssertHelper();GatewayImportAttemptPlan attempt=new GatewayImportAttemptPlan(original);attempt.Assert(store.Read());
            GatewayBuildIdentity build=GatewayBuildIdentity.Current();if(build.Commit!=attempt.Commit || build.Tree!=attempt.Tree)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_BUILD");
            GatewayProvision.AssertOwner(original);new NativeOwnerPlatform().ValidateProfile(original.Profile,original.OwnerSid);
        }
        internal void Check(){Intent();if(Plan==null)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_CLOSED");history.Verify(historyBytes);envelope.Verify(envelopeBytes);}
        public void Dispose(){if(closed)return;if(envelope!=null)envelope.Dispose();if(history!=null)history.Dispose();closed=true;}
    }

    // Exclusive custody of the storage folder and disk of an interrupted import
    // or removal. The disk is opened without sharing: that fails while WSL or
    // anything else still uses it, and it keeps everyone out until exactly this
    // file is deleted. An import must still have its folder. A removal may have
    // deleted the disk, or both, before it stopped.
    internal sealed class NativeInterruptedImportStorage:IDisposable
    {
        [StructLayout(LayoutKind.Sequential)] private struct Standard
        {internal long Allocation,Length;internal uint Links;internal byte DeletePending,Directory;}
        [DllImport("kernel32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle,int kind,out Standard information,uint length);
        [DllImport("kernel32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetFileInformationByHandle(SafeFileHandle handle,int kind,ref GatewayRetirementDisposition information,uint length);
        private readonly GatewayRecord original;private readonly string directoryIdentity,path;private readonly Action<string> assertDisk;private readonly Action<byte[]> assertAcl;private readonly bool mayBeGone;
        private GatewayPathCustody parent;private SafeFileHandle directory,disk;private bool used,captured,closed,gone;
        internal string DiskIdentity{get;private set;}
        internal NativeInterruptedImportStorage(GatewayInterruptedImportPlan expected):this(Original(expected),expected.DirectoryIdentity,expected.AssertDisk,delegate(byte[] acl){
            GatewayImportStoragePolicy.Assert(acl,expected.Original.OwnerSid);if(GatewayImportAttemptPlan.Hash(acl)!=expected.DirectoryAclSha256)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_STORAGE");},false){}
        private NativeInterruptedImportStorage(GatewayRecord record,string folder,Action<string> diskRule,Action<byte[]> aclRule,bool removal)
        {original=record;directoryIdentity=folder;assertDisk=diskRule;assertAcl=aclRule;mayBeGone=removal;path=Path.Combine(NativeWslOwnership.StorageRoot,original.InstallationId);GatewayPath.AssertAbsolute(path);DiskIdentity="";}
        private static GatewayRecord Original(GatewayInterruptedImportPlan expected){if(expected==null)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_ARGUMENT");return expected.Original;}
        internal static NativeInterruptedImportStorage ForRemoval(GatewayRecord record)
        {
            if(record==null || record.Phase!="stopped" || record.Pending!="unregister" || record.PossiblyRunning)throw new OwnerFailure("GW_REMOVAL_RESUME_STORAGE");GatewayObjectIdentity.Assert(record.StorageIdentity);
            NativeInterruptedImportStorage result=new NativeInterruptedImportStorage(record.Copy(),record.StorageIdentity,delegate(string identity){GatewayInterruptedRemovalPolicy.AssertDisk(record,identity);},
                delegate(byte[] acl){WslOwnershipPolicy.AssertStorageAcl(acl,record.OwnerSid,true);},true);
            if(!String.Equals(result.path,record.Storage,StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_REMOVAL_RESUME_STORAGE");return result;
        }
        // The same storage after the rollback of an interrupted import had begun
        // to delete it. The sealed plan names the disk that it had captured.
        internal static NativeInterruptedImportStorage ForRollback(GatewayInterruptedImportPlan source,GatewayInitializedRollbackPlan plan)
        {
            GatewayRecord record=Original(source);source.AssertPlan(plan);
            return new NativeInterruptedImportStorage(record,plan.DirectoryIdentity,delegate(string identity){GatewayInterruptedRemovalPolicy.AssertDisk(plan.DiskIdentity,identity);},
                delegate(byte[] acl){GatewayImportStoragePolicy.Assert(acl,record.OwnerSid);if(GatewayImportAttemptPlan.Hash(acl)!=source.DirectoryAclSha256)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_STORAGE");},true);
        }
        private static bool Present(string name)
        {if(NativeInitializedRollbackAbsence.GetFileAttributesW(name)!=UInt32.MaxValue)return true;int error=Marshal.GetLastWin32Error();if(error!=2 && error!=3)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_STORAGE_UNKNOWN");return false;}
        internal void Capture()
        {
            if(used || closed)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_USED");used=true;new NativeOwnerPlatform().AssertHelper();
            parent=new GatewayPathCustody(NativeWslOwnership.StorageRoot,true,true);
            gone=directoryIdentity=="" || (mayBeGone && !Present(path));
            if(gone)
            {
                // A folder without a recorded identity could be anyone's.
                if(Present(path))throw new OwnerFailure("GW_INTERRUPTED_IMPORT_STORAGE_UNRECORDED");assertDisk("");captured=true;return;
            }
            directory=GatewayStageNative.CreateFileW(path,0x20080,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
            if(directory.IsInvalid || GatewayStageNative.Identity(directory,true)!=directoryIdentity)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_STORAGE");
            string name=GatewayInterruptedImportPlan.DiskName(Directory.GetFileSystemEntries(path));
            if(name!="")
            {
                // Windows can need a moment to release a disk after Linux has
                // stopped, or a virus scanner still reads it. Nothing has been
                // changed yet, so waiting for a short time is safe.
                Stopwatch wait=Stopwatch.StartNew();
                while(true)
                {
                    disk=GatewayStageNative.CreateFileW(name,0x30080,0,IntPtr.Zero,3,0x02200000,IntPtr.Zero);int error=Marshal.GetLastWin32Error();if(!disk.IsInvalid)break;
                    disk.Dispose();disk=null;if(error!=32)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_DISK");
                    if(wait.ElapsedMilliseconds>=30000)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_DISK_IN_USE");System.Threading.Thread.Sleep(250);
                }
                DiskIdentity=GatewayStageNative.Identity(disk,false);
            }
            assertDisk(DiskIdentity);captured=true;Check();
        }
        internal void Check()
        {
            new NativeOwnerPlatform().AssertHelper();if(!captured || closed)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_CLOSED");
            if(gone){if(Present(path))throw new OwnerFailure("GW_INTERRUPTED_IMPORT_STORAGE_UNRECORDED");return;}
            using(SafeFileHandle fresh=GatewayStageNative.CreateFileW(path,0x20080,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero))
                if(directory==null || fresh.IsInvalid || GatewayStageNative.Identity(directory,true)!=directoryIdentity || GatewayStageNative.Identity(fresh,true)!=directoryIdentity)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_STORAGE");
            assertAcl(Directory.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Group|AccessControlSections.Access).GetSecurityDescriptorBinaryForm());
            string name=GatewayInterruptedImportPlan.DiskName(Directory.GetFileSystemEntries(path));if((name=="")!=(disk==null))throw new OwnerFailure("GW_INTERRUPTED_IMPORT_STORAGE");
            if(disk==null)return;
            if(GatewayStageNative.Identity(disk,false)!=DiskIdentity)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_DISK");
            GatewayInterruptedImportPlan.AssertDiskAcl(File.GetAccessControl(name,AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),original.OwnerSid);
        }
        private static void Delete(SafeFileHandle handle,bool folder)
        {
            GatewayRetirementDisposition disposition=new GatewayRetirementDisposition{Delete=1};Standard facts;
            if(!SetFileInformationByHandle(handle,4,ref disposition,(uint)Marshal.SizeOf(typeof(GatewayRetirementDisposition))) ||
                !GetFileInformationByHandleEx(handle,1,out facts,(uint)Marshal.SizeOf(typeof(Standard))) || facts.DeletePending!=1 || (facts.Directory==1)!=folder)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_DELETE");
        }
        internal void RetireDisk(Action fence)
        {
            if(fence==null)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_ARGUMENT");Check();if(disk==null)return;
            GatewayProvision.AssertNoOwnerProcesses(original.OwnerSid);fence();Delete(disk,false);disk.Dispose();disk=null;
            if(Present(Path.Combine(path,"ext4.vhdx")))throw new OwnerFailure("GW_INTERRUPTED_IMPORT_DISK_REMAINS");
        }
        internal void RetireDirectory(Action fence)
        {
            if(fence==null || disk!=null)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_ARGUMENT");Check();if(directory==null)return;
            using(SafeFileHandle deleting=GatewayStageNative.CreateFileW(path,0x30080,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero))
            {
                // Windows refuses to delete a folder that is not empty.
                if(deleting.IsInvalid || GatewayStageNative.Identity(deleting,true)!=directoryIdentity)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_STORAGE");
                GatewayProvision.AssertNoOwnerProcesses(original.OwnerSid);fence();Delete(deleting,true);
            }
            directory.Dispose();directory=null;if(Present(path))throw new OwnerFailure("GW_INTERRUPTED_IMPORT_STORAGE_REMAINS");
        }
        public void Dispose(){if(closed)return;if(disk!=null){disk.Dispose();disk=null;}if(directory!=null){directory.Dispose();directory=null;}if(parent!=null){parent.Dispose();parent=null;}closed=true;}
    }

    internal sealed partial class NativeWslRegistration
    {
        // Reads the only registration the import can have left in the gateway
        // account's own registry. It is not deleted here: it disappears with
        // that account's profile. Values beside it are settings, not Linux
        // installations, and go the same way.
        internal static string ReadInterruptedImport(GatewayInterruptedImportPlan plan)
        {
            if(plan==null)throw new OwnerFailure("GW_INTERRUPTED_IMPORT_ARGUMENT");GatewayImportNamespacePlan expected=GatewayImportNamespacePlan.Native(plan.Original);string registration="";
            using(NativeWslRegistration reader=new NativeWslRegistration(expected.Binding,true))
            {
                if(reader.OpenImportNamespace())
                {
                    reader.CheckImportKeys();RegistryKey root=reader.keys[reader.keys.Count-1];string[] found=Names(root,false);
                    if(found.Length!=0)
                    {
                        registration=GatewayImportNamespacePlan.Sole(found);SafeRegistryHandle handle;int status=RegOpenKeyExW(root.Handle,registration,8,0x20119,out handle);
                        if(status!=0){if(handle!=null)handle.Dispose();throw new OwnerFailure("GW_INTERRUPTED_IMPORT_REGISTRATION");}
                        using(RegistryKey leaf=RegistryKey.FromHandle(handle,RegistryView.Registry64)){reader.ValidateKey(leaf,false);expected.AssertInterrupted(Interrupted(expected.Binding,registration,leaf),registration);}
                        string[] again=Names(root,false);if(again.Length!=1 || GatewayImportNamespacePlan.Sole(again)!=registration)throw new OwnerFailure("GW_IMPORT_NAMESPACE_DRIFT");
                    }
                    reader.CheckImportKeys();
                }
            }
            plan.AssertRegistration(registration);expected.CheckOwner();return registration;
        }
        // WSL writes the name and the folder first. A value it had not written
        // yet reads as the value a complete import would have.
        private static WslRegistrationFacts Interrupted(OwnerBinding owner,string registration,RegistryKey leaf)
        {
            if(leaf.ValueCount>WslRegistryLayout.MaximumValues || leaf.SubKeyCount!=0)throw new OwnerFailure("GW_WSL_REGISTRATION_LAYOUT");WslRegistryLayout.AssertKnown(Names(leaf,true));
            string path=(string)Value(leaf,"BasePath",RegistryValueKind.String,false,null);if(path.StartsWith(@"\\?\",StringComparison.Ordinal))path=path.Substring(4);GatewayPath.AssertAbsolute(path);
            Func<string,int,uint> number=delegate(string name,int missing){return unchecked((uint)(int)Value(leaf,name,RegistryValueKind.DWord,true,missing));};
            return new WslRegistrationFacts{OwnerSid=owner.OwnerSid,Registration=registration,Name=(string)Value(leaf,"DistributionName",RegistryValueKind.String,false,null),BasePath=path,
                VhdName=(string)Value(leaf,"VhdFileName",RegistryValueKind.String,true,"ext4.vhdx"),PackageFamily=(string)Value(leaf,"PackageFamilyName",RegistryValueKind.String,true,""),
                Version=number("Version",2),DefaultUid=number("DefaultUid",0),Flags=number("Flags",0),State=number("State",3)};
        }
    }

    public sealed partial class OwnerContext
    {
        // The import may have started Linux before it stopped. This runs the
        // same shutdown and independent proof as a failed live import, with the
        // same account, and never starts anything.
        internal void ConfirmInterruptedImportStop(NativeInitializedRollback claim)
        {
            lock(admission)lock(sync)
            {
                if(claim==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_NATIVE_CLAIM");claim.AssertInterruptedStop(this);
                ConfirmInterruptedStop("GW_INITIALIZED_ROLLBACK_CONTEXT_STATE");
            }
        }
        internal void ConfirmContinuedRollbackStop(NativeInitializedRollback claim)
        {if(claim==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_NATIVE_CLAIM");lock(admission)lock(sync){claim.AssertContinuedStop(this);ConfirmInterruptedStop("GW_INITIALIZED_ROLLBACK_CONTEXT_STATE");}}
        // The caller holds both locks and has checked its own claim.
        private void ConfirmInterruptedStop(string stateFailure)
        {
            if(active!=this || retained!=null || token==null || profile==null || custody==null || worker!=null || control!=null || recovery!=null || ownership!=null || ownedStopRequired || nativeImportSession!=null)throw new OwnerFailure(stateFailure);
            try
            {
                IWslOwnershipAuthority authority=new NativeImportSession.CachedSafetyAuthority(this,binding);authority.Check();
                NativeWorkerPlatform platform=new NativeWorkerPlatform(authority,binding);
                recovery=new RecoveryControl(binding,token,ownerFacts,custody,ProfileDirectory,Environment.GetFolderPath(Environment.SpecialFolder.System),new NativeWslControlFactory(authority),30000);
                platform.BindRecovery(recovery);worker=new OwnerWorker(platform,30000,true);
                worker.StopAndDispose();worker=null;recovery.Dispose();recovery=null;
            }
            catch(Exception failure){retained=this;throw new OwnerRecoveryRequired(this,failure);}
        }
    }
}
