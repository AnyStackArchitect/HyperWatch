// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    // Fixed archive transaction binding, never runtime/removal authority.
    // The native producer seals it only after validating the entire original
    // namespace inventory and before its first retained rename.
    internal sealed class GatewayInitializedArchiveReceipt
    {
        private const string Domain="HyperWatch/initialized-archive/v1";
        internal readonly GatewayInitializedRollbackPlan Plan;
        internal readonly string OutputPath,OutputIdentity,InventorySha256,JournalIdentity;
        internal GatewayInitializedArchiveReceipt(GatewayInitializedRollbackPlan plan,string output,string identity,string inventory,string journal)
        {
            if(plan==null)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");Plan=plan;OutputPath=output;OutputIdentity=identity;InventorySha256=inventory;JournalIdentity=journal;
            if(output!=ExpectedOutput(plan))throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");GatewayPath.AssertAbsolute(output);GatewayObjectIdentity.Assert(identity);GatewayObjectIdentity.Assert(journal);GatewayBundleManifest.Digest(inventory);
        }
        internal static string ExpectedOutput(GatewayInitializedRollbackPlan plan)
        {return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"HyperWatch-GatewayArchives",plan.Original.InstallationId+".initialized-rollback."+plan.Nonce);}
        private byte[] Encode()
        {using(MemoryStream bytes=new MemoryStream())using(BinaryWriter writer=new BinaryWriter(bytes,new UTF8Encoding(false,true))){writer.Write(Domain);writer.Write(1);writer.Write(Plan.Digest);writer.Write(OutputPath);writer.Write(OutputIdentity);writer.Write(InventorySha256);writer.Write(JournalIdentity);writer.Flush();if(bytes.Length>4096)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BOUNDS");return bytes.ToArray();}}
        internal string Digest{get{return GatewayImportAttemptPlan.Hash(Encode());}}
        private static byte[] Entropy(GatewayInitializedRollbackPlan plan,string purpose)
        {using(System.Security.Cryptography.SHA256 sha=System.Security.Cryptography.SHA256.Create())return sha.ComputeHash(Encoding.UTF8.GetBytes(Domain+"\n"+purpose+"\n"+plan.Digest));}
        internal byte[] Seal(IImportTransitionCrypto crypto)
        {if(crypto==null)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_ARGUMENT");byte[] clear=Encode();try{byte[] sealedBytes=crypto.Protect(clear,Entropy(Plan,"inventory"));if(sealedBytes==null || sealedBytes.Length<1 || sealedBytes.Length>16320)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BOUNDS");return sealedBytes;}finally{Array.Clear(clear,0,clear.Length);}}
        internal static GatewayInitializedArchiveReceipt Open(byte[] image,GatewayInitializedRollbackPlan plan,IImportTransitionCrypto crypto)
        {
            if(image==null || image.Length<1 || image.Length>16320 || plan==null || crypto==null)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BOUNDS");byte[] clear=null;
            try{clear=crypto.Unprotect(image,Entropy(plan,"inventory"));if(clear==null || clear.Length<1 || clear.Length>4096)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BOUNDS");
                using(MemoryStream bytes=new MemoryStream(clear,false))using(BinaryReader reader=new BinaryReader(bytes,new UTF8Encoding(false,true))){if(reader.ReadString()!=Domain || reader.ReadInt32()!=1 || reader.ReadString()!=plan.Digest)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");GatewayInitializedArchiveReceipt result=new GatewayInitializedArchiveReceipt(plan,reader.ReadString(),reader.ReadString(),reader.ReadString(),reader.ReadString());if(bytes.Position!=bytes.Length || !GatewayImportAttemptLog.Equal(clear,result.Encode()))throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");return result;}
            }catch(OwnerFailure){throw;}catch{throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_AUTH");}finally{if(clear!=null)Array.Clear(clear,0,clear.Length);}
        }
        private byte[] JournalMarker(byte[] snapshot)
        {if(snapshot==null || snapshot.Length<1 || snapshot.Length>1048576)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BOUNDS");using(MemoryStream bytes=new MemoryStream())using(BinaryWriter writer=new BinaryWriter(bytes,new UTF8Encoding(false,true))){writer.Write(Domain+"/journal");writer.Write(Digest);writer.Write(JournalIdentity);writer.Write(GatewayImportAttemptPlan.Hash(snapshot));writer.Flush();return bytes.ToArray();}}
        internal byte[] SealJournal(byte[] snapshot,IImportTransitionCrypto crypto)
        {if(crypto==null)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_ARGUMENT");byte[] clear=JournalMarker(snapshot);try{byte[] sealedBytes=crypto.Protect(clear,Entropy(Plan,"journal"));if(sealedBytes==null || sealedBytes.Length<1 || sealedBytes.Length>16320)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BOUNDS");return sealedBytes;}finally{Array.Clear(clear,0,clear.Length);}}
        internal void AssertJournal(byte[] snapshot,byte[] sealedMarker,IImportTransitionCrypto crypto)
        {if(sealedMarker==null || sealedMarker.Length<1 || sealedMarker.Length>16320)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BOUNDS");byte[] clear=null;try{clear=crypto.Unprotect(sealedMarker,Entropy(Plan,"journal"));if(clear==null || !GatewayImportAttemptLog.Equal(clear,JournalMarker(snapshot)))throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");}catch(OwnerFailure){throw;}catch{throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_AUTH");}finally{if(clear!=null)Array.Clear(clear,0,clear.Length);}}
    }
    internal enum GatewayInitializedArchiveLocation { Original,Archived }
    internal static class GatewayInitializedArchiveLocationPolicy
    {
        internal static GatewayInitializedArchiveLocation Select(bool original,bool archived)
        {if(original==archived)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_LOCATION");return original?GatewayInitializedArchiveLocation.Original:GatewayInitializedArchiveLocation.Archived;}
    }
    // One product metadata rename, shared by normal and cold archive paths.
    // This finite sequencing seam supplies no native authority. The concrete
    // backend retains the real claim and exact original snapshot/custody.
    internal interface IInitializedArchiveMove
    {
        GatewayInitializedArchiveLocation Capture();void Before();void Move();void AssertArchived();void After();
    }
    internal sealed class GatewayInitializedArchiveMoveStep
    {
        private bool used;
        internal void Run(IInitializedArchiveMove actual)
        {if(used || actual==null)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_STEP");used=true;GatewayInitializedArchiveLocation location=actual.Capture();if(location!=GatewayInitializedArchiveLocation.Original && location!=GatewayInitializedArchiveLocation.Archived)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_LOCATION");actual.Before();if(location==GatewayInitializedArchiveLocation.Original)actual.Move();actual.AssertArchived();actual.After();}
    }
    // Typed PENDING-import archive, deliberately not a committed-runtime archive.
    // The original origin/history/envelope are copied by same-volume retained
    // rename, never retired or rewritten to manufacture a committed witness.
    internal sealed class NativeInitializedRollbackArchive
    {
        private readonly OwnerContext.NativeInitializedRollback claim;
        private readonly GatewayInitializedRollbackPlan plan;private readonly GatewayRecord original,removed;
        private readonly GatewayBundleEntry[] bundle;
        private readonly bool recovering;private GatewayInitializedArchiveReceipt receipt;
        private readonly List<string> names=new List<string>();
        private readonly List<GatewayRemovedMetadataArchive.Snapshot> snapshots=new List<GatewayRemovedMetadataArchive.Snapshot>();
        private string output;private GatewayRemovedMetadataArchive.RetainedRename pendingMove;private bool used,completeReadback;
        private GatewayRemovedMetadataArchive.Snapshot finalJournal;
        private static readonly string[] Names={"gateway","gateway-bundles","gateway-inbox","gateway-staging","gateway-import","gateway-import-history","gateway-import-origin","gateway-import-transition","gateway-import-publication","gateway-import-committed","gateway-import-retirement","gateway-key-envelope","gateway-runtime-key","gateway-vhd-mount","HyperWatch-GatewayData"};
        internal NativeInitializedRollbackArchive(OwnerContext.NativeInitializedRollback owner)
        {if(owner==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_ARCHIVE_CLAIM");owner.AssertArchiveReady();claim=owner;plan=owner.ArchivePlan;original=plan.Original;removed=plan.RemovedRecord();recovering=owner.IsArchiveContinuation;if(recovering)receipt=owner.ArchiveReceipt;else bundle=owner.ArchiveBundle;}
        private void Fence(){claim.AssertArchiveReady();}
        private static string Source(string name)
        {string data=Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);return name=="HyperWatch-GatewayData"?Path.Combine(data,name):Path.Combine(data,"HyperWatch-HostHelper",name);}
        private static bool Present(string path)
        {uint attr=NativeInitializedRollbackAbsence.GetFileAttributesW(path);if(attr!=UInt32.MaxValue)return true;int error=Marshal.GetLastWin32Error();if(error!=2 && error!=3)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_NAMESPACE_UNKNOWN");return false;}
        private static void Absent(string path)
        {if(Present(path))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_SOURCE_REMAINS");}
        private static void ExactNames(string root,string[] expected){ExactNames(root,expected,true);}
        private static void ExactNames(string root,string[] expected,bool privateRoot)
        {
            using(new GatewayPathCustody(root,true,privateRoot)){
                HashSet<string> wanted=new HashSet<string>(expected,StringComparer.Ordinal);string[] found=Directory.GetFileSystemEntries(root);
                if(found.Length!=wanted.Count)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_FOREIGN_NAMESPACE");
                foreach(string entry in found)if(!wanted.Remove(Path.GetFileName(entry)))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_FOREIGN_NAMESPACE");
            }
        }
        // Installation creates these state folders empty. A lock file appears at
        // the first use, so a build that stopped earlier leaves the folder empty.
        // An empty folder holds no later state; any entry must match exactly.
        internal static string[] StateNames(string[] found,params string[] expected)
        {if(found==null || expected==null || expected.Length<1)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_ARGUMENT");return found.Length==0?new string[0]:expected;}
        private static bool StateFolder(string root,params string[] expected)
        {string[] names=StateNames(Directory.GetFileSystemEntries(root),expected);ExactNames(root,names);return names.Length!=0;}
        // The slot for the disk is made right before Linux starts for the first
        // time. A build that stopped before that has no slot, or one without its
        // lock file. Neither ever held a disk permission that must be restored.
        internal static bool MountSlot(Func<bool> made,Func<bool> used,Action settled)
        {if(made==null || used==null || settled==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_ARGUMENT");if(!made())return false;if(used())settled();return true;}
        // The narrow frontier is before later publication/runtime-key effects.
        // A later initialized-but-publication-touched state stays HOLD instead
        // of being reduced to fit this rollback route.
        internal static void AssertEarlyNamespaces(GatewayImportStopPlan stopped)
        {if(stopped==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_ARGUMENT");AssertEarlyNamespaces(stopped.Original,stopped.Generation,stopped.EnvelopeSha256);}
        internal static void AssertEarlyNamespaces(GatewayRecord record,string generation,string envelopeSha256)
        {
            if(record==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_ARGUMENT");new GatewayImportInputPlan(record);
            foreach(string name in new string[]{"gateway-import-transition","gateway-import-publication","gateway-import-committed","gateway-import-retirement"}){
                string root=Source(name);if(!Present(root))continue;
                string reserved=name=="gateway-import-transition"?".transition.lock":name=="gateway-import-publication"?".publication.lock":name=="gateway-import-committed"?".committed.lock":name=="gateway-import-retirement"?".retirement.lock":".runtime-key.lock";
                if(!StateFolder(root,reserved))continue;using(FileStream file=new FileStream(Path.Combine(root,reserved),FileMode.Open,FileAccess.Read,FileShare.None)){
                    GatewayStageNative.Identity(file.SafeFileHandle,false);if(file.Length!=0)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_LATE_PREFIX");
                }
            }
            // Preserve an already completed exact ciphertext copy using the
            // existing pending-only codec. This is NOT committed key admission,
            // key decryption, a new key or a fabricated runtime witness.
            string runtime=Source("gateway-runtime-key");if(Present(runtime)){
                string member=record.InstallationId+"."+generation+".key",leaf=Path.Combine(runtime,member);
                bool present=Present(leaf);
                if(StateFolder(runtime,present?new string[]{".runtime-key.lock",member}:new string[]{".runtime-key.lock"}))using(FileStream reserved=new FileStream(Path.Combine(runtime,".runtime-key.lock"),FileMode.Open,FileAccess.Read,FileShare.None)){
                    GatewayStageNative.Identity(reserved.SafeFileHandle,false);if(reserved.Length!=0)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_RUNTIME_KEY");
                    if(present)using(new GatewayPathCustody(leaf,false,true))using(FileStream file=new FileStream(leaf,FileMode.Open,FileAccess.Read,FileShare.Read)){
                        if(file.Length<1 || file.Length>GatewayInitializationKeyEnvelope.MaximumBytes)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_RUNTIME_KEY");byte[] bytes=new byte[(int)file.Length];int offset=0;while(offset<bytes.Length){int count=file.Read(bytes,offset,bytes.Length-offset);if(count<1)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_RUNTIME_KEY");offset+=count;}
                        GatewayRuntimeKeyCopyPlan copy=new GatewayRuntimeKeyCopyPlan(record,generation,bytes);if(copy.Envelope.Sha256!=envelopeSha256)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_RUNTIME_KEY");
                    }
                }
            }
        }
        private void Stored(string path,long size,string hash){Stored(path,size,hash,true);}
        private void Stored(string path,long size,string hash,bool privateFile)
        {
            Fence();using(new GatewayPathCustody(path,false,privateFile))using(SafeFileHandle held=GatewayStageNative.CreateFileW(path,0x80020080,1,IntPtr.Zero,3,0x08200000,IntPtr.Zero))using(FileStream file=new FileStream(held,FileAccess.Read,GatewayBundleLease.ReadBytes,false)){
                GatewayStageNative.Identity(held,false);if(file.Length<1 || (size<0?file.Length>65536:file.Length!=size))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_CONTENT");
                using(System.Security.Cryptography.SHA256 sha=System.Security.Cryptography.SHA256.Create())if(BitConverter.ToString(sha.ComputeHash(file)).Replace("-","").ToLowerInvariant()!=hash)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_CONTENT");Fence();
            }
        }
        private void Validate(string name,string path)
        {
            string id=original.InstallationId,operation=original.OperationId;List<string> expected=new List<string>();
            switch(name){
                case "gateway":expected.AddRange(new string[]{"installation.lock","installation.state"});Stored(Path.Combine(path,"installation.state"),GatewayRecordCodec.Encode(removed).Length,GatewayImportAttemptPlan.Hash(GatewayRecordCodec.Encode(removed)));break;
                case "gateway-bundles":expected.AddRange(new string[]{".staging.lock",original.BundleSha256});ValidateBundle(Path.Combine(path,original.BundleSha256));break;
                case "gateway-inbox":expected.Add(original.BundleSha256);ValidateBundle(Path.Combine(path,original.BundleSha256));break;
                case "gateway-staging":
                    string[] journals=Directory.GetFileSystemEntries(path);if(journals.Length!=1 || !journals[0].EndsWith(".state",StringComparison.Ordinal))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_STAGE");
                    using(new GatewayPathCustody(journals[0],false,true)){GatewayStageHistory history=GatewayStageHistory.Inspect(File.ReadAllBytes(journals[0]));history.AssertPublished(GatewayBuildIdentity.Current(),original.MachineSid);
                        if(history.Plan.InstallationId!=id || history.Plan.Digest!=original.BundleSha256 || Path.GetFileName(journals[0])!=id+"."+history.Plan.OperationId+".state")throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_STAGE");}
                    expected.Add(Path.GetFileName(journals[0]));break;
                case "gateway-import":
                    // The copy of the Linux image is written first. A build that
                    // stopped then leaves none of it, or a part.
                    bool partial=plan.InterruptedPhase=="intent";if(partial && Directory.GetFileSystemEntries(path).Length==0)break;
                    // The import gives the gateway account read access to this
                    // folder and its file. Require exactly those permissions.
                    expected.Add(id+"."+operation);string input=Path.Combine(path,expected[0]),image=Path.Combine(input,"rootfs.tar");
                    GatewayImportInputAcl.Assert(Directory.GetAccessControl(input,AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),original.OwnerSid,true);
                    if(partial && Directory.GetFileSystemEntries(input).Length==0){ExactNames(input,new string[0],false);break;}
                    ExactNames(input,new string[]{"rootfs.tar"},false);
                    GatewayImportInputAcl.Assert(File.GetAccessControl(image,AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),original.OwnerSid,false);GatewayBundleEntry rootfs=null;
                    foreach(GatewayBundleEntry entry in bundle)if(entry.Role=="rootfs"){if(rootfs!=null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_BUNDLE");rootfs=entry;}
                    if(rootfs==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_BUNDLE");if(partial){if(new FileInfo(image).Length>rootfs.Bytes)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_CONTENT");}
                    else Stored(image,rootfs.Bytes,rootfs.Sha256,false);break;
                case "gateway-import-history":expected.AddRange(new string[]{".attempt.lock",id+"."+operation+".attempt"});Stored(Path.Combine(path,expected[1]),-1,plan.HistorySha256);break;
                case "gateway-import-origin":expected.AddRange(new string[]{".origin.lock",id+"."+operation+".origin"});byte[] origin=GatewayImportOriginImage.Encode(original);Stored(Path.Combine(path,expected[1]),origin.Length,GatewayImportAttemptPlan.Hash(origin));break;
                case "gateway-key-envelope":expected.AddRange(new string[]{".key.lock",id+"."+plan.Generation+".key"});Stored(Path.Combine(path,expected[1]),-1,plan.EnvelopeSha256);break;
                case "gateway-import-transition":expected.AddRange(StateNames(Directory.GetFileSystemEntries(path),".transition.lock"));break;
                case "gateway-import-publication":expected.AddRange(StateNames(Directory.GetFileSystemEntries(path),".publication.lock"));break;
                case "gateway-import-committed":expected.AddRange(StateNames(Directory.GetFileSystemEntries(path),".committed.lock"));break;
                case "gateway-import-retirement":expected.AddRange(StateNames(Directory.GetFileSystemEntries(path),".retirement.lock"));break;
                case "gateway-runtime-key":expected.AddRange(StateNames(Directory.GetFileSystemEntries(path),".runtime-key.lock"));string runtimeKey=id+"."+plan.Generation+".key";if(Present(Path.Combine(path,runtimeKey))){expected.Add(runtimeKey);Stored(Path.Combine(path,runtimeKey),-1,plan.EnvelopeSha256);}break;
                case "gateway-vhd-mount":if(plan.Interrupted)break;string slot=Path.Combine(path,id);
                    if(MountSlot(delegate{return StateFolder(path,id);},delegate{return Directory.GetFileSystemEntries(slot).Length!=0;},delegate{NativeGatewayVhdMountIntent.AssertSettledForArchive(id);})){StateFolder(slot,"lock");expected.Add(id);}break;
                case "HyperWatch-GatewayData":break;
                default:throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_FOREIGN_NAMESPACE");
            }
            ExactNames(path,expected.ToArray());
        }
        private void ValidateBundle(string root)
        {
            List<string> expected=new List<string>{"MANAGED-GATEWAY-BUNDLE.json"};foreach(GatewayBundleEntry entry in bundle)expected.Add(entry.Name);ExactNames(root,expected.ToArray());
            Stored(Path.Combine(root,"MANAGED-GATEWAY-BUNDLE.json"),-1,original.BundleSha256);foreach(GatewayBundleEntry entry in bundle)Stored(Path.Combine(root,entry.Name),entry.Bytes,entry.Sha256);
        }
        private void CreateDirectory(string path)
        {Fence();GatewayStageNative.WithSecurity(true,delegate(WorkerNative.SecurityAttributes security){Fence();OwnerNative.Check(GatewayStageNative.CreateDirectoryW(path,ref security),"GW_INITIALIZED_ROLLBACK_ARCHIVE_CREATE");return true;});}
        private byte[] Encode(string phase)
        {
            using(MemoryStream bytes=new MemoryStream())using(BinaryWriter writer=new BinaryWriter(bytes,new UTF8Encoding(false,true))){
                writer.Write("HyperWatch/pending-initialized-metadata-archive/v1");writer.Write(phase);writer.Write(plan.Digest);byte[] record=GatewayRecordCodec.Encode(original);writer.Write(record.Length);writer.Write(record);
                writer.Write(names.Count);for(int i=0;i<names.Count;i++){writer.Write(names[i]);snapshots[i].Encode(writer);}writer.Flush();if(bytes.Length>1048576)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_ARCHIVE_BOUNDS");return bytes.ToArray();
            }
        }
        private void Write(string name,byte[] bytes)
        {
            Fence();string path=Path.Combine(output,name);using(NativeGatewayStageFile file=new NativeGatewayStageFile(path)){file.Output.Write(bytes,0,bytes.Length);file.FlushAndCheck(bytes.Length);}
            using(new GatewayPathCustody(path,false,true))if(!GatewayImportAttemptLog.Equal(File.ReadAllBytes(path),bytes))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_ARCHIVE_READBACK");Fence();
        }
        private static byte[] ReadPrivate(string path,int maximum)
        {
            using(new GatewayPathCustody(path,false,true))using(SafeFileHandle held=GatewayStageNative.CreateFileW(path,0x80020080,1,IntPtr.Zero,3,0x08200000,IntPtr.Zero))using(FileStream file=new FileStream(held,FileAccess.Read,4096,false)){
                GatewayStageNative.Identity(held,false);if(file.Length<1 || file.Length>maximum)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BOUNDS");byte[] bytes=new byte[(int)file.Length];int offset=0;while(offset<bytes.Length){int count=file.Read(bytes,offset,bytes.Length-offset);if(count<1)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_READBACK");offset+=count;}if(file.ReadByte()!=-1)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_READBACK");return bytes;
            }
        }
        private void WriteOrVerify(string name,byte[] bytes)
        {Fence();string path=Path.Combine(output,name);if(Present(path) && !DiscardUnfinished(path,bytes)){if(!GatewayImportAttemptLog.Equal(ReadPrivate(path,1048576),bytes))throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_MARKER_DRIFT");Fence();return;}Write(name,bytes);}
        // A marker that was cut off holds the beginning of exactly these bytes.
        // It proves nothing yet, so it is written again.
        private bool DiscardUnfinished(string path,byte[] expected)
        {
            byte[] actual=NativeGatewayRemovalPlan.ReadPrivate(path,1048576);if(GatewayImportAttemptLog.Equal(actual,expected) || !GatewayInterruptedRemovalPolicy.Unfinished(actual,expected))return false;
            NativeGatewayRemovalPlan.DeletePrivate(path,Fence);return true;
        }
        private void OutputIdentity()
        {
            Fence();using(new GatewayPathCustody(output,true,true))using(SafeFileHandle held=GatewayStageNative.CreateFileW(output,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero))if(GatewayStageNative.Identity(held,true)!=receipt.OutputIdentity)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_DESTINATION_DRIFT");
        }
        private void OutputNames()
        {
            HashSet<string> allowed=new HashSet<string>(names,StringComparer.Ordinal);allowed.Add("ARCHIVE-INTENT.bin");allowed.Add("ARCHIVE-COMPLETE.bin");allowed.Add("JOURNAL-INTENT.bin");allowed.Add("JOURNAL-INTENT.sealed");allowed.Add("initialized-rollback");
            for(int i=0;i<names.Count;i++){allowed.Add(i.ToString("D2")+"-before.bin");allowed.Add(i.ToString("D2")+"-after.bin");}
            foreach(string entry in Directory.EnumerateFileSystemEntries(output))if(!allowed.Remove(Path.GetFileName(entry)))throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_FOREIGN_NAMESPACE");
        }
        // The folder name contains this plan's nonce, so only this rollback can
        // have made it. Nothing moves before the receipt is sealed: an earlier
        // attempt that stopped leaves the folder empty or with its inventory,
        // which is then compared with the inventory taken now.
        internal static void UnsealedOutput(string[] entries)
        {
            if(entries==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_ARGUMENT");
            if(entries.Length>1 || (entries.Length==1 && Path.GetFileName(entries[0])!="ARCHIVE-INTENT.bin"))throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_FOREIGN_NAMESPACE");
        }
        private void ReadInventory()
        {
            byte[] bytes=ReadPrivate(Path.Combine(output,"ARCHIVE-INTENT.bin"),1048576);if(GatewayImportAttemptPlan.Hash(bytes)!=receipt.InventorySha256)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");
            try{using(MemoryStream stream=new MemoryStream(bytes,false))using(BinaryReader reader=new BinaryReader(stream,new UTF8Encoding(false,true))){
                if(GatewayRemovedMetadataArchive.Snapshot.ReadText(reader)!="HyperWatch/pending-initialized-metadata-archive/v1" || GatewayRemovedMetadataArchive.Snapshot.ReadText(reader)!="BEFORE_MOVES" || GatewayRemovedMetadataArchive.Snapshot.ReadText(reader)!=plan.Digest)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");
                int size=reader.ReadInt32();if(size<1 || size>2048 || size>stream.Length-stream.Position || !GatewayImportAttemptLog.Equal(reader.ReadBytes(size),GatewayRecordCodec.Encode(original)))throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");
                int count=reader.ReadInt32(),previous=-1;if(count<1 || count>Names.Length)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BOUNDS");
                for(int i=0;i<count;i++){string name=GatewayRemovedMetadataArchive.Snapshot.ReadText(reader);int index=Array.IndexOf(Names,name);if(index<=previous)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_FOREIGN_NAMESPACE");previous=index;names.Add(name);snapshots.Add(GatewayRemovedMetadataArchive.Snapshot.Decode(reader));}
                if(stream.Position!=stream.Length || !GatewayImportAttemptLog.Equal(bytes,Encode("BEFORE_MOVES")))throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");
            }}catch(OwnerFailure){throw;}catch{throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");}
            RequireInventory();
        }
        private void RequireInventory()
        {
            if(!names.Contains("gateway") || !names.Contains("gateway-import-history") || !names.Contains("gateway-import-origin") || !names.Contains("gateway-key-envelope"))throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_ARCHIVE_MISSING_ORIGINAL");
            int storage=names.IndexOf("HyperWatch-GatewayData");if(storage>=0 && !snapshots[storage].IsEmptyDirectory)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_STORAGE_REMAINS");
        }
        internal void AssertCapturedInventory(GatewayInitializedArchiveReceipt expected)
        {
            Fence();if(recovering || !Object.ReferenceEquals(receipt,expected) || receipt.Plan.Digest!=plan.Digest || receipt.JournalIdentity!=claim.ArchiveJournalIdentity)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_NATIVE_CLAIM");OutputIdentity();RequireInventory();
            if(GatewayImportAttemptPlan.Hash(ReadPrivate(Path.Combine(output,"ARCHIVE-INTENT.bin"),1048576))!=receipt.InventorySha256)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");
            for(int i=0;i<names.Count;i++){snapshots[i].AssertSame(GatewayRemovedMetadataArchive.Snapshot.Capture(Source(names[i]),original.OwnerSid,Fence));Absent(Path.Combine(output,names[i]));}
            foreach(string name in Names)if(!names.Contains(name)){Absent(Source(name));Absent(Path.Combine(output,name));}
        }
        private void VerifyLocations(bool complete)
        {
            OutputIdentity();OutputNames();foreach(string name in Names){int i=names.IndexOf(name);string source=Source(name),target=Path.Combine(output,name);bool atSource=Present(source),atTarget=Present(target);
                if(i<0){if(atSource || atTarget)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_FOREIGN_NAMESPACE");continue;}
                GatewayInitializedArchiveLocation location=GatewayInitializedArchiveLocationPolicy.Select(atSource,atTarget);if(complete && location!=GatewayInitializedArchiveLocation.Archived)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_LOCATION");snapshots[i].AssertSame(GatewayRemovedMetadataArchive.Snapshot.Capture(atSource?source:target,original.OwnerSid,Fence));
            }
        }
        private void VerifyExistingMarkers()
        {
            OutputNames();for(int i=0;i<names.Count;i++)foreach(string suffix in new string[]{"-before.bin","-after.bin"}){string path=Path.Combine(output,i.ToString("D2")+suffix);if(Present(path) && !DiscardUnfinished(path,Encode(names[i])) && !GatewayImportAttemptLog.Equal(ReadPrivate(path,1048576),Encode(names[i])))throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_MARKER_DRIFT");}
            // These two admit the journal's own move. Before it has moved they
            // prove nothing, and a stop can have left one of them or a part.
            if(claim.ArchiveFinalMarkerPresent && claim.JournalPath!=Path.Combine(output,"initialized-rollback"))foreach(string name in new string[]{"JOURNAL-INTENT.sealed","JOURNAL-INTENT.bin"}){string path=Path.Combine(output,name);if(Present(path))NativeGatewayRemovalPlan.DeletePrivate(path,Fence);}
            bool snapshot=Present(Path.Combine(output,"JOURNAL-INTENT.bin")),seal=Present(Path.Combine(output,"JOURNAL-INTENT.sealed"));
            if(snapshot || seal){if(!snapshot || !seal || !claim.ArchiveFinalMarkerPresent)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_JOURNAL_UNCONFIRMED");byte[] bytes=ReadPrivate(Path.Combine(output,"JOURNAL-INTENT.bin"),1048576);claim.AssertJournalSnapshot(receipt,bytes,ReadPrivate(Path.Combine(output,"JOURNAL-INTENT.sealed"),16320));GatewayRemovedMetadataArchive.Snapshot originalJournal=DecodeSnapshot(bytes);if(originalJournal.RootIdentity!=receipt.JournalIdentity)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");VerifyLocations(true);}
            string completed=Path.Combine(output,"ARCHIVE-COMPLETE.bin");if(Present(completed) && !DiscardUnfinished(completed,Encode("ORIGINAL_PENDING_EVIDENCE_PRESERVED_NO_RESTORE_AUTHORITY"))){
                if(!GatewayImportAttemptLog.Equal(ReadPrivate(completed,1048576),Encode("ORIGINAL_PENDING_EVIDENCE_PRESERVED_NO_RESTORE_AUTHORITY")) || !snapshot || claim.JournalPath!=Path.Combine(output,"initialized-rollback"))throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_MARKER_DRIFT");VerifyLocations(true);
            }
        }
        private static byte[] EncodeSnapshot(GatewayRemovedMetadataArchive.Snapshot snapshot)
        {using(MemoryStream bytes=new MemoryStream())using(BinaryWriter writer=new BinaryWriter(bytes,new UTF8Encoding(false,true))){snapshot.Encode(writer);writer.Flush();if(bytes.Length>1048576)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BOUNDS");return bytes.ToArray();}}
        private static GatewayRemovedMetadataArchive.Snapshot DecodeSnapshot(byte[] bytes)
        {using(MemoryStream stream=new MemoryStream(bytes,false))using(BinaryReader reader=new BinaryReader(stream,new UTF8Encoding(false,true))){GatewayRemovedMetadataArchive.Snapshot snapshot=GatewayRemovedMetadataArchive.Snapshot.Decode(reader);if(stream.Position!=stream.Length || !GatewayImportAttemptLog.Equal(bytes,EncodeSnapshot(snapshot)))throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");return snapshot;}}
        private sealed class NamespaceMove:IInitializedArchiveMove
        {
            private readonly NativeInitializedRollbackArchive owner;private readonly int index;private readonly string source,target;
            internal NamespaceMove(NativeInitializedRollbackArchive actual,int position)
            {owner=actual;index=position;if(position<0 || position>=actual.names.Count)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_STEP");source=Source(actual.names[position]);target=Path.Combine(actual.output,actual.names[position]);}
            public GatewayInitializedArchiveLocation Capture()
            {owner.Fence();GatewayInitializedArchiveLocation location=GatewayInitializedArchiveLocationPolicy.Select(Present(source),Present(target));owner.snapshots[index].AssertSame(GatewayRemovedMetadataArchive.Snapshot.Capture(location==GatewayInitializedArchiveLocation.Original?source:target,owner.original.OwnerSid,owner.Fence));return location;}
            public void Before(){owner.WriteOrVerify(index.ToString("D2")+"-before.bin",owner.Encode(owner.names[index]));}
            public void Move()
            {owner.Fence();Absent(target);owner.pendingMove=new GatewayRemovedMetadataArchive.RetainedRename(source,target,owner.snapshots[index].RootIdentity);owner.pendingMove.OpenRead();owner.snapshots[index].AssertSame(GatewayRemovedMetadataArchive.Snapshot.Capture(source,owner.original.OwnerSid,owner.Fence));owner.pendingMove.Move(owner.Fence);}
            public void AssertArchived()
            {owner.snapshots[index].AssertSame(GatewayRemovedMetadataArchive.Snapshot.Capture(target,owner.original.OwnerSid,owner.Fence));Absent(source);if(owner.pendingMove!=null){owner.pendingMove.AssertIdentity();owner.pendingMove.Dispose();owner.pendingMove=null;}owner.Fence();}
            public void After(){owner.WriteOrVerify(index.ToString("D2")+"-after.bin",owner.Encode(owner.names[index]));}
        }
        internal void Run()
        {
            if(used)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_ARCHIVE_USED");used=true;Fence();
            string parent=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"HyperWatch-GatewayArchives");
            using(new GatewayPathCustody(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),true,false)){
                if(!Present(parent))CreateDirectory(parent);using(new GatewayPathCustody(parent,true,true)){
                    output=GatewayInitializedArchiveReceipt.ExpectedOutput(plan);if(!recovering && !Present(output))CreateDirectory(output);
                    using(new GatewayPathCustody(output,true,true)){
                        if(recovering){OutputIdentity();ReadInventory();VerifyLocations(false);}
                        else{
                            UnsealedOutput(Directory.GetFileSystemEntries(output));
                            foreach(string name in Names){Fence();string source=Source(name);if(!Present(source))continue;Validate(name,source);names.Add(name);snapshots.Add(GatewayRemovedMetadataArchive.Snapshot.Capture(source,original.OwnerSid,Fence));}RequireInventory();
                            byte[] inventory=Encode("BEFORE_MOVES");WriteOrVerify("ARCHIVE-INTENT.bin",inventory);string identity;using(SafeFileHandle held=GatewayStageNative.CreateFileW(output,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero))identity=GatewayStageNative.Identity(held,true);
                            receipt=new GatewayInitializedArchiveReceipt(plan,output,identity,GatewayImportAttemptPlan.Hash(inventory),claim.ArchiveJournalIdentity);claim.SealArchiveReceipt(receipt);
                        }
                        claim.AdmitArchiveMoves();VerifyExistingMarkers();VerifyLocations(false);
                        for(int i=0;i<names.Count;i++){
                            new GatewayInitializedArchiveMoveStep().Run(new NamespaceMove(this,i));
                        }
                        VerifyLocations(true);
                        string journalPath,holdPath,holdId;byte[] holdImage;
                        claim.BeginFinalJournalMove(out journalPath,out holdPath,out holdId,out holdImage);
                        string originalJournal=Path.Combine(NativeInitializedRollbackJournal.Root,original.InstallationId),targetJournal=Path.Combine(output,"initialized-rollback");bool atOriginal=Present(originalJournal),atTarget=Present(targetJournal);
                        if(atOriginal==atTarget || journalPath!=(atOriginal?originalJournal:targetJournal))throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_JOURNAL_LOCATION");
                        GatewayRemovedMetadataArchive.Snapshot journal;byte[] journalBytes;
                        bool snapshotPresent=Present(Path.Combine(output,"JOURNAL-INTENT.bin")),sealPresent=Present(Path.Combine(output,"JOURNAL-INTENT.sealed"));
                        if(snapshotPresent || sealPresent){if(!snapshotPresent || !sealPresent)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_JOURNAL_UNCONFIRMED");journalBytes=ReadPrivate(Path.Combine(output,"JOURNAL-INTENT.bin"),1048576);claim.AssertJournalSnapshot(receipt,journalBytes,ReadPrivate(Path.Combine(output,"JOURNAL-INTENT.sealed"),16320));journal=DecodeSnapshot(journalBytes);}
                        else{
                            if(!atOriginal)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_JOURNAL_UNCONFIRMED");journal=GatewayRemovedMetadataArchive.Snapshot.Capture(originalJournal,original.OwnerSid,Fence);journalBytes=EncodeSnapshot(journal);WriteOrVerify("JOURNAL-INTENT.bin",journalBytes);WriteOrVerify("JOURNAL-INTENT.sealed",claim.SealJournalSnapshot(receipt,journalBytes));
                        }
                        if(journal.RootIdentity!=receipt.JournalIdentity)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_BINDING");journal.AssertSame(GatewayRemovedMetadataArchive.Snapshot.Capture(journalPath,original.OwnerSid,Fence));
                        if(atOriginal){pendingMove=new GatewayRemovedMetadataArchive.RetainedRename(originalJournal,targetJournal,journal.RootIdentity);pendingMove.OpenRead();pendingMove.Move(Fence);journal.AssertSame(GatewayRemovedMetadataArchive.Snapshot.Capture(targetJournal,original.OwnerSid,Fence));pendingMove.AssertIdentity();Absent(originalJournal);pendingMove.Dispose();pendingMove=null;}
                        VerifyLocations(true);journal.AssertSame(GatewayRemovedMetadataArchive.Snapshot.Capture(targetJournal,original.OwnerSid,Fence));
                        WriteOrVerify("ARCHIVE-COMPLETE.bin",Encode("ORIGINAL_PENDING_EVIDENCE_PRESERVED_NO_RESTORE_AUTHORITY"));finalJournal=journal;completeReadback=true;
                        // The durable external hold is LAST. A crash anywhere
                        // before this readback prevents fresh installation.
                        claim.ConsumeArchiveHold(this);
                    }
                }
            }
        }
        internal void AssertReadyToConsumeHold()
        {
            Fence();if(!used || !completeReadback || finalJournal==null)throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_UNCONFIRMED");OutputIdentity();OutputNames();foreach(string name in Names)Absent(Source(name));Absent(Path.Combine(NativeInitializedRollbackJournal.Root,original.InstallationId));
            finalJournal.AssertSame(GatewayRemovedMetadataArchive.Snapshot.Capture(Path.Combine(output,"initialized-rollback"),original.OwnerSid,Fence));
            if(!GatewayImportAttemptLog.Equal(ReadPrivate(Path.Combine(output,"ARCHIVE-COMPLETE.bin"),1048576),Encode("ORIGINAL_PENDING_EVIDENCE_PRESERVED_NO_RESTORE_AUTHORITY")))throw new OwnerFailure("GW_INITIALIZED_ARCHIVE_UNCONFIRMED");
        }
        internal void CloseKnownHandles(){new NativeOwnerPlatform().AssertHelper();if(pendingMove!=null){pendingMove.Dispose();pendingMove=null;}}
    }
}
