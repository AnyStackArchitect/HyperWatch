// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System.Collections.Generic;
using System.Security.Principal;
using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
namespace HyperWatch.GatewayOwner
{
    // Sealed metadata is an obligation to stop and restore this exact grant,
    // never permission to launch or to adopt a descriptor found on disk.
    internal sealed class GatewayVhdMountIntentPlan
    {
        internal const int MaximumBytes=4096;
        internal readonly string Purpose,InstallationId,MachineSid,SourceCommit,SourceTree,BundleSha256,OwnerSid,Registration,Storage,DirectoryIdentity,DiskIdentity,LogonSid,Nonce;
        internal readonly int HelperProcessId;
        internal readonly long HelperStartedUtcTicks;
        private readonly byte[] baseline;
        internal byte[] Baseline {get{return (byte[])baseline.Clone();}}
        internal GatewayVhdMountIntentPlan(GatewayRecord authority,string purpose,string registration,string directoryIdentity,string diskIdentity,byte[] original,string logonSid,string nonce,int helperProcessId,long helperStartedUtcTicks)
        {
            if(authority==null)throw new OwnerFailure("GW_VHD_INTENT_BINDING");authority.Validate();
            if(purpose!="runtime" && purpose!="initialize")throw new OwnerFailure("GW_VHD_INTENT_PURPOSE");
            Guid registrationId;
            if(!Guid.TryParseExact(registration,"B",out registrationId) || registrationId==Guid.Empty)throw new OwnerFailure("GW_VHD_INTENT_REGISTRATION");
            GatewayObjectIdentity.Assert(directoryIdentity);GatewayObjectIdentity.Assert(diskIdentity);
            if(directoryIdentity==diskIdentity || directoryIdentity.Substring(0,8)!=diskIdentity.Substring(0,8))throw new OwnerFailure("GW_VHD_INTENT_IDENTITY");
            if(original==null || original.Length<20 || original.Length>1024)throw new OwnerFailure("GW_VHD_INTENT_BASELINE");
            GatewayVhdAclPolicy.Hash(original,authority.OwnerSid);
            // This also enforces the exact finite logon-SID grant policy.
            GatewayVhdMountAcl.Grant(original,authority.OwnerSid,logonSid);
            if(!System.Text.RegularExpressions.Regex.IsMatch(nonce??"","\\A[0-9a-f]{32}\\z") || helperProcessId<1 || helperStartedUtcTicks<1 || helperStartedUtcTicks>DateTime.MaxValue.Ticks)throw new OwnerFailure("GW_VHD_INTENT_INCARNATION");
            Purpose=purpose;InstallationId=authority.InstallationId;MachineSid=authority.MachineSid;SourceCommit=authority.SourceCommit;SourceTree=authority.SourceTree;BundleSha256=authority.BundleSha256;OwnerSid=authority.OwnerSid;Registration=registration;
            Storage=Path.Combine(NativeWslOwnership.StorageRoot,InstallationId);GatewayPath.AssertAbsolute(Storage);
            if(authority.Storage!="" && !String.Equals(authority.Storage,Storage,StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_VHD_INTENT_STORAGE");
            DirectoryIdentity=directoryIdentity;DiskIdentity=diskIdentity;LogonSid=logonSid;Nonce=nonce;HelperProcessId=helperProcessId;HelperStartedUtcTicks=helperStartedUtcTicks;baseline=(byte[])original.Clone();AssertCurrent(authority);
        }
        private string[] Fields(){return new string[]{Purpose,InstallationId,MachineSid,SourceCommit,SourceTree,BundleSha256,OwnerSid,Registration,Storage,DirectoryIdentity,DiskIdentity,LogonSid,Nonce};}
        internal byte[] Encode()
        {
            using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s,new System.Text.UTF8Encoding(false,true)))
            {
                w.Write(0x48574d31);w.Write(1);w.Write("1.3.7");w.Write(9);
                foreach(string value in Fields()){if(value==null || new System.Text.UTF8Encoding(false,true).GetByteCount(value)>1024)throw new OwnerFailure("GW_VHD_INTENT_BOUNDS");w.Write(value);}
                w.Write(HelperProcessId);w.Write(HelperStartedUtcTicks);w.Write(baseline.Length);w.Write(baseline);w.Flush();
                if(s.Length>MaximumBytes)throw new OwnerFailure("GW_VHD_INTENT_BOUNDS");return s.ToArray();
            }
        }
        internal string Digest {get{return GatewayImportAttemptPlan.Hash(Encode());}}
        internal byte[] Entropy()
        {return EntropyFields(new string[]{Purpose,InstallationId,MachineSid,SourceCommit,SourceTree,BundleSha256,OwnerSid,Registration,DirectoryIdentity,DiskIdentity});}
        internal static byte[] ExpectedEntropy(GatewayRecord actual,string purpose,string registration,string directoryIdentity,string diskIdentity)
        {
            if(actual==null || (purpose!="runtime" && purpose!="initialize"))throw new OwnerFailure("GW_VHD_INTENT_BINDING");actual.Validate();GatewayObjectIdentity.Assert(directoryIdentity);GatewayObjectIdentity.Assert(diskIdentity);
            return EntropyFields(new string[]{purpose,actual.InstallationId,actual.MachineSid,actual.SourceCommit,actual.SourceTree,actual.BundleSha256,actual.OwnerSid,registration,directoryIdentity,diskIdentity});
        }
        private static byte[] EntropyFields(string[] fields)
        {
            using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s,new System.Text.UTF8Encoding(false,true)))
            {w.Write("HyperWatch-VhdMountIntent-v1");foreach(string value in fields){if(value==null)throw new OwnerFailure("GW_VHD_INTENT_BINDING");w.Write(value);}w.Flush();using(System.Security.Cryptography.SHA256 hash=System.Security.Cryptography.SHA256.Create())return hash.ComputeHash(s.ToArray());}
        }
        internal void AssertPurpose(string expected){if((expected!="runtime" && expected!="initialize") || Purpose!=expected)throw new OwnerFailure("GW_VHD_INTENT_PURPOSE");}
        internal void AssertCurrent(GatewayRecord actual)
        {
            if(actual==null)throw new OwnerFailure("GW_VHD_INTENT_BINDING");actual.Validate();
            if(Purpose=="runtime" && ((actual.Phase!="imported" && actual.Phase!="stopped") || (actual.Pending!="" && actual.Pending!="start" && actual.Pending!="stop") ||
               String.IsNullOrEmpty(actual.Registration) || String.IsNullOrEmpty(actual.Storage) || String.IsNullOrEmpty(actual.StorageIdentity) || String.IsNullOrEmpty(actual.DiskIdentity)))throw new OwnerFailure("GW_VHD_INTENT_RUNTIME_AUTHORITY");
            if(Purpose=="initialize" && actual.Pending!="import")throw new OwnerFailure("GW_VHD_INTENT_INITIALIZE_AUTHORITY");
            if(actual.InstallationId!=InstallationId || actual.MachineSid!=MachineSid || actual.SourceCommit!=SourceCommit || actual.SourceTree!=SourceTree || actual.BundleSha256!=BundleSha256 || actual.OwnerSid!=OwnerSid ||
               (actual.Registration!="" && actual.Registration!=Registration) || (actual.Storage!="" && !String.Equals(actual.Storage,Storage,StringComparison.OrdinalIgnoreCase)) ||
               (actual.StorageIdentity!="" && actual.StorageIdentity!=DirectoryIdentity) || (actual.DiskIdentity!="" && actual.DiskIdentity!=DiskIdentity))throw new OwnerFailure("GW_VHD_INTENT_BINDING");
        }
        internal static GatewayVhdMountIntentPlan Decode(byte[] bytes,GatewayRecord actual,string expectedPurpose)
        {GatewayVhdMountIntentPlan plan=Decode(bytes,actual);plan.AssertPurpose(expectedPurpose);return plan;}
        internal static GatewayVhdMountIntentPlan Decode(byte[] bytes,GatewayRecord actual)
        {
            if(bytes==null || bytes.Length<32 || bytes.Length>MaximumBytes || actual==null)throw new OwnerFailure("GW_VHD_INTENT_BOUNDS");
            try
            {
                using(MemoryStream s=new MemoryStream(bytes,false))using(BinaryReader r=new BinaryReader(s,new System.Text.UTF8Encoding(false,true)))
                {
                    if(r.ReadInt32()!=0x48574d31 || r.ReadInt32()!=1 || r.ReadString()!="1.3.7" || r.ReadInt32()!=9)throw new OwnerFailure("GW_VHD_INTENT_HEADER");
                    string[] f=new string[13];for(int i=0;i<f.Length;i++){f[i]=r.ReadString();if(new System.Text.UTF8Encoding(false,true).GetByteCount(f[i])>1024)throw new OwnerFailure("GW_VHD_INTENT_BOUNDS");}
                    int pid=r.ReadInt32();long born=r.ReadInt64();int length=r.ReadInt32();if(length<20 || length>1024 || length!=s.Length-s.Position)throw new OwnerFailure("GW_VHD_INTENT_BOUNDS");byte[] acl=r.ReadBytes(length);
                    GatewayVhdMountIntentPlan plan=new GatewayVhdMountIntentPlan(actual,f[0],f[7],f[9],f[10],acl,f[11],f[12],pid,born);
                    string[] expected=plan.Fields();for(int i=0;i<f.Length;i++)if(f[i]!=expected[i])throw new OwnerFailure("GW_VHD_INTENT_BINDING");
                    plan.AssertCurrent(actual);if(!GatewayImportAttemptLog.Equal(plan.Encode(),bytes))throw new OwnerFailure("GW_VHD_INTENT_ENCODING");return plan;
                }
            }
            catch(OwnerFailure){throw;}catch{throw new OwnerFailure("GW_VHD_INTENT_CORRUPT");}
        }
    }

    internal sealed class GatewayVhdMountIntentImage
    {
        internal const int MaximumBytes=65536;
        private const int MaximumCipherBytes=16320;
        private const string Domain="HyperWatch/VhdMountIntentImage/1.3.7/schema9/v1";
        internal readonly GatewayVhdMountIntentPlan Plan;
        private readonly byte[] grant,restore,restored;
        private GatewayVhdMountIntentImage(GatewayVhdMountIntentPlan plan,byte[] grantCipher,byte[] restoreCipher,byte[] restoredCipher)
        {Plan=plan;grant=(byte[])grantCipher.Clone();restore=(byte[])restoreCipher.Clone();restored=(byte[])restoredCipher.Clone();}
        internal byte[] RestoreMarker {get{return (byte[])restore.Clone();}}
        internal byte[] RestoredMarker {get{return (byte[])restored.Clone();}}
        private static byte[] Header()
        {using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s,new UTF8Encoding(false,true))){w.Write(0x48574d49);w.Write(1);w.Write(Domain);w.Flush();return s.ToArray();}}
        private static byte[] Entropy(byte[] binding,string phase,string digest)
        {
            if(binding==null || binding.Length!=32 || (phase!="grant" && phase!="restore-intent" && phase!="restored"))throw new OwnerFailure("GW_VHD_IMAGE_ENTROPY");
            if(phase=="grant"){if(digest!="")throw new OwnerFailure("GW_VHD_IMAGE_ENTROPY");}else GatewayBundleManifest.Digest(digest);
            using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s,new UTF8Encoding(false,true)))
            {w.Write(Domain);w.Write(phase);w.Write(binding.Length);w.Write(binding);w.Write(digest);w.Flush();using(SHA256 hash=SHA256.Create())return hash.ComputeHash(s.ToArray());}
        }
        private static byte[] Marker(string digest,string phase)
        {
            GatewayBundleManifest.Digest(digest);if(phase!="restore-intent" && phase!="restored")throw new OwnerFailure("GW_VHD_IMAGE_PHASE");
            using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s,new UTF8Encoding(false,true)))
            {w.Write(Domain);w.Write(digest);w.Write(phase);w.Flush();return s.ToArray();}
        }
        private static void CipherBounds(byte[] bytes){if(bytes==null || bytes.Length<1 || bytes.Length>MaximumCipherBytes)throw new OwnerFailure("GW_VHD_IMAGE_BOUNDS");}
        private static byte[] Unseal(IImportTransitionCrypto crypto,byte[] cipher,byte[] entropy)
        {
            CipherBounds(cipher);byte[] clear=null;
            try{clear=crypto.Unprotect((byte[])cipher.Clone(),(byte[])entropy.Clone());if(clear==null || clear.Length<1 || clear.Length>GatewayVhdMountIntentPlan.MaximumBytes)throw new OwnerFailure("GW_VHD_IMAGE_BOUNDS");return clear;}
            catch{if(clear!=null)Array.Clear(clear,0,clear.Length);throw;}
        }
        private static byte[] Seal(IImportTransitionCrypto crypto,byte[] clear,byte[] entropy)
        {
            if(clear==null || clear.Length<1 || clear.Length>GatewayVhdMountIntentPlan.MaximumBytes)throw new OwnerFailure("GW_VHD_IMAGE_BOUNDS");
            byte[] cipher=crypto.Protect((byte[])clear.Clone(),(byte[])entropy.Clone()),check=null;CipherBounds(cipher);
            try{check=Unseal(crypto,cipher,entropy);if(!GatewayImportAttemptLog.Equal(check,clear))throw new OwnerFailure("GW_VHD_IMAGE_AUTH");return (byte[])cipher.Clone();}
            finally{if(check!=null)Array.Clear(check,0,check.Length);}
        }
        internal static GatewayVhdMountIntentImage Prepare(GatewayVhdMountIntentPlan plan,IImportTransitionCrypto crypto)
        {
            if(plan==null || crypto==null)throw new OwnerFailure("GW_VHD_IMAGE_ARGUMENT");
            byte[] binding=plan.Entropy(),plain=plan.Encode(),before=null,after=null;
            try
            {
                string digest=plan.Digest;before=Marker(digest,"restore-intent");after=Marker(digest,"restored");
                // All three Protect calls happen here, under the caller's live
                // forward Core claim, before any native grant is authorized.
                byte[] grant=Seal(crypto,plain,Entropy(binding,"grant",""));
                byte[] restore=Seal(crypto,before,Entropy(binding,"restore-intent",digest));
                byte[] restored=Seal(crypto,after,Entropy(binding,"restored",digest));
                GatewayVhdMountIntentImage image=new GatewayVhdMountIntentImage(plan,grant,restore,restored);image.Encode();return image;
            }
            finally{Array.Clear(binding,0,binding.Length);Array.Clear(plain,0,plain.Length);if(before!=null)Array.Clear(before,0,before.Length);if(after!=null)Array.Clear(after,0,after.Length);}
        }
        internal byte[] Encode()
        {
            using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s,new UTF8Encoding(false,true)))
            {w.Write(Header());foreach(byte[] cipher in new byte[][]{grant,restore,restored}){CipherBounds(cipher);w.Write(cipher.Length);w.Write(cipher);}w.Flush();if(s.Length>MaximumBytes)throw new OwnerFailure("GW_VHD_IMAGE_BOUNDS");return s.ToArray();}
        }
        private static byte[] ReadCipher(BinaryReader reader)
        {int length=reader.ReadInt32();if(length<1 || length>MaximumCipherBytes || length>reader.BaseStream.Length-reader.BaseStream.Position)throw new OwnerFailure("GW_VHD_IMAGE_BOUNDS");byte[] bytes=reader.ReadBytes(length);if(bytes.Length!=length)throw new OwnerFailure("GW_VHD_IMAGE_BOUNDS");return bytes;}
        private static void CheckMarker(IImportTransitionCrypto crypto,byte[] cipher,byte[] binding,string digest,string phase)
        {
            byte[] clear=null,wanted=null;
            try{clear=Unseal(crypto,cipher,Entropy(binding,phase,digest));wanted=Marker(digest,phase);if(!GatewayImportAttemptLog.Equal(clear,wanted))throw new OwnerFailure("GW_VHD_IMAGE_AUTH");}
            finally{if(clear!=null)Array.Clear(clear,0,clear.Length);if(wanted!=null)Array.Clear(wanted,0,wanted.Length);}
        }
        internal static GatewayVhdMountIntentImage Open(byte[] image,GatewayRecord expected,string purpose,string registration,string dirId,string diskId,IImportTransitionCrypto crypto)
        {
            if(image==null || image.Length<Header().Length+15 || image.Length>MaximumBytes || expected==null || crypto==null)throw new OwnerFailure("GW_VHD_IMAGE_BOUNDS");
            byte[] binding=null,plain=null;
            try
            {
                binding=GatewayVhdMountIntentPlan.ExpectedEntropy(expected,purpose,registration,dirId,diskId);
                using(MemoryStream s=new MemoryStream((byte[])image.Clone(),false))using(BinaryReader reader=new BinaryReader(s,new UTF8Encoding(false,true)))
                {
                    byte[] header=Header();if(!GatewayImportAttemptLog.Equal(header,reader.ReadBytes(header.Length)))throw new OwnerFailure("GW_VHD_IMAGE_HEADER");
                    byte[] grant=ReadCipher(reader),restore=ReadCipher(reader),restored=ReadCipher(reader);if(s.Position!=s.Length)throw new OwnerFailure("GW_VHD_IMAGE_TRAILING");
                    plain=Unseal(crypto,grant,Entropy(binding,"grant",""));GatewayVhdMountIntentPlan plan=GatewayVhdMountIntentPlan.Decode(plain,expected,purpose);
                    if(plan.Registration!=registration || plan.DirectoryIdentity!=dirId || plan.DiskIdentity!=diskId || !GatewayImportAttemptLog.Equal(binding,plan.Entropy()))throw new OwnerFailure("GW_VHD_IMAGE_BINDING");
                    CheckMarker(crypto,restore,binding,plan.Digest,"restore-intent");CheckMarker(crypto,restored,binding,plan.Digest,"restored");
                    GatewayVhdMountIntentImage result=new GatewayVhdMountIntentImage(plan,grant,restore,restored);if(!GatewayImportAttemptLog.Equal(result.Encode(),image))throw new OwnerFailure("GW_VHD_IMAGE_ENCODING");return result;
                }
            }
            catch(OwnerFailure){throw;}catch{throw new OwnerFailure("GW_VHD_IMAGE_AUTH");}
            finally{if(binding!=null)Array.Clear(binding,0,binding.Length);if(plain!=null)Array.Clear(plain,0,plain.Length);}
        }
        internal void AssertMarker(byte[] actual,bool restored)
        {if(actual==null || !GatewayImportAttemptLog.Equal(actual,restored?this.restored:restore))throw new OwnerFailure("GW_VHD_IMAGE_MARKER");}
    }

    // One exact slot publication, not native authority or a path-based owner.
    // The slot stores this object before opening it, including thrown prefixes.
    internal sealed class GatewayVhdSlotPublication:IDisposable
    {
        private SafeFileHandle handle;private FileStream input;private byte[] expected;
        private string stage,final,originalId,name;private bool begun,ready,submitted,closed,finalObserved;
        internal bool Ready{get{return ready && !closed;}}internal bool FinalObserved{get{return finalObserved;}}
        internal string Name{get{return name;}}internal string StageName{get{return name+".stage";}}
        internal sealed class Observation
        {internal readonly string Name,Id;internal readonly byte[] Bytes;internal Observation(string name,string id,byte[] bytes){Name=name;Id=id;Bytes=bytes;}}
        internal void Prepare(string directory,string leaf,string expectedId,byte[] bytes)
        {
            if(begun || closed || (leaf!="intent" && leaf!="restore" && leaf!="restored") || String.IsNullOrEmpty(expectedId) || bytes==null || bytes.Length<1 || bytes.Length>GatewayVhdMountIntentImage.MaximumBytes)throw new OwnerFailure("GW_VHD_SLOT_PUBLICATION_ARGUMENT");
            begun=true;GatewayPath.AssertAbsolute(directory);name=leaf;stage=Path.Combine(directory,leaf+".stage");final=Path.Combine(directory,leaf);originalId=expectedId;expected=(byte[])bytes.Clone();
            // READ, share READ|DELETE denies writers but permits rename while
            // retaining the same object. Global identity remains unchanged.
            handle=GatewayStageNative.CreateFileW(stage,0x80020080,5,IntPtr.Zero,3,0x08200000,IntPtr.Zero);
            if(handle.IsInvalid)throw new OwnerFailure("GW_VHD_SLOT_PUBLICATION_HANDLE");input=new FileStream(handle,FileAccess.Read,4096,false);
            if(GatewayStageNative.Identity(handle,false)!=originalId || !GatewayImportAttemptLog.Equal(ReadHeld(),expected))throw new OwnerFailure("GW_VHD_SLOT_PUBLICATION_READBACK");ready=true;
        }
        private byte[] ReadHeld()
        {
            if(closed || input==null || input.Length!=expected.Length)throw new OwnerFailure("GW_VHD_SLOT_PUBLICATION_READBACK");
            string before=GatewayStageNative.Identity(handle,false);input.Position=0;byte[] bytes=new byte[expected.Length];int offset=0;
            while(offset<bytes.Length){int count=input.Read(bytes,offset,bytes.Length-offset);if(count<1)throw new OwnerFailure("GW_VHD_SLOT_PUBLICATION_READBACK");offset+=count;}
            if(input.ReadByte()!=-1 || input.Length!=bytes.Length || GatewayStageNative.Identity(handle,false)!=before)throw new OwnerFailure("GW_VHD_SLOT_PUBLICATION_READBACK");return bytes;
        }
        internal void AssertOriginal(string id,byte[] bytes)
        {if(!Ready || id!=originalId || !GatewayImportAttemptLog.Equal(bytes,expected))throw new OwnerFailure("GW_VHD_SLOT_PUBLICATION_READBACK");}
        internal void Move()
        {
            if(!Ready || submitted)throw new OwnerFailure("GW_VHD_SLOT_PUBLICATION_ARGUMENT");Observation before=Observe();if(before.Name!=StageName)throw new OwnerFailure("GW_VHD_SLOT_PUBLICATION_READBACK");
            submitted=true;if(!GatewayStageNative.MoveFileExW(stage,final,8))throw new OwnerFailure("GW_VHD_SLOT_ATOMIC_PUBLICATION");
        }
        private static bool Present(string path)
        {try{File.GetAttributes(path);return true;}catch(FileNotFoundException){return false;}catch(DirectoryNotFoundException){return false;}}
        internal Observation Observe()
        {
            if(!Ready)throw new OwnerFailure("GW_VHD_SLOT_PUBLICATION_ARGUMENT");bool atStage=Present(stage),atFinal=Present(final);
            if(atStage==atFinal || (atFinal && !submitted))throw new OwnerFailure("GW_VHD_SLOT_PUBLICATION_LOCATION");
            string current=GatewayStageNative.Identity(handle,false);byte[] held=ReadHeld();if(!GatewayImportAttemptLog.Equal(held,expected) || (!atFinal && current!=originalId))throw new OwnerFailure("GW_VHD_SLOT_PUBLICATION_READBACK");
            using(SafeFileHandle fresh=GatewayStageNative.CreateFileW(atFinal?final:stage,0x80020080,1,IntPtr.Zero,3,0x08200000,IntPtr.Zero))
            {
                if(fresh.IsInvalid || GatewayStageNative.Identity(fresh,false)!=current)throw new OwnerFailure("GW_VHD_SLOT_PUBLICATION_READBACK");
                using(FileStream read=new FileStream(fresh,FileAccess.Read,4096,false))
                {
                    if(read.Length!=expected.Length)throw new OwnerFailure("GW_VHD_SLOT_PUBLICATION_READBACK");byte[] bytes=new byte[expected.Length];int offset=0;
                    while(offset<bytes.Length){int count=read.Read(bytes,offset,bytes.Length-offset);if(count<1)throw new OwnerFailure("GW_VHD_SLOT_PUBLICATION_READBACK");offset+=count;}
                    if(read.ReadByte()!=-1 || GatewayStageNative.Identity(fresh,false)!=current || GatewayStageNative.Identity(handle,false)!=current || !GatewayImportAttemptLog.Equal(bytes,expected))throw new OwnerFailure("GW_VHD_SLOT_PUBLICATION_READBACK");
                    finalObserved=atFinal;return new Observation(atFinal?name:StageName,current,bytes);
                }
            }
        }
        public void Dispose(){if(closed)return;if(input!=null){input.Dispose();input=null;}if(handle!=null){handle.Dispose();handle=null;}closed=true;}
    }
    internal sealed class NativeGatewayVhdMountIntent:IDisposable
    {
        internal static string Root {get{return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"HyperWatch-HostHelper","gateway-vhd-mount");}}
        private static readonly string[] Names={"lock","intent","restore","restored","intent.stage","restore.stage","restored.stage"};
        private sealed class Leaf {internal string Id;internal byte[] Bytes;}
        private readonly object gate=new object();private readonly Dictionary<string,Leaf> leaves=new Dictionary<string,Leaf>(StringComparer.Ordinal);
        private GatewayPathCustody ancestor,directoryCustody;private SafeFileHandle directory,reservation;private string path,directoryId,lockId;
        private GatewayVhdMountIntentImage image;private bool closed,recovery,beginComplete,unapplied;private GatewayVhdSlotPublication publication;
        internal GatewayVhdMountIntentImage Image {get{lock(gate){Check();if(image==null)throw new OwnerFailure("GW_VHD_SLOT_NO_INTENT");return image;}}}
        internal GatewayVhdMountIntentPlan Plan {get{return Image.Plan;}}
        internal bool HasIntent {get{lock(gate){Check();return leaves.ContainsKey("intent");}}}
        internal bool HasUnpublishedStage {get{lock(gate){Check();return leaves.ContainsKey("intent.stage") || leaves.ContainsKey("restore.stage") || leaves.ContainsKey("restored.stage");}}}
        [DllImport("kernel32.dll",SetLastError=true)]private static extern bool SetFileInformationByHandle(SafeFileHandle h,int kind,ref GatewayRetirementDisposition info,uint size);
        internal NativeGatewayVhdMountIntent(){}
        private static void Helper(){new NativeOwnerPlatform().AssertHelper();}
        private static void Fence(Action fence){if(fence==null)throw new OwnerFailure("GW_VHD_SLOT_FENCE");Helper();fence();Helper();}
        private static void Current(string commit,string tree){GatewayBuildIdentity build=GatewayBuildIdentity.Current();if(build.Commit!=commit || build.Tree!=tree)throw new OwnerFailure("GW_VHD_SLOT_SOURCE");}
        private static bool Present(string name)
        {try{File.GetAttributes(name);return true;}catch(FileNotFoundException){return false;}catch(DirectoryNotFoundException){return false;}}
        private static void Acl(string name,bool dir)
        {
            FileSystemSecurity value=dir?(FileSystemSecurity)Directory.GetAccessControl(name,AccessControlSections.Owner|AccessControlSections.Access):File.GetAccessControl(name,AccessControlSections.Owner|AccessControlSections.Access);
            byte[] bytes=value.GetSecurityDescriptorBinaryForm();GatewayPathCustody.AssertPrivate(bytes,dir);
            if((new RawSecurityDescriptor(bytes,0).ControlFlags&ControlFlags.DiscretionaryAclProtected)==0)throw new OwnerFailure("GW_VHD_SLOT_PRIVATE_ACL");
        }
        private static void MakeDirectory(string name,Action fence)
        {GatewayStageNative.WithSecurity(true,delegate(WorkerNative.SecurityAttributes a){Fence(fence);if(!GatewayStageNative.CreateDirectoryW(name,ref a))throw new OwnerFailure("GW_VHD_SLOT_CREATE_DIRECTORY");return true;});}
        private void Begin(string installation,bool create,Action forward)
        {
            Helper();GatewayImportAttemptPlan.Uuid(installation);string parent=Path.GetDirectoryName(Root);
            ancestor=new GatewayPathCustody(parent,true,true);
            if(!Present(Root)){if(!create)throw new OwnerFailure("GW_VHD_SLOT_ROOT_ABSENT");MakeDirectory(Root,forward);}
            Acl(Root,true);path=Path.Combine(Root,installation);GatewayPath.AssertAbsolute(path);
            if(!Present(path)){if(!create)throw new OwnerFailure("GW_VHD_SLOT_INSTALL_ABSENT");MakeDirectory(path,forward);}
            directoryCustody=new GatewayPathCustody(path,true,true);directory=GatewayStageNative.CreateFileW(path,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
            if(directory.IsInvalid)throw new OwnerFailure("GW_VHD_SLOT_DIRECTORY");directoryId=GatewayStageNative.Identity(directory,true);Acl(path,true);
            string lockPath=Path.Combine(path,"lock");
            if(Present(lockPath))reservation=GatewayStageNative.CreateFileW(lockPath,0xc0020080,0,IntPtr.Zero,3,0x08200000,IntPtr.Zero);
            else {if(!create)throw new OwnerFailure("GW_VHD_SLOT_LOCK_ABSENT");Fence(forward);reservation=GatewayStageNative.NewFile(lockPath);}
            if(reservation.IsInvalid)throw new OwnerFailure("GW_VHD_SLOT_LIVE_OR_LOCK_DENIED");lockId=GatewayStageNative.Identity(reservation,false);Acl(lockPath,false);
            WorkerNative.FileInformation info;if(!GatewayStageNative.GetFileInformationByHandle(reservation,out info) || info.SizeHigh!=0 || info.SizeLow!=0)throw new OwnerFailure("GW_VHD_SLOT_LOCK_FORMAT");
            CaptureNamespace();Check();beginComplete=true;
        }
        private string[] Namespace()
        {
            List<string> found=new List<string>();foreach(string entry in Directory.EnumerateFileSystemEntries(path))
            {string name=Path.GetFileName(entry);if(found.Count>=Names.Length || Array.IndexOf(Names,name)<0 || found.Contains(name) || !String.Equals(entry,Path.Combine(path,name),StringComparison.Ordinal))throw new OwnerFailure("GW_VHD_SLOT_NAMESPACE");found.Add(name);}
            if(!found.Contains("lock"))throw new OwnerFailure("GW_VHD_SLOT_LOCK_ABSENT");return found.ToArray();
        }
        private Leaf Read(string name)
        {
            string leaf=Path.Combine(path,name);using(SafeFileHandle h=GatewayStageNative.CreateFileW(leaf,0x80020080,1,IntPtr.Zero,3,0x08200000,IntPtr.Zero))
            {
                if(h.IsInvalid)throw new OwnerFailure("GW_VHD_SLOT_READ");string id=GatewayStageNative.Identity(h,false);Acl(leaf,false);
                using(FileStream input=new FileStream(h,FileAccess.Read,4096,false))
                {if(input.Length<0 || input.Length>GatewayVhdMountIntentImage.MaximumBytes)throw new OwnerFailure("GW_VHD_SLOT_BOUNDS");byte[] bytes=new byte[(int)input.Length];int offset=0;while(offset<bytes.Length){int n=input.Read(bytes,offset,bytes.Length-offset);if(n<1)throw new OwnerFailure("GW_VHD_SLOT_READBACK");offset+=n;}if(input.ReadByte()!=-1 || input.Length!=bytes.Length || GatewayStageNative.Identity(h,false)!=id)throw new OwnerFailure("GW_VHD_SLOT_DRIFT");return new Leaf{Id=id,Bytes=bytes};}
            }
        }
        private void ObservePublication()
        {
            if(publication==null)return;
            // A partial Prepare cannot have submitted rename. Close only that
            // reader, then ordinary exact namespace checks remain decisive.
            if(!publication.Ready){publication.Dispose();publication=null;return;}
            GatewayVhdSlotPublication.Observation observed=publication.Observe();Leaf actual=Read(observed.Name);
            if(actual.Id!=observed.Id || !GatewayImportAttemptLog.Equal(actual.Bytes,observed.Bytes))throw new OwnerFailure("GW_VHD_SLOT_PUBLICATION_READBACK");
            Leaf cached;if(observed.Name==publication.StageName){if(!leaves.TryGetValue(publication.StageName,out cached))throw new OwnerFailure("GW_VHD_SLOT_NAMESPACE_DRIFT");publication.AssertOriginal(cached.Id,cached.Bytes);}
            else
            {
                if(leaves.TryGetValue(publication.StageName,out cached)){publication.AssertOriginal(cached.Id,cached.Bytes);leaves.Remove(publication.StageName);leaves.Add(publication.Name,actual);}
                else if(!leaves.TryGetValue(publication.Name,out cached) || cached.Id!=actual.Id || !GatewayImportAttemptLog.Equal(cached.Bytes,actual.Bytes))throw new OwnerFailure("GW_VHD_SLOT_DRIFT");
            }
        }
        private void CaptureNamespace(){foreach(string name in Namespace())if(name!="lock")leaves.Add(name,Read(name));}
        internal void Check()
        {
            lock(gate)
            {
                Helper();if(closed || directory==null || reservation==null || directory.IsInvalid || reservation.IsInvalid)throw new OwnerFailure("GW_VHD_SLOT_CLOSED");
                if(GatewayStageNative.Identity(directory,true)!=directoryId || GatewayStageNative.Identity(reservation,false)!=lockId)throw new OwnerFailure("GW_VHD_SLOT_IDENTITY");
                using(SafeFileHandle fresh=GatewayStageNative.CreateFileW(path,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero))if(fresh.IsInvalid || GatewayStageNative.Identity(fresh,true)!=directoryId)throw new OwnerFailure("GW_VHD_SLOT_DIRECTORY_DRIFT");
                Acl(Root,true);Acl(path,true);Acl(Path.Combine(path,"lock"),false);ObservePublication();
                string[] names=Namespace();if(names.Length!=leaves.Count+1)throw new OwnerFailure("GW_VHD_SLOT_NAMESPACE_DRIFT");
                foreach(string name in names){if(name=="lock")continue;Leaf wanted;if(!leaves.TryGetValue(name,out wanted))throw new OwnerFailure("GW_VHD_SLOT_NAMESPACE_DRIFT");Leaf actual=Read(name);if(actual.Id!=wanted.Id || !GatewayImportAttemptLog.Equal(actual.Bytes,wanted.Bytes))throw new OwnerFailure("GW_VHD_SLOT_DRIFT");}
                if(image!=null && leaves.ContainsKey("intent")){if(!GatewayImportAttemptLog.Equal(image.Encode(),leaves["intent"].Bytes))throw new OwnerFailure("GW_VHD_SLOT_INTENT_DRIFT");if(leaves.ContainsKey("restore"))image.AssertMarker(leaves["restore"].Bytes,false);if(leaves.ContainsKey("restored"))image.AssertMarker(leaves["restored"].Bytes,true);}
                if(publication!=null && publication.FinalObserved){publication.Dispose();publication=null;}
            }
        }
        internal void Prepare(GatewayVhdMountIntentPlan plan,IImportTransitionCrypto crypto,Action forwardFence)
        {
            if(plan==null || crypto==null || image!=null || beginComplete || closed)throw new OwnerFailure("GW_VHD_SLOT_ARGUMENT");Fence(forwardFence);Current(plan.SourceCommit,plan.SourceTree);
            // The platform already owns this object. Every thrown publication
            // prefix retains its handles and presealed image for stopped cleanup.
            image=GatewayVhdMountIntentImage.Prepare(plan,crypto);Begin(plan.InstallationId,true,forwardFence);
            if(leaves.Count!=0)throw new OwnerFailure("GW_VHD_SLOT_PENDING_NO_REPLAY");Publish("intent",image.Encode(),forwardFence);Check();
        }
        internal bool ReconcileUnappliedPreparation(Action stoppedCanonicalFence)
        {
            lock(gate)
            {
                Fence(stoppedCanonicalFence);
                // Publication is reachable only after Begin's exact namespace
                // and exclusive reservation have completed. No grant was made.
                if(!beginComplete)return false;
                ObservePublication();Dictionary<string,Leaf> previous=new Dictionary<string,Leaf>(leaves,StringComparer.Ordinal);leaves.Clear();CaptureNamespace();
                foreach(KeyValuePair<string,Leaf> old in previous)
                {
                    Leaf now;if(leaves.TryGetValue(old.Key,out now)){if(now.Id!=old.Value.Id || !GatewayImportAttemptLog.Equal(now.Bytes,old.Value.Bytes))throw new OwnerFailure("GW_VHD_SLOT_DRIFT");}
                    else if(!old.Key.EndsWith(".stage",StringComparison.Ordinal) || !leaves.TryGetValue(old.Key.Substring(0,old.Key.Length-6),out now) || now.Id!=old.Value.Id || !GatewayImportAttemptLog.Equal(now.Bytes,old.Value.Bytes))throw new OwnerFailure("GW_VHD_SLOT_DRIFT");
                }
                Check();Fence(stoppedCanonicalFence);if(publication!=null){publication.Dispose();publication=null;}unapplied=!leaves.ContainsKey("intent");return true;
            }
        }
        private static void AssertPriorHelperGone(GatewayVhdMountIntentPlan plan)
        {
            Process old=null;try{try{old=Process.GetProcessById(plan.HelperProcessId);}catch(ArgumentException){return;}
                if(old.HasExited)return;long born=old.StartTime.ToUniversalTime().Ticks;if(born==plan.HelperStartedUtcTicks)throw new OwnerFailure("GW_VHD_SLOT_RECORDED_HELPER_LIVE");
            }catch(OwnerFailure){throw;}catch{throw new OwnerFailure("GW_VHD_SLOT_HELPER_DEATH_UNPROVED");}finally{if(old!=null)old.Dispose();}
        }
        internal static NativeGatewayVhdMountIntent OpenRecovery(GatewayRecord actual,string expectedPurpose,string registration,string dirId,string diskId)
        {
            Helper();if(actual==null)throw new OwnerFailure("GW_VHD_SLOT_ARGUMENT");actual.Validate();Current(actual.SourceCommit,actual.SourceTree);
            if(expectedPurpose!="runtime" && expectedPurpose!="initialize")throw new OwnerFailure("GW_VHD_INTENT_PURPOSE");GatewayImportAttemptPlan.Uuid(actual.InstallationId);
            // No missing-parent/denied exception is converted to successful
            // owned-state proof. Absence here merely supplies no recovery slot.
            string parent=Path.GetDirectoryName(Root);using(new GatewayPathCustody(parent,true,true)){if(!Present(Root))return null;using(new GatewayPathCustody(Root,true,true)){string installedPath=Path.Combine(Root,actual.InstallationId);if(!Present(installedPath))return null;using(new GatewayPathCustody(installedPath,true,true)){using(IEnumerator<string> entries=Directory.EnumerateFileSystemEntries(installedPath).GetEnumerator()){if(!entries.MoveNext())return null;}}}}
            NativeGatewayVhdMountIntent slot=new NativeGatewayVhdMountIntent();slot.recovery=true;
            try
            {
                slot.Begin(actual.InstallationId,false,null);
                if(!slot.leaves.ContainsKey("intent"))
                {if(slot.leaves.ContainsKey("restore") || slot.leaves.ContainsKey("restored"))throw new OwnerFailure("GW_VHD_SLOT_MARKER_WITHOUT_INTENT");if(slot.leaves.Count==0){slot.Dispose();return null;}return slot;}
                slot.image=GatewayVhdMountIntentImage.Open(slot.leaves["intent"].Bytes,actual,expectedPurpose,registration,dirId,diskId,new NativeImportTransitionCrypto());
                AssertPriorHelperGone(slot.image.Plan);slot.Check();return slot;
            }
            catch{slot.Dispose();throw;}
        }
        private void Publish(string name,byte[] expected,Action fence)
        {
            Check();if(name!="intent" && name!="restore" && name!="restored")throw new OwnerFailure("GW_VHD_SLOT_LEAF");
            if(expected==null || expected.Length<1 || expected.Length>GatewayVhdMountIntentImage.MaximumBytes)throw new OwnerFailure("GW_VHD_SLOT_BOUNDS");
            if(leaves.ContainsKey(name)){if(!GatewayImportAttemptLog.Equal(leaves[name].Bytes,expected))throw new OwnerFailure("GW_VHD_SLOT_PUBLISHED_BYTES");return;}
            string stage=name+".stage";if(leaves.ContainsKey(stage))
            {
                if(image==null || !leaves.ContainsKey("intent"))throw new OwnerFailure("GW_VHD_SLOT_UNPUBLISHED_NO_AUTHORITY");
                // A failed marker publication can retain its original stage
                // reader. Re-prove that exact stage under the applicable safety
                // fence before closing it for the existing exclusive deletion.
                Check();Fence(fence);if(publication!=null){if(publication.StageName!=stage || publication.FinalObserved)throw new OwnerFailure("GW_VHD_SLOT_PUBLICATION_PENDING");publication.Dispose();publication=null;}
                Delete(stage,fence);
            }
            Fence(fence);string stagePath=Path.Combine(path,stage),finalPath=Path.Combine(path,name);byte[] bytes=(byte[])expected.Clone();
            using(NativeGatewayStageFile writer=new NativeGatewayStageFile(stagePath))
            {writer.Output.Write(bytes,0,bytes.Length);writer.FlushAndCheck(bytes.Length);writer.Output.Position=0;byte[] check=new byte[bytes.Length];int offset=0;while(offset<check.Length){int n=writer.Output.Read(check,offset,check.Length-offset);if(n<1)throw new OwnerFailure("GW_VHD_SLOT_STAGE_READBACK");offset+=n;}if(writer.Output.ReadByte()!=-1 || !GatewayImportAttemptLog.Equal(check,bytes))throw new OwnerFailure("GW_VHD_SLOT_STAGE_READBACK");}
            Leaf staged=Read(stage);if(!GatewayImportAttemptLog.Equal(staged.Bytes,bytes))throw new OwnerFailure("GW_VHD_SLOT_STAGE_READBACK");leaves.Add(stage,staged);Check();Fence(fence);
            if(publication!=null)throw new OwnerFailure("GW_VHD_SLOT_PUBLICATION_PENDING");publication=new GatewayVhdSlotPublication();publication.Prepare(path,name,staged.Id,bytes);publication.Move();
            ObservePublication();Check();Fence(fence);
        }
        private void Delete(string name,Action fence)
        {
            Check();Leaf wanted;if(name=="lock" || !leaves.TryGetValue(name,out wanted))throw new OwnerFailure("GW_VHD_SLOT_DELETE_BINDING");Fence(fence);
            string target=Path.Combine(path,name);using(SafeFileHandle h=GatewayStageNative.CreateFileW(target,0x80030080,0,IntPtr.Zero,3,0x08200000,IntPtr.Zero))
            {
                if(h.IsInvalid || GatewayStageNative.Identity(h,false)!=wanted.Id)throw new OwnerFailure("GW_VHD_SLOT_DELETE_IDENTITY");Acl(target,false);
                using(FileStream input=new FileStream(h,FileAccess.Read,1,false))
                {if(input.Length!=wanted.Bytes.Length)throw new OwnerFailure("GW_VHD_SLOT_DELETE_DRIFT");byte[] bytes=new byte[wanted.Bytes.Length];int offset=0;while(offset<bytes.Length){int n=input.Read(bytes,offset,bytes.Length-offset);if(n<1)throw new OwnerFailure("GW_VHD_SLOT_DELETE_DRIFT");offset+=n;}if(input.ReadByte()!=-1 || !GatewayImportAttemptLog.Equal(bytes,wanted.Bytes) || GatewayStageNative.Identity(h,false)!=wanted.Id)throw new OwnerFailure("GW_VHD_SLOT_DELETE_DRIFT");GatewayRetirementDisposition disposition=new GatewayRetirementDisposition{Delete=1};if(!SetFileInformationByHandle(h,4,ref disposition,(uint)Marshal.SizeOf(typeof(GatewayRetirementDisposition))))throw new OwnerFailure("GW_VHD_SLOT_DELETE_DISPOSITION");}
            }
            if(Present(target))throw new OwnerFailure("GW_VHD_SLOT_DELETE_ABSENCE_UNCONFIRMED");leaves.Remove(name);Check();Fence(fence);
        }
        internal void BeforeRestore(Action safetyFence)
        {lock(gate){Check();if(image==null || !leaves.ContainsKey("intent"))throw new OwnerFailure("GW_VHD_SLOT_NO_INTENT");Fence(safetyFence);Publish("restore",image.RestoreMarker,safetyFence);}}
        internal void RecordRestored(Action safetyFence)
        {lock(gate){Check();if(image==null || !leaves.ContainsKey("restore"))throw new OwnerFailure("GW_VHD_SLOT_RESTORE_INTENT_REQUIRED");image.AssertMarker(leaves["restore"].Bytes,false);Fence(safetyFence);Publish("restored",image.RestoredMarker,safetyFence);}}
        internal void Consume(Action safetyFence)
        {
            lock(gate){Check();if(image==null || !leaves.ContainsKey("intent") || !leaves.ContainsKey("restore") || !leaves.ContainsKey("restored"))throw new OwnerFailure("GW_VHD_SLOT_RESTORED_PROOF_REQUIRED");image.AssertMarker(leaves["restore"].Bytes,false);image.AssertMarker(leaves["restored"].Bytes,true);Fence(safetyFence);
                foreach(string name in new string[]{"restored","restore","restored.stage","restore.stage","intent.stage"})if(leaves.ContainsKey(name))Delete(name,safetyFence);
                Delete("intent",safetyFence);if(leaves.Count!=0)throw new OwnerFailure("GW_VHD_SLOT_CONSUMPTION_UNCONFIRMED");}
        }
        internal void DiscardUnpublished(Action stoppedCanonicalFence)
        {lock(gate){Check();if((!recovery && !unapplied) || (image!=null && !unapplied) || leaves.ContainsKey("intent") || leaves.ContainsKey("restore") || leaves.ContainsKey("restored"))throw new OwnerFailure("GW_VHD_SLOT_UNPUBLISHED_ONLY");Fence(stoppedCanonicalFence);foreach(string name in new string[]{"restored.stage","restore.stage","intent.stage"})if(leaves.ContainsKey(name))Delete(name,stoppedCanonicalFence);if(leaves.Count!=0)throw new OwnerFailure("GW_VHD_SLOT_UNPUBLISHED_DISCARD_UNCONFIRMED");}}
        internal static void AssertSettledForArchive(string installation)
        {
            // Removal's separately authenticated stopped/archive claim is the
            // caller. A pending obligation can never be archived as settled.
            using(NativeGatewayVhdMountIntent held=new NativeGatewayVhdMountIntent())
            {held.Begin(installation,false,null);if(held.leaves.Count!=0)throw new OwnerFailure("GW_VHD_SLOT_PENDING_ARCHIVE_REFUSED");held.Check();}
        }
        public void Dispose()
        {lock(gate){if(closed)return;if(publication!=null){publication.Dispose();publication=null;}if(reservation!=null){reservation.Dispose();reservation=null;}if(directory!=null){directory.Dispose();directory=null;}if(directoryCustody!=null){directoryCustody.Dispose();directoryCustody=null;}if(ancestor!=null){ancestor.Dispose();ancestor=null;}closed=true;}}
    }

    internal static class GatewayVhdAclPolicy
    {
        internal static byte[] Security(string owner)
        {RawSecurityDescriptor raw=new RawSecurityDescriptor("O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019f;;;"+owner+")");byte[] bytes=new byte[raw.BinaryLength];raw.GetBinaryForm(bytes,0);return bytes;}
        internal static string Hash(byte[] bytes,string owner)
        {
            RawSecurityDescriptor raw;try{raw=new RawSecurityDescriptor(bytes,0);}catch{throw new OwnerFailure("GW_HARDENING_ACL");}
            ControlFlags required=ControlFlags.DiscretionaryAclPresent|ControlFlags.DiscretionaryAclProtected;
            ControlFlags allowed=required|ControlFlags.SelfRelative|ControlFlags.DiscretionaryAclAutoInherited;
            if(raw.Owner==null || raw.Owner.Value!="S-1-5-18" || raw.Group==null || raw.Group.Value!="S-1-5-18" || raw.DiscretionaryAcl==null || raw.DiscretionaryAcl.Count!=3 || raw.DiscretionaryAcl.Revision!=2 ||
               (raw.ControlFlags&required)!=required || (raw.ControlFlags&~allowed)!=0)throw new OwnerFailure("GW_HARDENING_ACL");
            System.Collections.Generic.HashSet<string> seen=new System.Collections.Generic.HashSet<string>(StringComparer.Ordinal);
            foreach(GenericAce item in raw.DiscretionaryAcl)
            {
                CommonAce ace=item as CommonAce;
                if(ace==null || ace.IsCallback || ace.AceQualifier!=AceQualifier.AccessAllowed || ace.AceFlags!=AceFlags.None)throw new OwnerFailure("GW_HARDENING_ACL");
                string sid=ace.SecurityIdentifier.Value;
                if((sid!="S-1-5-18" && sid!="S-1-5-32-544" && sid!=owner) || !seen.Add(sid) || ace.AccessMask!=(sid==owner?0x12019f:0x1f01ff))throw new OwnerFailure("GW_HARDENING_ACL");
            }
            return GatewayImportAttemptPlan.Hash(Security(owner));
        }
        internal static string AssertPinned(byte[] bytes,string owner,string expectedPolicy,string measured)
        {string policy=Hash(bytes,owner);if(policy!=expectedPolicy || GatewayImportAttemptPlan.Hash(bytes)!=measured)throw new OwnerFailure("GW_HARDENING_ACL_DRIFT");return policy;}
    }
    internal static class GatewayRetainedRawRegistration
    {
        private static WslRegistrationFacts Copy(WslRegistrationFacts f)
        {if(f==null)throw new OwnerFailure("GW_HARDENING_REGISTRY");return new WslRegistrationFacts{OwnerSid=f.OwnerSid,Registration=f.Registration,Name=f.Name,BasePath=f.BasePath,VhdName=f.VhdName,PackageFamily=f.PackageFamily,Version=f.Version,DefaultUid=f.DefaultUid,Flags=f.Flags,State=f.State};}
        private static void Same(WslRegistrationFacts a,WslRegistrationFacts b)
        {if(a.OwnerSid!=b.OwnerSid || a.Registration!=b.Registration || a.Name!=b.Name || !String.Equals(a.BasePath,b.BasePath,StringComparison.OrdinalIgnoreCase) || a.VhdName!=b.VhdName || a.PackageFamily!=b.PackageFamily || a.Version!=b.Version || a.DefaultUid!=b.DefaultUid || a.Flags!=b.Flags || a.State!=b.State)throw new OwnerFailure("GW_HARDENING_REGISTRY_DRIFT");}
        internal static WslRegistrationFacts Read(GatewayRecord pending,Func<WslRegistrationFacts> retained,Func<WslRegistrationFacts> fresh)
        {
            if(pending==null || retained==null || fresh==null)throw new OwnerFailure("GW_HARDENING_REGISTRY");GatewayImportNamespacePlan plan=new GatewayImportNamespacePlan(pending.Copy());
            WslRegistrationFacts first=Copy(retained());plan.AssertRaw(first,first.Registration);WslRegistrationFacts current=Copy(fresh());plan.AssertRaw(current,current.Registration);Same(first,current);
            WslRegistrationFacts last=Copy(retained());plan.AssertRaw(last,last.Registration);Same(first,last);return last;
        }
    }
    internal sealed class GatewayHardeningDeadline
    {
        private readonly Func<long> clock;private readonly Func<bool> running;private readonly long start;private long last;
        internal GatewayHardeningDeadline(Func<long> elapsed,Func<bool> isRunning)
        {if(elapsed==null || isRunning==null)throw new OwnerFailure("GW_HARDENING_CLOCK");clock=elapsed;running=isRunning;start=last=clock();if(start<0 || !running())throw new OwnerFailure("GW_HARDENING_CLOCK");}
        internal void Check()
        {long now=clock();if(!running() || now<last || now-start>=5000)throw new OwnerFailure("GW_HARDENING_EXPIRED");last=now;}
    }
    // Copied evidence only, not permission to change a VHD. The native backend
    // must retain the exact session, source, registry and file handles.
    internal sealed class GatewayRawImportSnapshot
    {
        internal readonly string Registration,Storage,Disk,StorageAcl,BeforeAcl,AfterAcl,Digest;
        internal GatewayRawImportSnapshot(GatewayRecord pending,WslRegistrationFacts raw,string storage,string disk,string storageAcl,string beforeAcl,string afterAcl)
        {
            if(pending==null || raw==null)throw new OwnerFailure("GW_HARDENING_SNAPSHOT");GatewayRecord owned=pending.Copy();new GatewayImportNamespacePlan(owned).AssertRaw(raw,raw.Registration);
            if(raw.State!=1)throw new OwnerFailure("GW_HARDENING_RUNNING");GatewayObjectIdentity.Assert(storage);GatewayObjectIdentity.Assert(disk);
            if(storage.Substring(0,8)!=disk.Substring(0,8) || storage.Substring(0,26)==disk.Substring(0,26))throw new OwnerFailure("GW_HARDENING_IDENTITY");
            foreach(string hash in new string[]{storageAcl,beforeAcl,afterAcl})GatewayBundleManifest.Digest(hash);
            Registration=raw.Registration;Storage=storage;Disk=disk;StorageAcl=storageAcl;BeforeAcl=beforeAcl;AfterAcl=afterAcl;
            using(MemoryStream bytes=new MemoryStream())using(BinaryWriter writer=new BinaryWriter(bytes))
            {
                foreach(string text in new string[]{new GatewayImportAttemptPlan(owned).RecordSha256,raw.OwnerSid,raw.Registration,raw.Name,raw.BasePath,raw.VhdName,raw.PackageFamily,storage,disk,storageAcl,beforeAcl,afterAcl})writer.Write(text);
                writer.Write(raw.Version);writer.Write(raw.DefaultUid);writer.Write(raw.Flags);writer.Write(raw.State);writer.Flush();Digest=GatewayImportAttemptPlan.Hash(bytes.ToArray());
            }
        }
        internal void AssertSame(GatewayRawImportSnapshot fresh){if(fresh==null || fresh.Digest!=Digest)throw new OwnerFailure("GW_HARDENING_DRIFT");}
    }
    internal interface IImportHardeningBackend
    {
        void AssertCompletedImport();void ConfirmStopped();void Fence();GatewayRawImportSnapshot CaptureRaw();
        void RecordRaw(GatewayRawImportSnapshot raw);void BeforeHardening(GatewayRawImportSnapshot raw);
        void AssertRaw(GatewayRawImportSnapshot raw);void Apply(GatewayRawImportSnapshot raw,GatewayHardeningDeadline age);
        string ReadHardened(GatewayRawImportSnapshot raw);void RecordHardened(GatewayRawImportSnapshot raw,string measured);
    }
    internal sealed class GatewayImportHardeningStep
    {
        private bool used;
        internal void Run(IImportHardeningBackend backend,Func<long> clock,Func<bool> running)
        {
            if(used)throw new OwnerFailure("GW_HARDENING_USED");used=true;
            if(backend==null)throw new OwnerFailure("GW_HARDENING_ARGUMENT");
            backend.AssertCompletedImport();backend.ConfirmStopped();
            // Freshness starts after independent stop, before any source,
            // registry, VHD or journal work that could age that proof.
            GatewayHardeningDeadline age=new GatewayHardeningDeadline(clock,running);
            backend.Fence();age.Check();GatewayRawImportSnapshot raw=backend.CaptureRaw();age.Check();
            if(raw==null)throw new OwnerFailure("GW_HARDENING_SNAPSHOT");backend.RecordRaw(raw);age.Check();
            backend.BeforeHardening(raw);age.Check();backend.AssertRaw(raw);age.Check();backend.Apply(raw,age);age.Check();
            backend.Fence();age.Check();string measured=backend.ReadHardened(raw);age.Check();
            if(measured!=raw.AfterAcl)throw new OwnerFailure("GW_HARDENING_ACL");backend.RecordHardened(raw,measured);age.Check();backend.Fence();age.Check();
        }
    }
    public sealed partial class OwnerContext
    {
        internal sealed partial class NativeImportSession
        {
            private NativeWslRegistration rawRegistration;
            private void CloseRawRegistration(){if(rawRegistration!=null){rawRegistration.Dispose();rawRegistration=null;}}
            private GatewayImportHardeningStep hardening;private bool hardened;private GatewayRawImportSnapshot hardenedSnapshot;
            private void AssertHardenedStorage(){lifecycle.AssertForward();if(!hardened || hardenedSnapshot==null)throw new OwnerFailure("GW_HARDENING_INCOMPLETE");safety.Check();FenceSources();storage.AssertHardened(hardenedSnapshot);}
            internal void HardenStorage()
            {
                using(ForwardWork())lock(admission)
                {
                    if(closed || current!=this || context==null || hardening!=null)throw new OwnerFailure("GW_HARDENING_SESSION");
                    lock(context.sync)
                    {
                        lifecycle.AssertForward();hardening=new GatewayImportHardeningStep();
                        try{Stopwatch clock=Stopwatch.StartNew();Hardening operation=new Hardening(this);hardening.Run(operation,delegate{return clock.ElapsedMilliseconds;},delegate{return clock.IsRunning;});hardenedSnapshot=operation.Observed;hardened=true;}
                        catch(Exception failure){GatewayNativeEvidence.WriteFailure("harden",failure);lifecycle.PreparationFailed();hardened=false;hardenedSnapshot=null;throw new NativeImportRecoveryRequired(this);}
                    }
                }
            }
            private sealed class Hardening : IImportHardeningBackend
            {
                private readonly NativeImportSession session;private GatewayRawImportSnapshot observed;
                internal GatewayRawImportSnapshot Observed{get{if(observed==null)throw new OwnerFailure("GW_HARDENING_SNAPSHOT");return observed;}}
                internal Hardening(NativeImportSession actual){session=actual;}
                public void AssertCompletedImport()
                {if(session.client==null || !session.client.Completed || session.context==null || session.context.Closed)throw new OwnerFailure("GW_HARDENING_IMPORT_INCOMPLETE");}
                public void ConfirmStopped(){session.process.ConfirmLinuxStopped();}
                public void Fence(){session.safety.Check();session.FenceSources();session.storage.Check();if(session.rawRegistration!=null)session.rawRegistration.Read();}
                private WslRegistrationFacts Registration(){if(session.rawRegistration==null)throw new OwnerFailure("GW_HARDENING_REGISTRY");return GatewayRetainedRawRegistration.Read(session.pending,session.rawRegistration.Read,delegate{return NativeWslRegistration.ReadPendingImportRegistration(session.pending);});}
                public GatewayRawImportSnapshot CaptureRaw()
                {Fence();WslRegistrationFacts discovered=NativeWslRegistration.ReadPendingImportRegistration(session.pending);session.rawRegistration=NativeWslRegistration.PrepareRetained(session.pending.Binding(),discovered.Registration);session.rawRegistration.OpenRetained();WslRegistrationFacts raw=Registration();session.storage.CaptureDisk();observed=session.storage.RawSnapshot(raw);return observed;}
                public void RecordRaw(GatewayRawImportSnapshot raw)
                {Fence();raw.AssertSame(session.storage.RawSnapshot(Registration()));session.history.RecordRawRegistration(raw.Registration,raw.Disk,raw.BeforeAcl);}
                public void BeforeHardening(GatewayRawImportSnapshot raw){Fence();session.history.BeforeStorageHardening(raw.AfterAcl);}
                public void AssertRaw(GatewayRawImportSnapshot raw)
                {Fence();GatewayProvision.AssertNoOwnerProcesses(session.pending.OwnerSid);raw.AssertSame(session.storage.RawSnapshot(Registration()));}
                public void Apply(GatewayRawImportSnapshot raw,GatewayHardeningDeadline age)
                {AssertRaw(raw);age.Check();session.storage.HardenDisk(raw,age);}
                public string ReadHardened(GatewayRawImportSnapshot raw)
                {
                    Fence();WslRegistrationFacts actual=Registration();
                    raw.AssertSame(session.storage.SnapshotMetadata(actual));
                    return session.storage.AssertHardened(raw);
                }
                public void RecordHardened(GatewayRawImportSnapshot raw,string measured)
                {Fence();raw.AssertSame(session.storage.SnapshotMetadata(Registration()));if(session.storage.AssertHardened(raw)!=measured)throw new OwnerFailure("GW_HARDENING_DRIFT");session.history.RecordStorageHardened(measured);raw.AssertSame(session.storage.SnapshotMetadata(Registration()));if(session.storage.AssertHardened(raw)!=measured)throw new OwnerFailure("GW_HARDENING_DRIFT");}
            }
        }
    }
    public sealed partial class OwnerContext
    {
      internal sealed partial class NativeImportSession
      {
       private sealed partial class NativeImportStorage
       {
        [DllImport("advapi32.dll")]private static extern uint SetSecurityInfo(SafeFileHandle file,int objectType,uint information,IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl);
        private SafeFileHandle disk;private string diskIdentity,beforeAcl,afterAclMeasured;private bool diskCaptureUsed,diskHardenAttempted;
        private byte[] HeldAcl()
        {
            // Both the leaf and ancestry forbid rename/delete while this
            // named readback is used; independent fresh file-ID checks surround it.
            CheckDisk();byte[] bytes=File.GetAccessControl(Path.Combine(path,"ext4.vhdx"),AccessControlSections.Owner|AccessControlSections.Group|AccessControlSections.Access).GetSecurityDescriptorBinaryForm();CheckDisk();return bytes;
        }
        private byte[] TargetDiskSecurity(){return GatewayVhdAclPolicy.Security(pending.OwnerSid);}
        internal void CaptureDisk()
        {
            if(diskCaptureUsed || closed)throw new OwnerFailure("GW_HARDENING_DISK_USED");diskCaptureUsed=true;Check();
            disk=GatewayStageNative.CreateFileW(Path.Combine(path,"ext4.vhdx"),0xE0080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
            if(disk.IsInvalid)throw new OwnerFailure("GW_HARDENING_DISK_HANDLE");diskIdentity=GatewayStageNative.Identity(disk,false);
            byte[] acl=HeldAcl();RawSecurityDescriptor raw=new RawSecurityDescriptor(acl,0);
            if(raw.Owner==null || (raw.Owner.Value!=pending.OwnerSid && raw.Owner.Value!="S-1-5-18" && raw.Owner.Value!="S-1-5-32-544") || raw.DiscretionaryAcl==null)throw new OwnerFailure("GW_HARDENING_RAW_ACL");
            foreach(GenericAce item in raw.DiscretionaryAcl)
            {CommonAce ace=item as CommonAce;if(ace==null || ace.IsCallback || ace.AceQualifier!=AceQualifier.AccessAllowed || (ace.SecurityIdentifier.Value!=pending.OwnerSid && ace.SecurityIdentifier.Value!="S-1-5-18" && ace.SecurityIdentifier.Value!="S-1-5-32-544"))throw new OwnerFailure("GW_HARDENING_RAW_ACL");}
            beforeAcl=GatewayImportAttemptPlan.Hash(acl);CheckDisk();
        }
        private void CheckDisk()
        {
            Check();if(disk==null || disk.IsInvalid || GatewayStageNative.Identity(disk,false)!=diskIdentity)throw new OwnerFailure("GW_HARDENING_DISK_DRIFT");
            using(SafeFileHandle fresh=GatewayStageNative.CreateFileW(Path.Combine(path,"ext4.vhdx"),0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero))
                if(fresh.IsInvalid || GatewayStageNative.Identity(fresh,false)!=diskIdentity)throw new OwnerFailure("GW_HARDENING_DISK_DRIFT");
        }
        internal GatewayRawImportSnapshot RawSnapshot(WslRegistrationFacts raw)
        {
            CheckDisk();if(diskHardenAttempted || GatewayImportAttemptPlan.Hash(HeldAcl())!=beforeAcl)throw new OwnerFailure("GW_HARDENING_RAW_DRIFT");
            return SnapshotMetadata(raw);
        }
        internal GatewayRawImportSnapshot SnapshotMetadata(WslRegistrationFacts raw)
        {CheckDisk();return new GatewayRawImportSnapshot(pending,raw,Identity,diskIdentity,AclHash,beforeAcl,GatewayImportAttemptPlan.Hash(TargetDiskSecurity()));}
        internal void HardenDisk(GatewayRawImportSnapshot raw,GatewayHardeningDeadline age)
        {
            CheckDisk();if(diskHardenAttempted || raw==null || raw.Storage!=Identity || raw.Disk!=diskIdentity || raw.BeforeAcl!=beforeAcl || GatewayImportAttemptPlan.Hash(HeldAcl())!=beforeAcl)throw new OwnerFailure("GW_HARDENING_DISK_DRIFT");
            new NativeOwnerPlatform().AssertHelper();byte[] expected=TargetDiskSecurity();if(GatewayImportAttemptPlan.Hash(expected)!=raw.AfterAcl)throw new OwnerFailure("GW_HARDENING_ACL");
            IntPtr descriptor=Marshal.AllocHGlobal(expected.Length);
            try
            {
                Marshal.Copy(expected,0,descriptor,expected.Length);int owner=BitConverter.ToInt32(expected,4),group=BitConverter.ToInt32(expected,8),dacl=BitConverter.ToInt32(expected,16);
                foreach(int offset in new int[]{owner,group,dacl})if(offset<20 || offset>=expected.Length)throw new OwnerFailure("GW_HARDENING_SECURITY");
                core.Check();age.Check();diskHardenAttempted=true;
                if(SetSecurityInfo(disk,1,0x80000007,IntPtr.Add(descriptor,owner),IntPtr.Add(descriptor,group),IntPtr.Add(descriptor,dacl),IntPtr.Zero)!=0)throw new OwnerFailure("GW_HARDENING_APPLY");
                core.Check();age.Check();
            }
            finally{Marshal.FreeHGlobal(descriptor);}
            byte[] after=HeldAcl();if(GatewayVhdAclPolicy.Hash(after,pending.OwnerSid)!=raw.AfterAcl)throw new OwnerFailure("GW_HARDENING_READBACK");
            afterAclMeasured=GatewayImportAttemptPlan.Hash(after);AssertHardened(raw);core.Check();age.Check();
        }
        internal string AssertHardened(GatewayRawImportSnapshot raw)
        {
            CheckDisk();byte[] measured=GatewayVhdMountLease.BaselineIfActive(Path.Combine(path,"ext4.vhdx"),HeldAcl(),pending.OwnerSid);if(!diskHardenAttempted || afterAclMeasured==null || raw.Storage!=Identity || raw.Disk!=diskIdentity)throw new OwnerFailure("GW_HARDENING_READBACK");
            WslOwnershipPolicy.AssertStorageAcl(measured,pending.OwnerSid,false);return GatewayVhdAclPolicy.AssertPinned(measured,pending.OwnerSid,raw.AfterAcl,afterAclMeasured);
        }
        private void CloseDisk(){if(disk!=null){disk.Dispose();disk=null;}}
    }
    }
    }
}

namespace HyperWatch.GatewayOwner
{
    // HCS updates the mutable VHD's ACL while impersonating wsl.exe's token.
    // Authorize only this measured batch logon, never the account generally or
    // a directory. The process-local lease is not recoverable from disk metadata.
    internal static class GatewayVhdMountAcl
    {
        private const string Capability="S-1-15-3-1024-2268835264-3721307629-241982045-173645152-1490879176-104643441-2915960892-1612460704";
        internal static byte[] Grant(byte[] baseline,string owner,string logon)
        {
            GatewayVhdAclPolicy.Hash(baseline,owner);AssertLogon(logon);
            RawSecurityDescriptor raw=new RawSecurityDescriptor(baseline,0);
            raw.DiscretionaryAcl.InsertAce(raw.DiscretionaryAcl.Count,new CommonAce(AceFlags.None,AceQualifier.AccessAllowed,0x40000,new SecurityIdentifier(logon),false,null));
            return Bytes(raw);
        }
        private static bool VirtualMachine(string sid)
        {return System.Text.RegularExpressions.Regex.IsMatch(sid??"","\\AS-1-5-83-1-(?:0|[1-9][0-9]*)-(?:0|[1-9][0-9]*)-(?:0|[1-9][0-9]*)-(?:0|[1-9][0-9]*)\\z");}
        // The two identities Hyper-V itself adds to a disk while it is mounted.
        internal static bool HyperVAccess(string sid){return sid==Capability || VirtualMachine(sid);}
        private static void AssertLogon(string logon)
        {if(!System.Text.RegularExpressions.Regex.IsMatch(logon??"","\\AS-1-5-5-(?:0|[1-9][0-9]*)-(?:0|[1-9][0-9]*)\\z") || logon=="S-1-5-5-0-0")throw new OwnerFailure("GW_VHD_MOUNT_LOGON");}
        private static byte[] Bytes(RawSecurityDescriptor raw){byte[] bytes=new byte[raw.BinaryLength];raw.GetBinaryForm(bytes,0);return bytes;}
        // Metadata validation only. A matching descriptor never creates a lease.
        internal static byte[] Baseline(byte[] current,string owner,string logon)
        {
            AssertLogon(logon);RawSecurityDescriptor raw;
            try{raw=new RawSecurityDescriptor(current,0);}catch{throw new OwnerFailure("GW_VHD_MOUNT_ACL");}
            if(raw.DiscretionaryAcl==null || raw.DiscretionaryAcl.Count<4 || raw.DiscretionaryAcl.Count>6)throw new OwnerFailure("GW_VHD_MOUNT_ACL");
            bool session=false,vm=false,capability=false;
            for(int index=raw.DiscretionaryAcl.Count-1;index>=0;index--)
            {
                CommonAce ace=raw.DiscretionaryAcl[index] as CommonAce;
                if(ace==null || ace.IsCallback || ace.AceQualifier!=AceQualifier.AccessAllowed || ace.AceFlags!=AceFlags.None)throw new OwnerFailure("GW_VHD_MOUNT_ACL");
                string sid=ace.SecurityIdentifier.Value;
                if(sid==logon){if(session || ace.AccessMask!=0x40000)throw new OwnerFailure("GW_VHD_MOUNT_ACL");session=true;}
                else if(sid==Capability){if(capability || ace.AccessMask!=0x1f01ff)throw new OwnerFailure("GW_VHD_MOUNT_ACL");capability=true;}
                else if(VirtualMachine(sid))
                {if(vm || ace.AccessMask!=0x1f01ff)throw new OwnerFailure("GW_VHD_MOUNT_ACL");vm=true;}
                else continue;
                raw.DiscretionaryAcl.RemoveAce(index);
            }
            if(!session)throw new OwnerFailure("GW_VHD_MOUNT_ACL");byte[] baseline=Bytes(raw);GatewayVhdAclPolicy.Hash(baseline,owner);return baseline;
        }
        // The caller must already hold the authenticated intent and exact
        // file identities. This pure check supplies no native authority.
        internal static void AssertRecorded(byte[] current,byte[] baseline,string owner,string logon)
        {
            GatewayVhdAclPolicy.Hash(baseline,owner);
            if(GatewayImportAttemptLog.Equal(current,baseline))return;
            if(GatewayVhdAclPolicy.Hash(Baseline(current,owner,logon),owner)!=GatewayVhdAclPolicy.Hash(baseline,owner))throw new OwnerFailure("GW_VHD_MOUNT_ACL");
        }
    }
    internal interface IGatewayVhdMountRestoreBackend
    {
        void AssertStopped();void AssertRecorded();void WriteRestoreIntent();void RestoreBaseline();
        void AssertBaseline();void WriteRestored();void ConsumeIntent();
    }
    // The same finite transaction drives live cleanup and cold recovery. A
    // failure at any prefix leaves its durable obligation for the next stop.
    internal sealed class GatewayVhdMountRestoreStep
    {
        private bool used;
        internal void Run(IGatewayVhdMountRestoreBackend backend)
        {
            if(used || backend==null)throw new OwnerFailure("GW_VHD_RESTORE_ARGUMENT");used=true;
            backend.AssertStopped();backend.AssertRecorded();backend.WriteRestoreIntent();
            backend.AssertStopped();backend.RestoreBaseline();backend.AssertBaseline();
            backend.WriteRestored();backend.AssertStopped();backend.AssertBaseline();
            backend.ConsumeIntent();backend.AssertBaseline();
        }
    }
    // This capability exists only inside the current authenticated runtime
    // admission's stop attempt. It never authorizes a normal worker launch.
    internal sealed class GatewayVhdMountRecovery:IDisposable,IGatewayVhdMountRestoreBackend
    {
        [DllImport("advapi32.dll")]private static extern uint SetSecurityInfo(SafeFileHandle file,int type,uint information,IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl);
        private readonly GatewayRecord actual;private readonly string path;private GatewayPathCustody ancestors;
        private GatewayRecord intentAuthority;private string intentPurpose="runtime";private Action initializedFence;
        private SafeFileHandle directory,file;private NativeGatewayVhdMountIntent slot;private byte[] baseline;private bool complete,closed;private Action stoppedFence;
        internal bool Complete {get{return complete;}}
        private GatewayVhdMountRecovery(GatewayRecord current){actual=current.Copy();path=Path.Combine(actual.Storage,"ext4.vhdx");}
        internal static GatewayVhdMountRecovery OpenRuntime(GatewayRecord actual)
        {
            if(actual==null)throw new OwnerFailure("GW_VHD_RECOVERY_ARGUMENT");actual.Validate();new NativeOwnerPlatform().AssertHelper();
            if(actual.MachineSid!=new NativeOwnerPlatform().MachineSid() || (actual.Phase!="stopped" && actual.Phase!="imported") || (actual.Pending!="" && actual.Pending!="start" && actual.Pending!="stop") ||
               !String.Equals(actual.Storage,Path.Combine(NativeWslOwnership.StorageRoot,actual.InstallationId),StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_VHD_RECOVERY_BINDING");
            GatewayVhdMountRecovery held=new GatewayVhdMountRecovery(actual);
            try
            {
                held.ancestors=new GatewayPathCustody(actual.Storage,true,false);
                held.directory=GatewayStageNative.CreateFileW(actual.Storage,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
                held.file=GatewayStageNative.CreateFileW(held.path,0xE0080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);held.CheckIdentities();
                held.slot=NativeGatewayVhdMountIntent.OpenRecovery(actual,"runtime",actual.Registration,actual.StorageIdentity,actual.DiskIdentity);
                if(held.slot==null){held.Dispose();return null;}
                if(held.slot.HasIntent)held.baseline=held.slot.Plan.Baseline;
                held.BaselineForStop(held.path,actual.DiskIdentity,held.Read());return held;
            }
            catch{held.Dispose();throw;}
        }
        // Distinct initialize-purpose admission. The stopped compatibility
        // record identifies native objects only; the authenticated ORIGINAL
        // pending import remains the sole mount-intent authority.
        internal static GatewayVhdMountRecovery OpenInitialized(OwnerContext.NativeInitializedRollback claim,GatewayRecord candidate)
        {
            if(claim==null || candidate==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_NATIVE_CLAIM");claim.AssertMountCandidate(candidate);
            GatewayVhdMountRecovery held=new GatewayVhdMountRecovery(candidate);held.intentAuthority=claim.Original;held.intentPurpose="initialize";held.initializedFence=delegate{claim.AssertMountCandidate(candidate);};
            try{
                held.initializedFence();held.ancestors=new GatewayPathCustody(candidate.Storage,true,false);
                held.directory=GatewayStageNative.CreateFileW(candidate.Storage,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
                held.file=GatewayStageNative.CreateFileW(held.path,0xE0080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);held.CheckIdentities();
                held.slot=NativeGatewayVhdMountIntent.OpenRecovery(held.intentAuthority,"initialize",candidate.Registration,candidate.StorageIdentity,candidate.DiskIdentity);
                if(held.slot==null){held.Dispose();return null;}
                if(held.slot.HasIntent)held.baseline=held.slot.Plan.Baseline;
                held.BaselineForStop(held.path,candidate.DiskIdentity,held.Read());held.initializedFence();return held;
            }catch{held.Dispose();throw;}
        }
        private void CheckIdentities()
        {
            if(closed || directory==null || file==null || directory.IsInvalid || file.IsInvalid || GatewayStageNative.Identity(directory,true)!=actual.StorageIdentity || GatewayStageNative.Identity(file,false)!=actual.DiskIdentity)throw new OwnerFailure("GW_VHD_RECOVERY_IDENTITY");
            using(SafeFileHandle d=GatewayStageNative.CreateFileW(actual.Storage,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero))
            using(SafeFileHandle f=GatewayStageNative.CreateFileW(path,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero))
            {if(d.IsInvalid || f.IsInvalid || GatewayStageNative.Identity(d,true)!=actual.StorageIdentity || GatewayStageNative.Identity(f,false)!=actual.DiskIdentity)throw new OwnerFailure("GW_VHD_RECOVERY_IDENTITY");}
            WslOwnershipPolicy.AssertStorageAcl(Directory.GetAccessControl(actual.Storage,AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),actual.OwnerSid,true);
            if(slot!=null)slot.Check();
        }
        private byte[] Read(){CheckIdentities();byte[] bytes=File.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Group|AccessControlSections.Access).GetSecurityDescriptorBinaryForm();CheckIdentities();return bytes;}
        internal byte[] BaselineForStop(string currentPath,string identity,byte[] descriptor)
        {
            if(closed || !String.Equals(currentPath,path,StringComparison.OrdinalIgnoreCase) || identity!=actual.DiskIdentity)throw new OwnerFailure("GW_VHD_RECOVERY_IDENTITY");
            if(complete){WslOwnershipPolicy.AssertStorageAcl(descriptor,actual.OwnerSid,false);return descriptor;}
            CheckIdentities();if(baseline==null){WslOwnershipPolicy.AssertStorageAcl(descriptor,actual.OwnerSid,false);return descriptor;}
            if(initializedFence!=null)initializedFence();slot.Plan.AssertPurpose(intentPurpose);slot.Plan.AssertCurrent(intentAuthority??actual);GatewayVhdMountAcl.AssertRecorded(descriptor,baseline,actual.OwnerSid,slot.Plan.LogonSid);return (byte[])baseline.Clone();
        }
        private void AssertCanonical()
        {byte[] current=Read();WslOwnershipPolicy.AssertStorageAcl(current,actual.OwnerSid,false);if(baseline!=null && !GatewayImportAttemptLog.Equal(current,baseline))throw new OwnerFailure("GW_VHD_RECOVERY_RESTORE_READBACK");}
        internal void RestoreAfterStop(Action stoppedFence)
        {
            if(stoppedFence==null || closed)throw new OwnerFailure("GW_VHD_RECOVERY_STOP_REQUIRED");if(complete){stoppedFence();return;}
            stoppedFence();BaselineForStop(path,actual.DiskIdentity,Read());
            if(baseline==null){AssertCanonical();slot.DiscardUnpublished(delegate{stoppedFence();AssertCanonical();});}
            else
            {
                this.stoppedFence=stoppedFence;try{new GatewayVhdMountRestoreStep().Run(this);}finally{this.stoppedFence=null;}
            }
            AssertCanonical();complete=true;Release();
        }
        void IGatewayVhdMountRestoreBackend.AssertStopped(){if(stoppedFence==null)throw new OwnerFailure("GW_VHD_RECOVERY_STOP_REQUIRED");stoppedFence();}
        void IGatewayVhdMountRestoreBackend.AssertRecorded(){BaselineForStop(path,actual.DiskIdentity,Read());}
        void IGatewayVhdMountRestoreBackend.WriteRestoreIntent(){slot.BeforeRestore(delegate{stoppedFence();BaselineForStop(path,actual.DiskIdentity,Read());});}
        void IGatewayVhdMountRestoreBackend.RestoreBaseline()
        {
            IntPtr descriptor=Marshal.AllocHGlobal(baseline.Length);
            try{Marshal.Copy(baseline,0,descriptor,baseline.Length);int dacl=BitConverter.ToInt32(baseline,16);if(dacl<20 || dacl>=baseline.Length)throw new OwnerFailure("GW_VHD_RECOVERY_BASELINE");stoppedFence();CheckIdentities();if(SetSecurityInfo(file,1,0x80000004,IntPtr.Zero,IntPtr.Zero,IntPtr.Add(descriptor,dacl),IntPtr.Zero)!=0)throw new OwnerFailure("GW_VHD_RECOVERY_RESTORE");}
            finally{Marshal.FreeHGlobal(descriptor);}
        }
        void IGatewayVhdMountRestoreBackend.AssertBaseline(){AssertCanonical();}
        void IGatewayVhdMountRestoreBackend.WriteRestored(){slot.RecordRestored(delegate{stoppedFence();AssertCanonical();});}
        void IGatewayVhdMountRestoreBackend.ConsumeIntent(){slot.Consume(delegate{stoppedFence();AssertCanonical();});}
        private void Release(){if(slot!=null){slot.Dispose();slot=null;}if(file!=null){file.Dispose();file=null;}if(directory!=null){directory.Dispose();directory=null;}if(ancestors!=null){ancestors.Dispose();ancestors=null;}}
        public void Dispose(){if(closed)return;Release();closed=true;}
    }
    internal sealed class GatewayVhdMountLease:IDisposable,IGatewayVhdMountRestoreBackend
    {
        private static readonly object Gate=new object();
        private static readonly Dictionary<string,GatewayVhdMountLease> Active=new Dictionary<string,GatewayVhdMountLease>(StringComparer.OrdinalIgnoreCase);
        [DllImport("advapi32.dll")]private static extern uint SetSecurityInfo(SafeFileHandle file,int type,uint information,IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl);
        private readonly string path,owner,logon,identity,directoryIdentity;private readonly byte[] baseline;private readonly SafeFileHandle file,directory;
        private readonly GatewayCoreLifetimeChannel.NativeClaim core;private readonly Action forwardFence;private readonly GatewayVhdMountIntentPlan plan;
        private NativeGatewayVhdMountIntent intent;private bool closed,stopped,grantStarted,intentReady;
        internal GatewayVhdMountLease(GatewayRecord authority,string purpose,string registration,string expectedDirectory,string expectedDisk,NativeToken token,GatewayCoreLifetimeChannel.NativeClaim core,Action forwardFence)
        {
            new NativeOwnerPlatform().AssertHelper();
            if(authority==null || core==null || forwardFence==null || token==null || token.IsInvalid || token.IsClosed)throw new OwnerFailure("GW_VHD_MOUNT_TOKEN");
            this.core=core;this.forwardFence=forwardFence;authority.Validate();OwnerBinding binding=authority.Binding();core.Check();forwardFence();
            TokenFacts facts=OwnerNative.Measure(token.DangerousGetHandle());OwnerPolicy.Assert(binding,new NativeOwnerPlatform().MachineSid(),facts,true);
            if(authority.MachineSid!=new NativeOwnerPlatform().MachineSid())throw new OwnerFailure("GW_VHD_MOUNT_BINDING");
            owner=binding.OwnerSid;logon=facts.LogonSid;
            path=System.IO.Path.Combine(NativeWslOwnership.StorageRoot,binding.InstallationId,"ext4.vhdx");GatewayPath.AssertAbsolute(path);
            lock(Gate)
            {
                if(Active.ContainsKey(path))throw new OwnerFailure("GW_VHD_MOUNT_USED");
                try
                {
                    directory=GatewayStageNative.CreateFileW(Path.GetDirectoryName(path),0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
                    if(directory.IsInvalid)throw new OwnerFailure("GW_VHD_MOUNT_DIRECTORY");directoryIdentity=GatewayStageNative.Identity(directory,true);
                    file=GatewayStageNative.CreateFileW(path,0xE0080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
                    if(file.IsInvalid)throw new OwnerFailure("GW_VHD_MOUNT_HANDLE");identity=GatewayStageNative.Identity(file,false);
                    if(directoryIdentity!=expectedDirectory || identity!=expectedDisk)throw new OwnerFailure("GW_VHD_MOUNT_IDENTITY");
                    baseline=Read();GatewayVhdAclPolicy.Hash(baseline,owner);
                    byte[] random=new byte[16];string nonce;using(RandomNumberGenerator rng=RandomNumberGenerator.Create()){rng.GetBytes(random);nonce=BitConverter.ToString(random).Replace("-","").ToLowerInvariant();Array.Clear(random,0,random.Length);}
                    using(Process helper=Process.GetCurrentProcess())
                    {
                        plan=new GatewayVhdMountIntentPlan(authority,purpose,registration,directoryIdentity,identity,baseline,logon,nonce,helper.Id,helper.StartTime.ToUniversalTime().Ticks);
                    }
                    core.Check();forwardFence();Active.Add(path,this);
                }
                catch{if(file!=null)file.Dispose();if(directory!=null)directory.Dispose();if(intent!=null)intent.Dispose();throw;}
            }
        }
        internal void GrantUnderForwardClaim()
        {
            lock(Gate){if(closed || stopped || grantStarted || intent!=null || !Active.ContainsKey(path) || !Object.ReferenceEquals(Active[path],this))throw new OwnerFailure("GW_VHD_MOUNT_USED");
                // The owning platform stores this lease BEFORE the first ACL
                // effect, so every thrown prefix retains its stop obligation.
                core.Check();forwardFence();Check(Read());intent=new NativeGatewayVhdMountIntent();intent.Prepare(plan,new NativeImportTransitionCrypto(core),forwardFence);intentReady=true;
                core.Check();forwardFence();grantStarted=true;Apply(GatewayVhdMountAcl.Grant(baseline,owner,logon));GatewayVhdMountAcl.Baseline(Read(),owner,logon);core.Check();forwardFence();}
        }
        private byte[] Read(){CheckIdentity();byte[] value=System.IO.File.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Group|AccessControlSections.Access).GetSecurityDescriptorBinaryForm();CheckIdentity();return value;}
        private void CheckIdentity(){if(closed || file.IsInvalid || directory.IsInvalid || GatewayStageNative.Identity(file,false)!=identity || GatewayStageNative.Identity(directory,true)!=directoryIdentity)throw new OwnerFailure("GW_VHD_MOUNT_IDENTITY");using(SafeFileHandle fresh=GatewayStageNative.CreateFileW(path,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){if(fresh.IsInvalid || GatewayStageNative.Identity(fresh,false)!=identity)throw new OwnerFailure("GW_VHD_MOUNT_IDENTITY");}if(intentReady)intent.Check();}
        private void Check(byte[] current){CheckIdentity();GatewayVhdMountAcl.AssertRecorded(current,baseline,owner,logon);}
        private void Apply(byte[] bytes)
        {
            CheckIdentity();IntPtr descriptor=Marshal.AllocHGlobal(bytes.Length);
            try{Marshal.Copy(bytes,0,descriptor,bytes.Length);int dacl=BitConverter.ToInt32(bytes,16);if(dacl<20 || dacl>=bytes.Length)throw new OwnerFailure("GW_VHD_MOUNT_ACL");if(SetSecurityInfo(file,1,0x80000004,IntPtr.Zero,IntPtr.Zero,IntPtr.Add(descriptor,dacl),IntPtr.Zero)!=0)throw new OwnerFailure("GW_VHD_MOUNT_APPLY");}
            finally{Marshal.FreeHGlobal(descriptor);}
        }
        internal static byte[] BaselineIfActive(string path,byte[] current,string owner)
        {
            lock(Gate){GatewayVhdMountLease lease;if(!Active.TryGetValue(path,out lease))return current;if(lease.owner!=owner)throw new OwnerFailure("GW_VHD_MOUNT_BINDING");lease.Check(current);return (byte[])lease.baseline.Clone();}
        }
        internal void ConfirmStopped(Action nativeStopFence)
        {lock(Gate){if(nativeStopFence==null)throw new OwnerFailure("GW_VHD_MOUNT_STOP_REQUIRED");nativeStopFence();Check(Read());stopped=true;}}
        private void AssertRestored()
        {byte[] restored=Read();GatewayVhdAclPolicy.Hash(restored,owner);if(GatewayImportAttemptPlan.Hash(restored)!=GatewayImportAttemptPlan.Hash(baseline))throw new OwnerFailure("GW_VHD_MOUNT_RESTORE");}
        public void Dispose()
        {
            lock(Gate){if(closed)return;if(!stopped)throw new OwnerFailure("GW_VHD_MOUNT_STOP_REQUIRED");
                if(!intentReady){if(grantStarted)throw new OwnerFailure("GW_VHD_MOUNT_PREPARATION_STATE");AssertRestored();if(intent!=null && intent.ReconcileUnappliedPreparation(AssertRestored)){intentReady=true;if(!intent.HasIntent)intent.DiscardUnpublished(AssertRestored);else new GatewayVhdMountRestoreStep().Run(this);}}
                else new GatewayVhdMountRestoreStep().Run(this);
                Active.Remove(path);file.Dispose();directory.Dispose();if(intent!=null)intent.Dispose();closed=true;}
        }
        void IGatewayVhdMountRestoreBackend.AssertStopped(){if(!stopped)throw new OwnerFailure("GW_VHD_MOUNT_STOP_REQUIRED");Check(Read());}
        void IGatewayVhdMountRestoreBackend.AssertRecorded(){Check(Read());}
        void IGatewayVhdMountRestoreBackend.WriteRestoreIntent(){intent.BeforeRestore(delegate{Check(Read());});}
        void IGatewayVhdMountRestoreBackend.RestoreBaseline(){Apply(baseline);}
        void IGatewayVhdMountRestoreBackend.AssertBaseline(){AssertRestored();}
        void IGatewayVhdMountRestoreBackend.WriteRestored(){intent.RecordRestored(AssertRestored);}
        void IGatewayVhdMountRestoreBackend.ConsumeIntent(){intent.Consume(AssertRestored);}
    }
}
