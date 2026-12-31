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
    internal static class GatewayRemovalRenameImage
    {
        internal static byte[] Create(string destination)
        {
            GatewayPath.AssertAbsolute(destination);if(IntPtr.Size!=8)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_ARCHITECTURE");
            // x64 FILE_RENAME_INFO: zero flags (no replacement), NULL root,
            // byte length at 16 and UTF-16 file name at 20, plus final NUL.
            byte[] name=Encoding.Unicode.GetBytes(destination),image=new byte[22+destination.Length*2];
            Array.Copy(BitConverter.GetBytes(name.Length),0,image,16,4);Array.Copy(name,0,image,20,name.Length);return image;
        }
    }
    // The archive proves every stored file several times. For the root file
    // systems, about 900 MB each, one read per run is enough while the same file
    // keeps its size, its write time and its change time. Any difference reads
    // the file again, so this never accepts content that was not read.
    internal sealed class GatewayStoredDigests
    {
        internal const long Minimum=16777216;
        [StructLayout(LayoutKind.Sequential)]private struct Basic{internal long Created,Accessed,Written,Changed;internal uint Attributes;}
        [DllImport("kernel32.dll",SetLastError=true)][return:MarshalAs(UnmanagedType.Bool)]private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle,int kind,out Basic information,uint length);
        private readonly Dictionary<string,string[]> known=new Dictionary<string,string[]>(StringComparer.Ordinal);
        private int reads;internal int Reads{get{return reads;}}
        private static string State(SafeFileHandle handle,FileStream file)
        {
            Basic facts;if(!GetFileInformationByHandleEx(handle,0,out facts,(uint)Marshal.SizeOf(typeof(Basic))))throw new OwnerFailure("GW_REMOVAL_ARCHIVE_CONTENT");
            return file.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)+":"+facts.Written.ToString("x16")+":"+facts.Changed.ToString("x16");
        }
        private static string Hash(FileStream file)
        {file.Position=0;using(System.Security.Cryptography.SHA256 sha=System.Security.Cryptography.SHA256.Create())return BitConverter.ToString(sha.ComputeHash(file)).Replace("-","").ToLowerInvariant();}
        // The caller's handle excludes writers for as long as it is open.
        internal string Read(SafeFileHandle handle,FileStream file)
        {
            if(file.Length<Minimum)return Hash(file);
            string identity=GatewayStageNative.Identity(handle,false),state=State(handle,file);string[] entry;
            if(known.TryGetValue(identity,out entry) && entry[0]==state)return entry[1];
            string hash=Hash(file);reads++;if(State(handle,file)!=state)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_DRIFT");
            known[identity]=new string[]{state,hash};return hash;
        }
    }
    // Another program, such as a virus scanner, can hold a file for a moment. Windows
    // then refuses to move or delete it and changes nothing, so the same step can be
    // tried again. The fence ends the wait when the removal has no time left.
    internal static class GatewayBusyFile
    {
        internal static bool Wait(int error,ref int attempt,Action fence)
        {if((error!=5 && error!=32) || attempt>=40)return false;attempt++;fence();System.Threading.Thread.Sleep(250);fence();return true;}
    }
    // What the archive needs from the removal that owns it. Only a running
    // removal or the continuation of an interrupted one can answer.
    internal interface IGatewayRemovedArchiveClaim
    {
        void AssertArchiveReady();
        GatewayRemovalPlan ArchivePlan{get;}
        GatewayStoredDigests ArchiveDigests{get;}
    }
    // Product metadata preservation after actual native removal, never backup
    // restoration authority or a qualification certificate. No recursive delete.
    // Every step can run again: a folder has either moved or it has not, and
    // each stored file is either complete or an unfinished copy of itself.
    internal sealed class GatewayRemovedMetadataArchive
    {
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]private static extern uint GetFileAttributesW(string path);
        private readonly IGatewayRemovedArchiveClaim claim;private readonly GatewayRemovalPlan plan;
        private readonly GatewayRecord removed;
        private readonly GatewayBundleEntry[] bundle;private readonly GatewayStoredDigests digests;
        private readonly List<Snapshot> snapshots=new List<Snapshot>();
        private string output;private bool used;
        private RetainedRename pendingMove;
        internal GatewayRemovedMetadataArchive(IGatewayRemovedArchiveClaim actual)
        {if(actual==null)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_CLAIM");actual.AssertArchiveReady();claim=actual;plan=actual.ArchivePlan;removed=plan.Image(GatewayRemovalPlan.RemovedStep);bundle=plan.Bundle;digests=actual.ArchiveDigests;}
        private void Fence(){claim.AssertArchiveReady();}
        private static readonly string[] Names={"gateway","gateway-bundles","gateway-inbox","gateway-staging","gateway-import","gateway-import-history","gateway-import-origin","gateway-import-transition","gateway-import-publication","gateway-import-committed","gateway-import-retirement","gateway-key-envelope","gateway-runtime-key","gateway-vhd-mount","HyperWatch-GatewayData"};
        private static string Source(string name)
        {string data=Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);return name=="HyperWatch-GatewayData"?Path.Combine(data,name):Path.Combine(data,"HyperWatch-HostHelper",name);}
        // Reads the large files while the gateway is still complete. On a slow disk
        // this takes most of the time that a removal has. A removal that ends here
        // has deleted nothing and can run again.
        internal static void ReadLargeFiles(GatewayRecord record,GatewayRuntimeAudit audit,GatewayBundleEntry[] bundle,GatewayStoredDigests digests,Action fence)
        {
            foreach(GatewayBundleEntry item in bundle){
                if(item.Role!="rootfs")continue;
                foreach(string path in new string[]{Path.Combine(Source("gateway-bundles"),record.BundleSha256,item.Name),Path.Combine(Source("gateway-inbox"),record.BundleSha256,item.Name),
                    Path.Combine(Source("gateway-import"),record.InstallationId+"."+audit.Plan.Witness.Operation,"rootfs.tar")})AssertStoredFile(path,item.Bytes,item.Sha256,digests,fence);
            }
        }
        internal void Run()
        {
            if(used)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_USED");used=true;Fence();
            string parent=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"HyperWatch-GatewayArchives");
            using(GatewayPathCustody ancestry=new GatewayPathCustody(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),true,false))
            using(GatewayPathCustody helperParent=new GatewayPathCustody(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"HyperWatch-HostHelper"),true,true)){
                uint attributes=GetFileAttributesW(parent);
                if(attributes==UInt32.MaxValue){int error=Marshal.GetLastWin32Error();if(error!=2)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_PARENT_UNKNOWN");CreateDirectory(parent);}
                using(GatewayPathCustody heldParent=new GatewayPathCustody(parent,true,true)){
                    // The plan names the folder, so an interrupted archive
                    // continues in the one it began.
                    output=Path.Combine(parent,removed.InstallationId+"."+plan.ArchiveId);int moved=Moved();
                    if(!NativeGatewayRemovalPlan.Present(output))CreateDirectory(output);
                    using(GatewayPathCustody heldOutput=new GatewayPathCustody(output,true,true)){
                        if(moved==0){
                            // Nothing has moved. Describe the folders afresh.
                            Discard("ARCHIVE-INTENT.bin");Discard("00-before.bin");
                            foreach(string name in Names){Fence();ValidateNamespace(name,Source(name));snapshots.Add(Snapshot.Capture(Source(name),removed.OwnerSid,Fence,digests));}
                            string state=Path.Combine(Source("gateway"),"installation.state");
                            if(!GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(removed),File.ReadAllBytes(state)))throw new OwnerFailure("GW_REMOVAL_ARCHIVE_MAIN_DRIFT");
                            byte[] intent=Encode("BEFORE_MOVES",snapshots);WriteNew("ARCHIVE-INTENT.bin",intent);
                        }
                        else snapshots.AddRange(ReadIntent());
                        for(int i=0;i<Names.Length;i++){
                            Fence();string source=Source(Names[i]),target=Path.Combine(output,Names[i]);bool waiting=i>=moved;
                            if(waiting){
                                if(moved!=0)ValidateNamespace(Names[i],source);
                                pendingMove=new RetainedRename(source,target,snapshots[i].RootIdentity);pendingMove.OpenRead();
                                snapshots[i].AssertSame(Snapshot.Capture(source,removed.OwnerSid,Fence,digests));
                            }
                            Keep(i.ToString("D2")+"-before.bin",Encode(Names[i],new List<Snapshot>{snapshots[i]}));
                            // Same volume, fresh destination; never merge/adopt.
                            if(waiting)pendingMove.Move(Fence);
                            Snapshot after=Snapshot.Capture(target,removed.OwnerSid,Fence,digests);snapshots[i].AssertSame(after);
                            if(waiting)pendingMove.AssertIdentity();AssertAbsent(source);if(waiting){pendingMove.Dispose();pendingMove=null;}
                            Keep(i.ToString("D2")+"-after.bin",Encode(Names[i],new List<Snapshot>{after}));
                        }
                        foreach(string name in Names)AssertAbsent(Source(name));
                        Fence();Keep("ARCHIVE-COMPLETE.bin",Encode("ALL_ORIGINAL_OBJECTS_PRESERVED_NO_RESTORE_AUTHORITY",snapshots));Fence();
                        // One rename ends the removal. Until then the plan is
                        // in its place and a later removal finds it.
                        NativeGatewayRemovalPlan.Archive(plan,output,Fence);Fence();
                    }
                }
            }
        }
        internal void CloseKnownHandles(){new NativeOwnerPlatform().AssertHelper();if(pendingMove!=null){pendingMove.Dispose();pendingMove=null;}}
        private int Moved()
        {
            bool[] atSource=new bool[Names.Length],atTarget=new bool[Names.Length];
            for(int i=0;i<Names.Length;i++){Fence();atSource[i]=NativeGatewayRemovalPlan.Present(Source(Names[i]));atTarget[i]=NativeGatewayRemovalPlan.Present(Path.Combine(output,Names[i]));}
            return GatewayInterruptedRemovalPolicy.Archived(atSource,atTarget);
        }
        private void Discard(string name)
        {string path=Path.Combine(output,name);if(NativeGatewayRemovalPlan.Present(path))NativeGatewayRemovalPlan.DeletePrivate(path,Fence);}
        // Accepts the file when an interrupted run already completed it, and
        // finishes one that was cut off. A different file stops the archive.
        private void Keep(string name,byte[] bytes)
        {
            string path=Path.Combine(output,name);
            if(NativeGatewayRemovalPlan.Present(path)){
                byte[] actual=NativeGatewayRemovalPlan.ReadPrivate(path,1048576);if(GatewayImportAttemptLog.Equal(actual,bytes))return;
                if(!GatewayInterruptedRemovalPolicy.Unfinished(actual,bytes))throw new OwnerFailure("GW_REMOVAL_ARCHIVE_DRIFT");Discard(name);
            }
            WriteNew(name,bytes);
        }
        private List<Snapshot> ReadIntent()
        {
            byte[] bytes=NativeGatewayRemovalPlan.ReadPrivate(Path.Combine(output,"ARCHIVE-INTENT.bin"),1048576);List<Snapshot> result=new List<Snapshot>();
            try{
                using(MemoryStream stream=new MemoryStream(bytes,false))using(BinaryReader reader=new BinaryReader(stream,new UTF8Encoding(false,true))){
                    Snapshot.ReadText(reader);Snapshot.ReadText(reader);int length=reader.ReadInt32();if(length<1 || length>32768)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_INTENT");reader.ReadBytes(length);
                    Snapshot.ReadText(reader);Snapshot.ReadText(reader);if(reader.ReadInt32()!=Names.Length)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_INTENT");
                    for(int i=0;i<Names.Length;i++)result.Add(Snapshot.Decode(reader));
                }
            }catch{throw new OwnerFailure("GW_REMOVAL_ARCHIVE_INTENT");}
            // Every other field is compared with the plan here.
            if(!GatewayImportAttemptLog.Equal(Encode("BEFORE_MOVES",result),bytes))throw new OwnerFailure("GW_REMOVAL_ARCHIVE_INTENT");return result;
        }
        internal sealed class RetainedRename:IDisposable
        {
            [DllImport("kernel32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]private static extern bool SetFileInformationByHandle(SafeFileHandle handle,int kind,IntPtr information,uint length);
            private readonly string source,destination,identity;private SafeFileHandle read,write;private bool used;
            internal RetainedRename(string original,string target,string expected){GatewayPath.AssertAbsolute(original);GatewayPath.AssertAbsolute(target);GatewayObjectIdentity.Assert(expected);source=original;destination=target;identity=expected;}
            internal void OpenRead()
            {if(read!=null)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_MOVE_USED");read=GatewayStageNative.CreateFileW(source,0x20080,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero);AssertIdentity();}
            internal void AssertIdentity()
            {if(read==null || GatewayStageNative.Identity(read,true)!=identity)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_MOVE_IDENTITY");}
            internal void Move(Action fence)
            {
                if(used || fence==null)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_MOVE_USED");used=true;AssertIdentity();
                write=GatewayStageNative.CreateFileW(source,0x30080,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
                if(GatewayStageNative.Identity(write,true)!=identity)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_MOVE_IDENTITY");
                byte[] image=GatewayRemovalRenameImage.Create(destination);IntPtr pointer=Marshal.AllocHGlobal(image.Length);
                try{Marshal.Copy(image,0,pointer,image.Length);
                    for(int attempt=0;;){
                        fence();AssertIdentity();if(SetFileInformationByHandle(write,3,pointer,(uint)image.Length))break;int error=Marshal.GetLastWin32Error();
                        if(!GatewayBusyFile.Wait(error,ref attempt,fence))throw new OwnerFailure("GW_REMOVAL_ARCHIVE_MOVE_WIN32_"+error.ToString(System.Globalization.CultureInfo.InvariantCulture));
                    }
                }finally{Marshal.FreeHGlobal(pointer);}
                // Keep original read custody across independent target capture;
                // release DELETE access so that capture can exclude deletion.
                write.Dispose();write=null;AssertIdentity();
            }
            public void Dispose(){if(write!=null){write.Dispose();write=null;}if(read!=null){read.Dispose();read=null;}}
        }
        private byte[] Encode(string phase,List<Snapshot> entries)
        {
            using(MemoryStream bytes=new MemoryStream())using(BinaryWriter writer=new BinaryWriter(bytes,new UTF8Encoding(false,true))){
                writer.Write("HyperWatch/removed-gateway-metadata/1.3.7/schema9");writer.Write(phase);
                byte[] record=GatewayRecordCodec.Encode(removed);writer.Write(record.Length);writer.Write(record);
                writer.Write(plan.AuditDigest);writer.Write(plan.JournalSha256);writer.Write(entries.Count);
                foreach(Snapshot item in entries)item.Encode(writer);
                writer.Flush();if(bytes.Length>1048576)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_BOUNDS");return bytes.ToArray();
            }
        }
        private void CreateDirectory(string path)
        {Fence();GatewayStageNative.WithSecurity(true,delegate(WorkerNative.SecurityAttributes security){Fence();OwnerNative.Check(GatewayStageNative.CreateDirectoryW(path,ref security),"GW_REMOVAL_ARCHIVE_CREATE_NEW");return true;});}
        private void WriteNew(string name,byte[] bytes)
        {
            Fence();string path=Path.Combine(output,name);
            SafeFileHandle handle=GatewayStageNative.WithSecurity(false,delegate(WorkerNative.SecurityAttributes security){
                IntPtr pointer=Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WorkerNative.SecurityAttributes)));
                try{Marshal.StructureToPtr(security,pointer,false);Fence();return GatewayStageNative.CreateFileW(path,0xC0020080,0,pointer,1,0x80200000,IntPtr.Zero);}
                finally{Marshal.FreeHGlobal(pointer);}
            });
            using(handle){GatewayStageNative.Identity(handle,false);using(FileStream file=new FileStream(handle,FileAccess.ReadWrite,4096,false)){
                Fence();file.Write(bytes,0,bytes.Length);file.Flush(true);file.Position=0;
                byte[] actual=new byte[bytes.Length];int offset=0;while(offset<actual.Length){int count=file.Read(actual,offset,actual.Length-offset);if(count<1)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_READBACK");offset+=count;}
                if(file.ReadByte()!=-1 || !GatewayImportAttemptLog.Equal(actual,bytes))throw new OwnerFailure("GW_REMOVAL_ARCHIVE_READBACK");Fence();
            }}
        }
        private static void AssertAbsent(string path)
        {if(GetFileAttributesW(path)!=UInt32.MaxValue || Marshal.GetLastWin32Error()!=2)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_SOURCE_REMAINS");}
        private void ValidateNamespace(string name,string path)
        {
            string id=removed.InstallationId,operation=plan.WitnessOperation,generation=plan.KeyGeneration;
            List<string> expected=new List<string>();
            switch(name){
                case "gateway":
                    string tombstone=plan.TombstoneName;
                    expected.AddRange(new string[]{"installation.lock","installation.state",tombstone});
                    byte[] encoded=GatewayRecordCodec.Encode(removed);string recordHash=GatewayImportAttemptPlan.Hash(encoded);
                    AssertStoredFile(Path.Combine(path,"installation.state"),encoded.Length,recordHash);
                    AssertStoredFile(Path.Combine(path,tombstone),encoded.Length,recordHash);break;
                case "gateway-bundles":expected.Add(".staging.lock");expected.Add(removed.BundleSha256);ValidateBundle(Path.Combine(path,removed.BundleSha256));break;
                case "gateway-inbox":expected.Add(removed.BundleSha256);ValidateBundle(Path.Combine(path,removed.BundleSha256));break;
                case "gateway-staging":
                    string[] journals=Directory.GetFileSystemEntries(path);if(journals.Length!=1 || !journals[0].EndsWith(".state",StringComparison.Ordinal))throw new OwnerFailure("GW_REMOVAL_ARCHIVE_NAMESPACE");
                    using(new GatewayPathCustody(journals[0],false,true)){
                        GatewayStageHistory history=GatewayStageHistory.Inspect(File.ReadAllBytes(journals[0]));history.AssertPublished(GatewayBuildIdentity.Current(),removed.MachineSid);
                        if(history.Plan.InstallationId!=id || history.Plan.Digest!=removed.BundleSha256 || Path.GetFileName(journals[0])!=id+"."+history.Plan.OperationId+".state")throw new OwnerFailure("GW_REMOVAL_ARCHIVE_NAMESPACE");
                    }expected.Add(Path.GetFileName(journals[0]));break;
                case "gateway-import":
                    expected.Add(id+"."+operation);ExactNames(Path.Combine(path,expected[0]),new string[]{"rootfs.tar"});
                    GatewayBundleEntry rootfs=null;foreach(GatewayBundleEntry item in bundle)if(item.Role=="rootfs"){if(rootfs!=null)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_BUNDLE");rootfs=item;}
                    if(rootfs==null)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_BUNDLE");
                    AssertStoredFile(Path.Combine(path,expected[0],"rootfs.tar"),rootfs.Bytes,rootfs.Sha256);break;
                case "gateway-import-history":expected.Add(".attempt.lock");break;
                case "gateway-import-origin":expected.Add(".origin.lock");break;
                case "gateway-import-transition":expected.Add(".transition.lock");break;
                case "gateway-import-publication":expected.Add(".publication.lock");break;
                case "gateway-import-committed":expected.AddRange(new string[]{".committed.lock",id+"."+operation+".committed"});break;
                case "gateway-import-retirement":expected.AddRange(new string[]{".retirement.lock",id+"."+operation+".retirement"});break;
                case "gateway-key-envelope":expected.Add(".key.lock");break;
                case "gateway-runtime-key":expected.AddRange(new string[]{".runtime-key.lock",id+"."+generation+".key"});break;
                case "gateway-vhd-mount":
                    NativeGatewayVhdMountIntent.AssertSettledForArchive(id);expected.Add(id);ExactNames(Path.Combine(path,id),new string[]{"lock"});break;
                case "HyperWatch-GatewayData":break;
                default:throw new OwnerFailure("GW_REMOVAL_ARCHIVE_NAMESPACE");
            }
            ExactNames(path,expected.ToArray());
        }
        private void ValidateBundle(string directory)
        {
            List<string> names=new List<string>{"MANAGED-GATEWAY-BUNDLE.json"};foreach(GatewayBundleEntry item in bundle)names.Add(item.Name);ExactNames(directory,names.ToArray());
            AssertStoredFile(Path.Combine(directory,"MANAGED-GATEWAY-BUNDLE.json"),-1,removed.BundleSha256);
            foreach(GatewayBundleEntry item in bundle)AssertStoredFile(Path.Combine(directory,item.Name),item.Bytes,item.Sha256);
        }
        private void AssertStoredFile(string path,long expectedBytes,string expectedHash){AssertStoredFile(path,expectedBytes,expectedHash,digests,Fence);}
        internal static void AssertStoredFile(string path,long expectedBytes,string expectedHash,GatewayStoredDigests digests,Action fence)
        {
            fence();using(SafeFileHandle handle=GatewayStageNative.CreateFileW(path,0x80020080,1,IntPtr.Zero,3,0x08200000,IntPtr.Zero)){
                GatewayStageNative.Identity(handle,false);using(FileStream file=new FileStream(handle,FileAccess.Read,GatewayBundleLease.ReadBytes,false)){
                    if(file.Length<1 || (expectedBytes<0?file.Length>65536:file.Length!=expectedBytes))throw new OwnerFailure("GW_REMOVAL_ARCHIVE_CONTENT");
                    if(digests.Read(handle,file)!=expectedHash)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_CONTENT");
                    fence();
                }
            }
        }
        private static void ExactNames(string directory,string[] expected)
        {
            using(new GatewayPathCustody(directory,true,false)){
                HashSet<string> names=new HashSet<string>(expected,StringComparer.Ordinal);
                string[] actual=Directory.GetFileSystemEntries(directory);if(actual.Length!=names.Count)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_NAMESPACE");
                foreach(string path in actual)if(!names.Remove(Path.GetFileName(path)))throw new OwnerFailure("GW_REMOVAL_ARCHIVE_NAMESPACE");
            }
        }
        internal sealed class Snapshot
        {
            private readonly List<string> rows=new List<string>();
            private string rootIdentity;internal string RootIdentity{get{return rootIdentity;}}
            internal bool IsEmptyDirectory{get{return rows.Count==1 && rows[0].StartsWith("D|.|",StringComparison.Ordinal);}}
            private Snapshot(){}
            internal static Snapshot Decode(BinaryReader reader)
            {
                if(reader==null)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_BOUNDS");Snapshot result=new Snapshot();int count=reader.ReadInt32();if(count<1 || count>512)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_BOUNDS");
                HashSet<string> paths=new HashSet<string>(StringComparer.Ordinal);
                for(int i=0;i<count;i++){
                    string row=ReadText(reader),kind,relative;string[] fields=row.Split('|');if(fields.Length!=6)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_FORMAT");kind=fields[0];relative=fields[1];
                    if((kind!="D" && kind!="F") || !paths.Add(relative) || relative.IndexOf('\0')>=0 || (i==0?(kind!="D" || relative!="."):(relative=="." || Path.IsPathRooted(relative) || relative.IndexOf(':')>=0)))throw new OwnerFailure("GW_REMOVAL_ARCHIVE_FORMAT");
                    if(relative!=".")foreach(string part in relative.Split(new char[]{'\\','/'}))if(part=="" || part=="." || part=="..")throw new OwnerFailure("GW_REMOVAL_ARCHIVE_FORMAT");
                    GatewayObjectIdentity.Assert(fields[2]);GatewayBundleManifest.Digest(fields[3]);
                    if(kind=="D"){if(fields[4]!="" || fields[5]!="")throw new OwnerFailure("GW_REMOVAL_ARCHIVE_FORMAT");}
                    else{long length;if(!Int64.TryParse(fields[4],System.Globalization.NumberStyles.None,System.Globalization.CultureInfo.InvariantCulture,out length) || length<0 || length>8589934592L || length.ToString(System.Globalization.CultureInfo.InvariantCulture)!=fields[4])throw new OwnerFailure("GW_REMOVAL_ARCHIVE_BOUNDS");GatewayBundleManifest.Digest(fields[5]);}
                    if(i==0)result.rootIdentity=fields[2];result.rows.Add(row);
                }
                return result;
            }
            internal static string ReadText(BinaryReader reader)
            {
                int count=0,shift=0;for(int i=0;i<5;i++){
                    int value=reader.ReadByte();if(i==4 && (value&248)!=0)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_BOUNDS");count|=(value&127)<<shift;
                    if((value&128)==0){if((i>0 && (value&127)==0) || count<1 || count>1048576 || count>reader.BaseStream.Length-reader.BaseStream.Position)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_BOUNDS");return new UTF8Encoding(false,true).GetString(reader.ReadBytes(count));}shift+=7;
                }
                throw new OwnerFailure("GW_REMOVAL_ARCHIVE_BOUNDS");
            }
            internal static Snapshot Capture(string root,string owner,Action fence,GatewayStoredDigests digests=null)
            {
                Snapshot snapshot=new Snapshot();using(new GatewayPathCustody(root,true,true)){snapshot.Walk(root,root,owner,fence,digests??new GatewayStoredDigests());}
                return snapshot;
            }
            private void Walk(string root,string path,string owner,Action fence,GatewayStoredDigests digests)
            {
                fence();if(rows.Count>=512)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_BOUNDS");
                FileAttributes attributes=File.GetAttributes(path);bool directory=(attributes&FileAttributes.Directory)!=0;
                if((attributes&FileAttributes.ReparsePoint)!=0)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_REPARSE");
                using(SafeFileHandle handle=GatewayStageNative.CreateFileW(path,directory?0x20080u:0x80020080u,directory?3u:1u,IntPtr.Zero,3,directory?0x02200000u:0x08200000u,IntPtr.Zero)){
                    string identity=GatewayStageNative.Identity(handle,directory);
                    if(path==root)rootIdentity=identity;
                    FileSystemSecurity acl=directory?(FileSystemSecurity)Directory.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access):File.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access);
                    byte[] security=acl.GetSecurityDescriptorBinaryForm();
                    HashSet<string> trusted=ProfileAcl.Administrators();ProfileAcl.Assert(security,trusted,unchecked((int)0x500D0156));
                    string relative=path==root?".":path.Substring(root.Length+1),hash="",length="";
                    if(!directory)using(FileStream file=new FileStream(handle,FileAccess.Read,GatewayBundleLease.ReadBytes,false)){
                        if(file.Length>8589934592L)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_BOUNDS");
                        length=file.Length.ToString(System.Globalization.CultureInfo.InvariantCulture);
                        hash=digests.Read(handle,file);
                        fence();
                    }
                    rows.Add((directory?"D":"F")+"|"+relative+"|"+identity+"|"+GatewayImportAttemptPlan.Hash(security)+"|"+length+"|"+hash);
                }
                if(directory){string[] children=Directory.GetFileSystemEntries(path);Array.Sort(children,StringComparer.Ordinal);foreach(string child in children)Walk(root,child,owner,fence,digests);}
            }
            internal void Encode(BinaryWriter writer){writer.Write(rows.Count);foreach(string row in rows)writer.Write(row);}
            internal void AssertSame(Snapshot other)
            {if(other==null || rows.Count!=other.rows.Count)throw new OwnerFailure("GW_REMOVAL_ARCHIVE_DRIFT");for(int i=0;i<rows.Count;i++)if(rows[i]!=other.rows[i])throw new OwnerFailure("GW_REMOVAL_ARCHIVE_DRIFT");}
        }
    }
}
