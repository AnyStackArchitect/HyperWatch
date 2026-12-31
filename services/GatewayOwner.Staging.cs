// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    internal sealed class GatewayStagePlan
    {
        internal readonly string InstallationId,OperationId,Commit,Tree,Digest,MachineSid;
        internal GatewayStagePlan(GatewayRecord record,string operation)
        {
            record.Validate();Guid id;
            if(record.Phase!="reserved" || record.Pending!="" || record.PossiblyRunning || record.OwnerSid!="" || record.Credential.Length!=0 ||
                !Guid.TryParseExact(operation,"D",out id) || id.ToString("D")!=operation || operation[14]!='4' || "89ab".IndexOf(operation[19])<0)throw new OwnerFailure("GW_STAGE_PLAN");
            InstallationId=record.InstallationId;OperationId=operation;Commit=record.SourceCommit;Tree=record.SourceTree;Digest=record.BundleSha256;MachineSid=record.MachineSid;
        }
        internal void Assert(GatewayRecord record)
        {GatewayStagePlan other=new GatewayStagePlan(record,OperationId);if(other.InstallationId!=InstallationId || other.Commit!=Commit || other.Tree!=Tree || other.Digest!=Digest || other.MachineSid!=MachineSid)throw new OwnerFailure("GW_STAGE_BINDING");}
    }
    internal interface IGatewayStageFile : IDisposable {Stream Output{get;}void FlushAndCheck(long bytes);}
    internal interface IGatewayStageBackend : IDisposable
    {
        void Begin(GatewayStagePlan plan);
        void CreateDirectory();
        IGatewayStageFile CreateFile(string name);
        IGatewayBundleSource OpenStaged();
        void RecordSealed();
        void RecordPublishIntent();
        void Publish();
        IGatewayBundleSource OpenPublished();
        void RecordPublished();
    }
    internal sealed class GatewayStageLog
    {
        private readonly GatewayStagePlan plan;private readonly Stream file;private readonly Action flush;
        private readonly MemoryStream expected=new MemoryStream();private int step;private bool poisoned;private string directoryIdentity;
        private static readonly string[] phases={"reserved","created","sealed","publish-intent","published"};
        internal GatewayStageLog(GatewayStagePlan value,Stream output,Action durableFlush)
        {
            if(value==null || output==null || durableFlush==null || !output.CanRead || !output.CanWrite || !output.CanSeek || output.Length!=0)throw new OwnerFailure("GW_STAGE_JOURNAL_NOT_FRESH");
            plan=value;file=output;flush=durableFlush;
        }
        internal void Append(string next,string identity)
        {
            if(poisoned)throw new OwnerFailure("GW_STAGE_JOURNAL_POISONED");
            if(step>=phases.Length || phases[step]!=next || (step==0 && identity!=""))throw new OwnerFailure("GW_STAGE_JOURNAL_PHASE");
            if(step>0){GatewayObjectIdentity.Assert(identity);if(step>1 && identity!=directoryIdentity)throw new OwnerFailure("GW_STAGE_DIRECTORY_DRIFT");}
            try
            {
                using(MemoryStream frame=new MemoryStream())
                {
                    using(BinaryWriter writer=new BinaryWriter(frame,new UTF8Encoding(false,true),true))
                    {writer.Write(0x48575331);writer.Write(1);writer.Write("1.3.7");writer.Write(9);writer.Write(plan.InstallationId);writer.Write(plan.OperationId);writer.Write(plan.MachineSid);writer.Write(plan.Commit);writer.Write(plan.Tree);writer.Write(plan.Digest);writer.Write(next);writer.Write(identity);}
                    byte[] bytes=frame.ToArray();if(expected.Length+bytes.Length>8192)throw new OwnerFailure("GW_STAGE_JOURNAL_BOUNDS");
                    expected.Write(bytes,0,bytes.Length);file.Position=file.Length;file.Write(bytes,0,bytes.Length);flush();
                }
                if(file.Length!=expected.Length)throw new OwnerFailure("GW_STAGE_JOURNAL");file.Position=0;byte[] actual=new byte[(int)expected.Length];int offset=0;
                while(offset<actual.Length){int read=file.Read(actual,offset,actual.Length-offset);if(read<=0)throw new OwnerFailure("GW_STAGE_JOURNAL");offset+=read;}
                byte[] wanted=expected.ToArray();for(int i=0;i<actual.Length;i++)if(actual[i]!=wanted[i])throw new OwnerFailure("GW_STAGE_JOURNAL");
                if(step==1)directoryIdentity=identity;step++;
            }
            catch{poisoned=true;throw;}
        }
    }

    internal sealed class GatewayStageHistory
    {
        internal readonly GatewayStagePlan Plan;
        internal readonly string Phase,DirectoryIdentity;
        internal readonly int Frames;
        private GatewayStageHistory(GatewayStagePlan plan,string phase,string identity,int count)
        {Plan=plan;Phase=phase;DirectoryIdentity=identity;Frames=count;}
        private static string Text(BinaryReader reader)
        {
            int length=0,shift=0;
            for(int i=0;;i++)
            {
                if(i>=5)throw new OwnerFailure("GW_STAGE_HISTORY_ENCODING");byte part=reader.ReadByte();
                if(i==4 && part>7)throw new OwnerFailure("GW_STAGE_HISTORY_ENCODING");length|=(part&127)<<shift;
                if((part&128)==0)break;shift+=7;
            }
            if(length<0 || length>128 || length>reader.BaseStream.Length-reader.BaseStream.Position)throw new OwnerFailure("GW_STAGE_HISTORY_BOUNDS");
            byte[] bytes=reader.ReadBytes(length);if(bytes.Length!=length)throw new OwnerFailure("GW_STAGE_HISTORY_ENCODING");
            return new UTF8Encoding(false,true).GetString(bytes);
        }
        internal static GatewayStageHistory Inspect(byte[] bytes)
        {
            if(bytes==null || bytes.Length==0 || bytes.Length>8192)throw new OwnerFailure("GW_STAGE_HISTORY_BOUNDS");
            try
            {
                using(MemoryStream input=new MemoryStream(bytes,false))
                using(BinaryReader reader=new BinaryReader(input,new UTF8Encoding(false,true)))
                using(MemoryStream canonical=new MemoryStream())
                {
                    GatewayStagePlan plan=null;GatewayStageLog replay=null;string phase="",identity="";int frames=0;
                    while(input.Position<input.Length)
                    {
                        if(++frames>5 || reader.ReadInt32()!=0x48575331 || reader.ReadInt32()!=1 || Text(reader)!="1.3.7" || reader.ReadInt32()!=9)throw new OwnerFailure("GW_STAGE_HISTORY_HEADER");
                        string installation=Text(reader),operation=Text(reader),machine=Text(reader),commit=Text(reader),tree=Text(reader),digest=Text(reader);
                        GatewayRecord record=new GatewayRecord {InstallationId=installation,MachineSid=machine,SourceCommit=commit,SourceTree=tree,BundleSha256=digest};
                        if(plan==null){plan=new GatewayStagePlan(record,operation);replay=new GatewayStageLog(plan,canonical,delegate {});}
                        else {plan.Assert(record);if(operation!=plan.OperationId)throw new OwnerFailure("GW_STAGE_HISTORY_BINDING");}
                        phase=Text(reader);identity=Text(reader);replay.Append(phase,identity);
                    }
                    byte[] expected=canonical.ToArray();if(expected.Length!=bytes.Length)throw new OwnerFailure("GW_STAGE_HISTORY_ENCODING");
                    for(int i=0;i<bytes.Length;i++)if(bytes[i]!=expected[i])throw new OwnerFailure("GW_STAGE_HISTORY_ENCODING");
                    return new GatewayStageHistory(plan,phase,identity,frames);
                }
            }
            catch(OwnerFailure){throw;}
            catch(EndOfStreamException){throw new OwnerFailure("GW_STAGE_HISTORY_TRUNCATED");}
            catch(DecoderFallbackException){throw new OwnerFailure("GW_STAGE_HISTORY_ENCODING");}
        }
        internal void AssertPublished(GatewayBuildIdentity build,string machine)
        {
            if(Frames!=5 || Phase!="published")throw new OwnerFailure("GW_STAGE_RECONCILIATION_REQUIRED");
            if(Plan.MachineSid!=machine || Plan.Commit!=build.Commit || Plan.Tree!=build.Tree)throw new OwnerFailure("GW_STAGE_HISTORY_BINDING");
        }
    }

    internal interface IGatewayStageRecovery
    {
        void AcquireExclusive();
        IEnumerable<string> JournalNames();
        byte[] ReadJournal(string name);
        void VerifyPublished(GatewayStageHistory history);
        IEnumerable<string> BundleNames();
    }
    internal static class GatewayStageRecovery
    {
        internal static HashSet<string> Check(IGatewayStageRecovery platform,GatewayBuildIdentity build,string machine)
        {
            platform.AcquireExclusive();HashSet<string> published=new HashSet<string>(StringComparer.Ordinal),journals=new HashSet<string>(StringComparer.Ordinal);int count=0;
            foreach(string name in platform.JournalNames())
            {
                if(++count>256 || !journals.Add(name) || !System.Text.RegularExpressions.Regex.IsMatch(name??"","\\A[0-9a-f-]{36}\\.[0-9a-f-]{36}\\.state\\z"))throw new OwnerFailure("GW_STAGE_HISTORY_NAMESPACE");
                GatewayStageHistory history=GatewayStageHistory.Inspect(platform.ReadJournal(name));history.AssertPublished(build,machine);
                if(name!=history.Plan.InstallationId+"."+history.Plan.OperationId+".state")throw new OwnerFailure("GW_STAGE_HISTORY_NAMESPACE");
                platform.VerifyPublished(history);published.Add(history.Plan.Digest);
            }
            count=0;HashSet<string> seen=new HashSet<string>(StringComparer.Ordinal);
            foreach(string name in platform.BundleNames())
            {
                if(++count>257 || !seen.Add(name))throw new OwnerFailure("GW_STAGE_HISTORY_NAMESPACE");
                if(name!=".staging.lock" && !published.Contains(name))throw new OwnerFailure("GW_STAGE_RECONCILIATION_REQUIRED");
            }
            if(!seen.Contains(".staging.lock") || seen.Count!=published.Count+1)throw new OwnerFailure("GW_STAGE_RECONCILIATION_REQUIRED");
            return published;
        }
    }

    // The caller owns this transaction before Run. No effect is retried after
    // failure; Dispose only closes retained handles, never deletes stage data.
    internal sealed class GatewayBundleStaging : IDisposable
    {
        private readonly object gate=new object();
        private readonly GatewayBundleLease source;
        private readonly GatewayRecord record;
        private readonly GatewayBuildIdentity build;
        private readonly GatewayStagePlan plan;
        private readonly IGatewayStageBackend backend;
        private GatewayBundleLease staged,published;
        private IGatewayStageFile writing;
        private bool used,closed;
        internal string State {get;private set;}
        internal GatewayBundleStaging(GatewayBundleLease input,GatewayRecord identity,GatewayBuildIdentity expected,GatewayStagePlan operation,IGatewayStageBackend platform)
        {
            if(input==null || identity==null || expected==null || operation==null || platform==null)throw new OwnerFailure("GW_STAGE_ARGUMENT");
            operation.Assert(identity);input.AssertBinding(identity);input.AssertBuild(expected);if(expected.Commit!=identity.SourceCommit || expected.Tree!=identity.SourceTree)throw new OwnerFailure("GW_STAGE_BINDING");
            source=input;record=identity.Copy();build=expected;plan=operation;backend=platform;State="new";
        }
        internal static GatewayBundleStaging PrepareNative(GatewayRecord record)
        {
            GatewayBuildIdentity build=GatewayBuildIdentity.Current();GatewayStagePlan plan=new GatewayStagePlan(record,Guid.NewGuid().ToString("D"));
            GatewayBundleLease source=new GatewayBundleLease(new NativeGatewayStageInbox(plan.Digest),build,record);
            return new GatewayBundleStaging(source,record,build,plan,new NativeGatewayStageBackend(plan));
        }
        internal void Run()
        {
            lock(gate)
            {
            if(used || closed)throw new OwnerFailure("GW_STAGE_ALREADY_USED");used=true;
            try
            {
                source.VerifyForStaging();source.Check();
                backend.Begin(plan);State="reserved";backend.CreateDirectory();State="copying";
                GatewayBundleEntry[] inventory=source.Inventory();
                // The manifest is copied last; no partial stage is a bundle.
                Array.Sort(inventory,delegate(GatewayBundleEntry a,GatewayBundleEntry b) {if(a.Role==b.Role)return String.CompareOrdinal(a.Name,b.Name);if(a.Role=="manifest")return 1;if(b.Role=="manifest")return -1;return String.CompareOrdinal(a.Name,b.Name);});
                foreach(GatewayBundleEntry entry in inventory)
                {
                    writing=backend.CreateFile(entry.Name);if(writing==null)throw new OwnerFailure("GW_STAGE_FILE");
                    source.CopyFile(entry.Name,writing.Output);writing.FlushAndCheck(entry.Bytes);writing.Dispose();writing=null;
                }
                staged=new GatewayBundleLease(backend.OpenStaged(),build,record);staged.Verify();source.Check();backend.RecordSealed();State="sealed";
                // Close readback handles before same-parent rename. The private
                // parent and measured staging-directory identity remain held.
                staged.Dispose();staged=null;backend.RecordPublishIntent();State="publish-intent";
                backend.Publish();published=new GatewayBundleLease(backend.OpenPublished(),build,record);published.Verify();source.Check();
                backend.RecordPublished();State="published";
            }
            catch {State="blocked";throw;}
            }
        }
        public void Dispose()
        {
            lock(gate)
            {
            if(closed)return;
            if(writing!=null){writing.Dispose();writing=null;}
            if(staged!=null){staged.Dispose();staged=null;}
            if(published!=null){published.Dispose();published=null;}
            source.Dispose();backend.Dispose();closed=true;
            }
        }
    }
    internal sealed class NativeGatewayStageInbox : IGatewayBundleSource
    {
        private readonly string digest;private NativeGatewayBundleSource source;private bool closed;
        internal NativeGatewayStageInbox(string value){GatewayBundleManifest.Digest(value);digest=value;}
        public void Check(){if(closed)throw new OwnerFailure("GW_STAGE_INBOX_CLOSED");if(source==null)source=NativeGatewayBundleSource.Inbox(digest);source.Check();}
        public string[] Names(){Check();return source.Names();}
        public IGatewayBundleFile Open(string name){Check();return source.Open(name);}
        public void Dispose(){if(closed)return;if(source!=null)source.Dispose();closed=true;}
    }

    internal static class GatewayStageNative
    {
        internal const string DirectorySecurity="O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]internal static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr attributes,uint creation,uint flags,IntPtr template);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)][return:MarshalAs(UnmanagedType.Bool)]internal static extern bool CreateDirectoryW(string path,ref WorkerNative.SecurityAttributes attributes);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)][return:MarshalAs(UnmanagedType.Bool)]internal static extern bool MoveFileExW(string source,string destination,uint flags);
        [DllImport("kernel32.dll",SetLastError=true)][return:MarshalAs(UnmanagedType.Bool)]internal static extern bool GetFileInformationByHandle(SafeFileHandle file,out WorkerNative.FileInformation info);
        internal static string Identity(SafeFileHandle handle,bool directory)
        {
            WorkerNative.FileInformation info;OwnerNative.Check(GetFileInformationByHandle(handle,out info),"GW_STAGE_INFORMATION");
            if((info.Attributes&0x400)!=0 || ((info.Attributes&16)!=0)!=directory || (!directory && info.Links!=1) || info.Volume==0 || (info.IndexHigh==0 && info.IndexLow==0))throw new OwnerFailure("GW_STAGE_OBJECT");
            return info.Volume.ToString("x8")+":"+(((ulong)info.IndexHigh<<32)|info.IndexLow).ToString("x16")+":"+(((ulong)(uint)info.Created.dwHighDateTime<<32)|(uint)info.Created.dwLowDateTime).ToString("x16");
        }
        internal static T WithSecurity<T>(bool directory,Func<WorkerNative.SecurityAttributes,T> action)
        {
            RawSecurityDescriptor raw=directory?new RawSecurityDescriptor(DirectorySecurity):new RawSecurityDescriptor("O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)");
            byte[] bytes=new byte[raw.BinaryLength];raw.GetBinaryForm(bytes,0);IntPtr descriptor=Marshal.AllocHGlobal(bytes.Length);
            try {Marshal.Copy(bytes,0,descriptor,bytes.Length);WorkerNative.SecurityAttributes attributes=new WorkerNative.SecurityAttributes {Size=Marshal.SizeOf(typeof(WorkerNative.SecurityAttributes)),Descriptor=descriptor};return action(attributes);}
            finally {Marshal.FreeHGlobal(descriptor);}
        }
        internal static SafeFileHandle NewFile(string path,Action finalFence=null)
        {
            return WithSecurity(false,delegate(WorkerNative.SecurityAttributes attributes) {
                IntPtr native=Marshal.AllocHGlobal(attributes.Size);
                try {Marshal.StructureToPtr(attributes,native,false);if(finalFence!=null)finalFence();SafeFileHandle handle=CreateFileW(path,0xc0020080,0,native,1,0x08200000,IntPtr.Zero);if(handle.IsInvalid){handle.Dispose();throw new OwnerFailure("GW_STAGE_CREATE_NEW_FILE");}return handle;}
                finally {Marshal.FreeHGlobal(native);}
            });
        }
    }
    internal sealed class NativeGatewayStageFile : IGatewayStageFile
    {
        private readonly string path;private string identity;private SafeFileHandle handle;private FileStream output;private GatewayInstallationStream guarded;
        private readonly OwnerContext.NativeInstallation.Claim claim;private bool begun,closed;internal bool Closed{get{return closed;}}
        internal NativeGatewayStageFile(string name):this(name,null){try{Open();}catch{Dispose();throw;}}
        internal NativeGatewayStageFile(string name,OwnerContext.NativeInstallation.Claim actor){GatewayPath.AssertAbsolute(name);path=name;claim=actor;}
        internal void Open()
        {
            if(begun || closed)throw new OwnerFailure("GW_STAGE_FILE_CLOSED");begun=true;if(claim!=null)claim.AssertStaging();
            if(claim!=null)claim.FenceStaging();handle=GatewayStageNative.NewFile(path,claim==null?null:new Action(claim.FenceStaging));identity=GatewayStageNative.Identity(handle,false);output=new FileStream(handle,FileAccess.ReadWrite,claim==null?65536:1,false);
            if(claim!=null)guarded=new GatewayInstallationStream(output,claim.FenceStaging);
        }
        public Stream Output{get{if(closed || output==null)throw new OwnerFailure("GW_STAGE_FILE_CLOSED");return guarded==null?(Stream)output:guarded;}}
        public void FlushAndCheck(long bytes)
        {
            if(closed || bytes<1 || bytes>8589934592L || output==null)throw new OwnerFailure("GW_STAGE_FILE_LENGTH");if(claim!=null)claim.FenceStaging();output.Flush(true);if(claim!=null)claim.FenceStaging();
            if(output.Length!=bytes || GatewayStageNative.Identity(handle,false)!=identity)throw new OwnerFailure("GW_STAGE_FILE_DRIFT");GatewayPathCustody.AssertPrivate(File.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),false);if(claim!=null)claim.FenceStaging();
        }
        public void Dispose(){if(closed)return;if(guarded!=null){guarded.Dispose();guarded=null;}if(output!=null){output.Dispose();output=null;}if(handle!=null){handle.Dispose();handle=null;}closed=true;}
    }

    // Pure derivation runs before any journal/directory creation. Bound every
    // possible manifest name under the same ordinary Win32 path policy.
    internal sealed class GatewayStagePaths
    {
        internal readonly string Bundles,Journals,Stage,Final,Journal;
        internal GatewayStagePaths(string root,GatewayStagePlan plan)
        {
            GatewayPath.AssertAbsolute(root);
            Bundles=Path.Combine(root,"gateway-bundles");Journals=Path.Combine(root,"gateway-staging");
            Stage=Path.Combine(Bundles,"stage-"+plan.OperationId);Final=Path.Combine(Bundles,plan.Digest);
            Journal=Path.Combine(Journals,plan.InstallationId+"."+plan.OperationId+".state");
            string longest=new string('a',101)+".json";GatewayBundleManifest.Name(longest);
            foreach(string path in new string[] {Bundles,Journals,Stage,Final,Journal,Path.Combine(Stage,longest),Path.Combine(Final,longest)})
                GatewayPath.AssertAbsolute(path);
        }
    }

    internal sealed class NativeGatewayStageBackend : IGatewayStageBackend,IGatewayStageRecovery
    {
        private readonly GatewayStagePlan plan;
        private readonly string stage,final,journalPath;
        private GatewayPathCustody parent,journalParent;
        private SafeFileHandle directory,exclusive;
        private readonly List<IDisposable> recoveryHeld=new List<IDisposable>();
        private FileStream journal;
        private GatewayStageLog log;private readonly OwnerContext.NativeInstallation.Claim installationClaim;private NativeGatewayStageFile pendingFile;private SafeFileHandle journalHandle;private GatewayInstallationStream journalGuard;
        private string identity,state="new";private bool closed,uncertain;
        internal NativeGatewayStageBackend(GatewayStagePlan value):this(value,null){}
        internal NativeGatewayStageBackend(GatewayStagePlan value,OwnerContext.NativeInstallation.Claim claim)
        {
            installationClaim=claim;
            if(value==null)throw new OwnerFailure("GW_STAGE_MACHINE");plan=value;
            GatewayBuildIdentity build=GatewayBuildIdentity.Current();if(build.Commit!=plan.Commit || build.Tree!=plan.Tree)throw new OwnerFailure("GW_STAGE_BUILD");
            string root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"HyperWatch-HostHelper");
            GatewayStagePaths paths=new GatewayStagePaths(root,plan);
            stage=paths.Stage;final=paths.Final;journalPath=paths.Journal;
            bundleRoot=paths.Bundles;stagingRoot=paths.Journals;
        }
        private readonly string bundleRoot,stagingRoot;
        private void Require(string wanted){if(installationClaim!=null)installationClaim.AssertStaging();if(closed || uncertain || state!=wanted)throw new OwnerFailure("GW_STAGE_PHASE");}
        private void Append(string next)
        {
            try
            {
            if(installationClaim!=null)installationClaim.FenceStaging();log.Append(next,identity??"");if(installationClaim!=null)installationClaim.FenceStaging();state=next;
            }
            catch{uncertain=true;throw;}
        }
        private void CheckDirectory(string path)
        {
            if(directory==null || GatewayStageNative.Identity(directory,true)!=identity)throw new OwnerFailure("GW_STAGE_DIRECTORY_DRIFT");
            using(SafeFileHandle fresh=GatewayStageNative.CreateFileW(path,0x20080,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero))
                if(fresh.IsInvalid || GatewayStageNative.Identity(fresh,true)!=identity)throw new OwnerFailure("GW_STAGE_DIRECTORY_DRIFT");
            GatewayPathCustody.AssertPrivate(Directory.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),true);
        }
        void IGatewayStageRecovery.AcquireExclusive()
        {
            // OPEN_ALWAYS creates only the fixed empty private lock. A stale
            // name is never proof of an operation: all histories are audited.
            if(exclusive!=null)throw new OwnerFailure("GW_STAGE_EXCLUSIVE_USED");
            exclusive=GatewayStageNative.WithSecurity(false,delegate(WorkerNative.SecurityAttributes attributes) {
                IntPtr native=Marshal.AllocHGlobal(attributes.Size);
                try {Marshal.StructureToPtr(attributes,native,false);if(installationClaim!=null)installationClaim.FenceStaging();return GatewayStageNative.CreateFileW(Path.Combine(bundleRoot,".staging.lock"),0xc0020080,0,native,4,0x02200000,IntPtr.Zero);}
                finally {Marshal.FreeHGlobal(native);}
            });
            if(exclusive.IsInvalid)throw new OwnerFailure("GW_STAGE_EXCLUSIVE_BUSY");GatewayStageNative.Identity(exclusive,false);
            WorkerNative.FileInformation info;OwnerNative.Check(GatewayStageNative.GetFileInformationByHandle(exclusive,out info),"GW_STAGE_EXCLUSIVE_FILE");
            if(info.SizeHigh!=0 || info.SizeLow!=0)throw new OwnerFailure("GW_STAGE_EXCLUSIVE_FILE");
            GatewayPathCustody.AssertPrivate(File.GetAccessControl(Path.Combine(bundleRoot,".staging.lock"),AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),false);
        }
        IEnumerable<string> IGatewayStageRecovery.JournalNames()
        {foreach(string path in Directory.EnumerateFileSystemEntries(stagingRoot))yield return Path.GetFileName(path);}
        byte[] IGatewayStageRecovery.ReadJournal(string name)
        {
            if(!System.Text.RegularExpressions.Regex.IsMatch(name??"","\\A[0-9a-f-]{36}\\.[0-9a-f-]{36}\\.state\\z"))throw new OwnerFailure("GW_STAGE_HISTORY_NAMESPACE");
            NativeGatewayBundleFile file=new NativeGatewayBundleFile(Path.Combine(stagingRoot,name));recoveryHeld.Add(file);
            if(file.Length<1 || file.Length>8192)throw new OwnerFailure("GW_STAGE_HISTORY_BOUNDS");byte[] raw=new byte[(int)file.Length];int offset=0;
            while(offset<raw.Length){int read=file.Input.Read(raw,offset,raw.Length-offset);if(read<=0)throw new OwnerFailure("GW_STAGE_HISTORY_TRUNCATED");offset+=read;}file.Check();return raw;
        }
        void IGatewayStageRecovery.VerifyPublished(GatewayStageHistory history)
        {
            history.AssertPublished(GatewayBuildIdentity.Current(),plan.MachineSid);
            GatewayRecord record=new GatewayRecord {InstallationId=history.Plan.InstallationId,MachineSid=history.Plan.MachineSid,SourceCommit=history.Plan.Commit,SourceTree=history.Plan.Tree,BundleSha256=history.Plan.Digest};
            GatewayBundleLease lease=new GatewayBundleLease(new NativeGatewayBundleSource(history.Plan.Digest),GatewayBuildIdentity.Current(),record);recoveryHeld.Add(lease);lease.Verify();
            using(SafeFileHandle held=GatewayStageNative.CreateFileW(Path.Combine(bundleRoot,history.Plan.Digest),0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero))
                if(held.IsInvalid || GatewayStageNative.Identity(held,true)!=history.DirectoryIdentity)throw new OwnerFailure("GW_STAGE_DIRECTORY_DRIFT");
        }
        IEnumerable<string> IGatewayStageRecovery.BundleNames()
        {foreach(string path in Directory.EnumerateFileSystemEntries(bundleRoot))yield return Path.GetFileName(path);}
        public void Begin(GatewayStagePlan supplied)
        {
            Require("new");if(supplied!=plan)throw new OwnerFailure("GW_STAGE_BINDING");state="beginning";
            new NativeOwnerPlatform().AssertHelper();if(new NativeOwnerPlatform().MachineSid()!=plan.MachineSid)throw new OwnerFailure("GW_STAGE_MACHINE");
            parent=new GatewayPathCustody();parent.Acquire(bundleRoot,true,true);journalParent=new GatewayPathCustody();journalParent.Acquire(stagingRoot,true,true);
            if(GatewayStageRecovery.Check(this,GatewayBuildIdentity.Current(),plan.MachineSid).Contains(plan.Digest))throw new OwnerFailure("GW_STAGE_BUNDLE_EXISTS");
            if(installationClaim!=null)installationClaim.FenceStaging();journalHandle=GatewayStageNative.NewFile(journalPath,installationClaim==null?null:new Action(installationClaim.FenceStaging));
            journal=new FileStream(journalHandle,FileAccess.ReadWrite,installationClaim==null?4096:1,false);
            if(installationClaim!=null)journalGuard=new GatewayInstallationStream(journal,installationClaim.FenceStaging);
            log=new GatewayStageLog(plan,journalGuard==null?(Stream)journal:journalGuard,delegate {if(installationClaim!=null)installationClaim.FenceStaging();journal.Flush(true);if(installationClaim!=null)installationClaim.FenceStaging();});
            Append("reserved");
        }
        public void CreateDirectory()
        {
            Require("reserved");GatewayStageNative.WithSecurity(true,delegate(WorkerNative.SecurityAttributes attributes) {if(installationClaim!=null)installationClaim.FenceStaging();OwnerNative.Check(GatewayStageNative.CreateDirectoryW(stage,ref attributes),"GW_STAGE_CREATE_NEW_DIRECTORY");return true;});
            directory=GatewayStageNative.CreateFileW(stage,0x20080,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero);if(directory.IsInvalid)throw new OwnerFailure("GW_STAGE_DIRECTORY");
            identity=GatewayStageNative.Identity(directory,true);CheckDirectory(stage);Append("created");
        }
        public IGatewayStageFile CreateFile(string name)
        {Require("created");CheckDirectory(stage);GatewayBundleManifest.Name(name);if(pendingFile!=null && !pendingFile.Closed)throw new OwnerFailure("GW_STAGE_FILE_CLOSED");pendingFile=new NativeGatewayStageFile(Path.Combine(stage,name),installationClaim);pendingFile.Open();return pendingFile;}
        public IGatewayBundleSource OpenStaged(){Require("created");CheckDirectory(stage);return NativeGatewayBundleSource.Staged(stage);}
        public void RecordSealed(){Require("created");CheckDirectory(stage);Append("sealed");}
        public void RecordPublishIntent(){Require("sealed");CheckDirectory(stage);Append("publish-intent");}
        public void Publish()
        {
            Require("publish-intent");CheckDirectory(stage);
            // Same parent/volume; omit REPLACE_EXISTING and COPY_ALLOWED.
            try{if(installationClaim!=null)installationClaim.FenceStaging();OwnerNative.Check(GatewayStageNative.MoveFileExW(stage,final,8),"GW_STAGE_PUBLISH_UNCONFIRMED");if(installationClaim!=null)installationClaim.FenceStaging();CheckDirectory(final);state="moved";}
            catch{uncertain=true;throw;}
        }
        public IGatewayBundleSource OpenPublished(){Require("moved");CheckDirectory(final);return new NativeGatewayBundleSource(plan.Digest);}
        public void RecordPublished(){Require("moved");CheckDirectory(final);Append("published");}
        public void Dispose()
        {
            if(closed)return;if(pendingFile!=null){pendingFile.Dispose();pendingFile=null;}if(journalGuard!=null){journalGuard.Dispose();journalGuard=null;}if(journal!=null){journal.Dispose();journal=null;}if(journalHandle!=null){journalHandle.Dispose();journalHandle=null;}if(directory!=null){directory.Dispose();directory=null;}
            for(int i=recoveryHeld.Count-1;i>=0;i--){recoveryHeld[i].Dispose();recoveryHeld.RemoveAt(i);}
            if(exclusive!=null){exclusive.Dispose();exclusive=null;}
            if(journalParent!=null){journalParent.Dispose();journalParent=null;}if(parent!=null){parent.Dispose();parent=null;}closed=true;
        }
    }
}
