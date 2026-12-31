// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.IO;
using System.Collections.Generic;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace HyperWatch.GatewayOwner
{
    internal sealed class GatewayInstalledSelection
    {
        internal readonly string Origin,Mode,BundleSha256,Operation;
        internal GatewayInstalledSelection(string origin,string mode,string bundle,string operation)
        {Origin=origin;Mode=mode;BundleSha256=bundle;Operation=operation;}
        // Select an existing-owner opening attempt without rewriting the held
        // installed configuration. This is observation, not runtime authority:
        // OpenForCore must independently authenticate the retained native state.
        // An interrupted or mismatched installation must never become a fresh
        // Install request, nor may a failed Open fall back to installation.
        internal GatewayInstalledSelection ForExisting(GatewayRecord actual,GatewayBuildIdentity build,string machine)
        {
            if(Mode!="LocalManagedWsl" || Operation!="install" || actual==null || build==null)
                throw new OwnerFailure("GW_INSTALLED_EXISTING_SELECTION");
            actual.Validate();
            if(UnfinishedBuild(actual,build,machine))return new GatewayInstalledSelection(Origin,Mode,BundleSha256,"rollback-initialized");
            if(actual.MachineSid!=machine || actual.SourceCommit!=build.Commit || actual.SourceTree!=build.Tree || actual.BundleSha256!=BundleSha256 ||
                (actual.Phase!="imported" && actual.Phase!="stopped") || (actual.Pending!="" && actual.Pending!="start" && actual.Pending!="stop"))
                throw new OwnerFailure("GW_INSTALLED_EXISTING_SELECTION");
            return new GatewayInstalledSelection(Origin,Mode,BundleSha256,"open");
        }
        // This build's gateway import never finished, or its rollback has begun.
        internal bool UnfinishedBuild(GatewayRecord actual,GatewayBuildIdentity build,string machine)
        {
            if(Mode!="LocalManagedWsl" || actual==null || build==null)throw new OwnerFailure("GW_INSTALLED_EXISTING_SELECTION");actual.Validate();
            return actual.MachineSid==machine && actual.SourceCommit==build.Commit && actual.SourceTree==build.Tree && actual.BundleSha256==BundleSha256 &&
                ((actual.Phase=="profile" && actual.Pending=="import") || (actual.Phase=="removed" && actual.Pending=="" && NativeInitializedRollbackJournal.HasPending(actual.InstallationId)));
        }
        internal GatewayInstalledSelection ForArchiveHold()
        {if(Mode!="LocalManagedWsl" || Operation!="install")throw new OwnerFailure("GW_INSTALLED_EXISTING_SELECTION");GatewayBundleManifest.Digest(BundleSha256);return new GatewayInstalledSelection(Origin,Mode,BundleSha256,"rollback-initialized");}
        // A removal counts only while the Setup that asked for it is running.
        // After a Setup that was cut off, its request is still in the file. Then
        // Core opens the gateway as usual, and that never deletes or installs.
        internal GatewayInstalledSelection Admitted(bool removalAuthorized)
        {return Operation=="remove" && !removalAuthorized?new GatewayInstalledSelection(Origin,Mode,BundleSha256,"open"):this;}
        internal void Assert(string operation,string bundle)
        {
            if(Mode!="LocalManagedWsl" || Operation!=operation || (operation!="open" && operation!="install" && operation!="remove") ||
                (operation=="install" && BundleSha256!=bundle) || ((operation=="open" || operation=="remove") && bundle!=null))throw new OwnerFailure("GW_INSTALLED_SELECTION");
        }
        internal void RunInstallationRequest(string bundle,Action existing,Action fresh)
        {RunInstallationRequest(bundle,existing,fresh,null);}
        internal void RunInstallationRequest(string bundle,Action existing,Action fresh,Action initializedRollback)
        {
            GatewayBundleManifest.Digest(bundle);
            if(Mode!="LocalManagedWsl" || BundleSha256!=bundle || (Operation!="open" && Operation!="install" && Operation!="rollback-initialized") || existing==null || fresh==null || (Operation=="rollback-initialized" && initializedRollback==null))throw new OwnerFailure("GW_INSTALLED_SELECTION");
            // Runtime capture, after dead-root reconciliation, selected this
            // route from actual protected state. Failed existing-owner opening
            // must never fall back to provisioning or replay a partial import.
            if(Operation=="open")existing();else if(Operation=="rollback-initialized")initializedRollback();else fresh();
        }
    }
    internal static class GatewayInstalledOrigin
    {
        internal static string Parse(byte[] bytes){return Read(bytes).Origin;}
        internal static GatewayInstalledSelection Read(byte[] bytes)
        {
            if(bytes==null || bytes.Length<1 || bytes.Length>65536)throw new OwnerFailure("GW_INSTALLED_CONFIG");
            string text=new UTF8Encoding(false,true).GetString(bytes).TrimStart('\uFEFF'),origin="",mode=null,bundle=null,operation=null;
            HashSet<string> seen=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach(string raw in text.Split('\n')){
                string line=raw.TrimEnd('\r');if(line.Trim().Length==0 || line.TrimStart().StartsWith("#",StringComparison.Ordinal))continue;
                Match match=Regex.Match(line,@"\A\s*\$env:([A-Za-z_][A-Za-z0-9_]*)\s*=\s*'((?:[^']|'')*)'\s*(?:#.*)?\z");
                if(!match.Success)throw new OwnerFailure("GW_INSTALLED_CONFIG");
                string name=match.Groups[1].Value.ToUpperInvariant();
                if((name!="PORT" && name!="NODE_ENV" && !Regex.IsMatch(name,@"\AHYPERWATCH_[A-Z0-9_]+\z")) || !seen.Add(name))throw new OwnerFailure("GW_INSTALLED_CONFIG");
                if(name=="HYPERWATCH_PUBLIC_ORIGIN")origin=match.Groups[2].Value.Replace("''","'");
                if(name=="HYPERWATCH_GATEWAY_MODE")mode=match.Groups[2].Value;
                if(name=="HYPERWATCH_GATEWAY_BUNDLE_SHA256")bundle=match.Groups[2].Value;
                if(name=="HYPERWATCH_GATEWAY_STARTUP")operation=match.Groups[2].Value;
            }
            Uri uri;
            if(origin.Length!=0 && (origin.Length>261 || !Uri.TryCreate(origin,UriKind.Absolute,out uri) || uri.Scheme!="https" || !uri.IsDefaultPort || uri.Port!=443 ||
                uri.UserInfo!="" || uri.Query!="" || uri.Fragment!="" || uri.AbsolutePath!="/" || uri.Host.Length>253 || uri.Host.Contains("..") ||
                !Regex.IsMatch(uri.Host,@"\A[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\z") || Uri.CheckHostName(uri.Host)==UriHostNameType.Unknown || origin!="https://"+uri.Host))
                throw new OwnerFailure("GW_INSTALLED_ORIGIN");
            if(mode==null && bundle==null && operation==null)return new GatewayInstalledSelection(origin,"CoreOnly",null,null);
            if(mode=="CoreOnly" && bundle==null && operation==null)return new GatewayInstalledSelection(origin,mode,null,null);
            if(mode!="LocalManagedWsl" || origin.Length==0 || origin=="https://localhost" || (operation!="install" && operation!="open" && operation!="remove") ||
                !Regex.IsMatch(bundle??"",@"\A[0-9a-f]{64}\z"))throw new OwnerFailure("GW_INSTALLED_SELECTION");
            return new GatewayInstalledSelection(origin,mode,bundle,operation);
        }
    }
    public sealed class GatewayInstalledPackageView
    {
        public string SourceCommit {get;private set;}
        public string SourceTree {get;private set;}
        public string ManifestSha256 {get;private set;}
        public string ApprovedOrigin {get;private set;}
        public int FilesChecked {get;private set;}
        public string GatewayMode {get;private set;}
        public string BundleManifestSha256 {get;private set;}
        public string StartupOperation {get;private set;}
        public bool WindowsPathCustodyVerified {get{return true;}}
        public bool NativeQualified {get{return false;}}
        public bool PublisherAuthenticated {get{return false;}}
        internal GatewayInstalledPackageView(GatewayBuildIdentity build,string manifest,GatewayInstalledSelection selection,int files)
        {SourceCommit=build.Commit;SourceTree=build.Tree;ManifestSha256=manifest;ApprovedOrigin=selection.Origin;FilesChecked=files;
            GatewayMode=selection.Mode;BundleManifestSha256=selection.BundleSha256;StartupOperation=selection.Operation;}
    }
    // Actual Windows package custody. This does not issue a runtime claim,
    // select a gateway, decrypt a credential, or certify native acceptance.
    public static class GatewayInstalledPackageInspection
    {
        public static GatewayInstalledPackageView Read(string commit,string tree,string manifestSha256,GatewayHostRequestDeadline deadline)
        {
            if(deadline==null)throw new OwnerFailure("GW_INSTALLED_DEADLINE");
            GatewayHostRequestBudget budget=deadline.Consume("GatewayInstalledAdmission");
            GatewayBundleManifest.Digest(manifestSha256);GatewayHostBuildPolicy.Arguments(commit,tree);
            new NativeOwnerPlatform().AssertHelper();GatewayHostRuntime.AssertExpectedBuild(commit,tree);
            GatewayInstalledPackageCustody custody=new GatewayInstalledPackageCustody();
            GatewayInstalledPackageView result;
            try{custody.OpenAdmission(delegate{budget.Remaining();});result=custody.View(manifestSha256);}
            finally{custody.Dispose();}
            budget.Complete();return result;
        }
    }
    // Retained native execution custody, not a serializable admission receipt.
    // The native runtime owns this holder before opening it and releases it
    // only after its effects have closed. No caller-selected root is accepted.
    internal sealed class GatewayInstalledPackageCustody:IDisposable
    {
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        private static extern uint GetFileAttributesW(string path);
        private const int Mutable=unchecked((int)0x500D0156);
        private readonly List<IDisposable> held=new List<IDisposable>();
        private readonly Dictionary<string,FileStream> files=new Dictionary<string,FileStream>(StringComparer.OrdinalIgnoreCase);
        private bool used,closed,capturingRemoval;private string manifestHash;private GatewayInstalledSelection selection;private RemovalSelection removalSelection;
        internal sealed class RemovalSelection
        {
            private readonly GatewayInstalledPackageCustody owner;private readonly GatewayCoreLifetimeChannel.NativeClaim core;
            internal RemovalSelection(GatewayInstalledPackageCustody actual,GatewayCoreLifetimeChannel.NativeClaim captured)
            {
                if(actual==null || !actual.capturingRemoval || actual.removalSelection!=null || captured==null)throw new OwnerFailure("GW_INSTALLED_REMOVAL_SELECTION");
                actual.AssertSelection("remove",null);captured.Check();owner=actual;core=captured;
            }
            internal string Bundle{get{Check(core);return owner.SelectedBundleSha256;}}
            internal void Check(GatewayCoreLifetimeChannel.NativeClaim actual)
            {
                if(!Object.ReferenceEquals(core,actual) || !Object.ReferenceEquals(owner.removalSelection,this) || owner.closed || !owner.used || owner.manifestHash==null)throw new OwnerFailure("GW_INSTALLED_REMOVAL_SELECTION");
                new NativeOwnerPlatform().AssertHelper();actual.Check();owner.AssertSelection("remove",null);
            }
        }
        internal RemovalSelection CaptureRemovalSelection(GatewayCoreLifetimeChannel.NativeClaim core)
        {
            new NativeOwnerPlatform().AssertHelper();AssertSelection("remove",null);
            if(core==null || removalSelection!=null || capturingRemoval)throw new OwnerFailure("GW_INSTALLED_REMOVAL_SELECTION");
            core.Check();capturingRemoval=true;
            try{removalSelection=new RemovalSelection(this,core);return removalSelection;}finally{capturingRemoval=false;}
        }
        // An interrupted removal has no complete gateway to open. Its plan and
        // its last record select the owner that continues it.
        internal bool RemovalFindsInterruptedRemoval(GatewayCoreLifetimeChannel.NativeClaim core)
        {
            new NativeOwnerPlatform().AssertHelper();AssertSelection("remove",null);if(core==null)throw new OwnerFailure("GW_INSTALLED_REMOVAL_SELECTION");core.Check();
            GatewayRemovalPlan plan=NativeGatewayRemovalPlan.FindInterrupted();core.Check();if(plan==null)return false;
            if(!NativeGatewayRemovalPlan.Present(NativeGatewayStore.StateRoot) || plan.Started(NativeInterruptedRemovalState.ReadRecord()))return true;
            // Nothing was deleted yet. Without the unfinished file the gateway
            // is complete, and its ordinary removal starts from the beginning.
            OwnerContext.NativeInterruptedRemoval.DiscardUnstarted(core,SelectedBundleSha256);return false;
        }
        // An unfinished build has no runtime to open, so removal needs its
        // rollback owner. This only selects the owner. The owner proves the
        // record, the stop and every deleted object again.
        internal bool RemovalFindsUnfinishedBuild(GatewayCoreLifetimeChannel.NativeClaim core)
        {
            new NativeOwnerPlatform().AssertHelper();AssertSelection("remove",null);if(core==null)throw new OwnerFailure("GW_INSTALLED_REMOVAL_SELECTION");core.Check();
            uint attributes=GetFileAttributesW(NativeGatewayStore.StateRoot);
            if(attributes==UInt32.MaxValue){int error=Marshal.GetLastWin32Error();if(error!=2 && error!=3)throw new OwnerFailure("GW_INSTALLED_EXISTING_UNKNOWN");return NativeInitializedRollbackJournal.HasArchiveHoldForSelection();}
            // The ordinary store refuses the file that an interrupted write of
            // a rollback leaves behind.
            GatewayRecord begun=NativeInitializedRollbackJournal.FindInterrupted();
            if(begun!=null){bool matches=selection.UnfinishedBuild(begun,GatewayBuildIdentity.Current(),new NativeOwnerPlatform().MachineSid());core.Check();return matches;}
            using(NativeGatewayStore existing=NativeGatewayStore.OpenForInspection()){bool unfinished=selection.UnfinishedBuild(existing.Read(),GatewayBuildIdentity.Current(),new NativeOwnerPlatform().MachineSid());core.Check();return unfinished;}
        }
        // A build that ended after it wrote the finished record. Only its last
        // part is missing. The selected owner finishes it, and then the gateway
        // goes the way of every complete one.
        internal bool RemovalFindsUnfinishedCompletion(GatewayCoreLifetimeChannel.NativeClaim core)
        {
            new NativeOwnerPlatform().AssertHelper();AssertSelection("remove",null);if(core==null)throw new OwnerFailure("GW_INSTALLED_REMOVAL_SELECTION");core.Check();
            if(!NativeGatewayRemovalPlan.Present(NativeGatewayStore.StateRoot))return false;
            using(NativeGatewayStore existing=NativeGatewayStore.OpenForInspection())
            {
                GatewayRecord record=existing.Read();GatewayBuildIdentity build=GatewayBuildIdentity.Current();
                // The ordinary opening has the exact refusal for all others.
                bool unfinished=record.Phase=="stopped" && record.Pending=="" && !record.PossiblyRunning && record.SourceCommit==build.Commit && record.SourceTree==build.Tree && record.BundleSha256==SelectedBundleSha256 && NativeUnfinishedCompletion.Find(existing,record);
                core.Check();return unfinished;
            }
        }
        private static string Hash(byte[] bytes)
        {using(SHA256 sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-","").ToLowerInvariant();}
        private static byte[] Read(FileStream file,int maximum,Action check)
        {
            check();if(file.Length<1 || file.Length>maximum)throw new OwnerFailure("GW_INSTALLED_BOUNDS");
            byte[] bytes=new byte[(int)file.Length];file.Position=0;int at=0;
            while(at<bytes.Length){check();int count=file.Read(bytes,at,bytes.Length-at);if(count<1)throw new OwnerFailure("GW_INSTALLED_READ");at+=count;}
            if(file.ReadByte()!=-1 || file.Length!=bytes.Length)throw new OwnerFailure("GW_INSTALLED_READ");check();return bytes;
        }
        internal void Open(Action check){OpenCore(check,true);}
        internal void OpenAdmission(Action check){OpenCore(check,false);}
        private void OpenCore(Action check,bool inspectRuntime)
        {
            if(used || closed || check==null)throw new OwnerFailure("GW_INSTALLED_CUSTODY_USED");used=true;
            check();new NativeOwnerPlatform().AssertHelper();GatewayBuildIdentity.Current();
            string assembly=typeof(GatewayInstalledPackageInspection).Assembly.Location;
            DirectoryInfo service=Directory.GetParent(assembly),runtime=service==null?null:service.Parent;
            if(service==null || runtime==null || runtime.Parent==null || service.Name!="service" || runtime.Name!="runtime" || Path.GetFileName(assembly)!="HyperWatch.GatewayOwner.dll")throw new OwnerFailure("GW_INSTALLED_LOCATION");
            string root=runtime.Parent.FullName;
                held.Add(new GatewayPathCustody(root,true,false));
                Queue<string> pending=new Queue<string>();pending.Enqueue(root);
                while(pending.Count!=0){
                    check();string directory=pending.Dequeue();
                    held.Add(new GatewayPathCustody(directory,true,false));
                    ProfileAcl.Assert(Directory.GetAccessControl(directory,AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),ProfileAcl.Administrators(),Mutable);
                    foreach(string path in Directory.GetFileSystemEntries(directory)){
                        check();if(held.Count>=8192 || files.Count>=2048)throw new OwnerFailure("GW_INSTALLED_BOUNDS");
                        FileAttributes attributes=File.GetAttributes(path);if((attributes&FileAttributes.ReparsePoint)!=0)throw new OwnerFailure("GW_INSTALLED_REPARSE");
                        if((attributes&FileAttributes.Directory)!=0){pending.Enqueue(path);continue;}
                        held.Add(new GatewayPathCustody(path,false,false));
                        FileStream file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);held.Add(file);
                        GatewayStageNative.Identity(file.SafeFileHandle,false);
                        ProfileAcl.Assert(File.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),ProfileAcl.Administrators(),Mutable);
                        files.Add(path.Substring(root.Length+1).Replace('\\','/'),file);
                    }
                }
                FileStream manifest,config;
                if(!files.TryGetValue("PACKAGE-MANIFEST.json",out manifest) || !files.TryGetValue("config/hyperwatch.env.ps1",out config))throw new OwnerFailure("GW_INSTALLED_REQUIRED_FILE");
                manifestHash=Hash(Read(manifest,1048576,check));
                selection=GatewayInstalledOrigin.Read(Read(config,65536,check)).Admitted(HyperWatch.Lifecycle.NativeLease.GatewayRemovalAuthorized());check();
                // File/config custody admits an attempt, not native state.
                // Admission must not wait for an interrupted owner's store
                // before Core can reconcile that exact dead owner's resources.
                // Actual runtime capture always reopens and validates state.
                if(inspectRuntime && selection.Mode=="LocalManagedWsl" && selection.Operation=="install"){
                    // Absence is established by the actual native error, never
                    // File.Exists (which conceals access errors). Existing state
                    // is read under the store's custody/exclusive lock. Any
                    // unknown, partial, busy or foreign state blocks admission.
                    uint attributes=GetFileAttributesW(NativeGatewayStore.StateRoot);
                    if(attributes==UInt32.MaxValue){int error=Marshal.GetLastWin32Error();if(error!=2 && error!=3)throw new OwnerFailure("GW_INSTALLED_EXISTING_UNKNOWN");if(NativeInitializedRollbackJournal.HasArchiveHoldForSelection())selection=selection.ForArchiveHold();else NativeInitializedRollbackJournal.AssertFreshInstallEligible();}
                    else{
                        check();using(NativeGatewayStore existing=NativeGatewayStore.OpenForInspection()){
                            selection=selection.ForExisting(existing.Read(),GatewayBuildIdentity.Current(),new NativeOwnerPlatform().MachineSid());check();
                        }
                    }
                }
        }
        internal void AssertSelection(string operation,string bundle)
        {if(closed || selection==null)throw new OwnerFailure("GW_INSTALLED_SELECTION");selection.Assert(operation,bundle);}
        internal void RunInstallationRequest(string bundle,Action existing,Action fresh)
        {if(closed || selection==null)throw new OwnerFailure("GW_INSTALLED_SELECTION");selection.RunInstallationRequest(bundle,existing,fresh);}
        internal void RunInstallationRequest(string bundle,Action existing,Action fresh,Action initializedRollback)
        {if(closed || selection==null)throw new OwnerFailure("GW_INSTALLED_SELECTION");selection.RunInstallationRequest(bundle,existing,fresh,initializedRollback);}
        internal void AssertInstallationRequest(string bundle)
        {
            if(closed || selection==null || selection.Mode!="LocalManagedWsl" || selection.BundleSha256!=bundle || (selection.Operation!="install" && selection.Operation!="open" && selection.Operation!="rollback-initialized"))throw new OwnerFailure("GW_INSTALLED_SELECTION");
            GatewayBundleManifest.Digest(bundle);
        }
        internal string SelectedBundleSha256
        {get{if(closed || selection==null || selection.Mode!="LocalManagedWsl")throw new OwnerFailure("GW_INSTALLED_SELECTION");return selection.BundleSha256;}}
        internal GatewayInstalledPackageView View(string expectedManifest)
        {
            if(closed || manifestHash==null || manifestHash!=expectedManifest)throw new OwnerFailure("GW_INSTALLED_MANIFEST_BINDING");
            return new GatewayInstalledPackageView(GatewayBuildIdentity.Current(),manifestHash,selection,files.Count);
        }
        public void Dispose()
        {
            if(closed)return;
            // A failed close retains the exact slot for cleanup-only retry.
            while(held.Count!=0){int index=held.Count-1;held[index].Dispose();held.RemoveAt(index);}
            closed=true;
        }
    }
    public sealed class GatewayInspectionResult
    {
        public string State { get; internal set; }
        public string InstallationId { get; internal set; }
        public string SourceCommit { get; internal set; }
        public string SourceTree { get; internal set; }
        public string PendingOperation { get; internal set; }
        public bool PossiblyRunning { get; internal set; }
        public bool NativeQualified { get { return false; } }
        public bool LifecycleIntegrated { get { return false; } }
        public bool SafeForOrdinarySetup { get; internal set; }
        // A build that stopped before the gateway was complete. Its history
        // names the objects it created, so a removal can check each of them.
        public bool RemovableUnfinishedBuild { get; internal set; }
        // A removal that stopped after its first deletion, or while its first
        // record was written. Its plan is complete, so a removal continues it.
        public bool ResumableRemoval { get; internal set; }
    }
    // Read-only status bridge. It does not decrypt a credential or confer
    // ownership/start/stop/delete authority from a pathname or client payload.
    public static class GatewayInspection
    {
        // Compatibility metadata for the explicit publication reconciler.
        // Its presence never attests a running/qualified gateway.
        public const int PublicationRecoveryFenceVersion=1;
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern uint GetFileAttributesW(string path);
        // A durable Setup recovery fence survives process loss and reboot.
        // This is denial only, never native ownership or absence authority.
        // Call only while holding the shared runtime lease, before reserving
        // an owner, so publication recovery and native opening cannot race.
        internal static void AssertPublicationRecoveryAbsent()
        {
            string path=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"HyperWatch-HostHelper","gateway-publication-recovery");
            uint attributes=GetFileAttributesW(path);
            if(attributes!=UInt32.MaxValue)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_PENDING");
            int error=Marshal.GetLastWin32Error();
            if(error!=2 && error!=3)throw new OwnerFailure("GW_PUBLICATION_RECOVERY_UNKNOWN");
        }
        // The gateway is no longer complete. Opening or installing it would
        // only fail later, so say at once what is needed. The seal is not read:
        // this can only refuse.
        internal static void AssertNoInterruptedRemoval()
        {if(NativeGatewayRemovalPlan.FindInterrupted()!=null)throw new OwnerFailure("GW_REMOVAL_INTERRUPTED");}
        internal static GatewayInspectionResult Describe(GatewayRecord record)
        {
            if (record == null) return new GatewayInspectionResult {State = "not-installed", InstallationId = "", SourceCommit = "", SourceTree = "", PendingOperation = "", SafeForOrdinarySetup = true};
            record.Validate();
            return new GatewayInspectionResult {State = record.Pending == "" ? record.Phase : "reconciliation-required", InstallationId = record.InstallationId,
                SourceCommit = record.SourceCommit, SourceTree = record.SourceTree, PendingOperation = record.Pending, PossiblyRunning = record.PossiblyRunning || record.Pending == "import",
                // Even a removed record retains its namespace/tombstones.
                // Ordinary Setup has no implemented journal-retirement path.
                SafeForOrdinarySetup = false};
        }
        public static GatewayInspectionResult Read()
        {
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                if (identity.User.Value != "S-1-5-18" && !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                    throw new OwnerFailure("GW_STATE_INSPECTION_IDENTITY");
            using (WindowsIdentity impersonated = WindowsIdentity.GetCurrent(true))
                if (impersonated != null) throw new OwnerFailure("GW_STATE_INSPECTION_IMPERSONATION");
            string parent = Path.GetDirectoryName(NativeGatewayStore.StateRoot);
            uint parentAttributes = GetFileAttributesW(parent);
            if (parentAttributes == UInt32.MaxValue)
            {
                int error = Marshal.GetLastWin32Error();
                if (error != 2 && error != 3) throw new OwnerFailure("GW_STATE_INSPECTION_UNKNOWN");
                using (new GatewayPathCustody(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), true, false)) return Describe(null);
            }
            using (new GatewayPathCustody(parent, true, true)) return ReadUnderParent();
        }
        internal static GatewayInspectionResult RetainedOrigin()
        {return new GatewayInspectionResult {State="reconciliation-required",InstallationId="",SourceCommit="",SourceTree="",PendingOperation="import",PossiblyRunning=true,SafeForOrdinarySetup=false};}
        // Redacted diagnostic for an administrator preparing explicit native
        // maintenance. Opening the actual exclusive store fails while an owner
        // holds it. This view grants no removal or reconciliation authority.
        public static GatewayInspectionResult ReadForMaintenance()
        {
            GatewayRemovalPlan interrupted=NativeGatewayRemovalPlan.FindInterrupted();
            if(interrupted!=null)
            {
                NativeInterruptedRemovalState.AssertUnowned();GatewayRecord original=interrupted.Original;if(original.MachineSid!=new NativeOwnerPlatform().MachineSid())throw new OwnerFailure("GW_STATE_MACHINE");
                GatewayInspectionResult result=Describe(original);result.State="reconciliation-required";result.PendingOperation="unregister";result.ResumableRemoval=true;return result;
            }
            // The removal of an unfinished build that has begun. Its original
            // record says what it was, whatever the rollback has reached.
            GatewayRecord begun=NativeInitializedRollbackJournal.FindInterrupted();
            if(begun!=null)
            {
                NativeInterruptedRemovalState.AssertUnowned();if(begun.MachineSid!=new NativeOwnerPlatform().MachineSid())throw new OwnerFailure("GW_STATE_MACHINE");
                GatewayInspectionResult result=Describe(begun);result.RemovableUnfinishedBuild=true;return result;
            }
            using(NativeGatewayStore store=NativeGatewayStore.OpenForInspection())
            {
                GatewayRecord record=store.Read();
                if(record.MachineSid!=new NativeOwnerPlatform().MachineSid())throw new OwnerFailure("GW_STATE_MACHINE");
                GatewayInspectionResult result=Describe(record);
                if(record.Phase=="profile" && record.Pending=="import")result.RemovableUnfinishedBuild=RemovableBuild(UnfinishedPhase(record),KeyFiles(),record.InstallationId);
                return result;
            }
        }
        // Every removal is bound to the key file of the build. It is written right
        // after the first history entry, so a build can stop without one.
        internal static bool RemovableBuild(string phase,string[] keys,string installation)
        {
            if(!GatewayImportStopPlan.RemovablePhase(phase) && !GatewayInterruptedImportPlan.RemovablePhase(phase))return false;
            try{GatewayInterruptedImportPlan.GenerationOf(keys,installation);return true;}catch(OwnerFailure){return false;}
        }
        private static string[] KeyFiles()
        {try{return Directory.GetFileSystemEntries(NativeInitializationKeyBackend.Root);}catch(IOException){return new string[0];}catch(UnauthorizedAccessException){return new string[0];}}
        // Setup must know this before it changes the installed selection. An
        // unreadable history stays with the retained evidence.
        internal static string UnfinishedPhase(GatewayRecord record)
        {
            try{
                using(NativeInitializationKeyRecoveryBackend.RecoveryFile history=new NativeInitializationKeyRecoveryBackend.RecoveryFile(NativeGatewayImportAttemptBackend.Root,".attempt.lock",record.InstallationId+"."+record.OperationId+".attempt",GatewayImportAttemptLog.MaximumBytes))
                    return GatewayImportHistory.Inspect(history.Open(),new GatewayImportAttemptPlan(record)).Phase;
            }catch(OwnerFailure){return "";}catch(IOException){return "";}catch(UnauthorizedAccessException){return "";}
        }
        // Setup holds the runtime exclusion. A committed gateway keeps its
        // witness, retirement journal and runtime key even while stopped.
        public static GatewayInspectionResult ReadForStoppedRepair(string bundle)
        {
            GatewayBundleManifest.Digest(bundle);
            AssertPublicationRecoveryAbsent();
            using (NativeGatewayStore store = NativeGatewayStore.OpenForInspection())
            {
                GatewayRecord record = store.Read();
                if (record.MachineSid != new NativeOwnerPlatform().MachineSid() ||
                    record.BundleSha256 != bundle || record.Phase != "stopped" ||
                    record.Pending != "" || record.PossiblyRunning)
                    throw new OwnerFailure("GW_MAINTENANCE_STOPPED_REPAIR_STATE");
                AssertPublicationRecoveryAbsent();
                return Describe(record);
            }
        }
        private static GatewayInspectionResult ReadUnderParent()
        {
            // The plan of a removal leaves this folder last of all.
            if(NativeGatewayRemovalPlan.Present(NativeGatewayRemovalPlan.Root))return RetainedOrigin();
            uint runtimeKey=GetFileAttributesW(GatewayRuntimeKeyFiles.Root);if(runtimeKey!=UInt32.MaxValue)return RetainedOrigin();int runtimeKeyError=Marshal.GetLastWin32Error();if(runtimeKeyError!=2 && runtimeKeyError!=3)throw new OwnerFailure("GW_STATE_INSPECTION_UNKNOWN");
            uint retirement=GetFileAttributesW(NativeRetirementBackend.Root);if(retirement!=UInt32.MaxValue)return RetainedOrigin();int retirementError=Marshal.GetLastWin32Error();if(retirementError!=2 && retirementError!=3)throw new OwnerFailure("GW_STATE_INSPECTION_UNKNOWN");
            uint committed=GetFileAttributesW(NativeCommittedFiles.Root);if(committed!=UInt32.MaxValue)return RetainedOrigin();int committedError=Marshal.GetLastWin32Error();if(committedError!=2 && committedError!=3)throw new OwnerFailure("GW_STATE_INSPECTION_UNKNOWN");
            uint publication=GetFileAttributesW(GatewayPublicationHold.Root);
            if(publication!=UInt32.MaxValue)return RetainedOrigin();
            int publicationError=Marshal.GetLastWin32Error();if(publicationError!=2 && publicationError!=3)throw new OwnerFailure("GW_STATE_INSPECTION_UNKNOWN");
            uint transition=GetFileAttributesW(NativeImportTransitionBackend.Root);
            if(transition!=UInt32.MaxValue)
            {
                if((transition&0x400)!=0 || (transition&0x10)==0)throw new OwnerFailure("GW_STATE_INSPECTION_PATH");
                using(new GatewayPathCustody(NativeImportTransitionBackend.Root,true,true))return RetainedOrigin();
            }
            int transitionError=Marshal.GetLastWin32Error();if(transitionError!=2 && transitionError!=3)throw new OwnerFailure("GW_STATE_INSPECTION_UNKNOWN");
            // Orphan/retained origin evidence is outside the main state root.
            // Its existence is a HOLD, never ownership or stopped proof.
            uint origin=GetFileAttributesW(NativeGatewayImportOriginBackend.Root);
            if(origin!=UInt32.MaxValue)
            {
                if((origin&0x400)!=0 || (origin&0x10)==0)throw new OwnerFailure("GW_STATE_INSPECTION_PATH");
                using(new GatewayPathCustody(NativeGatewayImportOriginBackend.Root,true,true))return RetainedOrigin();
            }
            int originError=Marshal.GetLastWin32Error();if(originError!=2 && originError!=3)throw new OwnerFailure("GW_STATE_INSPECTION_UNKNOWN");
            uint attributes = GetFileAttributesW(NativeGatewayStore.StateRoot);
            if (attributes == UInt32.MaxValue)
            {
                int error = Marshal.GetLastWin32Error();
                if (error == 2 || error == 3) return Describe(null);
                throw new OwnerFailure("GW_STATE_INSPECTION_UNKNOWN");
            }
            if ((attributes & 0x400) != 0 || (attributes & 0x10) == 0) throw new OwnerFailure("GW_STATE_INSPECTION_PATH");
            using (NativeGatewayStore store = NativeGatewayStore.OpenForInspection())
            {
                GatewayRecord record = store.Read();
                if (record.MachineSid != new NativeOwnerPlatform().MachineSid()) throw new OwnerFailure("GW_STATE_MACHINE");
                return Describe(record);
            }
        }
    }
}
