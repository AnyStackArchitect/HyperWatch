// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.IO;
using System.Security;
using System.Security.Principal;
using System.Text.RegularExpressions;

namespace HyperWatch.GatewayOwner
{
    public sealed class OwnerFailure : Exception
    {
        internal OwnerFailure(string code) : base(code) { }
        // Internal finite category only; never retain the underlying exception.
        internal string DiagnosticCode { get; private set; }
        internal OwnerFailure(string code,string diagnostic) : base(code) { DiagnosticCode=diagnostic; }
    }

    public sealed class OwnerBinding
    {
        public string InstallationId { get; private set; }
        public string OwnerSid { get; private set; }
        public string SourceCommit { get; private set; }
        public string SourceTree { get; private set; }
        public string BundleSha256 { get; private set; }
        public string AccountName { get { return "HWG" + InstallationId.Replace("-", "").Substring(0, 16); } }
        public string DistributionName { get { return "HyperWatch-Gateway-" + InstallationId; } }

        // Binding is supplied by a future protected installer ledger, never an
        // HTTP payload. It is not evidence that an account/distro is owned.
        public OwnerBinding(string installationId, string ownerSid, string sourceCommit, string sourceTree, string bundleSha256)
        {
            Guid id;
            if (!Guid.TryParseExact(installationId, "D", out id) || id.ToString("D") != installationId || installationId[14] != '4' || "89ab".IndexOf(installationId[19]) < 0)
                throw new OwnerFailure("GW_BINDING_INSTALLATION");
            if (!Regex.IsMatch(sourceCommit ?? "", "\\A[0-9a-f]{40}\\z") || !Regex.IsMatch(sourceTree ?? "", "\\A[0-9a-f]{40}\\z") || !Regex.IsMatch(bundleSha256 ?? "", "\\A[0-9a-f]{64}\\z"))
                throw new OwnerFailure("GW_BINDING_SOURCE");
            try
            {
                SecurityIdentifier sid = new SecurityIdentifier(ownerSid);
                string[] parts = sid.Value.Split('-');
                uint rid;
                if (sid.Value != ownerSid || parts.Length != 8 || sid.AccountDomainSid == null || !sid.AccountDomainSid.Value.StartsWith("S-1-5-21-", StringComparison.Ordinal) || !uint.TryParse(parts[7], out rid) || rid < 1000)
                    throw new OwnerFailure("GW_BINDING_OWNER");
            }
            catch (OwnerFailure) { throw; }
            catch { throw new OwnerFailure("GW_BINDING_OWNER"); }
            InstallationId = installationId; OwnerSid = ownerSid; SourceCommit = sourceCommit; SourceTree = sourceTree; BundleSha256 = bundleSha256;
        }
    }

    internal sealed class TokenFacts
    {
        internal string Sid, Authentication, LogonSid;
        internal string[] Groups, Privileges;
        internal uint[] GroupAttributes;
        internal int Type, Session, LogonType, Integrity, ElevationType;
        internal bool Elevated;
    }

    internal static class OwnerPolicy
    {
        internal static void Assert(OwnerBinding binding, string machineSid, TokenFacts facts, bool restricted)
        {
            if (facts == null || new SecurityIdentifier(binding.OwnerSid).AccountDomainSid.Value != machineSid || facts.Sid != binding.OwnerSid)
                throw new OwnerFailure("GW_OWNER_SID");
            if (facts.Type != 1 || facts.Session != 0 || facts.LogonType != 4 || facts.Elevated || facts.ElevationType != 1 || facts.Integrity != 8192)
                throw new OwnerFailure("GW_OWNER_TOKEN");
            uint high, low;
            string[] logon = (facts.LogonSid ?? "").Split('-');
            if (!Regex.IsMatch(facts.Authentication ?? "", "\\A[0-9a-f]{16}\\z") || facts.Authentication == "0000000000000000" || facts.Authentication == "00000000000003e7" ||
                !Regex.IsMatch(facts.LogonSid ?? "", "\\AS-1-5-5-(?:0|[1-9][0-9]*)-(?:0|[1-9][0-9]*)\\z") ||
                !uint.TryParse(logon[4], out high) || !uint.TryParse(logon[5], out low) || (high == 0 && low == 0))
                throw new OwnerFailure("GW_OWNER_LOGON");
            // Native local batch logon also carries the machine's RID-513
            // primary group, local-console marker and NTLM authentication SID
            // (measured in probe 39849856420). Bind 513 to the actual machine;
            // never admit another machine/domain's groups or arbitrary RIDs.
            // These groups do not replace the independent type-4/session-0,
            // non-elevated token, exact logon SID and privilege checks above.
            HashSet<string> groups = new HashSet<string>(new string[] { "S-1-1-0", "S-1-2-0", "S-1-2-1", "S-1-5-3", "S-1-5-11", "S-1-5-15", "S-1-5-32-545", "S-1-5-113", "S-1-5-64-10", "S-1-16-8192", machineSid+"-513", facts.LogonSid }, StringComparer.Ordinal);
            if (facts.Groups == null || facts.GroupAttributes == null || facts.Groups.Length != facts.GroupAttributes.Length || Array.IndexOf(facts.Groups, "S-1-5-3") < 0 || Array.IndexOf(facts.Groups, facts.LogonSid) < 0)
                throw new OwnerFailure("GW_OWNER_GROUPS");
            int logons = 0;
            HashSet<string> unique = new HashSet<string>(StringComparer.Ordinal);
            for (int i = 0; i < facts.Groups.Length; i++)
            {
                string group = facts.Groups[i]; uint attributes = facts.GroupAttributes[i];
                if (!groups.Contains(group) || !unique.Add(group)) throw new OwnerFailure("GW_OWNER_GROUPS");
                if ((attributes & 0xC0000000) != 0)
                {
                    if ((attributes & 0xC0000000) != 0xC0000000 || group != facts.LogonSid) throw new OwnerFailure("GW_OWNER_LOGON_GROUP");
                    logons++;
                }
                if ((group == facts.LogonSid || group == "S-1-5-3") && ((attributes & 4) == 0 || (attributes & 16) != 0))
                    throw new OwnerFailure("GW_OWNER_GROUPS");
            }
            if (logons != 1) throw new OwnerFailure("GW_OWNER_LOGON_GROUP");
            // Reject privileged original accounts before reducing their token.
            // An administrator is never admitted by dropping elevation/groups.
            HashSet<string> privileges = new HashSet<string>(restricted ? new string[] { "SeChangeNotifyPrivilege" } :
                new string[] { "SeChangeNotifyPrivilege", "SeIncreaseWorkingSetPrivilege", "SeTimeZonePrivilege", "SeShutdownPrivilege", "SeUndockPrivilege" }, StringComparer.Ordinal);
            if (facts.Privileges == null) throw new OwnerFailure("GW_OWNER_PRIVILEGES");
            foreach (string privilege in facts.Privileges)
                if (!privileges.Contains(privilege)) throw new OwnerFailure("GW_OWNER_PRIVILEGES");
        }
    }

    internal interface IOwnerToken : IDisposable { }
    internal interface IOwnerProfile
    {
        string Directory { get; }
        void Unload();
    }
    internal interface IProfileCustody : IDisposable { string Directory { get; } void Check(); }
    internal interface IOwnerForwardFence {void AssertForward();}
    internal interface IOwnerPlatform
    {
        void AssertHelper();
        string MachineSid();
        string ResolveLocalAccount(string name);
        IOwnerToken BatchLogon(string name, SecureString password);
        IOwnerToken Restrict(IOwnerToken token);
        TokenFacts Measure(IOwnerToken token);
        IProfileCustody PrepareProfile(string name, string sid, IOwnerToken token);
        IOwnerProfile LoadProfile(string name, IOwnerToken token, IProfileCustody custody);
        void ValidateProfile(string directory, string sid);
    }
    internal sealed class PartialProfileFailure : Exception
    {
        internal readonly IOwnerProfile Profile;
        internal PartialProfileFailure(IOwnerProfile profile) : base("GW_OWNER_PARTIAL_PROFILE") { Profile = profile; }
    }

    public sealed partial class OwnerContext : IDisposable
    {
        private IOwnerToken token;private GatewayCoreLifetimeChannel.NativeClaim coreClaim;
        private IOwnerProfile profile;
        private IProfileCustody custody;
        private OwnerWorker worker;
        private FiniteWslClient control;
        private RecoveryControl recovery;
        private IWslOwnershipAuthority ownership;
        private bool ownedStopRequired;
        private GatewayRecord ownedRecord;
        private IOwnedWslFactory ownedFactory;
        private OwnerBinding binding;
        private TokenFacts ownerFacts;
        private readonly object sync = new object();
        private static readonly object admission = new object();
        private static OwnerContext retained;
        private static OwnerContext active;
        private static bool tearingDown;
        public string OwnerSid { get; private set; }
        public string AuthenticationId { get; private set; }
        public string ProfileDirectory { get; private set; }
        public string WorkerFailureCode { get { lock(sync) return worker==null ? "none" : worker.FailureCode; } }
        internal bool Closed { get { return token == null; } }
        internal void AssertCoreClaim(GatewayCoreLifetimeChannel.NativeClaim actual){if(actual==null || !Object.ReferenceEquals(coreClaim,actual))throw new OwnerFailure("GW_CORE_LIFETIME_BINDING");actual.Check();}
        internal static void AssertNoOwnerContext()
        { lock (admission) { if (active != null || retained != null || NativeImportSession.Exists || NativeImportSession.CompletionExists || NativeInstallation.Exists || NativeInitializedRollback.BlocksOrdinaryAdmission || NativeInterruptedRemoval.BlocksOrdinaryAdmission) throw new OwnerFailure("GW_OWNER_CONTEXT_ACTIVE"); } }
        private sealed class TeardownLease : IDisposable
        {
            private bool closed;
            public void Dispose() { lock (admission) { if (closed) return; closed = true; tearingDown = false; } }
        }
        internal static IDisposable ReserveTeardown()
        {
            lock (admission)
            {
                if (active != null || retained != null || tearingDown || NativeImportSession.Exists || NativeImportSession.CompletionExists || NativeInstallation.Exists || NativeInitializedRollback.BlocksOrdinaryAdmission || NativeInterruptedRemoval.BlocksOrdinaryAdmission) throw new OwnerFailure("GW_OWNER_CONTEXT_ACTIVE");
                tearingDown = true; return new TeardownLease();
            }
        }

        private OwnerContext(IOwnerToken heldToken, IOwnerProfile heldProfile, IProfileCustody heldCustody, TokenFacts facts, string directory)
        { token = heldToken; profile = heldProfile; custody = heldCustody; ownerFacts = facts; OwnerSid = facts.Sid; AuthenticationId = facts.Authentication; ProfileDirectory = directory; }

        // Not called by HostHelper yet: protected ledger/credential custody and
        // the ordinary-worker/WSL adapters must be implemented and qualified first.
        public static OwnerContext Open(OwnerBinding binding, SecureString password)
        {
            try { return Open(binding, password, new NativeOwnerPlatform()); }
            catch (OwnerFailure) { throw; }
            catch (OwnerRecoveryRequired) { throw; }
            catch { throw new OwnerFailure("GW_OWNER_NATIVE_FAILURE"); }
        }

        internal static OwnerContext Open(OwnerBinding binding, SecureString password, IOwnerPlatform platform)
        {return OpenClaimed(binding,password,platform,null);}
        private static OwnerContext OpenClaimed(OwnerBinding binding,SecureString password,IOwnerPlatform platform,NativeImportSession.NativeCompletion.Claim claim,GatewayCoreLifetimeChannel.NativeClaim core=null)
        {
            platform.AssertHelper();
            lock (admission)
            {
                NativeInstallation.AssertOrdinaryAdmission();
                NativeImportSession.NativeCompletion.AssertAdmission(claim,false);
                if (tearingDown) throw new OwnerFailure("GW_OWNER_TEARDOWN_ACTIVE");
                if(NativeImportSession.BlocksOpen)throw new OwnerFailure("GW_IMPORT_SESSION_ACTIVE");
                if(NativeInitializedRollback.BlocksOrdinaryAdmission)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_ACTIVE");
                if(NativeInterruptedRemoval.BlocksOrdinaryAdmission)throw new OwnerFailure("GW_REMOVAL_INTERRUPTED");
                if (retained != null) throw new OwnerRecoveryRequired(retained);
                if (active != null) throw new OwnerFailure("GW_OWNER_CONTEXT_ACTIVE");
                return OpenCore(binding, password, platform,core);
            }
        }
        internal static OwnerContext OpenForCore(OwnerBinding binding,SecureString password,GatewayCoreLifetimeChannel.NativeClaim core,NativeImportSession.NativeCompletion.Claim completion=null)
        {
            if(core==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");core.Check();
            return OpenClaimed(binding,password,new NativeOwnerPlatform(core),completion,core);
        }
        private static void ForwardOwner(IOwnerPlatform platform){IOwnerForwardFence fence=platform as IOwnerForwardFence;if(fence!=null)fence.AssertForward();}
        private static OwnerContext OpenCore(OwnerBinding binding, SecureString password, IOwnerPlatform platform,GatewayCoreLifetimeChannel.NativeClaim core)
        {
            if (binding == null || password == null || password.Length < 32 || password.Length > 256) throw new OwnerFailure("GW_OWNER_INPUT");
            ForwardOwner(platform);string machine = platform.MachineSid();ForwardOwner(platform);
            if (new SecurityIdentifier(binding.OwnerSid).AccountDomainSid.Value != machine) throw new OwnerFailure("GW_OWNER_SID");
            if (platform.ResolveLocalAccount(binding.AccountName) != binding.OwnerSid) throw new OwnerFailure("GW_OWNER_ACCOUNT_REUSED");ForwardOwner(platform);
            IOwnerToken original = null, reduced = null;
            IOwnerProfile loaded = null;
            IProfileCustody prepared = null;
            try
            {
                ForwardOwner(platform);original = platform.BatchLogon(binding.AccountName, password);ForwardOwner(platform);
                TokenFacts first = platform.Measure(original);ForwardOwner(platform);
                OwnerPolicy.Assert(binding, machine, first, false);
                ForwardOwner(platform);reduced = platform.Restrict(original);ForwardOwner(platform);
                TokenFacts second = platform.Measure(reduced);ForwardOwner(platform);
                OwnerPolicy.Assert(binding, machine, second, true);
                if (first.Authentication != second.Authentication || first.LogonSid != second.LogonSid) throw new OwnerFailure("GW_OWNER_LOGON_DRIFT");
                original.Dispose(); original = null;
                ForwardOwner(platform);prepared = platform.PrepareProfile(binding.AccountName, binding.OwnerSid, reduced);ForwardOwner(platform);
                prepared.Check();
                try { ForwardOwner(platform);loaded = platform.LoadProfile(binding.AccountName, reduced, prepared);ForwardOwner(platform); }
                catch (PartialProfileFailure failure) { loaded = failure.Profile; throw; }
                prepared.Check();
                ForwardOwner(platform);platform.ValidateProfile(loaded.Directory, binding.OwnerSid);ForwardOwner(platform);
                if (!String.Equals(loaded.Directory, prepared.Directory, StringComparison.OrdinalIgnoreCase)) throw new OwnerFailure("GW_OWNER_PROFILE_DRIFT");
                OwnerContext result = new OwnerContext(reduced, loaded, prepared, second, loaded.Directory);
                result.binding = binding;result.coreClaim=core;ForwardOwner(platform);
                active = result;
                reduced = null; loaded = null;
                prepared = null;
                return result;
            }
            catch
            {
                // Transfer every acquired resource to one ordered cleanup owner.
                // Failed cleanup is strongly retained, not left to GC/finalizers.
                if (reduced != null)
                {
                    OwnerContext cleanup = new OwnerContext(reduced, loaded, prepared, new TokenFacts { Sid = binding.OwnerSid, Authentication = "unconfirmed" }, "");
                    reduced = null; loaded = null; prepared = null;
                    cleanup.Dispose();
                }
                throw;
            }
            finally
            {
                if (original != null) original.Dispose();
                if (loaded == null)
                {
                    try { if (prepared != null) prepared.Dispose(); }
                    finally { if (reduced != null) reduced.Dispose(); }
                }
            }
        }

        // Internal only: no HostHelper/IPC route invokes this unfinished WSL
        // integration. Native authority fails before any process/pipe/job effect.
        internal void StartWorker()
        { StartWorker(new NativeWorkerPlatform(), Environment.GetFolderPath(Environment.SpecialFolder.System)); }

        // This internal entry requires a durable start intent from the protected
        // lifecycle journal. No IPC caller supplies a record or authority.
        internal void StartOwnedWorker(GatewayRecord record)
        {StartOwnedWorker(record,new NativeOwnedWslFactory());}
        internal WorkerStartupReceipt WaitForWorkerStartup(int milliseconds)
        {
            OwnerWorker captured;
            lock(sync)
            {
                if(token==null || worker==null) throw new OwnerFailure("GW_STARTUP_INACTIVE");
                captured=worker;
            }
            // Do not hold context/admission locks across a bounded wait: stop
            // and disposal must be able to invalidate and wake this caller.
            try { return captured.WaitForStartup(milliseconds); }
            catch
            {
                // Emit on the requesting thread, outside the worker/context locks.
                // Preserve the original public failure and startup deadline.
                string diagnostic=captured.StartupFailureCode;
                if(diagnostic!="none")GatewayNativeEvidence.WriteFailure("worker-startup",new OwnerFailure(diagnostic));
                throw;
            }
        }
        internal void StartOwnedWorker(GatewayRecord record,IOwnedWslFactory factory)
        {
            lock(admission)
            lock(sync)
            {
                ImportStopOperationChanged();
                if(importStopScope)throw new OwnerFailure("GW_IMPORT_STOP_LAUNCH_CLOSED");
                if(active!=this || retained!=null || token==null || binding==null || (ownership!=null && runtimeLifetime==null) || worker!=null || control!=null || recovery!=null || ownedStopRequired || factory==null)
                    throw new OwnerFailure("GW_WORKER_OWNER_INACTIVE");
                record.Validate(); WslOwnershipPolicy.AssertBinding(binding,record.Binding());
                if(record.Phase!="stopped" || record.Pending!="start" || !record.PossiblyRunning ||
                    !String.Equals(record.Profile,ProfileDirectory,StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_WSL_START_INTENT");
                // Even inspection/construction can fail while a previous Linux
                // instance exists. Capture stop obligation BEFORE either one.
                ownedRecord=record.Copy();ownedFactory=factory;ownedStopRequired=true;
                try
                {
                    if(runtimeLifetime!=null)runtimeLifetime.Check();custody.Check();if(ownership==null)ownership=factory.Open(ownedRecord.Copy());else ownership.AssertBinding(binding);
                    StartWorker(factory.Worker(ownership,binding),Environment.GetFolderPath(Environment.SpecialFolder.System),30000,factory.Controls(ownership),true);
                }
                catch(Exception failure)
                {
                    if(ownedStopRequired){retained=this;throw new OwnerRecoveryRequired(this,failure);}
                    throw;
                }
            }
        }

        internal void StartWorker(IWorkerPlatform platform, string systemDirectory, int joinMilliseconds=30000, IFiniteWslFactory recoveryFactory=null, bool linuxMayAlreadyRun=false)
        {
            lock (admission)
            lock (sync)
            {
                ImportStopOperationChanged();
                if(importStopScope)throw new OwnerFailure("GW_IMPORT_STOP_LAUNCH_CLOSED");
                if (active != this || retained != null || token == null || binding == null) throw new OwnerFailure("GW_WORKER_OWNER_INACTIVE");
                if (worker != null || recovery != null || control != null) throw new OwnerFailure("GW_WORKER_ALREADY_ACTIVE");
                custody.Check();
                WorkerPlan plan = new WorkerPlan(binding, ProfileDirectory, systemDirectory);
                IRecoveryWorkerPlatform recoveryWorker = platform as IRecoveryWorkerPlatform;
                if(linuxMayAlreadyRun && recoveryFactory==null)throw new OwnerFailure("GW_RECOVERY_WORKER");
                if (recoveryFactory != null)
                {
                    if (recoveryWorker == null) throw new OwnerFailure("GW_RECOVERY_WORKER");
                    recovery = new RecoveryControl(binding, token, ownerFacts, custody, ProfileDirectory, systemDirectory, recoveryFactory, joinMilliseconds);
                }
                ownedStopRequired|=linuxMayAlreadyRun;
                worker = new OwnerWorker(platform,joinMilliseconds,linuxMayAlreadyRun);
                try
                {
                    if (recovery != null) recoveryWorker.BindRecovery(recovery);
                    worker.Start(plan, token, binding, ownerFacts, custody);
                }
                catch(Exception primary)
                {
                    try
                    {
                        if (recovery != null) recovery.RecoverClientCleanup();
                        worker.StopAndDispose(); worker = null;ownedStopRequired=false;
                        if (recovery != null) { recovery.Dispose(); recovery = null; }
                    }
                    catch(Exception cleanup) { retained = this; throw new OwnerRecoveryRequired(this,new AggregateException(primary,cleanup)); }
                    throw;
                }
            }
        }

        // Internal preparation/recovery primitive. No IPC entry exposes this;
        // production native authorization remains closed until registration and
        // storage custody exist. Never borrow this locked entry from the worker
        // supervisor's cleanup thread while Dispose is joining that thread.
        internal WslControlResult RunControl(IFiniteWslPlatform platform, WslControlOperation operation, string systemDirectory)
        {
            lock (admission)
            lock (sync)
            {
                ImportStopOperationChanged();
                if(importStopScope)throw new OwnerFailure("GW_IMPORT_STOP_LAUNCH_CLOSED");
                if (active != this || retained != null || token == null || binding == null || worker != null || control != null)
                    throw new OwnerFailure("GW_WSL_OWNER_INACTIVE");
                custody.Check();
                WorkerPlan plan = WorkerPlan.Control(binding, ProfileDirectory, systemDirectory, operation);
                control = new FiniteWslClient(platform);
                try
                {
                    WslControlResult result = control.Run(plan, token, binding, ownerFacts, custody);
                    control = null; return result;
                }
                catch(Exception failure)
                {
                    if (control.Closed) { control = null; throw; }
                    retained = this; throw new OwnerRecoveryRequired(this,failure);
                }
            }
        }

        public void Dispose()
        {
            lock (admission)
            lock (sync)
            {
                if (token == null) return;
                ImportStopOperationChanged();
                // Unload is explicit and retryable. A failure leaves both held.
                try
                {
                    if(registeredRemoval!=null){registeredRemoval.CloseKnown();throw new OwnerFailure("GW_REMOVAL_CONTEXT_CLEANUP_REQUIRED");}
                    if(initializedRemoval!=null){initializedRemoval.CloseKnown();throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_CONTEXT_CLEANUP_REQUIRED");}
                    // Stop known session clients before owned-context cleanup.
                    // Reserved publication sources must stay open until their
                    // context-owned claim is explicitly disposed below.
                    if(nativeImportSession!=null)nativeImportSession.StopKnownImportClients();
                    if(runtimeLifetime!=null)runtimeLifetime.Revoke();
                    // A failed import-stop capture may precede registered
                    // authority. Clean its known Windows client first; missing
                    // Linux proof still retains profile/token below.
                    if (control != null) { control.StopAndDispose(); control = null; }
                    if(ownedStopRequired && worker==null)
                    {
                        // Explicit cleanup retry may repeat read-only authority
                        // inspection, never a start/import/account operation.
                        if(ownedFactory==null || ownedRecord==null)throw new OwnerFailure("GW_WSL_OWNED_STOP_UNCONFIRMED");
                        if(ownership==null)ownership=ownedFactory.Open(ownedRecord.Copy());
                        IWorkerPlatform cleanupPlatform=ownedFactory.Worker(ownership,binding);
                        IRecoveryWorkerPlatform cleanupRecovery=cleanupPlatform as IRecoveryWorkerPlatform;
                        if(cleanupRecovery==null)throw new OwnerFailure("GW_RECOVERY_WORKER");
                        recovery=new RecoveryControl(binding,token,ownerFacts,custody,ProfileDirectory,Environment.GetFolderPath(Environment.SpecialFolder.System),ownedFactory.Controls(ownership),30000);
                        worker=new OwnerWorker(cleanupPlatform,30000,true);cleanupRecovery.BindRecovery(recovery);
                    }
                    if (recovery != null) recovery.RecoverClientCleanup();
                    if (worker != null) { worker.StopAndDispose(); worker = null;ownedStopRequired=false; }
                    if(ownedStopRequired)throw new OwnerFailure("GW_WSL_OWNED_STOP_UNCONFIRMED");
                    if (recovery != null) { recovery.Dispose(); recovery = null; }
                    CloseRuntimeTokenKey();
                    if(runtimeAdmissionResources!=null){runtimeAdmissionResources.Dispose();runtimeAdmissionResources=null;}
                    if(importPublicationResources!=null){importPublicationResources.Dispose();importPublicationResources=null;}
                    if(committedWitnessResources!=null){committedWitnessResources.Dispose();committedWitnessResources=null;}
                    if(retirementStopResources!=null){retirementStopResources.Dispose();retirementStopResources=null;}
                    if(recoveryStopResources!=null){recoveryStopResources.Dispose();recoveryStopResources=null;}
                    // Publication may have replaced the pending main. Its
                    // closed leases can now be closed idempotently by the
                    // session, without invoking any pending-only forward fence.
                    if(nativeImportSession!=null)nativeImportSession.CleanupBeforeProfile();
                    if(importPublicationAttempted || recoveryStopAttempted || retirementStopAttempted || runtimeLifetime!=null)importPublicationClosing=true;
                    if (ownership != null) { ownership.Dispose(); ownership = null; }
                    if (profile != null) { profile.Unload(); profile = null; }
                    if (custody != null) { custody.Dispose(); custody = null; }
                    token.Dispose(); token = null;
                }
                catch(Exception failure) { GatewayNativeEvidence.WriteFailure("owner-cleanup",failure);if(importPublicationResources!=null || recoveryStopResources!=null || committedWitnessResources!=null || retirementStopResources!=null || runtimeAdmissionResources!=null)ownedStopRequired=true;retained = this; throw new OwnerRecoveryRequired(this,failure); }
                if (retained == this) retained = null;
                if (active == this) active = null;
            }
        }
    }

    public sealed class OwnerRecoveryRequired : Exception
    {
        public OwnerContext RetainedContext { get; private set; }
        internal OwnerRecoveryRequired(OwnerContext context):this(context,null){}
        internal OwnerRecoveryRequired(OwnerContext context,Exception cause):base("GW_OWNER_PROFILE_CLEANUP_UNCONFIRMED",cause){RetainedContext=context;}
    }
}
