// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private const string Sid = "S-1-5-21-1001-2002-3003-1004";
    private static int checks;
    private static void Check(bool value) { if (!value) throw new Exception("OFFLINE_ASSERTION_" + checks + ":" + new StackTrace(true)); Interlocked.Increment(ref checks); }
    private static void Reject(string code, Action action)
    {
        try { action(); throw new Exception("EXPECTED_REJECTION_"+code+":"+new StackTrace(true)); }
        catch (OwnerFailure error) { Check(error.Message.StartsWith(code, StringComparison.Ordinal)); }
    }
    private static OwnerBinding Binding()
    { return new OwnerBinding("22222222-2222-4222-8222-222222222222", Sid, new string('a', 40), new string('b', 40), new string('c', 64)); }
    private static SecureString FixturePassword()
    { SecureString value = new SecureString(); foreach (char item in "SYNTHETIC-OFFLINE-NEVER-LOGON-SECRET") value.AppendChar(item); value.MakeReadOnly(); return value; }
    private static TokenFacts Facts(bool restricted)
    {
        return new TokenFacts { Sid = Sid, Authentication = "0000000000123456", LogonSid = "S-1-5-5-0-1193046", Type = 1, Session = 0,
            LogonType = 4, Integrity = 8192, ElevationType = 1, Elevated = false,
            Groups = new string[] { "S-1-5-3", "S-1-5-11", "S-1-5-32-545", "S-1-5-5-0-1193046" },
            GroupAttributes = new uint[] { 7, 7, 7, 0xC0000007 },
            Privileges = restricted ? new string[] { "SeChangeNotifyPrivilege" } : new string[] { "SeChangeNotifyPrivilege", "SeIncreaseWorkingSetPrivilege" } };
    }
    private sealed class FakeToken : IOwnerToken
    {
        internal readonly string Name; private readonly FakePlatform parent; internal bool Closed;
        internal FakeToken(string name, FakePlatform platform) { Name = name; parent = platform; }
        public void Dispose() { Check(!Closed); Closed = true; parent.Events.Add("close-" + Name); }
    }
    private sealed class FakeCustody : IProfileCustody
    {
        private readonly FakePlatform parent; internal bool Closed;
        internal FakeCustody(FakePlatform platform) { parent = platform; }
        public string Directory { get { return @"C:\Users\HWG2222222222224222"; } }
        public void Check() { parent.Events.Add("custody-check"); if (parent.CustodyBad) throw new OwnerFailure("GW_TEST_CUSTODY"); }
        public void Dispose()
        { if(Closed)return;parent.Events.Add("custody-close"); if (parent.CustodyCloseFailures-- > 0) throw new OwnerFailure("GW_TEST_CUSTODY_CLOSE"); GatewayOwnerOffline.Check(!Closed); Closed = true;if(parent.CustodyCloseAfterFailures-- > 0)throw new OwnerFailure("GW_TEST_CUSTODY_CLOSE_AFTER"); }
    }
    private sealed class FakeProfile : IOwnerProfile
    {
        private readonly FakePlatform parent; internal bool Unloaded;
        internal FakeProfile(FakePlatform platform) { parent = platform; }
        public string Directory { get { return parent.Drift ? @"C:\Users\other" : @"C:\Users\HWG2222222222224222"; } }
        public void Unload()
        {
            if(Unloaded)return;parent.Events.Add("unload");
            Check(!parent.Reduced.Closed && !parent.Custody.Closed);
            if (parent.UnloadFailures-- > 0) throw new OwnerFailure("GW_TEST_UNLOAD");
            Check(!Unloaded); Unloaded = true;if(parent.UnloadAfterFailures-- > 0)throw new OwnerFailure("GW_TEST_UNLOAD_AFTER");
        }
    }
    private sealed class FakePlatform : IOwnerPlatform,IOwnerForwardFence
    {
        internal readonly List<string> Events = new List<string>();
        internal string Account = Sid, Machine = "S-1-5-21-1001-2002-3003";
        internal bool HelperBad, ValidationBad, Drift, CustodyBad, PrepareBad, PartialLoad;
        internal int UnloadFailures, UnloadAfterFailures, CustodyCloseFailures, CustodyCloseAfterFailures;
        internal Action<TokenFacts> FirstBad, SecondBad;internal Action ForwardAction;
        public void AssertForward(){if(ForwardAction!=null)ForwardAction();}
        internal FakeToken Original, Reduced; internal FakeCustody Custody; internal FakeProfile Profile;
        public void AssertHelper() { Events.Add("helper"); if (HelperBad) throw new OwnerFailure("GW_TEST_HELPER"); }
        public string MachineSid() { Events.Add("machine"); return Machine; }
        public string ResolveLocalAccount(string name) { Events.Add("resolve"); Check(name == Binding().AccountName); return Account; }
        public IOwnerToken BatchLogon(string name, SecureString password)
        { Events.Add("logon"); Check(name == Binding().AccountName && password.Length >= 32); Original = new FakeToken("original", this); return Original; }
        public IOwnerToken Restrict(IOwnerToken token)
        { Events.Add("restrict"); Check(token == Original && !Original.Closed); Reduced = new FakeToken("reduced", this); return Reduced; }
        public TokenFacts Measure(IOwnerToken token)
        { bool reduced = token == Reduced; Events.Add(reduced ? "measure-reduced" : "measure-original"); TokenFacts facts = Facts(reduced); Action<TokenFacts> change = reduced ? SecondBad : FirstBad; if (change != null) change(facts); return facts; }
        public IProfileCustody PrepareProfile(string name, string sid, IOwnerToken token)
        { Events.Add("prepare"); Check(Original.Closed && token == Reduced && !Reduced.Closed); if (PrepareBad) throw new OwnerFailure("GW_TEST_PREPARE"); Custody = new FakeCustody(this); return Custody; }
        public IOwnerProfile LoadProfile(string name, IOwnerToken token, IProfileCustody custody)
        { Events.Add("load"); Check(custody == Custody && !Custody.Closed && token == Reduced && !Reduced.Closed); Profile = new FakeProfile(this); if (PartialLoad) throw new PartialProfileFailure(Profile); return Profile; }
        public void ValidateProfile(string directory, string sid)
        { Events.Add("validate"); Check(!Reduced.Closed && !Custody.Closed); if (ValidationBad) throw new OwnerFailure("GW_TEST_VALIDATE"); }
    }

    private sealed class FakeWorker : IWorkerPlatform
    {
        private readonly FakePlatform parent;
        internal string FailAt;
        internal volatile bool LinuxStopped = true, WindowsStopped, Closed, Resumed;
        internal int StopFailures, CloseFailures, WindowsStops;
        internal Action<TokenFacts> ChildBad;
        internal volatile bool SupervisionEntered, SupervisionExited, FailSupervision, HoldSupervision, EndSupervision;
        internal volatile bool CleanupEntered, HoldCleanup;
        internal Action<OwnerBinding,WaitHandle,Action<WorkerStartupReceipt>> SupervisionScript;
        internal FakeWorker(FakePlatform value) { parent = value; }
        private void Step(string step)
        { Check(!parent.Reduced.Closed && !parent.Custody.Closed && !parent.Profile.Unloaded); parent.Events.Add("worker-" + step); if (FailAt == step) throw new OwnerFailure("GW_TEST_WORKER_" + step); }
        public void Authorize(OwnerBinding binding, IOwnerToken token) { Step("authorize"); Check(token == parent.Reduced && binding.OwnerSid == Sid); }
        public void Prepare(WorkerPlan plan) { Step("prepare"); Check(plan.CommandLine.Contains(Binding().DistributionName)); }
        public void CreateSuspended(IOwnerToken token, WorkerPlan plan) { Step("create"); Check(token == parent.Reduced); }
        public TokenFacts MeasureChild() { Step("measure"); TokenFacts facts = Facts(true); if (ChildBad != null) ChildBad(facts); return facts; }
        public void AssignJob() { Step("assign"); }
        public void VerifyJob() { Step("verify"); }
        public void CloseChildPipeEnds() { Step("pipes"); }
        public void Resume() { Step("resume"); Resumed = true; }
        public void Supervise(OwnerBinding binding, WaitHandle stop, Action<WorkerStartupReceipt> acknowledged)
        {
            SupervisionEntered=true;
            try
            {
                if(SupervisionScript!=null) {SupervisionScript(binding,stop,acknowledged);return;}
                while(HoldSupervision || !stop.WaitOne(10))
                { if(FailSupervision) throw new OwnerFailure("GW_TEST_SUPERVISION_SECRET_NEVER_COPY"); if(EndSupervision) return; Thread.Sleep(1); }
            }
            finally { SupervisionExited=true; }
        }
        public void StopWindowsAndConfirm() { Step("windows-stop"); WindowsStops++; CleanupEntered=true; while(HoldCleanup) Thread.Sleep(1); if (StopFailures-- > 0) throw new OwnerFailure("GW_TEST_WORKER_STOP"); WindowsStopped = true; }
        public bool ConfirmLinuxStopped() { Step("linux-stop"); Check(WindowsStopped); return LinuxStopped; }
        public void Close() { Step("close"); Check(WindowsStopped); if (CloseFailures-- > 0) throw new OwnerFailure("GW_TEST_WORKER_CLOSE"); Closed = true; }
    }

    private static void WindowsStopRaces()
    {
        int killed = 0, waits = 0, active = 0; long time = 0;
        Func<bool> noJob = delegate { throw new Exception("UNEXPECTED_JOB_TERMINATION"); };
        Func<uint> noAccounting = delegate { throw new Exception("UNEXPECTED_JOB_QUERY"); };
        Func<bool> noProcess = delegate { throw new Exception("UNEXPECTED_PROCESS_TERMINATION"); };
        WorkerStopProof.Confirm(false, delegate(uint timeout) { waits++; return 0; }, noProcess, noJob, noAccounting, delegate { return time; }, delegate { time += 25; }); Check(waits == 2);
        waits = 0;
        WorkerStopProof.Confirm(false, delegate(uint timeout) { return waits++ == 0 ? 258u : 0u; }, delegate { killed++; return false; }, noJob, noAccounting, delegate { return time; }, delegate { time += 25; }); Check(killed == 1 && waits == 3);
        waits = 0;
        WorkerStopProof.Confirm(false, delegate(uint timeout) { return waits++ == 0 ? 258u : 0u; }, delegate { return true; }, noJob, noAccounting, delegate { return time; }, delegate { time += 25; }); Check(waits == 2);
        Reject("GW_WORKER_TERMINATE", delegate { WorkerStopProof.Confirm(false, delegate(uint timeout) { return 258; }, delegate { return false; }, noJob, noAccounting, delegate { return time; }, delegate { }); });
        Reject("GW_WORKER_WAIT_FAILED", delegate { WorkerStopProof.Confirm(false, delegate(uint timeout) { return UInt32.MaxValue; }, noProcess, noJob, noAccounting, delegate { return time; }, delegate { }); });
        Reject("GW_WORKER_WAIT_FAILED", delegate { WorkerStopProof.Confirm(false, delegate(uint timeout) { return 128; }, noProcess, noJob, noAccounting, delegate { return time; }, delegate { }); });
        Reject("GW_WORKER_EXIT_UNCONFIRMED", delegate { WorkerStopProof.Confirm(false, delegate(uint timeout) { return 258; }, delegate { return true; }, noJob, noAccounting, delegate { return time; }, delegate { }); });
        WorkerStopProof.Confirm(true, delegate(uint timeout) { return 0; }, noProcess, delegate { return false; }, delegate { active++; return 0; }, delegate { return time; }, delegate { }); Check(active == 2);
        Reject("GW_WORKER_JOB_TERMINATE", delegate { WorkerStopProof.Confirm(true, delegate(uint timeout) { return 0; }, noProcess, delegate { return false; }, delegate { return 1; }, delegate { return time; }, delegate { }); });
        Reject("GW_WORKER_JOB_TERMINATE", delegate { WorkerStopProof.Confirm(true, delegate(uint timeout) { return 258; }, noProcess, delegate { return false; }, delegate { return 0; }, delegate { return time; }, delegate { }); });
        time = 0; active = 0;
        WorkerStopProof.Confirm(true, delegate(uint timeout) { return 0; }, noProcess, delegate { return true; }, delegate { return active++ < 2 ? 1u : 0u; }, delegate { return time; }, delegate { time += 25; }); Check(time == 50);
        time = 0;
        Reject("GW_WORKER_JOB_NOT_EMPTY", delegate { WorkerStopProof.Confirm(true, delegate(uint timeout) { return 0; }, noProcess, delegate { return true; }, delegate { return 1; }, delegate { return time; }, delegate { time += 1000; }); });
        time = 1;
        Reject("GW_WORKER_JOB_NOT_EMPTY", delegate { WorkerStopProof.Confirm(true, delegate(uint timeout) { return 0; }, noProcess, delegate { return true; }, delegate { return 1; }, delegate { return time--; }, delegate { }); });
        Reject("GW_WORKER_JOB_NOT_EMPTY", delegate { WorkerStopProof.Confirm(true, delegate(uint timeout) { return 0; }, noProcess, delegate { return true; }, delegate { return 1; }, delegate { return 0; }, delegate { }); });
        Reject("GW_TEST_ACCOUNTING", delegate { WorkerStopProof.Confirm(true, delegate(uint timeout) { return 0; }, noProcess, delegate { return false; }, delegate { throw new OwnerFailure("GW_TEST_ACCOUNTING"); }, delegate { return 0; }, delegate { }); });
    }

    private static void WorkerFailures()
    {
        WorkerPlan plan = new WorkerPlan(Binding(), @"C:\Users\HWG2222222222224222", @"C:\Windows\System32");
        Check(plan.Application == @"C:\Windows\System32\wsl.exe" && plan.CurrentDirectory == @"C:\Windows\System32");
        Check(plan.CommandLine == "\"C:\\Windows\\System32\\wsl.exe\" --distribution " + Binding().DistributionName + " --user hyperwatch-gateway --exec /usr/bin/python3 -I -B /opt/hyperwatch-gateway/gateway-supervisor.py");
        Check(plan.EnvironmentBlock.EndsWith("\0\0", StringComparison.Ordinal));
        Check(plan.EnvironmentBlock.Split(new char[] { '\0' }, StringSplitOptions.RemoveEmptyEntries).Length == 11);
        Check(!plan.EnvironmentBlock.Contains("WSLENV=") && !plan.EnvironmentBlock.Contains("COMSPEC=") && !plan.EnvironmentBlock.Contains("PSModulePath="));
        RawSecurityDescriptor processAcl = new RawSecurityDescriptor(WorkerNative.ProcessSecurity(), 0);
        Check(processAcl.Owner.Value == "S-1-5-18" && processAcl.DiscretionaryAcl.Count == 2 && (processAcl.ControlFlags & ControlFlags.DiscretionaryAclProtected) != 0);
        foreach (CommonAce ace in processAcl.DiscretionaryAcl) Check(ace.AceQualifier == AceQualifier.AccessAllowed && (ace.SecurityIdentifier.Value == "S-1-5-18" || ace.SecurityIdentifier.Value == "S-1-5-32-544"));
        Check(WorkerNative.CreationFlags == 0x08080404 && (WorkerNative.CreationFlags & 0x01000000) == 0);
        Check(Marshal.SizeOf(typeof(WorkerNative.Startup)) == 104 && Marshal.SizeOf(typeof(WorkerNative.StartupEx)) == 112);
        Check(Marshal.OffsetOf(typeof(WorkerNative.StartupEx), "Attributes").ToInt32() == 104);
        Check(Marshal.SizeOf(typeof(WorkerNative.SecurityAttributes)) == 24 && Marshal.SizeOf(typeof(WorkerNative.ProcessInfo)) == 24);
        Check(Marshal.SizeOf(typeof(WorkerNative.BasicLimits)) == 64 && Marshal.SizeOf(typeof(WorkerNative.Limits)) == 144);
        Check(Marshal.SizeOf(typeof(WorkerNative.Accounting)) == 48 && Marshal.SizeOf(typeof(WorkerNative.FileInformation)) == 52);
        foreach (string path in new string[] { @"\\server\share", "C:\\Windows\\System32\0extra", @"C:\Windows\..\Windows\System32", "C:\\Windows\\System32\"", @"C:\Windows\%PATH%", @"C:\Windows\System32:stream" })
        { string bad = path; Reject("GW_WORKER_", delegate { new WorkerPlan(Binding(), @"C:\Users\HWG2222222222224222", bad); }); }
        Reject("GW_WORKER_PROFILE", delegate { new WorkerPlan(Binding(), @"C:\Users\foreign", @"C:\Windows\System32"); });
        using (SecureString secret = FixturePassword())
        {
            FakePlatform owner = new FakePlatform(); OwnerContext context = OwnerContext.Open(Binding(), secret, owner); FakeWorker good = new FakeWorker(owner);
            context.StartWorker(good, @"C:\Windows\System32");
            foreach (string step in new string[] { "authorize", "prepare", "create", "measure", "assign", "verify", "pipes", "resume" }) Check(owner.Events.Contains("worker-" + step));
            Check(owner.Events.IndexOf("worker-create") < owner.Events.IndexOf("worker-measure") && owner.Events.IndexOf("worker-verify") < owner.Events.IndexOf("worker-resume") && owner.Events.IndexOf("worker-pipes") < owner.Events.IndexOf("worker-resume"));
            Reject("GW_WORKER_ALREADY_ACTIVE", delegate { context.StartWorker(new FakeWorker(owner), @"C:\Windows\System32"); });
            context.Dispose(); Check(good.Closed && owner.Profile.Unloaded && good.WindowsStops == 1);
            Check(owner.Events.IndexOf("worker-close") < owner.Events.IndexOf("unload"));
            Reject("GW_WORKER_OWNER_INACTIVE", delegate { context.StartWorker(good, @"C:\Windows\System32"); });
            foreach (string failure in new string[] { "authorize", "prepare", "create", "measure", "assign", "verify", "pipes", "resume" })
            {
                FakePlatform entry = new FakePlatform(); OwnerContext held = OwnerContext.Open(Binding(), secret, entry);
                FakeWorker worker = new FakeWorker(entry) { FailAt = failure };
                Reject("GW_TEST_WORKER_", delegate { held.StartWorker(worker, @"C:\Windows\System32"); });
                Check(worker.Closed && worker.WindowsStopped && !entry.Profile.Unloaded);
                if (failure != "resume") Check(!entry.Events.Contains("worker-linux-stop") && !entry.Events.Contains("worker-resume"));
                held.Dispose(); Check(entry.Profile.Unloaded);
            }
            foreach (Action<TokenFacts> change in new Action<TokenFacts>[] {
                x=>x.Elevated=true, x=>x.Session=1, x=>x.Sid="S-1-5-18", x=>x.Privileges=new string[] { "SeDebugPrivilege" },
                x=>x.Authentication="0000000000654321", x=> { x.LogonSid="S-1-5-5-0-777"; x.Groups[3]=x.LogonSid; }
            })
            {
                FakePlatform entry = new FakePlatform(); OwnerContext held = OwnerContext.Open(Binding(), secret, entry); FakeWorker worker = new FakeWorker(entry) { ChildBad = change };
                try { held.StartWorker(worker, @"C:\Windows\System32"); throw new Exception("EXPECTED_WORKER_TOKEN_FAILURE"); }
                catch (OwnerFailure) { checks++; }
                Check(worker.Closed && !entry.Events.Contains("worker-resume")); held.Dispose();
            }
            FakePlatform retained = new FakePlatform(); OwnerContext pending = OwnerContext.Open(Binding(), secret, retained);
            FakeWorker unconfirmed = new FakeWorker(retained) { LinuxStopped = false };
            pending.StartWorker(unconfirmed, @"C:\Windows\System32");
            try { pending.Dispose(); throw new Exception("EXPECTED_WORKER_RECOVERY"); }
            catch (OwnerRecoveryRequired error) { Check(error.RetainedContext == pending); }
            Check(!retained.Reduced.Closed && !retained.Profile.Unloaded && !retained.Custody.Closed && !unconfirmed.Closed);
            FakePlatform blocked = new FakePlatform();
            try { OwnerContext.Open(Binding(), secret, blocked); throw new Exception("EXPECTED_ADMISSION_BLOCK"); }
            catch (OwnerRecoveryRequired) { Check(!blocked.Events.Contains("logon")); }
            unconfirmed.LinuxStopped = true; pending.Dispose(); Check(retained.Reduced.Closed && unconfirmed.WindowsStops == 1);
            FakePlatform ambiguous = new FakePlatform(); OwnerContext resume = OwnerContext.Open(Binding(), secret, ambiguous);
            FakeWorker uncertainResume = new FakeWorker(ambiguous) { FailAt = "resume", LinuxStopped = false };
            try { resume.StartWorker(uncertainResume, @"C:\Windows\System32"); throw new Exception("EXPECTED_AMBIGUOUS_RESUME"); }
            catch (OwnerRecoveryRequired) { Check(!ambiguous.Profile.Unloaded && !uncertainResume.Closed); }
            uncertainResume.LinuxStopped = true; resume.Dispose(); Check(ambiguous.Profile.Unloaded);
            foreach (bool stopFailure in new bool[] { true, false })
            {
                FakePlatform entry = new FakePlatform(); OwnerContext held = OwnerContext.Open(Binding(), secret, entry);
                FakeWorker worker = new FakeWorker(entry) { StopFailures = stopFailure ? 1 : 0, CloseFailures = stopFailure ? 0 : 1 };
                held.StartWorker(worker, @"C:\Windows\System32");
                try { held.Dispose(); throw new Exception("EXPECTED_WORKER_CLEANUP_FAILURE"); }
                catch (OwnerRecoveryRequired) { Check(!entry.Reduced.Closed && !entry.Profile.Unloaded && !entry.Custody.Closed); }
                held.Dispose(); Check(worker.Closed && entry.Reduced.Closed);
            }
            // Exercise the actual native authority barrier only. It must fail
            // before preparing handles, jobs, pipes or creating any process.
            FakePlatform native = new FakePlatform(); OwnerContext inert = OwnerContext.Open(Binding(), secret, native);
            try { inert.StartWorker(); throw new Exception("EXPECTED_NATIVE_BARRIER"); }
            catch (OwnerFailure error) { Check(error.Message == "GW_HELPER_IDENTITY" || error.Message == "GW_WSL_REGISTRATION_UNVERIFIED"); }
            inert.Dispose(); Check(native.Profile.Unloaded);
        }
    }

    private static void BindingAndPolicy()
    {
        NativeObservedBatchGroups();
        OwnerBinding binding = Binding(); Check(binding.AccountName.Length == 19 && binding.DistributionName.EndsWith(binding.InstallationId));
        Reject("GW_BINDING_INSTALLATION", delegate { new OwnerBinding("22222222-2222-1222-8222-222222222222", Sid, new string('a', 40), new string('b', 40), new string('c', 64)); });
        Reject("GW_BINDING_SOURCE", delegate { new OwnerBinding(binding.InstallationId, Sid, "stale", binding.SourceTree, binding.BundleSha256); });
        Reject("GW_BINDING_OWNER", delegate { new OwnerBinding(binding.InstallationId, "S-1-5-18", binding.SourceCommit, binding.SourceTree, binding.BundleSha256); });
        Reject("GW_BINDING_OWNER", delegate { new OwnerBinding(binding.InstallationId, "S-1-5-21-1001-2002-3003-500", binding.SourceCommit, binding.SourceTree, binding.BundleSha256); });
        using (SecureString secret = FixturePassword())
        {
            FakePlatform good = new FakePlatform(); OwnerContext context = OwnerContext.Open(binding, secret, good);
            Check(context.OwnerSid == Sid && context.AuthenticationId == Facts(true).Authentication);
            Check(good.Events.IndexOf("prepare") < good.Events.IndexOf("load") && good.Events.IndexOf("custody-check") < good.Events.IndexOf("load"));
            FakePlatform concurrent = new FakePlatform(); Reject("GW_OWNER_CONTEXT_ACTIVE", delegate { OwnerContext.Open(binding, secret, concurrent); });
            Check(!concurrent.Events.Contains("logon")); context.Dispose(); context.Dispose();
            Check(good.Events.IndexOf("unload") < good.Events.IndexOf("custody-close") && good.Events.IndexOf("custody-close") < good.Events.IndexOf("close-reduced"));
            FakePlatform badHelper = new FakePlatform { HelperBad = true }; Reject("GW_TEST_HELPER", delegate { OwnerContext.Open(binding, secret, badHelper); }); Check(badHelper.Events.Count == 1);
            FakePlatform reused = new FakePlatform { Account = "S-1-5-21-1001-2002-3003-1999" }; Reject("GW_OWNER_ACCOUNT_REUSED", delegate { OwnerContext.Open(binding, secret, reused); }); Check(!reused.Events.Contains("logon"));
            FakePlatform foreign = new FakePlatform { Machine = "S-1-5-21-4444-5555-6666" }; Reject("GW_OWNER_SID", delegate { OwnerContext.Open(binding, secret, foreign); }); Check(!foreign.Events.Contains("logon"));
            Action<TokenFacts>[] firstBad = {
                x => x.Sid = "S-1-5-18", x => x.Type = 2, x => x.Session = 1, x => x.LogonType = 2, x => x.Integrity = 16384,
                x => x.Elevated = true, x => x.ElevationType = 3, x => x.Authentication = "00000000000003e7", x => x.LogonSid = "S-1-5-5-0-1",
                x => x.Groups = new string[] { "S-1-5-3", "S-1-5-5-0-1193046", "S-1-5-32-544" },
                x => x.Groups = new string[] { "S-1-5-3", "S-1-5-5-0-1193046", "S-1-5-32-580" },
                x => x.Privileges = new string[] { "SeBackupPrivilege" }, x => x.Privileges = new string[] { "SeImpersonatePrivilege" },
                x => x.GroupAttributes = null, x => x.GroupAttributes[3] = 7,
                x => x.GroupAttributes[3] = 0xC0000010, x => x.GroupAttributes[0] = 0,
                x => x.LogonSid = null,
                x => { x.Groups[1] = "S-1-5-32-544"; x.GroupAttributes[1] = 16; },
                x => { x.Groups[1] = "S-1-5-32-544"; x.GroupAttributes[1] = 0; },
                x => x.GroupAttributes[1] = 0xC0000007
            };
            foreach (Action<TokenFacts> change in firstBad)
            { FakePlatform bad = new FakePlatform { FirstBad = change }; Reject("GW_OWNER_", delegate { OwnerContext.Open(binding, secret, bad); }); Check(bad.Original.Closed && !bad.Events.Contains("load")); }
            FakePlatform badReduced = new FakePlatform { SecondBad = x => x.Privileges = new string[] { "SeShutdownPrivilege" } };
            Reject("GW_OWNER_PRIVILEGES", delegate { OwnerContext.Open(binding, secret, badReduced); }); Check(badReduced.Original.Closed && badReduced.Reduced.Closed && !badReduced.Events.Contains("prepare"));
            // Logon SID and AuthenticationId are independent Windows values.
            FakePlatform different = new FakePlatform { FirstBad = x => x.Authentication = "0000000000765432", SecondBad = x => x.Authentication = "0000000000765432" };
            using (OwnerContext measured = OwnerContext.Open(binding, secret, different)) { Check(measured.AuthenticationId == "0000000000765432"); }
            FakePlatform drift = new FakePlatform { SecondBad = x => { x.LogonSid = "S-1-5-5-0-7654321"; x.Groups[3] = x.LogonSid; } };
            Reject("GW_OWNER_LOGON_DRIFT", delegate { OwnerContext.Open(binding, secret, drift); }); Check(!drift.Events.Contains("prepare"));
        }
    }
    private static TokenFacts ObservedBatchFacts(bool restricted)
    {
        // Shape measured in real System probe 39849856420, copied into a pure
        // policy fixture. This creates no token, logon, owner or native claim.
        TokenFacts value=Facts(restricted);
        value.Groups=new string[]{"S-1-5-21-1001-2002-3003-513","S-1-1-0","S-1-5-32-545","S-1-5-3","S-1-2-1","S-1-5-11","S-1-5-15","S-1-5-113","S-1-2-0",value.LogonSid,"S-1-5-64-10","S-1-16-8192"};
        value.GroupAttributes=new uint[]{7,7,7,7,7,7,7,7,7,0xC0000007,7,96};return value;
    }
    private static void NativeObservedBatchGroups()
    {
        RemovalTransactionCases();
        RegistryAncestorCases();
        GatewayProvision.AssertRemovalFlags(0x00010201);Check(true);
        GatewayProvision.AssertRemovalFlags(0x00010203);Check(true);
        foreach(uint flags in new uint[]{0,0x00010200,0x00010207,UInt32.MaxValue})Reject("GW_PROVISION_OWNER",delegate{GatewayProvision.AssertRemovalFlags(flags);});
        foreach(int left in new int[]{0,1,3,GatewayProvision.MaximumAbandonedLoads})
        {
            int loads=left,released=0;GatewayProvision.ReleaseAbandonedLoads(delegate{return loads>0;},delegate{loads--;released++;});
            Check(loads==0 && released==left);
        }
        string staged="ffd8b619-dc14-4f47-914d-deaae4607872.pending";
        Check(NativeGatewayStore.KnownFile("installation.state",null) && NativeGatewayStore.KnownFile("installation.lock",staged) && NativeGatewayStore.KnownFile(staged,staged));
        foreach(string foreign in new string[]{staged,"","installation.state.pending","Installation.state","0"+staged,"removed-ffd8b619-dc14-4f47-914d-deaae4607872-1.state"})Check(!NativeGatewayStore.KnownFile(foreign,null));
        foreach(string foreign in new string[]{"aad8b619-dc14-4f47-914d-deaae4607872.pending",staged.ToUpperInvariant(),staged+"x"})Check(!NativeGatewayStore.KnownFile(foreign,staged));
        foreach(string unsafeName in new string[]{"other.state","..\\ffd8b619-dc14-4f47-914d-deaae4607872.pending",staged+"\n"})Check(!NativeGatewayStore.KnownFile(unsafeName,unsafeName));
        int attempts=0;Reject("GW_PROVISION_PROFILE_LOADED",delegate{GatewayProvision.ReleaseAbandonedLoads(delegate{return true;},delegate{attempts++;});});Check(attempts==GatewayProvision.MaximumAbandonedLoads);
        attempts=0;Reject("SYNTHETIC-RELEASE",delegate{GatewayProvision.ReleaseAbandonedLoads(delegate{return true;},delegate{attempts++;throw new OwnerFailure("SYNTHETIC-RELEASE");});});Check(attempts==1);
        Reject("GW_PROVISION_REMOVE_AUTHORITY",delegate{GatewayProvision.ReleaseAbandonedLoads(null,delegate{});});
        Reject("GW_PROVISION_REMOVE_AUTHORITY",delegate{GatewayProvision.ReleaseAbandonedLoads(delegate{return false;},null);});
        GatewayProfileCreationResult.Assert(0,@"C:\Users\HWGfixture",@"c:\users\hwgfixture");Check(true);
        int profileCalls=0;
        GatewayProfileCreationResult.Create(@"C:\Users\HWGfixture",delegate(System.Text.StringBuilder buffer,uint capacity){
            Check(capacity==260 && buffer.Capacity==260 && buffer.Length==0);profileCalls++;buffer.Append(@"C:\Users\HWGfixture");return 0;
        });Check(profileCalls==1);
        Reject("GW_PROVISION_PROFILE_BOUNDS",delegate{GatewayProfileCreationResult.Create(new string('x',260),delegate(System.Text.StringBuilder buffer,uint capacity){profileCalls++;return 0;});});Check(profileCalls==1);
        Reject("GW_PROVISION_PROFILE_CREATE_HRESULT_800706F7",delegate{GatewayProfileCreationResult.Create(@"C:\Users\HWGfixture",delegate(System.Text.StringBuilder buffer,uint capacity){profileCalls++;return unchecked((int)0x800706F7);});});Check(profileCalls==2);
        Reject("GW_PROVISION_PROFILE_DRIFT",delegate{GatewayProfileCreationResult.Create(@"C:\Users\HWGfixture",delegate(System.Text.StringBuilder buffer,uint capacity){profileCalls++;buffer.Append(@"C:\Users\Other");return 0;});});Check(profileCalls==3);
        Reject("GW_PROVISION_PROFILE_CREATE_CALLBACK",delegate{GatewayProfileCreationResult.Create(@"C:\Users\HWGfixture",null);});
        Check(GatewayProfileCreationResult.Buffer(@"C:\Users\HWGfixture").Capacity==260);
        Check(GatewayProfileCreationResult.Buffer(@"C:\Users\"+new string('a',250)).Capacity==260);
        Reject("GW_PROVISION_PROFILE_BOUNDS",delegate{GatewayProfileCreationResult.Buffer(@"C:\Users\"+new string('a',251));});
        Reject("GW_PROVISION_PROFILE_BOUNDS",delegate{GatewayProfileCreationResult.Buffer(null);});
        Reject("GW_PROVISION_PROFILE_BOUNDS",delegate{GatewayProfileCreationResult.Buffer("");});
        Reject("GW_PROVISION_PROFILE_CREATE_HRESULT_800706F7",delegate{GatewayProfileCreationResult.Assert(unchecked((int)0x800706F7),"",@"C:\Users\HWGfixture");});
        Reject("GW_PROVISION_PROFILE_CREATE_HRESULT_80070005",delegate{GatewayProfileCreationResult.Assert(unchecked((int)0x80070005),"",@"C:\Users\HWGfixture");});
        Reject("GW_PROVISION_PROFILE_CREATE_HRESULT_00000001",delegate{GatewayProfileCreationResult.Assert(1,@"C:\Users\HWGfixture",@"C:\Users\HWGfixture");});
        Reject("GW_PROVISION_PROFILE_DRIFT",delegate{GatewayProfileCreationResult.Assert(0,"",@"C:\Users\HWGfixture");});
        Reject("GW_PROVISION_PROFILE_DRIFT",delegate{GatewayProfileCreationResult.Assert(0,@"C:\Users\Other",@"C:\Users\HWGfixture");});
        const string machine="S-1-5-21-1001-2002-3003";
        foreach(bool reduced in new bool[]{false,true})
        {
            OwnerPolicy.Assert(Binding(),machine,ObservedBatchFacts(reduced),reduced);Check(true);
            foreach(string foreign in new string[]{"S-1-5-21-4444-5555-6666-513",machine+"-512",machine+"-500","S-1-5-32-544","S-1-5-32-580","S-1-5-64-14","S-1-18-2"})
            {
                TokenFacts changed=ObservedBatchFacts(reduced);changed.Groups[0]=foreign;
                Reject("GW_OWNER_GROUPS",delegate{OwnerPolicy.Assert(Binding(),machine,changed,reduced);});
            }
            foreach(int logon in new int[]{2,3,5,10})
            {TokenFacts changed=ObservedBatchFacts(reduced);changed.LogonType=logon;Reject("GW_OWNER_TOKEN",delegate{OwnerPolicy.Assert(Binding(),machine,changed,reduced);});}
            foreach(uint attributes in new uint[]{0,16,0xC0000007})
            {TokenFacts changed=ObservedBatchFacts(reduced);changed.Groups[0]="S-1-5-32-544";changed.GroupAttributes[0]=attributes;Reject("GW_OWNER_GROUPS",delegate{OwnerPolicy.Assert(Binding(),machine,changed,reduced);});}
            TokenFacts extra=ObservedBatchFacts(reduced);extra.Privileges=new string[]{"SeImpersonatePrivilege"};Reject("GW_OWNER_PRIVILEGES",delegate{OwnerPolicy.Assert(Binding(),machine,extra,reduced);});
            TokenFacts session=ObservedBatchFacts(reduced);session.Session=1;Reject("GW_OWNER_TOKEN",delegate{OwnerPolicy.Assert(Binding(),machine,session,reduced);});
            TokenFacts duplicate=ObservedBatchFacts(reduced);duplicate.Groups[10]="S-1-2-1";Reject("GW_OWNER_GROUPS",delegate{OwnerPolicy.Assert(Binding(),machine,duplicate,reduced);});
        }
    }
    private static byte[] RegistryMappingAcl(string rules,string owner="SY")
    {
        RawSecurityDescriptor raw=new RawSecurityDescriptor("O:"+owner+"G:SYD:"+rules);
        byte[] bytes=new byte[raw.BinaryLength];raw.GetBinaryForm(bytes,0);return bytes;
    }
    private static void RegistryAncestorCases()
    {
        foreach(string rights in new string[]{"0x00000002","0x00000004","0x40000000"})
        {
            byte[] valueWriter=RegistryMappingAcl("(A;;"+rights+";;;BU)(A;;0x000f003f;;;SY)");
            ProfileAcl.AssertRegistryAncestor(valueWriter,false);Check(true);
            Reject("GW_OWNER_PROFILE_ACL",delegate{ProfileAcl.AssertRegistryAncestor(valueWriter,true);});
            Reject("GW_OWNER_PROFILE_ACL",delegate{ProfileAcl.Assert(valueWriter,ProfileAcl.Administrators(),0x500D0026);});
        }
        byte[] template=RegistryMappingAcl("(A;CI;0x000f003f;;;CO)(A;;0x000f003f;;;SY)");
        ProfileAcl.AssertRegistryAncestor(template,false);ProfileAcl.AssertRegistryAncestor(template,true);Check(true);
        Reject("GW_OWNER_PROFILE_ACL",delegate{ProfileAcl.Assert(template,ProfileAcl.Administrators(),0x500D0026);});
        byte[] concrete=RegistryMappingAcl("(A;;0x000f003f;;;CO)(A;;0x000f003f;;;SY)");
        Reject("GW_OWNER_PROFILE_ACL",delegate{ProfileAcl.AssertRegistryAncestor(concrete,false);});
        foreach(string rights in new string[]{"0x00010000","0x00040000","0x00080000","0x10000000"})
        {
            byte[] replace=RegistryMappingAcl("(A;;"+rights+";;;BU)(A;;0x000f003f;;;SY)");
            Reject("GW_OWNER_PROFILE_ACL",delegate{ProfileAcl.AssertRegistryAncestor(replace,false);});
        }
        byte[] untrustedOwner=RegistryMappingAcl("(A;CI;0x000f003f;;;CO)(A;;0x000f003f;;;SY)","BU");
        Reject("GW_OWNER_PROFILE_OWNER",delegate{ProfileAcl.AssertRegistryAncestor(untrustedOwner,false);});
    }

    private static void ProfileFailures()
    {
        using (SecureString secret = FixturePassword())
        {
            foreach (int variant in new int[] { 0, 1, 2, 3, 4 })
            {
                FakePlatform bad = new FakePlatform(); bad.PrepareBad = variant == 0; bad.CustodyBad = variant == 1; bad.PartialLoad = variant == 2; bad.ValidationBad = variant == 3; bad.Drift = variant == 4;
                try { OwnerContext.Open(Binding(), secret, bad); throw new Exception("EXPECTED_PROFILE_FAILURE"); }
                catch (OwnerFailure) { checks++; }
                catch (PartialProfileFailure) { checks++; }
                Check(bad.Original.Closed && bad.Reduced.Closed);
                if (variant < 2) Check(!bad.Events.Contains("load"));
                if (variant >= 2) Check(bad.Profile.Unloaded && bad.Custody.Closed);
            }
            FakePlatform pending = new FakePlatform { ValidationBad = true, UnloadFailures = 1 };
            OwnerContext held = null;
            try { OwnerContext.Open(Binding(), secret, pending); throw new Exception("EXPECTED_RECOVERY"); }
            catch (OwnerRecoveryRequired error) { held = error.RetainedContext; Check(!pending.Reduced.Closed && !pending.Custody.Closed); }
            FakePlatform next = new FakePlatform();
            try { OwnerContext.Open(Binding(), secret, next); throw new Exception("EXPECTED_QUARANTINE"); }
            catch (OwnerRecoveryRequired error) { Check(error.RetainedContext == held && !next.Events.Contains("logon")); }
            held.Dispose(); Check(pending.Reduced.Closed && pending.Custody.Closed);
            FakePlatform direct = new FakePlatform { UnloadFailures = 1 }; OwnerContext active = OwnerContext.Open(Binding(), secret, direct);
            try { active.Dispose(); throw new Exception("EXPECTED_UNLOAD_FAILURE"); }
            catch (OwnerRecoveryRequired error) { Check(error.RetainedContext == active && !direct.Reduced.Closed); }
            active.Dispose(); Check(direct.Reduced.Closed);
            FakePlatform custody = new FakePlatform { CustodyCloseFailures = 1 }; OwnerContext withCustody = OwnerContext.Open(Binding(), secret, custody);
            try { withCustody.Dispose(); throw new Exception("EXPECTED_CUSTODY_FAILURE"); }
            catch (OwnerRecoveryRequired) { Check(custody.Profile.Unloaded && !custody.Reduced.Closed); }
            withCustody.Dispose(); Check(custody.Reduced.Closed && custody.Custody.Closed);
        }
    }

    private static OwnerNative.InformationQuery Query(int allocated, int returned, int firstInteger)
    {
        return delegate(IntPtr token, int kind, IntPtr buffer, int size, out int needed) {
            needed = buffer == IntPtr.Zero ? allocated : returned;
            if (buffer == IntPtr.Zero) return false;
            for (int i = 0; i < size; i++) Marshal.WriteByte(buffer, i, 0);
            Marshal.WriteInt32(buffer, firstInteger); return true;
        };
    }
    private static void BufferAndAcl()
    {
        Check(OwnerNative.Integer(IntPtr.Zero, 12, Query(128, 4, 7)) == 7);
        foreach (int length in new int[] { -1, 0, 1, 3, 129 })
        { int bad = length; Reject("GW_TOKEN_INFORMATION", delegate { int actual; IntPtr memory = OwnerNative.Info(IntPtr.Zero, 12, out actual, Query(128, bad, 0)); Marshal.FreeHGlobal(memory); }); }
        Reject("GW_TOKEN_STATISTICS_SIZE", delegate { OwnerNative.Statistics(IntPtr.Zero, Query(128, 4, 0)); });
        Reject("GW_TOKEN_INTEGER_SIZE", delegate { OwnerNative.Integer(IntPtr.Zero, 12, Query(128, 8, 0)); });
        int actualLength; IntPtr data = OwnerNative.Info(IntPtr.Zero, 3, out actualLength, Query(128, 4, 1));
        try { Check(actualLength == 4); Reject("GW_TOKEN_PRIVILEGE_SIZE", delegate { OwnerNative.PrivilegeCount(data, actualLength); }); }
        finally { Marshal.FreeHGlobal(data); }
        HashSet<string> trusted = ProfileAcl.Administrators(); trusted.Add(Sid);
        Action<string> descriptor = delegate(string sddl) { RawSecurityDescriptor raw = new RawSecurityDescriptor(sddl); byte[] bytes = new byte[raw.BinaryLength]; raw.GetBinaryForm(bytes, 0); ProfileAcl.Assert(bytes, trusted, 0x500D0116); };
        descriptor("O:SYG:SYD:(A;;FA;;;SY)(A;;FR;;;BU)"); checks++;
        Reject("GW_OWNER_PROFILE_NULL_DACL", delegate { descriptor("O:SYG:SY"); });
        Reject("GW_OWNER_PROFILE_NULL_DACL", delegate { descriptor("O:SYG:SYD:NO_ACCESS_CONTROL"); });
        Reject("GW_OWNER_PROFILE_ACL", delegate { descriptor("O:SYG:SYD:(A;;FA;;;BU)"); });
        Reject("GW_OWNER_PROFILE_OWNER", delegate { descriptor("O:BUG:SYD:(A;;FA;;;SY)"); });
    }

    private static void RawGroups()
    {
        byte[][] sids = new byte[3][];
        string[] names = { "S-1-5-3", "S-1-5-5-0-1193046", "S-1-5-32-544" };
        int length = 8 + 3 * 16;
        for (int i = 0; i < names.Length; i++) { SecurityIdentifier sid = new SecurityIdentifier(names[i]); sids[i] = new byte[sid.BinaryLength]; sid.GetBinaryForm(sids[i], 0); length += sids[i].Length; }
        IntPtr data = Marshal.AllocHGlobal(length);
        try
        {
            for (int i = 0; i < length; i++) Marshal.WriteByte(data, i, 0);
            Marshal.WriteInt32(data, 3); int next = 56;
            for (int i = 0; i < names.Length; i++)
            { Marshal.WriteIntPtr(data, 8 + i * 16, IntPtr.Add(data, next)); Marshal.Copy(sids[i], 0, IntPtr.Add(data, next), sids[i].Length); next += sids[i].Length; }
            Marshal.WriteInt32(data, 16, 7); Marshal.WriteInt32(data, 32, unchecked((int)0xC0000007)); Marshal.WriteInt32(data, 48, 16);
            TokenFacts facts = Facts(true); OwnerNative.Groups(data, length, facts);
            TokenFacts independent = new TokenFacts { Groups = new string[] { names[1] }, GroupAttributes = new uint[] { 0xC0000007 }, LogonSid = names[1] };
            OwnerNative.ConfirmLogonGroup(facts, independent); checks++;
            independent.LogonSid = "S-1-5-5-0-999"; Reject("GW_TOKEN_LOGON_BINDING", delegate { OwnerNative.ConfirmLogonGroup(facts, independent); });
            independent.LogonSid = names[1]; independent.GroupAttributes[0] = 0xC0000010;
            Reject("GW_TOKEN_LOGON_BINDING", delegate { OwnerNative.ConfirmLogonGroup(facts, independent); });
            Check(facts.LogonSid == names[1] && facts.Groups[2] == names[2] && facts.GroupAttributes[2] == 16);
            Reject("GW_OWNER_GROUPS", delegate { OwnerPolicy.Assert(Binding(), "S-1-5-21-1001-2002-3003", facts, true); });
            Marshal.WriteInt32(data, 48, 0); OwnerNative.Groups(data, length, facts); Check(facts.GroupAttributes[2] == 0);
            Reject("GW_OWNER_GROUPS", delegate { OwnerPolicy.Assert(Binding(), "S-1-5-21-1001-2002-3003", facts, true); });
            Marshal.WriteInt32(data, 48, unchecked((int)0xC0000007)); Reject("GW_TOKEN_LOGON_GROUP", delegate { OwnerNative.Groups(data, length, facts); });
            Marshal.WriteInt32(data, 48, 0); Marshal.WriteInt32(data, 32, unchecked((int)0x80000007));
            Reject("GW_TOKEN_LOGON_GROUP", delegate { OwnerNative.Groups(data, length, facts); });
            Marshal.WriteInt32(data, 32, unchecked((int)0xC0000007));
            IntPtr valid = Marshal.ReadIntPtr(data, 8);
            foreach (IntPtr pointer in new IntPtr[] { IntPtr.Zero, IntPtr.Add(data, 8), IntPtr.Add(data, length - 7), IntPtr.Add(data, length + 8) })
            { Marshal.WriteIntPtr(data, 8, pointer); Reject("GW_TOKEN_SID_BOUNDS", delegate { OwnerNative.Groups(data, length, facts); }); }
            Marshal.WriteIntPtr(data, 8, valid);
            byte old = Marshal.ReadByte(valid, 1); Marshal.WriteByte(valid, 1, 255);
            Reject("GW_TOKEN_SID_BOUNDS", delegate { OwnerNative.Groups(data, length, facts); }); Marshal.WriteByte(valid, 1, old);
            Reject("GW_TOKEN_GROUP_SIZE", delegate { OwnerNative.Groups(data, 7, facts); });
            Marshal.WriteInt32(data, 4097); Reject("GW_TOKEN_GROUP_SIZE", delegate { OwnerNative.Groups(data, length, facts); });
            Marshal.WriteInt32(data, 3); Reject("GW_TOKEN_GROUP_SIZE", delegate { OwnerNative.Groups(data, 55, facts); });
            Marshal.WriteInt32(data, 0); OwnerNative.Groups(data, 4, facts); Check(facts.Groups.Length == 0 && facts.LogonSid == null);
            Reject("GW_OWNER_LOGON", delegate { OwnerPolicy.Assert(Binding(), "S-1-5-21-1001-2002-3003", facts, true); });
        }
        finally { Marshal.FreeHGlobal(data); }
    }

    private static void ReadOnlyNative()
    {
        // These query only the calling test process's token and own LSA session.
        // Never invoke LogonUser, LoadUserProfile, privilege adjustment or WSL.
        using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
        using (Process process = Process.GetCurrentProcess())
        {
            Check(OwnerNative.Integer(identity.Token, 12) == process.SessionId);
            Check(OwnerNative.Statistics(identity.Token, OwnerNative.GetTokenInformation).Type == 1);
            if (identity.User.Value == "S-1-5-18")
            { Reject("GW_LOGON_SESSION_", delegate { OwnerNative.Measure(identity.Token); }); }
            else
            {
                TokenFacts facts = OwnerNative.Measure(identity.Token); Check(facts.Sid == identity.User.Value && facts.Session == process.SessionId && facts.Groups.Length > 0);
                int logonLength; IntPtr logonRaw = OwnerNative.Info(identity.Token, 28, out logonLength);
                try { TokenFacts independent = new TokenFacts(); OwnerNative.Groups(logonRaw, logonLength, independent); OwnerNative.ConfirmLogonGroup(facts, independent); Check(facts.LogonSid == independent.LogonSid && independent.Groups.Length == (facts.LogonSid == null ? 0 : 1)); }
                finally { Marshal.FreeHGlobal(logonRaw); }
                int length; IntPtr raw = OwnerNative.Info(identity.Token, 2, out length);
                try
                {
                    Check(Marshal.ReadInt32(raw) == facts.Groups.Length);
                    for (int i = 0; i < facts.Groups.Length; i++)
                    {
                        Check(new SecurityIdentifier(Marshal.ReadIntPtr(raw, 8 + i * 16)).Value == facts.Groups[i]);
                        Check(unchecked((uint)Marshal.ReadInt32(raw, 16 + i * 16)) == facts.GroupAttributes[i]);
                    }
                }
                finally { Marshal.FreeHGlobal(raw); }
                foreach (IdentityReference group in identity.Groups) Check(Array.IndexOf(facts.Groups, group.Value) >= 0);
                int logonIndex = Array.IndexOf(facts.Groups, facts.LogonSid);
                if (facts.LogonSid != null) Check(logonIndex >= 0 && (facts.GroupAttributes[logonIndex] & 0xC0000000) == 0xC0000000);
                else { foreach (uint attributes in facts.GroupAttributes) Check((attributes & 0xC0000000) == 0); }
            }
            try { OwnerContext.Open(null, null); throw new Exception("EXPECTED_NATIVE_GUARD"); }
            catch (OwnerFailure error) { Check(error.Message == "GW_HELPER_IDENTITY" || error.Message == "GW_OWNER_INPUT"); }
        }
    }
    private static int OwnerForwardCases()
    {
        int baseline=checks,observations=0;using(SecureString password=FixturePassword()){
            FakePlatform healthy=new FakePlatform();healthy.ForwardAction=delegate{observations++;};
            using(OwnerContext actual=OwnerContext.Open(Binding(),password,healthy)){Check(observations==16);Reject("GW_CORE_LIFETIME_BINDING",delegate{actual.AssertCoreClaim(null);});}
            Check(healthy.Original.Closed && healthy.Reduced.Closed && healthy.Profile.Unloaded && healthy.Custody.Closed);
            for(int point=1;point<=observations;point++){
                int calls=0,at=point;FakePlatform owner=new FakePlatform();owner.ForwardAction=delegate{if(++calls>=at)throw new OwnerFailure("GW_TEST_CORE_DEAD");};
                Reject("GW_TEST_CORE_DEAD",delegate{OwnerContext.Open(Binding(),password,owner);});Check(calls==at);
                Check(owner.Original==null || owner.Original.Closed);Check(owner.Reduced==null || owner.Reduced.Closed);
                Check(owner.Profile==null || owner.Profile.Unloaded);Check(owner.Custody==null || owner.Custody.Closed);
                Check(owner.Events.Contains("logon")== (at>4));Check(owner.Events.Contains("restrict")== (at>7));
                Check(owner.Events.Contains("prepare")== (at>10));Check(owner.Events.Contains("load")== (at>12));
                Check(owner.Events.Contains("validate")== (at>14));
            }
            foreach(int point in new int[]{13,16}){
                int calls=0,at=point;FakePlatform held=new FakePlatform{UnloadFailures=1};held.ForwardAction=delegate{if(++calls>=at)throw new OwnerFailure("GW_TEST_CORE_DEAD");};OwnerContext retainedOwner=null;
                try{OwnerContext.Open(Binding(),password,held);throw new Exception("EXPECTED_RETAINED_PROFILE");}catch(OwnerRecoveryRequired error){retainedOwner=error.RetainedContext;}
                Check(retainedOwner!=null && !held.Profile.Unloaded && !held.Reduced.Closed && !held.Custody.Closed);
                held.ForwardAction=delegate{throw new OwnerFailure("GW_TEST_CORE_STILL_DEAD");};retainedOwner.Dispose();
                Check(held.Profile.Unloaded && held.Reduced.Closed && held.Custody.Closed);
            }
            Reject("GW_CORE_LIFETIME_NATIVE_CLAIM",delegate{OwnerContext.OpenForCore(Binding(),password,null);});
            Reject("GW_CORE_LIFETIME_NATIVE_CLAIM",delegate{new NativeOwnerPlatform(null);});
        }return checks-baseline;
    }
    private static int Main(string[] args)
    {
        try
        {
            if(args.Length==1 && args[0]=="--wsl-terminate-output"){WslTerminateOutputCases();return 0;}
            if(args.Length==1 && args[0]=="--configuration-self-token"){ConfigurationSelfTokenCase();return 0;}
            if(args.Length==1 && args[0]=="--configuration-read-root"){ConfigurationReadRootCase();return 0;}
            if(args.Length==1 && args[0]=="--configuration-profile-environment"){ConfigurationProfileEnvironmentCase();return 0;}
            if (args.Length == 1 && args[0] == "--build-binding") { GatewayBuildIdentity value=GatewayBuildIdentity.Current();Console.WriteLine(value.Commit+":"+value.Tree+":"+value.SupervisorSha256);return 0; }
            if (args.Length == 1 && args[0] == "--bundle-manifest") { BundleManifestFixture(); return 0; }
            if (args.Length == 1 && args[0] == "--initialize-control") { InitializationWireFixture(false); return 0; }
            if (args.Length == 1 && args[0] == "--initialize-status") { InitializationWireFixture(true); return 0; }
            if (args.Length == 1 && args[0] == "--protocol-control") { WriteProtocolFixture(); return 0; }
            if (args.Length == 1 && args[0] == "--protocol-status") { VerifyProtocolFixture(); return 0; }
            if (args.Length == 1 && args[0] == "--protocol-conversation") { ConversationFixture(); return 0; }
            if (args.Length == 1 && args[0] == "--supervision-conversation") { ConversationFixture(true); return 0; }
            if(args.Length==4 && args[0]=="--configuration-image-manifest"){ConfigurationImageFixture(args[1],args[2],args[3]);return 0;}
            if(args.Length==7 && args[0]=="--configuration-image-metadata"){int count=GatewayConfigurationMetadataOffline.Run(new string[]{args[1],args[2],args[3],args[4],args[5],args[6]});Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_ACTUAL_IMAGE_METADATA_ONLY\",\"checks\":"+count+",\"nativeAcquireInvoked\":false,\"helperInvoked\":false,\"resourceMappingInvoked\":false}");return 0;}
            if(args.Length==1 && args[0]=="--removal-disk-transaction"){int before=checks;RemovalTransactionCases();Console.WriteLine("{\"verdict\":\"PASS_REMOVAL_DISK_TRANSACTION_MODEL_ONLY\",\"checks\":"+(checks-before)+",\"nativeStateMutationsPerformed\":false,\"wslInvoked\":false}");return 0;}
            if(args.Length==1 && args[0]=="--removal-rename-native"){int count=RemovalRenameNativeCases();Console.WriteLine("{\"verdict\":\"PASS_NATIVE_TEMP_RENAME_PRIMITIVE_ONLY\",\"checks\":"+count+",\"gatewayNamespaceMutated\":false,\"accountsCreated\":false,\"wslInvoked\":false,\"guestStateChanged\":false}");return 0;}
            if(args.Length==1 && args[0]=="--headless-owner-registry"){int count=HeadlessRegistryNativeCases();Console.WriteLine("{\"verdict\":\"PASS_OWNED_USER_SCRATCH_REGISTRY_ONLY\",\"checks\":"+count+",\"scratchRegistryExercisedAndRemoved\":true,\"gatewayNamespaceMutated\":false,\"accountsCreated\":false,\"wslInvoked\":false}");return 0;}
            if(args.Length==1 && args[0]=="--runtime-core-offline"){int count=CoreRuntimeCases();Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_RUNTIME_CORE_FENCE_ONLY\",\"checks\":"+count+",\"nativeOwnerOpened\":false,\"platformChanged\":false,\"actualNamedPipeOpened\":false}");return 0;}
            if(args.Length==1 && args[0]=="--owner-forward-offline"){int count=OwnerForwardCases();Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_OWNER_FORWARD_FENCE_ONLY\",\"checks\":"+count+",\"nativeOwnerOpened\":false,\"platformChanged\":false,\"actualNamedPipeOpened\":false}");return 0;}
            if(args.Length==1 && args[0]=="--setup-offline"){int count=SetupCases();Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_SETUP_SEQUENCE_ONLY\",\"checks\":"+count+",\"nativeStateMutationsPerformed\":false,\"accountsCreated\":false,\"profilesCreated\":false,\"wslInvoked\":false,\"workerStarted\":false}");return 0;}
            if(args.Length==1 && args[0]=="--installation-offline"){int count=InstallationCases();Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_FRESH_INSTALLATION_HANDOFF_ONLY\",\"checks\":"+count+",\"nativeStateMutationsPerformed\":false,\"accountsCreated\":false,\"profilesCreated\":false,\"wslInvoked\":false}");return 0;}
            if(args.Length==1 && args[0]=="--preparation-offline"){int count=PreparationCases();Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_INSTALL_PREPARATION_ONLY\",\"checks\":"+count+",\"nativeStateMutationsPerformed\":false,\"accountsCreated\":false,\"profilesCreated\":false}");return 0;}
            if(args.Length==1 && args[0]=="--token-broker-offline"){int count=TokenBrokerCases();Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_TOKEN_BROKER_ONLY\",\"checks\":"+count+",\"nativeStateMutationsPerformed\":false,\"dpapiInvoked\":false}");return 0;}
            if(args.Length==1 && args[0]=="--host-facade-offline"){int count=HostRuntimeCases();Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_HOST_FACADE_ONLY\",\"checks\":"+count+",\"nativeStateMutationsPerformed\":false,\"dpapiInvoked\":false,\"nativeFactoryInvoked\":false}");return 0;}
            if(args.Length==1 && args[0]=="--transport-grant-offline"){int count=TransportGrantCases();Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_TRANSPORT_GRANT_ONLY\",\"checks\":"+count+",\"nativeStateMutationsPerformed\":false,\"dpapiInvoked\":false}");return 0;}
            if(args.Length==1 && args[0]=="--token-broker-vectors"){Console.WriteLine(TokenBrokerVectors());return 0;}
            if(args.Length==1 && args[0]=="--completion-offline"){int count=CompletionCases();Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_COMPLETION_ORDER_ONLY\",\"checks\":"+count+",\"nativeStateMutationsPerformed\":false,\"wslInvoked\":false}");return 0;}
            if(args.Length==1 && args[0]=="--runtime-key-offline"){int count=RuntimeKeyCases();Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_RUNTIME_KEY_COPY_ONLY\",\"checks\":"+count+",\"nativeStateMutationsPerformed\":false,\"credentialsCreated\":false,\"dpapiInvoked\":false}");return 0;}
            if(args.Length==1 && args[0]=="--publication-coordinator-offline"){int count=ImportCoordinatorCases();Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_IMPORT_PUBLICATION_COORDINATOR_ONLY\",\"checks\":"+count+",\"nativeStateMutationsPerformed\":false,\"actualLogonPerformed\":false,\"profileLoaded\":false,\"actualWorkerProcessCreated\":false,\"wslInvoked\":false}");return 0;}
            if(args.Length==1 && args[0]=="--startup-response-window"){int count=StartupResponseWindowCases();Console.WriteLine("{\"verdict\":\"PASS_LOCAL_PIPE_STARTUP_WINDOW_ONLY\",\"checks\":"+count+",\"nativeStateMutationsPerformed\":false,\"wslInvoked\":false}");return 0;}
            if(args.Length==1 && args[0]=="--startup-diagnostic"){int count=StartupDiagnosticCases();Console.WriteLine("{\"verdict\":\"PASS_STARTUP_DIAGNOSTIC_POLICY_ONLY\",\"checks\":"+count+",\"nativeStateMutationsPerformed\":false,\"wslInvoked\":false}");return 0;}
            if(args.Length==1 && args[0]=="--installation-reservations"){int count=InstallationReservationCases();Console.WriteLine("{\"verdict\":\"PASS_FRESH_RESERVATION_POLICY_ONLY\",\"checks\":"+count+",\"nativeStateMutationsPerformed\":false,\"nativeClaimsIssued\":false,\"wslInvoked\":false}");return 0;}
            if(args.Length==1 && args[0]=="--initialization-parent-budget"){int count=InitializationParentBudgetCases();Console.WriteLine("{\"verdict\":\"PASS_INITIALIZATION_PARENT_ORIGINAL_BUDGET_ONLY\",\"checks\":"+count+",\"wslInvoked\":false,\"nativeStateMutationsPerformed\":false}");return 0;}
            if(args.Length==1 && args[0]=="--preimport-parents-offline"){int exchange=GatewayExchangeOffline.Run(),resource=GatewayConfigurationResourceOffline.Run(),configuration=ConfigurationParentCases(),initialization=InitializationParentCases();Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_PREIMPORT_PARENTS_ONLY\",\"exchangeChecks\":"+exchange+",\"resourceChecks\":"+resource+",\"configurationChecks\":"+configuration+",\"initializationChecks\":"+initialization+",\"nativeStateMutationsPerformed\":false,\"actualLogonPerformed\":false,\"profileLoaded\":false,\"actualWorkerProcessCreated\":false,\"wslInvoked\":false}");return 0;}
            if(args.Length==1 && args[0]=="--configuration-offline"){ConfigurationCases();Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_CONFIGURATION_ONLY\",\"checks\":"+checks+",\"nativeStateMutationsPerformed\":false,\"actualLogonPerformed\":false,\"profileLoaded\":false,\"actualWorkerProcessCreated\":false,\"wslInvoked\":false}");return 0;}
            if(args.Length==1 && args[0]=="--hardening-offline"){ImportHardeningCases();Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_IMPORT_HARDENING_ONLY\",\"checks\":"+checks+",\"nativeStateMutationsPerformed\":false,\"actualLogonPerformed\":false,\"profileLoaded\":false,\"actualWorkerProcessCreated\":false,\"wslInvoked\":false}");return 0;}
            if(args.Length==1 && args[0]=="--import-client-offline"){ImportClientCases();Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_IMPORT_CLIENT_ONLY\",\"checks\":"+checks+",\"nativeStateMutationsPerformed\":false,\"actualLogonPerformed\":false,\"profileLoaded\":false,\"actualWorkerProcessCreated\":false,\"wslInvoked\":false}");return 0;}
            if(args.Length==1 && args[0]=="--namespace-offline"){ImportNamespaceCases();Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_IMPORT_NAMESPACE_ONLY\",\"checks\":"+checks+",\"nativeStateMutationsPerformed\":false,\"actualLogonPerformed\":false,\"profileLoaded\":false,\"actualWorkerProcessCreated\":false,\"wslInvoked\":false}");return 0;}
            if(args.Length==1 && args[0]=="--import-history-offline"){ImportHistoryV2Cases();Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_IMPORT_HISTORY_V2_ONLY\",\"checks\":"+checks+",\"nativeStateMutationsPerformed\":false,\"actualLogonPerformed\":false,\"profileLoaded\":false,\"actualWorkerProcessCreated\":false,\"wslInvoked\":false}");return 0;}
            if(args.Length==1 && args[0]=="--cold-opening-transaction"){int count=ColdOpeningTransactionCases();Console.WriteLine("{\"verdict\":\"PASS_COLD_OPENING_TRANSACTION_MODEL_ONLY\",\"checks\":"+count+",\"nativeStateMutationsPerformed\":false,\"wslInvoked\":false}");return 0;}
            if(args.Length==1 && args[0]=="--runtime-offline"){RuntimeAdmissionCases();Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_RUNTIME_ADMISSION_ONLY\",\"checks\":"+checks+",\"nativeStateMutationsPerformed\":false,\"actualLogonPerformed\":false,\"profileLoaded\":false,\"actualWorkerProcessCreated\":false,\"wslInvoked\":false}");return 0;}
            if(args.Length==1 && args[0]=="--retirement-resume-offline"){RetirementResumeCases();Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_RETIREMENT_RESUME_ONLY\",\"checks\":"+checks+",\"nativeStateMutationsPerformed\":false,\"wslInvoked\":false}");return 0;}
            if(args.Length==1 && args[0]=="--retirement-offline"){RetirementCases();int nativeStart=checks;RetirementNativeCases();int nativeChecks=checks-nativeStart;int stopStart=checks;RetirementStopCases();int stopChecks=checks-stopStart;int executionStart=checks;RetirementExecutionCases();int executionChecks=checks-executionStart;Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_RETIREMENT_PREFIX_ONLY\",\"checks\":"+checks+",\"retirementNativeChecks\":"+nativeChecks+",\"retirementStopChecks\":"+stopChecks+",\"retirementExecutionChecks\":"+executionChecks+",\"retirementChecks\":"+checks+",\"nativeStateMutationsPerformed\":false,\"actualLogonPerformed\":false,\"profileLoaded\":false,\"actualWorkerProcessCreated\":false,\"wslInvoked\":false}");return 0;}
            if (args.Length != 1 || args[0] != "--offline") return 2;
            BindingAndPolicy(); ProfileFailures(); WorkerFailures(); WorkerLifetimeCases(); StartupAcknowledgementCases(); WindowsStopRaces(); BufferAndAcl(); RawGroups(); ReadOnlyNative(); PipeAndProtocol(); SupervisionCases();
            int lifecycleStart = checks; GatewayStateCases(); int lifecycleChecks = checks - lifecycleStart;
            int bundleStart = checks; BundleCases(); int bundleChecks = checks - bundleStart;
            int stagingStart = checks; StagingCases(); int stagingChecks = checks - stagingStart;
            int importInputStart=checks; ImportInputCases(); int importInputChecks=checks-importInputStart;
            int importAttemptStart=checks; ImportAttemptCases(); int importAttemptChecks=checks-importAttemptStart;
            int initializationKeyStart=checks; InitializationKeyCases(); int initializationKeyChecks=checks-initializationKeyStart;
            int keyRecoveryStart=checks; KeyRecoveryCases(); int keyRecoveryChecks=checks-keyRecoveryStart; InitializedRollbackCases(); InterruptedImportCases(); InterruptedRemovalCases();
            int importCompletionStart=checks; ImportCompletionCases(); int importCompletionChecks=checks-importCompletionStart;
            int importOriginStart=checks; ImportOriginCases(); int importOriginChecks=checks-importOriginStart;
            int importStopStart=checks; ImportStopCases(); int importStopChecks=checks-importStopStart;
            int importTransitionStart=checks; ImportTransitionCases(); int importTransitionChecks=checks-importTransitionStart;
            int importPublicationStart=checks; ImportPublicationCases(); int importPublicationChecks=checks-importPublicationStart;
            int publicationRecoveryStart=checks; PublicationRecoveryCases(); int publicationRecoveryChecks=checks-publicationRecoveryStart;
            int recoveryStopStart=checks; RecoveryStopCases(); int recoveryStopChecks=checks-recoveryStopStart;
            int committedWitnessStart=checks; CommittedWitnessCases(); int committedWitnessChecks=checks-committedWitnessStart;
            int initializationStart=checks; InitializationCases(); int initializationChecks=checks-initializationStart;
            int controllerStart = checks; ControllerCases(); int controllerChecks = checks - controllerStart;
            int wslStart = checks; WslControlCases(); int wslChecks = checks - wslStart;
            int recoveryStart = checks; RecoveryCases(); int recoveryChecks = checks - recoveryStart;
            int ownershipStart = checks; OwnershipCases();
            Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_OWNER_ADMISSION_ONLY\",\"checks\":" + checks + ",\"durableLifecycleChecks\":" + lifecycleChecks + ",\"stagingChecks\":" + stagingChecks + ",\"importInputChecks\":" + importInputChecks + ",\"importAttemptChecks\":" + importAttemptChecks + ",\"initializationKeyChecks\":" + initializationKeyChecks + ",\"keyRecoveryChecks\":" + keyRecoveryChecks + ",\"importCompletionChecks\":" + importCompletionChecks + ",\"importOriginChecks\":" + importOriginChecks + ",\"importStopChecks\":" + importStopChecks + ",\"importTransitionChecks\":" + importTransitionChecks + ",\"importPublicationChecks\":" + importPublicationChecks + ",\"publicationRecoveryChecks\":" + publicationRecoveryChecks + ",\"recoveryStopChecks\":" + recoveryStopChecks + ",\"committedWitnessChecks\":" + committedWitnessChecks + ",\"initializationChecks\":" + initializationChecks + ",\"bundleChecks\":" + bundleChecks + ",\"controllerChecks\":" + controllerChecks + ",\"wslControlChecks\":" + wslChecks + ",\"recoveryChecks\":" + recoveryChecks + ",\"ownershipChecks\":" + (checks - ownershipStart) + ",\"nativeStateMutationsPerformed\":false,\"localPipeTransportTested\":true,\"actualLogonPerformed\":false,\"profileLoaded\":false,\"actualWorkerProcessCreated\":false,\"wslInvoked\":false}");
            return 0;
        }
        catch (Exception error) { Console.Error.WriteLine("OFFLINE_FAILURE:" + error.GetType().Name + ":" + error.Message); return 1; }
    }
}
