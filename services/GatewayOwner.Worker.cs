// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace HyperWatch.GatewayOwner
{
    internal sealed class WorkerPlan
    {
        internal readonly string Application, CommandLine, CurrentDirectory, EnvironmentBlock;
        internal readonly WslControlOperation? ControlOperation;
        internal readonly OwnerBinding Binding;
        internal readonly string ProfileDirectory;
        internal WorkerPlan(OwnerBinding binding, string profile, string systemDirectory) : this(binding, profile, systemDirectory, null) { }
        internal static WorkerPlan Control(OwnerBinding binding, string profile, string systemDirectory, WslControlOperation operation)
        {
            if (operation != WslControlOperation.ListRunning && operation != WslControlOperation.Terminate) throw new OwnerFailure("GW_WSL_COMMAND");
            return new WorkerPlan(binding, profile, systemDirectory, operation);
        }
        private WorkerPlan(OwnerBinding binding, string profile, string systemDirectory, WslControlOperation? operation)
        {
            if (binding == null) throw new OwnerFailure("GW_WORKER_BINDING");
            Binding = binding; ProfileDirectory = profile;
            ControlOperation = operation;
            ValidatePath(profile); ValidatePath(systemDirectory);
            if (!String.Equals(Path.GetFileName(profile), binding.AccountName, StringComparison.OrdinalIgnoreCase)) throw new OwnerFailure("GW_WORKER_PROFILE");
            Application = Path.Combine(systemDirectory, "wsl.exe"); CurrentDirectory = systemDirectory;
            // Never accept an executable, distro, Linux user, shell or command
            // from Core/HTTP. The eventual owned image must match this contract.
            CommandLine = "\"" + Application + "\" --distribution " + binding.DistributionName +
                " --user hyperwatch-gateway --exec /usr/bin/python3 -I -B /opt/hyperwatch-gateway/gateway-supervisor.py";
            if (operation.HasValue) CommandLine = "\"" + Application + "\" " +
                (operation.Value == WslControlOperation.ListRunning ? "--list --running --quiet" : "--terminate " + binding.DistributionName);
            string windows = Path.GetDirectoryName(systemDirectory);
            if (!String.Equals(Path.GetFileName(systemDirectory), "System32", StringComparison.OrdinalIgnoreCase) || windows == null)
                throw new OwnerFailure("GW_WORKER_SYSTEM_DIRECTORY");
            string drive = Path.GetPathRoot(profile).TrimEnd('\\');
            // Explicit alphabetically ordered Unicode block; no parent values.
            string[] environment = {
                "APPDATA=" + Path.Combine(profile, "AppData\\Roaming"),
                "HOMEDRIVE=" + drive, "HOMEPATH=" + profile.Substring(drive.Length),
                "LOCALAPPDATA=" + Path.Combine(profile, "AppData\\Local"),
                // userenv expands the machine ProfilesDirectory REG_EXPAND_SZ
                // using SystemDrive. Derive it from the trusted OS directory,
                // independently of the owner's potentially different home drive.
                "PATH=" + systemDirectory, "SystemDrive=" + Path.GetPathRoot(windows).TrimEnd('\\'), "SystemRoot=" + windows,
                "TEMP=" + Path.Combine(profile, "AppData\\Local\\Temp"),
                "TMP=" + Path.Combine(profile, "AppData\\Local\\Temp"),
                "USERPROFILE=" + profile, "WINDIR=" + windows
            };
            EnvironmentBlock = String.Join("\0", environment) + "\0\0";
        }
        private static void ValidatePath(string path)
        {
            if (String.IsNullOrEmpty(path) || path.Length > 240 || path.Length < 4 || path[1] != ':' || path[2] != '\\' ||
                !Char.IsLetter(path[0]) || path.IndexOfAny(new char[] { '\0', '"', '\r', '\n', '%' }) >= 0 ||
                path.IndexOf(':', 2) >= 0 || path.EndsWith("\\", StringComparison.Ordinal) || Path.GetFullPath(path) != path)
                throw new OwnerFailure("GW_WORKER_PATH");
        }
    }

    internal interface IWorkerPlatform
    {
        void Authorize(OwnerBinding binding, IOwnerToken token);
        void Prepare(WorkerPlan plan);
        void CreateSuspended(IOwnerToken token, WorkerPlan plan);
        TokenFacts MeasureChild();
        void AssignJob();
        void VerifyJob();
        void CloseChildPipeEnds();
        void Resume();
        void Supervise(OwnerBinding binding, WaitHandle stop, Action<WorkerStartupReceipt> acknowledged);
        void StopWindowsAndConfirm();
        bool ConfirmLinuxStopped();
        void Close();
    }

    internal static class WorkerStopProof
    {
        private static uint Wait(Func<uint, uint> wait, uint timeout)
        {
            uint result = wait(timeout);
            if (result != 0 && result != 258) throw new OwnerFailure("GW_WORKER_WAIT_FAILED");
            return result;
        }
        internal static void Confirm(bool assigned, Func<uint, uint> wait, Func<bool> terminateProcess, Func<bool> terminateJob,
            Func<uint> activeProcesses, Func<long> clock, Action pause)
        {
            if (assigned)
            {
                if (!terminateJob() && (activeProcesses() != 0 || Wait(wait, 0) != 0)) throw new OwnerFailure("GW_WORKER_JOB_TERMINATE");
            }
            else if (Wait(wait, 0) != 0 && !terminateProcess() && Wait(wait, 0) != 0)
                throw new OwnerFailure("GW_WORKER_TERMINATE");
            if (Wait(wait, 5000) != 0) throw new OwnerFailure("GW_WORKER_EXIT_UNCONFIRMED");
            if (assigned)
            {
                long start = clock(), last = start;
                for (int attempt = 0; ; attempt++)
                {
                    if (activeProcesses() == 0) break;
                    long now = clock();
                    if (now < last || now - start >= 5000 || attempt >= 200) throw new OwnerFailure("GW_WORKER_JOB_NOT_EMPTY");
                    last = now; pause();
                }
            }
        }
    }

    internal sealed partial class OwnerWorker
    {
        private readonly IWorkerPlatform platform;
        private readonly object sync=new object();
        private readonly object cleanup=new object();
        private readonly int joinMilliseconds;
        private ManualResetEvent stop;
        private Thread supervisor;
        private bool started, used, mayHaveRun, windowsStopped, resourcesClosed, closed, cleanupFailed, failureReported;
        private string failureCode="none";
        private string startupFailureCode="none";
        private OwnerBinding startupBinding;
        private Stopwatch startupClock;
        private WorkerStartupReceipt startupReceipt;
        private bool startupTerminal;
        internal string FailureCode { get { lock(sync) return failureCode; } }
        internal string StartupFailureCode { get { lock(sync) return startupFailureCode; } }
        internal OwnerWorker(IWorkerPlatform value) : this(value,30000) { }
        internal OwnerWorker(IWorkerPlatform value, int joinTimeout, bool linuxMayAlreadyRun=false)
        {
            if(value==null || joinTimeout<1 || joinTimeout>30000) throw new OwnerFailure("GW_WORKER_PLATFORM");
            platform=value; joinMilliseconds=joinTimeout; mayHaveRun=linuxMayAlreadyRun;
        }
        internal void Start(WorkerPlan plan, IOwnerToken token, OwnerBinding binding, TokenFacts expected, IProfileCustody custody)
        {
            lock(sync)
            {
            if(used || closed) throw new OwnerFailure("GW_WORKER_ALREADY_USED"); used=true;
            startupBinding=binding;
            platform.Authorize(binding, token);
            platform.Prepare(plan);
            platform.CreateSuspended(token, plan);
            TokenFacts actual = platform.MeasureChild();
            OwnerPolicy.Assert(binding, new SecurityIdentifier(binding.OwnerSid).AccountDomainSid.Value, actual, true);
            if (actual.Authentication != expected.Authentication || actual.LogonSid != expected.LogonSid) throw new OwnerFailure("GW_WORKER_TOKEN_DRIFT");
            platform.AssignJob();
            platform.VerifyJob();
            platform.CloseChildPipeEnds();
            custody.Check();
            // Treat even a failed resume as possibly executed. Never unload a
            // profile on the assumption that ResumeThread failed harmlessly.
            mayHaveRun = true;
            startupClock=Stopwatch.StartNew();
            platform.Resume();
            stop=new ManualResetEvent(false);
            Guid audit=GatewayNativeEvidence.CurrentAudit;
            supervisor=new Thread(delegate() { RunSupervision(binding,audit); });
            supervisor.IsBackground=true; supervisor.Name="HyperWatch gateway owner lifetime";
            supervisor.Start(); started=true;
            }
        }
        private void RunSupervision(OwnerBinding binding,Guid audit)
        {
            try
            {
                platform.Supervise(binding,stop,AcknowledgeStartup);
                if(!stop.WaitOne(0)) lock(sync) { failureCode="GW_WORKER_SUPERVISION_ENDED"; startupFailureCode="GW_WORKER_SUPERVISION_ENDED"; }
            }
            catch(Exception cause)
            {
                lock(sync)
                {
                    // Private fixed-width fingerprint only. Public status keeps
                    // its generic classification and never copies exception text.
                    startupFailureCode="GW_WORKER_DETAIL_"+unchecked((uint)GatewayConfigurationProgram.FailureExit(cause)).ToString("X8",System.Globalization.CultureInfo.InvariantCulture);
                    failureCode="GW_WORKER_SUPERVISION_FAILED";
                }
                OwnerFailure known=cause as OwnerFailure;
                Exception diagnostic=known==null || known.DiagnosticCode==null?cause:new OwnerFailure(known.DiagnosticCode);
                GatewayNativeEvidence.WriteFailure("worker-supervision",diagnostic,audit);
            }
            finally
            {
                lock(sync) { startupTerminal=true; Monitor.PulseAll(sync); }
                try { Cleanup(); }
                catch { lock(sync) { cleanupFailed=true; failureCode="GW_WORKER_CLEANUP_UNCONFIRMED"; } }
            }
        }
        private void AcknowledgeStartup(WorkerStartupReceipt receipt)
        {
            lock(sync)
            {
                if(startupTerminal || closed || stop==null || stop.WaitOne(0) || startupReceipt!=null || startupClock==null || startupClock.ElapsedMilliseconds>=WorkerProtocol.StartupMilliseconds)
                    throw new OwnerFailure("GW_STARTUP_REJECTED");
                if(receipt==null) throw new OwnerFailure("GW_STARTUP_RECEIPT");
                WslOwnershipPolicy.AssertBinding(startupBinding,receipt.Binding);
                startupReceipt=receipt; Monitor.PulseAll(sync);
            }
        }
        internal WorkerStartupReceipt WaitForStartup(int milliseconds)
        {
            if(milliseconds<1 || milliseconds>WorkerProtocol.StartupMilliseconds) throw new OwnerFailure("GW_STARTUP_TIMEOUT_ARGUMENT");
            Stopwatch wait=Stopwatch.StartNew();
            lock(sync)
            {
                if(!started || closed) throw new OwnerFailure("GW_STARTUP_INACTIVE");
                for(;;)
                {
                    if(startupTerminal || stop==null || stop.WaitOne(0) || failureCode!="none") throw new OwnerFailure("GW_STARTUP_UNCONFIRMED");
                    if(startupReceipt!=null) return startupReceipt;
                    long left=Math.Min(milliseconds-wait.ElapsedMilliseconds,WorkerProtocol.StartupMilliseconds-startupClock.ElapsedMilliseconds);
                    if(left<=0)
                    {
                        // Cancellation is permanent for this session. Cleanup
                        // remains owned by supervision/context, never this wait.
                        startupTerminal=true; stop.Set(); Monitor.PulseAll(sync);
                        throw new OwnerFailure("GW_STARTUP_TIMEOUT");
                    }
                    Monitor.Wait(sync,(int)left);
                }
            }
        }
        private void Cleanup()
        {
            if(!Monitor.TryEnter(cleanup,joinMilliseconds)) throw new OwnerFailure("GW_WORKER_CLEANUP_BUSY");
            try { StopCore(); }
            finally { Monitor.Exit(cleanup); }
        }
        private void StopCore()
        {
            if(resourcesClosed) return;
            if(!windowsStopped) { platform.StopWindowsAndConfirm(); windowsStopped=true; }
            if(mayHaveRun && !platform.ConfirmLinuxStopped()) throw new OwnerFailure("GW_WORKER_LINUX_STOP_UNCONFIRMED");
            platform.Close(); resourcesClosed=true;
        }
        internal void StopAndDispose()
        {
            Thread join;
            lock(sync) { if(closed) return; startupTerminal=true; if(stop!=null) stop.Set(); Monitor.PulseAll(sync); join=started ? supervisor : null; }
            // The supervisor never takes the owner-context/admission locks.
            // Do not hold this worker lock while it completes its own cleanup.
            if(join!=null && (Object.ReferenceEquals(join,Thread.CurrentThread) || !join.Join(joinMilliseconds))) throw new OwnerFailure("GW_WORKER_SUPERVISION_JOIN_UNCONFIRMED");
            lock(sync)
            {
                if(closed) return;
                // Surface a background cleanup failure before an explicit retry;
                // never silently turn one disposal attempt into a recovery loop.
                if(cleanupFailed && !failureReported) { failureReported=true; throw new OwnerFailure("GW_WORKER_CLEANUP_UNCONFIRMED"); }
            }
            // Native cleanup must not hold the short state lock: a hung adapter
            // must not prevent the caller from requesting stop/bounding Join.
            Cleanup();
            lock(sync)
            {
                if(stop!=null) { stop.Dispose(); stop=null; }
                closed=true;
            }
        }
    }
}
