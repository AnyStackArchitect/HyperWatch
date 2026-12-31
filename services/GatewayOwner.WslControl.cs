// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace HyperWatch.GatewayOwner
{
    internal enum WslControlOperation { ListRunning, Terminate }

    internal sealed class WslControlResult
    {
        internal readonly uint ExitCode;
        internal readonly byte[] Output;
        internal readonly bool HasErrorOutput;
        internal readonly int ErrorByteCount;
        internal WslControlResult(uint exitCode, byte[] output, bool hasErrorOutput)
        { ExitCode = exitCode; Output = output; HasErrorOutput = hasErrorOutput; ErrorByteCount = hasErrorOutput ? -1 : 0; }
        internal WslControlResult(uint exitCode, byte[] output, int errorByteCount)
        {
            if(errorByteCount < 0)throw new OwnerFailure("GW_WSL_RESULT_ERROR_LENGTH");
            ExitCode=exitCode;Output=output;ErrorByteCount=errorByteCount;HasErrorOutput=errorByteCount!=0;
        }
    }

    internal interface IFiniteWslPlatform : IWorkerPlatform
    {
        WslControlResult Collect(int milliseconds);
    }

    internal interface IFiniteWslFactory { IFiniteWslPlatform Create(); }
    internal interface IRecoveryWorkerPlatform { void BindRecovery(RecoveryControl control); }

    // Owned by OwnerContext, never Core/HTTP. Its independent gate must not
    // acquire the context/admission locks: Dispose joins the worker under those
    // locks while the worker uses this capability to prove Linux shutdown.
    internal sealed class RecoveryControl : IDisposable
    {
        private readonly object gate = new object();
        private readonly OwnerBinding binding;
        private readonly IOwnerToken token;
        private readonly TokenFacts expected;
        private readonly IProfileCustody custody;
        private readonly string profile, system;
        private readonly IFiniteWslFactory factory;
        private readonly int waitMilliseconds;
        private FiniteWslClient client;
        private bool armed, closed, admissionClosed;
        internal RecoveryControl(OwnerBinding owner, IOwnerToken heldToken, TokenFacts facts, IProfileCustody heldCustody,
            string directory, string systemDirectory, IFiniteWslFactory commands, int timeout)
        {
            if (owner == null || heldToken == null || facts == null || heldCustody == null || commands == null || timeout < 1 || timeout > 30000)
                throw new OwnerFailure("GW_RECOVERY_INPUT");
            binding = owner; token = heldToken; expected = facts; custody = heldCustody;
            profile = directory; system = systemDirectory; factory = commands; waitMilliseconds = timeout;
        }
        private void Enter()
        { if (!Monitor.TryEnter(gate, waitMilliseconds)) throw new OwnerFailure("GW_RECOVERY_BUSY"); }
        // Called only after the worker adapter proves retained process exit and
        // an empty Windows Job Object. It does not renew ordinary launch lease.
        internal void ArmAfterWindowsStop()
        {
            Enter(); try { if (closed) throw new OwnerFailure("GW_RECOVERY_CLOSED"); armed = true; }
            finally { Monitor.Exit(gate); }
        }
        private WslControlResult Run(WslControlOperation operation)
        {
            if (closed || !armed || !admissionClosed) throw new OwnerFailure("GW_RECOVERY_NOT_ARMED");
            if (client != null) throw new OwnerFailure("GW_RECOVERY_CLIENT_RETAINED");
            custody.Check();
            WorkerPlan plan = WorkerPlan.Control(binding, profile, system, operation);
            client = new FiniteWslClient(factory.Create());
            try { return client.Run(plan, token, binding, expected, custody); }
            finally { if (client.Closed) client = null; }
        }
        private sealed class StopBackend : IWslStopBackend
        {
            private readonly RecoveryControl owner;
            private readonly Action ownership, windows, clients;
            internal StopBackend(RecoveryControl control, Action assertOwnership, Action assertWindows, Action assertClients)
            { owner = control; ownership = assertOwnership; windows = assertWindows; clients = assertClients; }
            public void CloseLaunchAdmission() { owner.admissionClosed = true; }
            public void AssertOwnership() { owner.custody.Check(); ownership(); }
            public void StopWindowsWorkerAndConfirm() { windows(); }
            public WslControlResult Control(WslControlOperation operation) { return owner.Run(operation); }
            public void AssertNoWindowsClients() { windows(); if (owner.client != null) throw new OwnerFailure("GW_RECOVERY_CLIENT_RETAINED"); clients(); }
        }
        internal void ConfirmStopped(Action assertOwnership, Action assertWindowsStopped, Action assertNoOtherClients)
        {
            Enter();
            try
            {
                if (closed || !armed || assertOwnership == null || assertWindowsStopped == null || assertNoOtherClients == null) throw new OwnerFailure("GW_RECOVERY_NOT_ARMED");
                if (client != null) throw new OwnerFailure("GW_RECOVERY_CLIENT_RETAINED");
                WslStopProof.Confirm(binding, new StopBackend(this, assertOwnership, assertWindowsStopped, assertNoOtherClients));
            }
            finally { Monitor.Exit(gate); }
        }
        // Explicit caller retry, not an automatic replay of a possibly delivered
        // WSL operation. Only the retained Windows client is cleaned up here.
        internal void RecoverClientCleanup()
        {
            Enter();
            try { if (client != null) { client.StopAndDispose(); client = null; } }
            finally { Monitor.Exit(gate); }
        }
        public void Dispose()
        {
            Enter();
            try
            {
                if (closed) return;
                if (client != null) { client.StopAndDispose(); client = null; }
                closed = true;
            }
            finally { Monitor.Exit(gate); }
        }
    }

    // One contained Windows client. Its exit is never itself a Linux stop proof.
    // The enclosing OwnerContext owns this object before the first native effect
    // and must retain its token/profile if any cleanup operation is uncertain.
    internal sealed class FiniteWslClient
    {
        private readonly IFiniteWslPlatform platform;
        private bool used, windowsStopped, closed;
        internal bool Closed { get { return closed; } }
        internal FiniteWslClient(IFiniteWslPlatform value)
        { if (value == null) throw new OwnerFailure("GW_WSL_PLATFORM"); platform = value; }
        internal WslControlResult Run(WorkerPlan plan, IOwnerToken token, OwnerBinding binding, TokenFacts expected, IProfileCustody custody)
        {
            if (used) throw new OwnerFailure("GW_WSL_CLIENT_REUSED"); used = true;
            if (plan == null || !plan.ControlOperation.HasValue) throw new OwnerFailure("GW_WSL_COMMAND");
            try
            {
                platform.Authorize(binding, token);
                platform.Prepare(plan); platform.CreateSuspended(token, plan);
                TokenFacts actual = platform.MeasureChild();
                OwnerPolicy.Assert(binding, new SecurityIdentifier(binding.OwnerSid).AccountDomainSid.Value, actual, true);
                if (actual.Authentication != expected.Authentication || actual.LogonSid != expected.LogonSid) throw new OwnerFailure("GW_WSL_TOKEN_DRIFT");
                platform.AssignJob(); platform.VerifyJob(); platform.CloseChildPipeEnds(); custody.Check();
                platform.Resume();
                WslControlResult result = platform.Collect(15000);
                if (result == null || result.Output == null || result.Output.Length > WslControlOutput.MaximumBytes) throw new OwnerFailure("GW_WSL_OUTPUT");
                return result;
            }
            finally { StopAndDispose(); }
        }
        internal void StopAndDispose()
        {
            if (closed) return;
            if (!windowsStopped) { platform.StopWindowsAndConfirm(); windowsStopped = true; }
            platform.Close(); closed = true;
        }
    }

    // WSL's redirected quiet output is UTF-16LE. Reject localization banners,
    // ambiguous encoding, duplicate names and incomplete reads instead of
    // interpreting them as an empty running inventory. No child output is logged.
    internal static class WslControlOutput
    {
        internal const int MaximumBytes = 65536;
        internal static HashSet<string> Running(WslControlResult result)
        {
            if (result == null || result.ExitCode != 0 || result.HasErrorOutput || result.Output == null ||
                result.Output.Length > MaximumBytes || (result.Output.Length & 1) != 0)
            {
                GatewayNativeEvidence.WriteCommandFailure("list-running",result);
                throw new OwnerFailure("GW_WSL_INVENTORY");
            }
            string text;
            try { text = new UnicodeEncoding(false, false, true).GetString(result.Output); }
            catch { throw new OwnerFailure("GW_WSL_INVENTORY_ENCODING"); }
            if (text.Length > 0 && text[0] == '\uFEFF') text = text.Substring(1);
            HashSet<string> names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (text.Length == 0) return names;
            // A nonempty successful inventory must contain complete CRLF lines.
            if (!text.EndsWith("\r\n", StringComparison.Ordinal)) throw new OwnerFailure("GW_WSL_INVENTORY_LINES");
            string[] lines = text.Substring(0, text.Length - 2).Split(new string[] {"\r\n"}, StringSplitOptions.None);
            if (lines.Length > 1024) throw new OwnerFailure("GW_WSL_INVENTORY_BOUNDS");
            foreach (string line in lines)
            {
                if (line.Length < 1 || line.Length > 256 || line.Trim() != line) throw new OwnerFailure("GW_WSL_INVENTORY_NAME");
                foreach (char value in line) if (Char.IsControl(value) || Char.IsSurrogate(value) || value == '\uFEFF' || value == '\uFFFE') throw new OwnerFailure("GW_WSL_INVENTORY_NAME");
                if (!names.Add(line)) throw new OwnerFailure("GW_WSL_INVENTORY_DUPLICATE");
            }
            return names;
        }
        internal static void Terminated(WslControlResult result)
        {
            if (result == null || result.ExitCode != 0 || result.HasErrorOutput || result.Output == null ||
                result.Output.Length > MaximumBytes || (result.Output.Length & 1) != 0)
                throw new OwnerFailure("GW_WSL_TERMINATE_RESULT");
            // WSL 2.6.3 prints localized FormatMessage(ERROR_SUCCESS) on stdout.
            // This is only a completed command acknowledgement: the independent
            // subsequent running inventory and Windows-client absence remain
            // mandatory stop proof. Never infer stopped state from message text.
            string text;
            try { text = new UnicodeEncoding(false,false,true).GetString(result.Output); }
            catch { throw new OwnerFailure("GW_WSL_TERMINATE_RESULT"); }
            if(text.Length>0 && text[0]=='\uFEFF')text=text.Substring(1);
            if(text.Length==0)return;
            if(text.Length<3 || !text.EndsWith("\r\n",StringComparison.Ordinal))throw new OwnerFailure("GW_WSL_TERMINATE_RESULT");
            foreach(char value in text.Substring(0,text.Length-2))
                if(Char.IsControl(value) || value=='\uFEFF' || value=='\uFFFE')throw new OwnerFailure("GW_WSL_TERMINATE_RESULT");
        }
    }

    internal interface IWslStopBackend
    {
        // Must close launch admission and retain the same measured owner/profile
        // throughout. This authority is independent of the expired worker lease.
        // No implicit reopen on success or exception. The controller may only
        // issue a new launch generation after committing the measured outcome.
        void CloseLaunchAdmission();
        void AssertOwnership();
        void StopWindowsWorkerAndConfirm();
        WslControlResult Control(WslControlOperation operation);
        void AssertNoWindowsClients();
    }

    internal static class WslStopProof
    {
        internal static void Confirm(OwnerBinding binding, IWslStopBackend backend)
        {
            if (binding == null || backend == null) throw new OwnerFailure("GW_WSL_STOP_INPUT");
            backend.CloseLaunchAdmission();
            backend.AssertOwnership(); backend.StopWindowsWorkerAndConfirm(); backend.AssertOwnership();
            HashSet<string> before = WslControlOutput.Running(backend.Control(WslControlOperation.ListRunning));
            backend.AssertOwnership();
            // Avoid an expected not-running error, but still independently
            // enumerate again: an earlier empty inventory is not final proof.
            if (before.Contains(binding.DistributionName))
            {
                WslControlOutput.Terminated(backend.Control(WslControlOperation.Terminate));
                backend.AssertOwnership();
            }
            HashSet<string> after = WslControlOutput.Running(backend.Control(WslControlOperation.ListRunning));
            backend.AssertOwnership(); backend.AssertNoWindowsClients();
            if (after.Contains(binding.DistributionName)) throw new OwnerFailure("GW_WSL_STILL_RUNNING");
        }
    }

    internal sealed class WslFiniteCapture
    {
        private readonly BoundedPipe input;
        private readonly WslOutputDrain output, error;
        private bool used;
        internal WslFiniteCapture(BoundedPipe stdin, BoundedPipe stdout, BoundedPipe stderr)
        {
            if (stdin == null || stdout == null || stderr == null) throw new OwnerFailure("GW_WSL_CAPTURE_INPUT");
            input = stdin; output = new WslOutputDrain(stdout); error = new WslOutputDrain(stderr);
        }
        internal WslControlResult Collect(int milliseconds, Func<int, uint> wait, Func<uint> exitCode, Func<long> clock)
        {
            if (used || milliseconds < 1 || milliseconds > 15000 || wait == null || exitCode == null || clock == null) throw new OwnerFailure("GW_WSL_COLLECT_INPUT");
            used = true; long start = clock(), last = start;
            if (start < 0) throw new OwnerFailure("GW_WSL_COMMAND_CLOCK");
            output.Start(); error.Start(); input.CancelAndClose();
            uint result = wait(Remaining(clock, start, ref last, milliseconds));
            if (result != 0) throw new OwnerFailure(result == 258 ? "GW_WSL_COMMAND_TIMEOUT" : "GW_WSL_COMMAND_WAIT");
            uint code = exitCode();
            byte[] stdout = output.Finish(Remaining(clock, start, ref last, milliseconds));
            byte[] stderr = error.Finish(Remaining(clock, start, ref last, milliseconds));
            // Completion on the boundary does not extend the original deadline.
            Remaining(clock, start, ref last, milliseconds);
            return new WslControlResult(code, stdout, stderr.Length);
        }
        private static int Remaining(Func<long> clock, long start, ref long last, int milliseconds)
        {
            long now = clock();
            if (now < last) throw new OwnerFailure("GW_WSL_COMMAND_CLOCK");
            last = now;
            if (now - start >= milliseconds) throw new OwnerFailure("GW_WSL_COMMAND_TIMEOUT");
            return milliseconds - (int)(now - start);
        }
        internal void CancelAndJoin() { output.CancelAndJoin(); error.CancelAndJoin(); }
    }

    // Two concurrent bounded drains prevent either redirected stream from
    // deadlocking the child. Cancellation requires completed reads and joined
    // threads before streams/jobs/profile custody may be released.
    internal sealed class WslOutputDrain
    {
        private readonly BoundedPipe pipe;
        private readonly ManualResetEvent cancel = new ManualResetEvent(false);
        private readonly MemoryStream bytes = new MemoryStream();
        private Thread reader;
        private bool started, eof, failed, closed;
        internal WslOutputDrain(BoundedPipe value) { pipe = value; }
        internal void Start()
        {
            if (reader != null) throw new OwnerFailure("GW_WSL_DRAIN_REUSED");
            reader = new Thread(Read); reader.IsBackground = true; reader.Name = "HyperWatch finite WSL output"; reader.Start(); started = true;
        }
        private void Read()
        {
            try
            {
                byte[] buffer = new byte[4096];
                for (;;)
                {
                    int count = pipe.Observe(buffer, buffer.Length, cancel);
                    if (count < 0) return;
                    if (count == 0) { eof = true; return; }
                    if (bytes.Length + count > WslControlOutput.MaximumBytes) throw new OwnerFailure("GW_WSL_OUTPUT_LIMIT");
                    bytes.Write(buffer, 0, count);
                    if (cancel.WaitOne(0)) return;
                }
            }
            catch { failed = true; }
        }
        internal byte[] Finish(int milliseconds)
        {
            if (!started || milliseconds < 1 || !reader.Join(milliseconds) || failed || !eof) throw new OwnerFailure("GW_WSL_OUTPUT_UNCONFIRMED");
            return bytes.ToArray();
        }
        internal void CancelAndJoin()
        {
            if (closed) return;
            cancel.Set();
            if (started && !reader.Join(2000)) throw new OwnerFailure("GW_WSL_DRAIN_JOIN_UNCONFIRMED");
            cancel.Dispose(); bytes.Dispose(); closed = true;
        }
    }
}
