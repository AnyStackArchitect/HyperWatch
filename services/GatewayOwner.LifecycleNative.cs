// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Threading;
using System.Text;

namespace HyperWatch.Lifecycle
{
    // The same kernel object is held by Setup transactions and the actual
    // HostHelper owner. A dedicated thread owns it across asynchronous calls.
    public sealed class NativeLease : IDisposable
    {
        private const string RuntimeName = @"Global\HyperWatch.ManagedLifecycle.v1";
        private const string SetupName = @"Global\HyperWatch.SetupTransaction.v1";
        private const string RemovalName = @"Global\HyperWatch.GatewayRemoval.v1";
        private readonly string name;
        private readonly ManualResetEvent ready = new ManualResetEvent(false);
        private readonly ManualResetEvent finish = new ManualResetEvent(false);
        private readonly Thread thread;
        private readonly object sync = new object();
        private Exception failure;
        private int children;
        private Delegation pending;
        private SetupLease setupOwner;
        private bool closed;
        private NativeLease(string objectName)
        {
            name = objectName;
            thread = new Thread(Hold); thread.IsBackground = true;
            thread.Name = "HyperWatch lifecycle custody"; thread.Start();
            ready.WaitOne();
            if (failure != null) { thread.Join(); ready.Dispose(); finish.Dispose(); throw new InvalidOperationException("HW_LIFECYCLE_UNAVAILABLE", failure); }
        }
        public static NativeLease Acquire() { return new NativeLease(RuntimeName); }
        // The Host Helper asks this before it removes a gateway. Only a Setup
        // that is running now can hold the object: Windows frees it when that
        // process ends, however it ends. A configuration value, a journal or a
        // reply cannot replace it. Every doubt means no.
        public static bool GatewayRemovalAuthorized() { return HeldByAnother(RemovalName); }
        private static bool HeldByAnother(string objectName)
        {
            try {
                Mutex mutex;
                if (!Mutex.TryOpenExisting(objectName, MutexRights.Synchronize | MutexRights.Modify | MutexRights.ReadPermissions, out mutex)) return false;
                using (mutex) {
                    if (!Trusted(mutex)) return false;
                    bool acquired;
                    try { acquired = mutex.WaitOne(0); } catch (AbandonedMutexException) { acquired = true; }
                    if (acquired) mutex.ReleaseMutex();
                    return !acquired;
                }
            } catch (Exception error) {
                if (error is UnauthorizedAccessException || error is IOException || error is WaitHandleCannotBeOpenedException) return false;
                throw;
            }
        }
        // Setup keeps its transaction exclusion while transferring runtime
        // exclusion to the actual System owner. A caller-selected mutex name,
        // serialized receipt or child flag cannot perform this transfer.
        public sealed class SetupLease : IDisposable
        {
            private readonly object gate = new object();
            private NativeLease intent, runtime, removal;
            private bool released, closed;
            private int mutations;
            private SetupLease(bool capture)
            {
                intent = new NativeLease(SetupName);
                try { if (capture) { runtime = NativeLease.Acquire(); runtime.setupOwner = this; } }
                catch { intent.Dispose(); intent = null; throw; }
            }
            public static SetupLease Acquire() { return new SetupLease(true); }
            public static SetupLease AcquireIntent() { return new SetupLease(false); }
            public void CaptureRuntime()
            {
                lock (gate) {
                    if (closed || released || runtime != null) throw new InvalidOperationException("HW_LIFECYCLE_TRANSACTION_STATE");
                    runtime = NativeLease.Acquire(); runtime.setupOwner = this;
                }
            }
            // Setup holds this from the start of Core for the removal until
            // Core has stopped again. See GatewayRemovalAuthorized.
            public void BeginGatewayRemoval()
            {
                lock (gate) {
                    if (closed || !released || removal != null) throw new InvalidOperationException("HW_LIFECYCLE_TRANSACTION_STATE");
                    removal = new NativeLease(RemovalName);
                }
            }
            public void EndGatewayRemoval()
            {
                lock (gate) { if (removal != null) { removal.Dispose(); removal = null; } }
            }
            public Delegation Delegate(string script, Guid runspace, string action)
            {
                lock (gate) {
                    if (closed || released || runtime == null || mutations != 0) throw new InvalidOperationException("HW_LIFECYCLE_TRANSACTION_STATE");
                    return runtime.Delegate(script, runspace, action);
                }
            }
            public void CancelUnused(Delegation token)
            {
                lock (gate) {
                    if (closed || released || runtime == null) throw new InvalidOperationException("HW_LIFECYCLE_TRANSACTION_STATE");
                    runtime.CancelUnused(token);
                }
            }
            public void ReleaseForActivation()
            {
                lock (gate) {
                    if (closed || released || runtime == null || mutations != 0) throw new InvalidOperationException("HW_LIFECYCLE_TRANSACTION_STATE");
                    // Dispose refuses an unfinished delegated child. Do not
                    // discard either exact lease before confirmed closure.
                    runtime.Dispose(); runtime = null; released = true;
                }
            }
            public void ReacquireAfterMaintenance()
            {
                lock(gate){
                    if(closed || !released || runtime!=null || mutations!=0)throw new InvalidOperationException("HW_LIFECYCLE_TRANSACTION_STATE");
                    // A native owner must actually have released the global
                    // runtime kernel object. A reply/event/JSON flag cannot
                    // substitute for this fresh exclusive acquisition.
                    NativeLease captured=NativeLease.Acquire();captured.setupOwner=this;runtime=captured;released=false;
                }
            }
            public void Dispose()
            {
                lock (gate) {
                    if (closed) return;
                    if (mutations != 0) throw new InvalidOperationException("HW_LIFECYCLE_MUTATION_RETAINED");
                    if (removal != null) { removal.Dispose(); removal = null; }
                    if (runtime != null) { runtime.Dispose(); runtime = null; }
                    if (intent != null) { intent.Dispose(); intent = null; }
                    closed = true;
                }
            }
            public IDisposable EnterMutation()
            {
                lock (gate) {
                    if (closed || released || runtime == null || mutations != 0) throw new InvalidOperationException("HW_LIFECYCLE_TRANSACTION_STATE");
                    runtime.AssertIdle(); mutations++; return new Mutation(this);
                }
            }
            private sealed class Mutation : IDisposable
            {
                private SetupLease parent;
                internal Mutation(SetupLease owner) { parent = owner; }
                public void Dispose()
                {
                    SetupLease actual = Interlocked.Exchange(ref parent, null);
                    if (actual != null) lock (actual.gate) { actual.mutations--; }
                }
            }
        }
        private void AssertIdle()
        {
            lock (sync) { if (closed || children != 0) throw new InvalidOperationException("HW_LIFECYCLE_CHILD_RETAINED"); }
        }
        private static MutexSecurity Security()
        {
            MutexSecurity acl = new MutexSecurity(); acl.SetAccessRuleProtection(true, false);
            foreach (string sid in new string[] { "S-1-5-18", "S-1-5-32-544" })
                acl.AddAccessRule(new MutexAccessRule(new SecurityIdentifier(sid), MutexRights.FullControl, AccessControlType.Allow));
            return acl;
        }
        private static bool Trusted(Mutex mutex)
        {
            if (mutex.GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access) != Security().GetSecurityDescriptorSddlForm(AccessControlSections.Access)) return false;
            string owner = mutex.GetAccessControl().GetOwner(typeof(SecurityIdentifier)).Value;
            return owner == "S-1-5-18" || owner == "S-1-5-32-544";
        }
        private void Hold()
        {
            Mutex mutex = null; bool acquired = false;
            try {
                bool created; mutex = new Mutex(false, name, out created, Security());
                string expected = Security().GetSecurityDescriptorSddlForm(AccessControlSections.Access);
                if (mutex.GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access) != expected)
                    throw new InvalidOperationException("HW_LIFECYCLE_OBJECT_UNTRUSTED");
                string owner = mutex.GetAccessControl().GetOwner(typeof(SecurityIdentifier)).Value;
                if (owner != "S-1-5-18" && owner != "S-1-5-32-544") throw new InvalidOperationException("HW_LIFECYCLE_OWNER_UNTRUSTED");
                try { acquired = mutex.WaitOne(0); }
                catch (AbandonedMutexException) { acquired = true; throw new InvalidOperationException("HW_LIFECYCLE_ABANDONED"); }
                if (!acquired) throw new InvalidOperationException("HW_LIFECYCLE_BUSY");
                ready.Set(); finish.WaitOne();
            } catch (Exception error) { failure = error; ready.Set(); }
            finally { if (acquired) mutex.ReleaseMutex(); if (mutex != null) mutex.Dispose(); }
        }
        private static string Digest(string file)
        {
            using (FileStream stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (SHA256 sha = SHA256.Create()) return Convert.ToBase64String(sha.ComputeHash(stream));
        }
        // An opaque in-process capability, never a command-line argument,
        // environment value, JSON receipt or authorization boolean.
        public sealed class Delegation
        {
            internal readonly NativeLease Parent;
            internal readonly string Script, Hash, Action;
            internal readonly Guid Runspace;
            internal readonly FileStream ScriptLease;
            internal bool Used;
            internal bool Captured;
            internal Delegation(NativeLease parent, string script, Guid runspace, string action)
            {
                Parent = parent; Script = Path.GetFullPath(script); Runspace = runspace; Action = action;
                ScriptLease = new FileStream(Script, FileMode.Open, FileAccess.Read, FileShare.Read);
                try { using (SHA256 sha = SHA256.Create()) Hash = Convert.ToBase64String(sha.ComputeHash(ScriptLease)); }
                catch { ScriptLease.Dispose(); throw; }
            }
            public string ReadScript()
            {
                lock (Parent.sync) {
                    if (Parent.closed || !Object.ReferenceEquals(Parent.pending, this) || Used || Captured || ScriptLease.Length > 1048576)
                        throw new InvalidOperationException("HW_LIFECYCLE_SCRIPT_REJECTED");
                    ScriptLease.Position = 0;
                    string text;
                    using (StreamReader reader = new StreamReader(ScriptLease, new UTF8Encoding(false, true), true, 4096, true)) text = reader.ReadToEnd();
                    Captured = true; return text;
                }
            }
        }
        public Delegation Delegate(string script, Guid runspace, string action)
        {
            lock (sync) {
                if (closed || setupOwner == null || children != 0 || runspace == Guid.Empty) throw new InvalidOperationException("HW_LIFECYCLE_DELEGATION_REJECTED");
                string name = Path.GetFileName(script);
                if (name != "Install-HyperWatch.ps1" && name != "Uninstall-HyperWatch.ps1") throw new InvalidOperationException("HW_LIFECYCLE_CHILD_REJECTED");
                if ((name == "Uninstall-HyperWatch.ps1" && action != "Uninstall") || (name == "Install-HyperWatch.ps1" && action != "Install" && action != "Repair")) throw new InvalidOperationException("HW_LIFECYCLE_ACTION_REJECTED");
                Delegation result = new Delegation(this, script, runspace, action); pending = result; children++; return result;
            }
        }
        public static IDisposable Claim(object value, string script, Guid runspace, string action)
        {
            Delegation token = value as Delegation;
            if (token == null) throw new InvalidOperationException("HW_LIFECYCLE_DELEGATION_REJECTED");
            lock (token.Parent.sync) {
                if (token.Parent.closed || token.Parent.setupOwner == null || !Object.ReferenceEquals(token.Parent.pending, token) || token.Used || !token.Captured || token.Runspace != runspace || token.Action != action ||
                    !String.Equals(token.Script, Path.GetFullPath(script), StringComparison.OrdinalIgnoreCase) || token.Hash != Digest(script))
                    throw new InvalidOperationException("HW_LIFECYCLE_DELEGATION_REJECTED");
                // The parent now owns the immutable parsed script with its
                // original file context. Release the source handle so an
                // Uninstall transaction can remove its own installed source.
                token.ScriptLease.Dispose(); token.Used = true; return new Borrow(token);
            }
        }
        public static void AssertRepairBorrow(IDisposable lease)
        {
            Borrow borrow = lease as Borrow;
            if (borrow == null) throw new InvalidOperationException("HW_LIFECYCLE_REPAIR_DELEGATION_REQUIRED");
            borrow.AssertRepair();
        }
        private sealed class Borrow : IDisposable
        {
            private readonly object sync = new object();
            private Delegation token;
            internal Borrow(Delegation value) { token = value; }
            internal void AssertRepair()
            {
                lock (sync)
                    if (token == null || token.Action != "Repair")
                        throw new InvalidOperationException("HW_LIFECYCLE_REPAIR_DELEGATION_REQUIRED");
            }
            public void Dispose() { lock (sync) { Delegation actual = token; if (actual == null) return;
                lock (actual.Parent.sync) { actual.ScriptLease.Dispose(); actual.Parent.children--; actual.Parent.pending = null; token = null; } } }
        }
        public void CancelUnused(Delegation token)
        {
            lock (sync) {
                if (token == null || !Object.ReferenceEquals(token.Parent, this)) throw new InvalidOperationException("HW_LIFECYCLE_DELEGATION_REJECTED");
                if (!token.Used) { token.ScriptLease.Dispose(); token.Used = true; pending = null; children--; }
            }
        }
        public void Dispose()
        {
            lock (sync) {
                if (closed) return;
                if (children != 0) throw new InvalidOperationException("HW_LIFECYCLE_CHILD_RETAINED");
                closed = true; finish.Set();
            }
            thread.Join(); ready.Dispose(); finish.Dispose();
        }
    }
}
