// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Text;
using System.Threading;
namespace HyperWatch.GatewayOwner
{
    // Shared containment, deliberately below command authorization. No public
    // API or parser accepts these plans; native owners must authorize each effect.
    internal sealed class GatewayLaunchGate
    {
        internal readonly object Sync=new object();private int poisoned;
        internal void Poison(){Interlocked.Exchange(ref poisoned,1);}
        internal void Check(){if(Volatile.Read(ref poisoned)!=0)throw new OwnerFailure("GW_RELATED_LAUNCH_UNCERTAIN");}
        internal void CloseTemporaryHandles(Action first,Action second,Action third)
        {
            bool complete=true;
            foreach(Action close in new Action[]{first,second,third})try{if(close==null)throw new Exception();close();}catch{complete=false;}
            if(!complete){Poison();throw new OwnerFailure("GW_RELATED_LAUNCH_UNCERTAIN");}
        }
        internal GatewayChildLaunch Enter()
        {
            Check();if(!Monitor.TryEnter(Sync,5000))throw new OwnerFailure("GW_RELATED_LAUNCH_BUSY");
            try{Check();return new GatewayChildLaunch(Sync);}catch{Monitor.Exit(Sync);throw;}
        }
    }
    internal static class OwnerProcessLaunch
    {internal static readonly GatewayLaunchGate Boundary=new GatewayLaunchGate();internal static object Gate {get{return Boundary.Sync;}}}
    // Inert, process-local coordination only: no process, executable, command,
    // callback, token or privilege can be supplied through this public API.
    // All HostHelper PS child creation must hold this same gate through Start,
    // and release it BEFORE waiting for the child or draining redirected I/O.
    public sealed class GatewayChildLaunch:IDisposable
    {
        private object held;
        internal GatewayChildLaunch(object actual){held=actual;}
        public static GatewayChildLaunch Enter(){return OwnerProcessLaunch.Boundary.Enter();}
        public void Dispose()
        {
            object actual=held;if(actual==null)return;
            // A wrong-thread disposal never clears custody of the actual gate.
            if(!Monitor.IsEntered(actual))throw new OwnerFailure("GW_RELATED_LAUNCH_THREAD");
            Monitor.Exit(actual);held=null;
        }
    }
    internal sealed class OwnerProcessPlan
    {
        internal readonly string Application,CommandLine,CurrentDirectory,EnvironmentBlock;
        internal readonly OwnerContext.NativeImportSession.NativeConfigurationImage ConfigurationImage;
        private OwnerProcessPlan(WorkerPlan worker){if(worker==null)throw new OwnerFailure("GW_PROCESS_PLAN");Application=worker.Application;CommandLine=worker.CommandLine;CurrentDirectory=worker.CurrentDirectory;EnvironmentBlock=worker.EnvironmentBlock;}
        internal static OwnerProcessPlan Worker(WorkerPlan worker){return new OwnerProcessPlan(worker);}
        private enum InputPurpose {Import,Initialize}
        private OwnerProcessPlan(GatewayRecord pending,string system,InputPurpose purpose):this(new WorkerPlan(pending.Binding(),pending.Profile,system))
        {
            GatewayImportInputPlan input=new GatewayImportInputPlan(pending);string storage=Path.Combine(NativeWslOwnership.StorageRoot,pending.InstallationId);GatewayPath.AssertAbsolute(storage);
            if(purpose==InputPurpose.Import)CommandLine="\""+Application+"\" --import "+pending.DistributionName+" \""+storage+"\" \""+input.Path+"\" --version 2";
            else if(purpose==InputPurpose.Initialize)CommandLine="\""+Application+"\" --distribution "+pending.DistributionName+" --user root --exec /usr/bin/python3 -I -B /opt/hyperwatch-gateway/gateway-supervisor.py --initialize";
            else throw new OwnerFailure("GW_PROCESS_PLAN");
        }
        private OwnerProcessPlan(OwnerContext.NativeImportSession.NativeConfigurationImage image,GatewayRecord pending,string system):this(new WorkerPlan(pending.Binding(),pending.Profile,system))
        {
            if(image==null)throw new OwnerFailure("GW_CONFIG_IMAGE_SESSION");image.AssertBinding(pending);ConfigurationImage=image;Application=image.Application;CommandLine="\""+Application+"\" --configure-registration";
        }
        internal static OwnerProcessPlan Configure(OwnerContext.NativeImportSession.NativeConfigurationImage image,GatewayRecord pending,string system)
        {if(pending==null)throw new OwnerFailure("GW_PROCESS_PLAN");return new OwnerProcessPlan(image,new GatewayImportInputPlan(pending.Copy()).Record,system);}
        internal static OwnerProcessPlan Initialize(GatewayRecord pending,string system){if(pending==null)throw new OwnerFailure("GW_PROCESS_PLAN");return new OwnerProcessPlan(new GatewayImportInputPlan(pending.Copy()).Record,system,InputPurpose.Initialize);}
        internal static OwnerProcessPlan Import(GatewayRecord pending,string system){if(pending==null)throw new OwnerFailure("GW_PROCESS_PLAN");return new OwnerProcessPlan(new GatewayImportInputPlan(pending.Copy()).Record,system,InputPurpose.Import);}
        private OwnerProcessPlan(NativeGatewayRuntime.OwnedRemoval claim,GatewayRecord record,string system):this(new WorkerPlan(record.Binding(),record.Profile,system))
        {claim.AssertRemovalPlan(record);CommandLine="\""+Application+"\" --unregister "+record.DistributionName;}
        internal static OwnerProcessPlan Removal(NativeGatewayRuntime.OwnedRemoval claim,GatewayRecord record,string system)
        {if(claim==null || record==null)throw new OwnerFailure("GW_REMOVAL_PROCESS_PLAN");return new OwnerProcessPlan(claim,record.Copy(),system);}
        private OwnerProcessPlan(OwnerContext.NativeInitializedRollback claim,GatewayRecord record,string system):this(new WorkerPlan(record.Binding(),record.Profile,system))
        {claim.AssertRemovalPlan(record);CommandLine="\""+Application+"\" --unregister "+record.DistributionName;}
        internal static OwnerProcessPlan InitializedRemoval(OwnerContext.NativeInitializedRollback claim,GatewayRecord record,string system)
        {if(claim==null || record==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_PROCESS_PLAN");return new OwnerProcessPlan(claim,record.Copy(),system);}
    }
    internal sealed class NativeOwnerProcessKernel
    {
        private readonly List<IntPtr> executableCustody=new List<IntPtr>();private WorkerPipe input,output,error;private IntPtr job;
        private WorkerNative.ProcessInfo process;private bool assigned,prepared,created,closed,heldComplete,ready,jobVerified,resumeTaken;private OwnerProcessPlan heldPlan;
        private GatewayCoreLifetimeChannel.NativeClaim core;
        internal void BindCore(GatewayCoreLifetimeChannel.NativeClaim actual)
        {if(actual==null || core!=null || heldPlan!=null || prepared || created || closed)throw new OwnerFailure("GW_CORE_LIFETIME_BINDING");actual.Check();core=actual;core.Check();}
        private void FenceCore(){if(core!=null)core.Check();}
        internal IntPtr TakeResumeThread(){FenceCore();if(closed || !jobVerified || resumeTaken || process.Thread==IntPtr.Zero)throw new OwnerFailure("GW_PROCESS_RESUME");resumeTaken=true;return process.Thread;}
        internal IntPtr ProcessHandle{get{if(closed || !created || process.Process==IntPtr.Zero)throw new OwnerFailure("GW_PROCESS_HANDLE");return process.Process;}}
        internal BoundedPipe Input{get{if(input==null)throw new OwnerFailure("GW_PROCESS_IO");return input.Parent;}}
        internal BoundedPipe Output{get{if(output==null)throw new OwnerFailure("GW_PROCESS_IO");return output.Parent;}}
        internal BoundedPipe Error{get{if(error==null)throw new OwnerFailure("GW_PROCESS_IO");return error.Parent;}}
        internal void Create(NativeToken token,OwnerProcessPlan plan,Action beforePrivileges=null,GatewayImportDeadline age=null,GatewayExchangeDeadline exchangeAge=null){lock(OwnerProcessLaunch.Gate){OwnerProcessLaunch.Boundary.Check();FenceCore();CreateCore(token,plan,beforePrivileges,age,exchangeAge);}}
        internal void HoldExecutable(OwnerProcessPlan plan)
        {
            FenceCore();if(closed || heldPlan!=null || plan==null)throw new OwnerFailure("GW_PROCESS_PLAN");heldPlan=plan;
            StringBuilder system = new StringBuilder(32768);
            uint length = WorkerNative.GetSystemDirectoryW(system, (uint)system.Capacity);
            if (length == 0 || length >= system.Capacity || !String.Equals(system.ToString(), plan.CurrentDirectory, StringComparison.OrdinalIgnoreCase) ||
                !(plan.ConfigurationImage==null?String.Equals(Path.Combine(system.ToString(), "wsl.exe"), plan.Application, StringComparison.OrdinalIgnoreCase):String.Equals(plan.ConfigurationImage.Application,plan.Application,StringComparison.OrdinalIgnoreCase))) throw new OwnerFailure("GW_WORKER_SYSTEM_DIRECTORY");
            List<string> paths = new List<string>(); string next = plan.CurrentDirectory;
            while (next != null) { paths.Add(next); DirectoryInfo parent = Directory.GetParent(next); next = parent == null ? null : parent.FullName; }
            paths.Reverse(); paths.Add(plan.Application);
            foreach (string path in paths)
            {
                bool file = path == plan.Application;
                FenceCore();IntPtr held = WorkerNative.CreateFileW(path, file ? 0x80020080 : 0x20080, file ? 1u : 3u, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
                if (held == new IntPtr(-1) || held == IntPtr.Zero) throw new OwnerFailure("GW_WORKER_EXECUTABLE_HANDLE");
                executableCustody.Add(held);FenceCore();
                WorkerNative.FileInformation facts;
                OwnerNative.Check(WorkerNative.GetFileInformationByHandle(held, out facts), "GW_WORKER_EXECUTABLE_INFORMATION");
                if ((facts.Attributes & 0x400) != 0 || ((facts.Attributes & 0x10) != 0) == file) throw new OwnerFailure("GW_WORKER_EXECUTABLE_REPARSE");
                FileSystemSecurity acl = file ? (FileSystemSecurity)new FileInfo(path).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access) :
                    new DirectoryInfo(path).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
                int dangerous = unchecked((int)0x500D0040); // all/write/delete/child-delete/DACL/owner
                if (file) dangerous |= 0x116;
                ProfileAcl.Assert(acl.GetSecurityDescriptorBinaryForm(), ProfileAcl.Administrators(), dangerous);
            }
            heldComplete=true;
        }
        internal void Prepare(OwnerProcessPlan plan)
        {
            if(closed || prepared || !heldComplete || heldPlan!=plan)throw new OwnerFailure("GW_PROCESS_PLAN");prepared=true;
            FenceCore();job = WorkerNative.CreateJobObjectW(IntPtr.Zero, null);
            OwnerNative.Check(job != IntPtr.Zero, "GW_WORKER_JOB");FenceCore();
            WorkerNative.Limits limits = new WorkerNative.Limits(); limits.Basic.Flags = 0x2000;
            OwnerNative.Check(WorkerNative.SetInformationJobObject(job, 9, ref limits, (uint)Marshal.SizeOf(typeof(WorkerNative.Limits))), "GW_WORKER_JOB_LIMITS");
            FenceCore();input = new WorkerPipe(); input.Open(true);FenceCore();
            output = new WorkerPipe(); output.Open(false);FenceCore();
            error = new WorkerPipe(); error.Open(false);FenceCore();ready=true;
        }
        private void CreateCore(NativeToken token, OwnerProcessPlan plan,Action beforePrivileges,GatewayImportDeadline age,GatewayExchangeDeadline exchangeAge)
        {
            if(closed || !ready || created || plan!=heldPlan || token==null || token.IsClosed || token.IsInvalid)throw new OwnerFailure("GW_PROCESS_PLAN");created=true;
            IntPtr attributes = IntPtr.Zero, handles = IntPtr.Zero, environment = IntPtr.Zero, security = IntPtr.Zero, descriptor = IntPtr.Zero;
            bool initialized = false;
            try
            {
                input.MakeChildInheritable(); output.MakeChildInheritable(); error.MakeChildInheritable();
                UIntPtr size = UIntPtr.Zero;
                WorkerNative.InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
                if (size.ToUInt64() == 0 || size.ToUInt64() > 65536) throw new OwnerFailure("GW_WORKER_ATTRIBUTE_SIZE");
                attributes = Marshal.AllocHGlobal(checked((int)size.ToUInt64()));
                OwnerNative.Check(WorkerNative.InitializeProcThreadAttributeList(attributes, 1, 0, ref size), "GW_WORKER_ATTRIBUTES"); initialized = true;
                handles = Marshal.AllocHGlobal(3 * IntPtr.Size);
                Marshal.WriteIntPtr(handles, input.Child); Marshal.WriteIntPtr(handles, IntPtr.Size, output.Child); Marshal.WriteIntPtr(handles, 2 * IntPtr.Size, error.Child);
                OwnerNative.Check(WorkerNative.UpdateProcThreadAttribute(attributes, 0, new UIntPtr(0x20002), handles, new UIntPtr((uint)(3 * IntPtr.Size)), IntPtr.Zero, IntPtr.Zero), "GW_WORKER_HANDLE_LIST");
                WorkerNative.StartupEx startup = new WorkerNative.StartupEx(); startup.Attributes = attributes;
                startup.Startup.Size = Marshal.SizeOf(typeof(WorkerNative.StartupEx)); startup.Startup.Flags = 0x100;
                startup.Startup.Input = input.Child; startup.Startup.Output = output.Child; startup.Startup.Error = error.Child;
                environment = Marshal.StringToHGlobalUni(plan.EnvironmentBlock);
                // An existing process of the ordinary owner must not be able
                // to open/resume/inject the new suspended process or thread.
                byte[] bytes = WorkerNative.ProcessSecurity(); descriptor = Marshal.AllocHGlobal(bytes.Length); Marshal.Copy(bytes, 0, descriptor, bytes.Length);
                WorkerNative.SecurityAttributes restricted = new WorkerNative.SecurityAttributes(); restricted.Size = Marshal.SizeOf(typeof(WorkerNative.SecurityAttributes)); restricted.Descriptor = descriptor;
                security = Marshal.AllocHGlobal(restricted.Size); Marshal.StructureToPtr(restricted, security, false);
                // Suspended + Unicode environment + no window + explicit handle
                // allowlist. No shell, inherited environment or breakaway flag.
                // Actor/source checks reject impersonation and must run before
                // the private process-local privilege scope. Only pure
                // original deadline and captured Core checks run inside it.
                if(age!=null && exchangeAge!=null)throw new OwnerFailure("GW_PROCESS_CLOCK");
                if(plan.ConfigurationImage!=null)plan.ConfigurationImage.Check();
                if(beforePrivileges!=null)beforePrivileges();
                StringBuilder command=new StringBuilder(plan.CommandLine);
                ProfilePrivileges.RunProcessCreation(delegate {
                    FenceCore();if(age!=null)age.Remaining();if(exchangeAge!=null)exchangeAge.Remaining();
                    OwnerNative.Check(WorkerNative.CreateProcessAsUserW((NativeToken)token, plan.Application, command, security, security,
                        true, WorkerNative.CreationFlags, environment, plan.CurrentDirectory, ref startup, out process), "GW_WORKER_CREATE");FenceCore();
                });
            }
            finally
            {
                // Keep inheritable duplicates only across creation, never while
                // measuring the token or assigning/querying the Job Object.
                try { CloseChildPipeEnds(); }
                finally
                {
                    if (initialized) WorkerNative.DeleteProcThreadAttributeList(attributes);
                    if (attributes != IntPtr.Zero) Marshal.FreeHGlobal(attributes);
                    if (handles != IntPtr.Zero) Marshal.FreeHGlobal(handles);
                    if (environment != IntPtr.Zero) Marshal.FreeHGlobal(environment);
                    if (security != IntPtr.Zero) Marshal.FreeHGlobal(security);
                    if (descriptor != IntPtr.Zero) Marshal.FreeHGlobal(descriptor);
                }
            }
        }
        internal TokenFacts MeasureChild()
        {
            NativeToken token = null;
            try { OwnerNative.Check(OwnerNative.OpenProcessToken(process.Process, 8, out token), "GW_WORKER_TOKEN"); return OwnerNative.Measure(token.DangerousGetHandle()); }
            finally { if (token != null) token.Dispose(); }
        }
        internal void AssignJob()
        { FenceCore();OwnerNative.Check(WorkerNative.AssignProcessToJobObject(job, process.Process), "GW_WORKER_ASSIGN"); assigned = true; }
        internal void VerifyJob()
        {
            bool member; uint returned; WorkerNative.Limits limits;
            OwnerNative.Check(assigned && WorkerNative.IsProcessInJob(process.Process, job, out member) && member, "GW_WORKER_JOB_MEMBERSHIP");
            OwnerNative.Check(WorkerNative.QueryLimits(job, 9, out limits, (uint)Marshal.SizeOf(typeof(WorkerNative.Limits)), out returned) &&
                returned == Marshal.SizeOf(typeof(WorkerNative.Limits)) && limits.Basic.Flags == 0x2000, "GW_WORKER_JOB_POLICY");jobVerified=true;
        }
        internal void CloseChildPipeEnds()
        {
            // All three retained fields get a cleanup attempt. Releasing the
            // mutex cannot authorize new inheriting launches after uncertainty.
            OwnerProcessLaunch.Boundary.CloseTemporaryHandles(
                delegate{if(input!=null)WorkerNative.Close(ref input.Child);},
                delegate{if(output!=null)WorkerNative.Close(ref output.Child);},
                delegate{if(error!=null)WorkerNative.Close(ref error.Child);});
        }
        private bool CancelParentPipes()
        {
            bool complete = true;
            foreach (WorkerPipe pipe in new WorkerPipe[] { input, output, error })
            { try { if (pipe != null) pipe.CloseParent(); } catch { complete = false; } }
            return complete;
        }
        private void StopWindowsCore()
        {
            if (process.Process == IntPtr.Zero)
            { if (process.Thread != IntPtr.Zero) throw new OwnerFailure("GW_WORKER_PROCESS_UNCONFIRMED"); return; }
            Stopwatch timer = Stopwatch.StartNew();
            WorkerStopProof.Confirm(assigned,
                delegate(uint timeout) { return WorkerNative.WaitForSingleObject(process.Process, timeout); },
                delegate { return WorkerNative.TerminateProcess(process.Process, 995); },
                delegate { return WorkerNative.TerminateJobObject(job, 995); },
                delegate {
                    WorkerNative.Accounting accounting; uint returned;
                    OwnerNative.Check(WorkerNative.QueryInformationJobObject(job, 1, out accounting, (uint)Marshal.SizeOf(typeof(WorkerNative.Accounting)), out returned) &&
                        returned == Marshal.SizeOf(typeof(WorkerNative.Accounting)), "GW_WORKER_JOB_QUERY"); return accounting.Active;
                }, delegate { return timer.ElapsedMilliseconds; }, delegate { Thread.Sleep(25); });
        }
        internal void Close()
        {
            if(closed)return;
            if (input != null) input.Close(); if (output != null) output.Close(); if (error != null) error.Close();
            WorkerNative.Close(ref process.Thread); WorkerNative.Close(ref process.Process); WorkerNative.Close(ref job);
            for (int i = executableCustody.Count - 1; i >= 0; i--)
            { IntPtr held = executableCustody[i]; WorkerNative.Close(ref held); executableCustody.RemoveAt(i); }
            closed=true;
        }
        internal void StopWindowsAndConfirm()
        {
            bool drained=CancelParentPipes();try{StopWindowsCore();}finally{if(!drained)drained=CancelParentPipes();}
            if(!drained)throw new OwnerFailure("GW_WORKER_PIPE_CANCEL_UNCONFIRMED");
        }
    }
}
