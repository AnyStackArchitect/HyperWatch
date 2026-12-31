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
    internal static class WorkerNative
    {
        internal const uint CreationFlags = 0x08080404; // NO_WINDOW | EXTENDED_STARTUPINFO | UNICODE | SUSPENDED
        internal static byte[] ProcessSecurity()
        {
            RawSecurityDescriptor descriptor = new RawSecurityDescriptor("O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)");
            byte[] bytes = new byte[descriptor.BinaryLength]; descriptor.GetBinaryForm(bytes, 0); return bytes;
        }
        [StructLayout(LayoutKind.Sequential)] internal struct SecurityAttributes { internal int Size; internal IntPtr Descriptor; internal int Inherit; }
        [StructLayout(LayoutKind.Sequential)] internal struct IoCounters { internal ulong ReadOperations, WriteOperations, OtherOperations, ReadBytes, WriteBytes, OtherBytes; }
        [StructLayout(LayoutKind.Sequential)] internal struct BasicLimits
        { internal long ProcessTime, JobTime; internal uint Flags; internal UIntPtr MinWorkingSet, MaxWorkingSet; internal uint ActiveLimit; internal UIntPtr Affinity; internal uint Priority, Scheduling; }
        [StructLayout(LayoutKind.Sequential)] internal struct Limits
        { internal BasicLimits Basic; internal IoCounters Io; internal UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory; }
        [StructLayout(LayoutKind.Sequential)] internal struct Accounting
        { internal long UserTime, KernelTime, PeriodUserTime, PeriodKernelTime; internal uint Faults, Total, Active, Terminated; }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] internal struct Startup
        {
            internal int Size; internal string Reserved, Desktop, Title;
            internal uint X, Y, XSize, YSize, XChars, YChars, Fill, Flags;
            internal ushort Show, ReservedLength; internal IntPtr ReservedBytes, Input, Output, Error;
        }
        [StructLayout(LayoutKind.Sequential)] internal struct StartupEx { internal Startup Startup; internal IntPtr Attributes; }
        [StructLayout(LayoutKind.Sequential)] internal struct ProcessInfo { internal IntPtr Process, Thread; internal uint Pid, Tid; }
        [StructLayout(LayoutKind.Sequential)] internal struct FileInformation
        {
            internal uint Attributes; internal System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
            internal uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] internal static extern uint GetSystemDirectoryW(StringBuilder buffer, uint size);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] internal static extern IntPtr CreateJobObjectW(IntPtr attributes, string name);
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool SetInformationJobObject(IntPtr job, int kind, ref Limits limits, uint size);
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool QueryInformationJobObject(IntPtr job, int kind, out Accounting information, uint size, out uint returned);
        [DllImport("kernel32.dll", EntryPoint = "QueryInformationJobObject", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool QueryLimits(IntPtr job, int kind, out Limits information, uint size, out uint returned);
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool IsProcessInJob(IntPtr process, IntPtr job, [MarshalAs(UnmanagedType.Bool)] out bool result);
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool TerminateJobObject(IntPtr job, uint exitCode);
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool TerminateProcess(IntPtr process, uint exitCode);
        [DllImport("kernel32.dll", SetLastError = true)] internal static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);
        [DllImport("kernel32.dll", SetLastError = true)] internal static extern uint ResumeThread(IntPtr thread);
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool CreatePipe(out IntPtr read, out IntPtr write, IntPtr attributes, uint bytes);
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool DuplicateHandle(IntPtr sourceProcess, IntPtr source, IntPtr targetProcess, out IntPtr target, uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint options);
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, uint flags, ref UIntPtr size);
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, UIntPtr attribute, IntPtr value, UIntPtr size, IntPtr previous, IntPtr returned);
        [DllImport("kernel32.dll")] internal static extern void DeleteProcThreadAttributeList(IntPtr list);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CreateProcessAsUserW(NativeToken token, string application, StringBuilder command, IntPtr processAttributes, IntPtr threadAttributes,
            [MarshalAs(UnmanagedType.Bool)] bool inherit, uint flags, IntPtr environment, string directory, ref StartupEx startup, out ProcessInfo process);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] internal static extern IntPtr CreateFileW(string path, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool GetFileInformationByHandle(IntPtr handle, out FileInformation information);

        internal static void Close(ref IntPtr handle)
        { if (handle != IntPtr.Zero) { OwnerNative.Check(OwnerNative.CloseHandle(handle), "GW_WORKER_HANDLE_CLOSE"); handle = IntPtr.Zero; } }
    }

    internal sealed class WorkerPipe
    {
        internal IntPtr Child;
        private LocalPipePair pair;
        internal BoundedPipe Parent { get { if(pair==null || pair.Parent==null) throw new OwnerFailure("GW_WORKER_PIPE_UNPREPARED"); return pair.Parent; } }
        internal void Open(bool childReads)
        {
            try { pair = LocalPipePair.Open(childReads); }
            catch (PipeRecoveryRequired failure) { pair = failure.Pair; throw; }
        }
        internal void MakeChildInheritable()
        {
            pair.DuplicateChild(ref Child);
        }
        internal void CloseParent() { if (pair != null && pair.Parent != null) pair.Parent.CancelAndClose(); }
        internal void Close() { WorkerNative.Close(ref Child); if (pair != null) pair.Close(); }
    }

    // The default construction remains closed. Owned execution requires the
    // immutable protected-record authority and retained file/registry custody.
    // Private HostHelper source composition selects owned execution; installed
    // activation and native lifecycle acceptance remain incomplete.
    internal sealed class NativeWorkerPlatform : IFiniteWslPlatform, IRecoveryWorkerPlatform
    {
        // All owner-library and known HostHelper PS child creation share this
        // actual gate. The PS host prewarms its fixed lazy compiler declaration
        // before requests. Future auxiliary inheriting launches must coordinate
        // too; HANDLE_LIST constrains only the child created by this kernel.
        private static readonly object inheritingLaunch=OwnerProcessLaunch.Gate;
        private readonly NativeOwnerProcessKernel kernel=new NativeOwnerProcessKernel();private OwnerProcessPlan processPlan;private WorkerPlan acceptedPlan;
        private WslFiniteCapture finiteCapture;
        private bool finitePlan;
        private readonly IWslOwnershipAuthority ownership;
        private readonly OwnerBinding recoveryBinding;
        private readonly NativeRuntimeAdmission runtimeAdmission;
        private RecoveryControl recovery;
        private OwnerBinding authorized;
        private string profileDirectory;
        private bool windowsStopped;private GatewayVhdMountLease mount;
        private Guid startupDiagnosticAudit;private Stopwatch startupDiagnosticAge;
        internal NativeWorkerPlatform() { }
        internal NativeWorkerPlatform(IWslOwnershipAuthority authority,OwnerBinding stopBinding=null,NativeRuntimeAdmission admission=null)
        {if(authority==null)throw new OwnerFailure("GW_WSL_AUTHORITY");ownership=authority;recoveryBinding=stopBinding;runtimeAdmission=admission;}
        public void BindRecovery(RecoveryControl control)
        {
            if(control==null || recovery!=null || authorized!=null || recoveryBinding==null)throw new OwnerFailure("GW_RECOVERY_BINDING");
            recovery=control;
        }

        public void Authorize(OwnerBinding binding, IOwnerToken token)
        {
            new NativeOwnerPlatform().AssertHelper();
            if(ownership==null)throw new OwnerFailure("GW_WSL_REGISTRATION_UNVERIFIED");
            if(authorized!=null)throw new OwnerFailure("GW_WORKER_ALREADY_USED");
            if(recoveryBinding!=null)WslOwnershipPolicy.AssertBinding(recoveryBinding,binding);
            ownership.AssertBinding(binding);
            NativeToken native=token as NativeToken;
            if(native==null || native.IsClosed || native.IsInvalid)throw new OwnerFailure("GW_WSL_OWNER_TOKEN");
            OwnerPolicy.Assert(binding,new NativeOwnerPlatform().MachineSid(),OwnerNative.Measure(native.DangerousGetHandle()),true);
            if(runtimeAdmission!=null)runtimeAdmission.AssertLaunch(binding,token);
            StringBuilder path=new StringBuilder(32768);uint size=(uint)path.Capacity;
            OwnerNative.Check(OwnerNative.GetUserProfileDirectoryW(native,path,ref size),"GW_WSL_OWNER_PROFILE");
            GatewayPath.AssertAbsolute(path.ToString()); profileDirectory=path.ToString(); authorized=binding;
        }
        private void HoldExecutable(WorkerPlan plan)
        {if(processPlan!=null)throw new OwnerFailure("GW_PROCESS_PLAN");acceptedPlan=plan;processPlan=OwnerProcessPlan.Worker(plan);kernel.HoldExecutable(processPlan);}
        public void Prepare(WorkerPlan plan)
        {
            IDisposable lifetime=runtimeAdmission!=null && !plan.ControlOperation.HasValue?runtimeAdmission.AcquireLive():null;try
            {
            if(!plan.ControlOperation.HasValue){if(runtimeAdmission==null)GatewayPublicationHold.AssertAbsent();else runtimeAdmission.AssertLaunch(plan.Binding,null);}
            if(!plan.ControlOperation.HasValue){NativeWslOwnership nativeOwnership=ownership as NativeWslOwnership;if(nativeOwnership!=null)nativeOwnership.AssertOrdinaryLaunch();}
            if(ownership==null || authorized==null || (!plan.ControlOperation.HasValue && recovery==null))throw new OwnerFailure("GW_WSL_AUTHORITY");
            ownership.AssertBinding(plan.Binding);
            if(!String.Equals(plan.ProfileDirectory,profileDirectory,StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_WSL_OWNER_PROFILE");
            finitePlan = plan.ControlOperation.HasValue;
            if(runtimeAdmission!=null && !finitePlan)kernel.BindCore(runtimeAdmission.CoreClaim);
            HoldExecutable(plan);
            kernel.Prepare(processPlan);
            }finally{if(lifetime!=null)lifetime.Dispose();}
        }
        public void CreateSuspended(IOwnerToken token, WorkerPlan plan)
        {
            lock(inheritingLaunch){if(runtimeAdmission!=null && !plan.ControlOperation.HasValue)runtimeAdmission.WithLive(delegate{CreateSuspendedCore(token,plan);});else CreateSuspendedCore(token,plan);}
        }
        private void CreateSuspendedCore(IOwnerToken token, WorkerPlan plan)
        {
            if(!plan.ControlOperation.HasValue){if(runtimeAdmission==null)GatewayPublicationHold.AssertAbsent();else runtimeAdmission.AssertLaunch(plan.Binding,token);}
            ownership.AssertBinding(plan.Binding);if(!Object.ReferenceEquals(plan,acceptedPlan))throw new OwnerFailure("GW_PROCESS_PLAN");
            if(!plan.ControlOperation.HasValue)
            {
                if(runtimeAdmission==null)throw new OwnerFailure("GW_VHD_MOUNT_RUNTIME_AUTHORITY");GatewayRecord actual=runtimeAdmission.CaptureMountAuthority(plan.Binding,token);
                mount=new GatewayVhdMountLease(actual,"runtime",actual.Registration,actual.StorageIdentity,actual.DiskIdentity,(NativeToken)token,runtimeAdmission.CoreClaim,delegate{runtimeAdmission.AssertLaunch(plan.Binding,token);});
                mount.GrantUnderForwardClaim();
            }
            kernel.Create((NativeToken)token,processPlan);
        }
        public TokenFacts MeasureChild(){return kernel.MeasureChild();}
        public void AssignJob(){kernel.AssignJob();}
        public void VerifyJob(){kernel.VerifyJob();}
        public void CloseChildPipeEnds(){kernel.CloseChildPipeEnds();}
        public void Resume()
        {
            if(!finitePlan){startupDiagnosticAudit=GatewayNativeEvidence.CurrentAudit;startupDiagnosticAge=Stopwatch.StartNew();TraceStartup(GatewayWorkerStartupPhase.ResumeEntered);}
            IDisposable lifetime=runtimeAdmission!=null && !finitePlan?runtimeAdmission.AcquireLive():null;try
            {if(!finitePlan){if(runtimeAdmission==null)GatewayPublicationHold.AssertAbsent();else runtimeAdmission.AssertLaunch(authorized,null);}ownership.Check();if(runtimeAdmission!=null && !finitePlan)runtimeAdmission.Fence();if(WorkerNative.ResumeThread(kernel.TakeResumeThread())!=1)throw new OwnerFailure("GW_WORKER_RESUME");}
            finally{if(lifetime!=null)lifetime.Dispose();}
            if(!finitePlan)TraceStartup(GatewayWorkerStartupPhase.ResumeReturned);
        }
        private void TraceStartup(GatewayWorkerStartupPhase phase)
        {try{if(startupDiagnosticAge!=null)GatewayNativeEvidence.WriteWorkerStartupPhase(phase,startupDiagnosticAge.ElapsedMilliseconds,startupDiagnosticAudit);}catch{}}
        public void Supervise(OwnerBinding binding, WaitHandle stop, Action<WorkerStartupReceipt> acknowledged)
        {
            Stopwatch clock=Stopwatch.StartNew();
            WorkerConversation conversation=new WorkerConversation(new WorkerProtocol(binding),kernel.Input,kernel.Output,delegate {return clock.ElapsedMilliseconds;},runtimeAdmission==null?null:(Action)runtimeAdmission.Fence,TraceStartup);
            SupervisionChannel channel=new SupervisionChannel(conversation,kernel.Input,kernel.Output,kernel.Error,stop);
            if(acknowledged==null) throw new OwnerFailure("GW_STARTUP_RECEIPT");
            new LeasePump(channel,delegate {return clock.ElapsedMilliseconds;},delegate {acknowledged(conversation.StartupReceipt());}).Run();
        }
        public WslControlResult Collect(int milliseconds)
        {
            if (!finitePlan || finiteCapture != null || kernel.ProcessHandle == IntPtr.Zero) throw new OwnerFailure("GW_WSL_COLLECT_INPUT");
            Stopwatch clock = Stopwatch.StartNew();
            finiteCapture = new WslFiniteCapture(kernel.Input, kernel.Output, kernel.Error);
            return finiteCapture.Collect(milliseconds,
                delegate(int timeout) { return WorkerNative.WaitForSingleObject(kernel.ProcessHandle, (uint)timeout); },
                delegate { uint code; OwnerNative.Check(WorkerNative.GetExitCodeProcess(kernel.ProcessHandle, out code), "GW_WSL_COMMAND_EXIT"); return code; },
                delegate { return clock.ElapsedMilliseconds; });
        }
        public void StopWindowsAndConfirm()
        {kernel.StopWindowsAndConfirm();if(finiteCapture!=null)finiteCapture.CancelAndJoin();windowsStopped=true;if(recovery!=null)recovery.ArmAfterWindowsStop();}


        public bool ConfirmLinuxStopped()
        {
            if(!windowsStopped || recovery==null || ownership==null || recoveryBinding==null)return false;
            ownership.AssertBinding(recoveryBinding);
            recovery.ConfirmStopped(ownership.Check,delegate {
                if(!windowsStopped)throw new OwnerFailure("GW_WORKER_EXIT_UNCONFIRMED");
            },delegate {GatewayProvision.WaitForNoOwnerProcesses(recoveryBinding.OwnerSid);});
            if(mount!=null)mount.ConfirmStopped(delegate{if(!windowsStopped)throw new OwnerFailure("GW_WORKER_EXIT_UNCONFIRMED");ownership.Check();});
            return true;
        }
        public void Close(){if(mount!=null)mount.Dispose();kernel.Close();}
    }
}
