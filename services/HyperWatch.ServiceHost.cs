// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.ServiceProcess;
using System.Text;
using System.Threading.Tasks;
using System.Security.Principal;
using System.Collections.Generic;

[assembly: AssemblyTitle("HyperWatch Service Host")]
[assembly: AssemblyProduct("HyperWatch")]
[assembly: AssemblyCompany("HyperWatch")]
[assembly: AssemblyVersion("1.3.9.0")]
[assembly: AssemblyFileVersion("1.3.9.0")]

namespace HyperWatch.ServiceHost
{
    public static class CollectorTokenPolicy
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct Luid { public uint Low; public int High; }
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetTokenInformation(IntPtr token, int kind, IntPtr buffer, int length, out int required);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool LookupPrivilegeName(string system, ref Luid luid, StringBuilder name, ref int length);

        public static void ValidateFacts(string sid, bool administrator, string[] privileges)
        {
            if (administrator || sid == "S-1-5-18")
                throw new InvalidOperationException("Collector identity must not be a local Administrator or LocalSystem.");
            string[] forbidden = { "SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege", "SeDebugPrivilege",
                "SeTcbPrivilege", "SeLoadDriverPrivilege", "SeAssignPrimaryTokenPrivilege", "SeCreateTokenPrivilege", "SeTrustedCredManAccessPrivilege" };
            foreach (string privilege in forbidden)
            {
                // The fixed LocalService bootstrap identity receives this right
                // from Windows. User-selected collection identities do not.
                if (sid == "S-1-5-19" && privilege == "SeAssignPrimaryTokenPrivilege") continue;
                if (Array.IndexOf(privileges, privilege) >= 0)
                    throw new InvalidOperationException("Collector identity carries forbidden Windows privilege " + privilege + ".");
            }
        }

        public static void AssertCurrent()
        {
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
            {
                int length;
                GetTokenInformation(identity.Token, 3, IntPtr.Zero, 0, out length);
                if (length < 4 || length > 1048576) throw new Win32Exception(Marshal.GetLastWin32Error());
                IntPtr buffer = Marshal.AllocHGlobal(length);
                try
                {
                    int required;
                    if (!GetTokenInformation(identity.Token, 3, buffer, length, out required)) throw new Win32Exception(Marshal.GetLastWin32Error());
                    int count = Marshal.ReadInt32(buffer);
                    if (count < 0 || count > (length - 4) / 12) throw new InvalidOperationException("Collector token privilege data is invalid.");
                    List<string> privileges = new List<string>();
                    for (int i = 0; i < count; i++)
                    {
                        Luid luid = (Luid)Marshal.PtrToStructure(IntPtr.Add(buffer, 4 + i * 12), typeof(Luid));
                        int nameLength = 0;
                        LookupPrivilegeName(null, ref luid, null, ref nameLength);
                        if (nameLength < 1 || nameLength > 1024) throw new Win32Exception(Marshal.GetLastWin32Error());
                        StringBuilder name = new StringBuilder(nameLength + 1);
                        nameLength = name.Capacity;
                        if (!LookupPrivilegeName(null, ref luid, name, ref nameLength)) throw new Win32Exception(Marshal.GetLastWin32Error());
                        privileges.Add(name.ToString());
                    }
                    ValidateFacts(identity.User.Value, new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator), privileges.ToArray());
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
        }
    }

    internal sealed class RoleDefinition
    {
        public string ServiceName { get; private set; }
        public string LauncherRelativePath { get; private set; }
        public bool IsCredentialProbe { get; private set; }

        public RoleDefinition(string serviceName, string launcherRelativePath, bool isCredentialProbe = false)
        {
            ServiceName = serviceName;
            LauncherRelativePath = launcherRelativePath;
            IsCredentialProbe = isCredentialProbe;
        }

        public static RoleDefinition Parse(string value)
        {
            string role = (value ?? string.Empty).Trim().ToLowerInvariant();
            if (role == "core") return new RoleDefinition("HyperWatchCore", @"scripts\Start-HyperWatchCore.ps1");
            if (role == "collector") return new RoleDefinition("HyperWatchCollector", @"scripts\Start-HyperWatchCollector.ps1");
            if (role == "helper") return new RoleDefinition("HyperWatchHostHelper", @"scripts\Start-HyperWatchHostHelper.ps1");
            if (role == "probe") return new RoleDefinition("HyperWatchIdentityProbe", null, true);
            throw new ArgumentException("Service role must be core, collector, helper, or probe.");
        }
    }

    internal sealed class HyperWatchService : ServiceBase
    {
        private const uint JobObjectExtendedLimitInformation = 9;
        private const uint JobObjectLimitKillOnJobClose = 0x00002000;
        private const uint CreateSuspended = 0x00000004;
        private const uint CreateNoWindow = 0x08000000;
        private const int CoreStopConnectMilliseconds = 3000;
        private const int CoreStopExitMilliseconds = 30000;

        [StructLayout(LayoutKind.Sequential)]
        private struct IoCounters
        {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BasicLimitInformation
        {
            public long PerProcessUserTimeLimit;
            public long PerJobUserTimeLimit;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize;
            public UIntPtr MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass;
            public uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ExtendedLimitInformation
        {
            public BasicLimitInformation BasicLimitInformation;
            public IoCounters IoInfo;
            public UIntPtr ProcessMemoryLimit;
            public UIntPtr JobMemoryLimit;
            public UIntPtr PeakProcessMemoryUsed;
            public UIntPtr PeakJobMemoryUsed;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateJobObject(IntPtr attributes, string name);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(
            IntPtr job,
            uint informationClass,
            IntPtr information,
            uint informationLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

        [StructLayout(LayoutKind.Sequential)]
        private struct StartupInfo
        {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public uint dwX;
            public uint dwY;
            public uint dwXSize;
            public uint dwYSize;
            public uint dwXCountChars;
            public uint dwYCountChars;
            public uint dwFillAttribute;
            public uint dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput;
            public IntPtr hStdOutput;
            public IntPtr hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ProcessInformation
        {
            public IntPtr hProcess;
            public IntPtr hThread;
            public uint dwProcessId;
            public uint dwThreadId;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CreateProcess(
            string applicationName,
            StringBuilder commandLine,
            IntPtr processAttributes,
            IntPtr threadAttributes,
            bool inheritHandles,
            uint creationFlags,
            IntPtr environment,
            string currentDirectory,
            ref StartupInfo startupInfo,
            out ProcessInformation processInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint ResumeThread(IntPtr thread);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateProcess(IntPtr process, uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool SetTokenInformation(IntPtr token, int kind, IntPtr information, int length);

        private void SetRuntimeObjectOwner()
        {
            if (role.ServiceName != "HyperWatchCore" && role.ServiceName != "HyperWatchCollector") return;
            SecurityIdentifier sid = (SecurityIdentifier)new NTAccount("NT SERVICE", role.ServiceName).Translate(typeof(SecurityIdentifier));
            byte[] bytes = new byte[sid.BinaryLength]; sid.GetBinaryForm(bytes, 0);
            IntPtr sidBuffer = Marshal.AllocHGlobal(bytes.Length);
            IntPtr ownerBuffer = Marshal.AllocHGlobal(IntPtr.Size);
            IntPtr token = IntPtr.Zero;
            try
            {
                Marshal.Copy(bytes, 0, sidBuffer, bytes.Length); Marshal.WriteIntPtr(ownerBuffer, sidBuffer);
                if (!OpenProcessToken(new IntPtr(-1), 0x0088, out token)) throw new Win32Exception(Marshal.GetLastWin32Error());
                if (!SetTokenInformation(token, 4, ownerBuffer, IntPtr.Size)) throw new Win32Exception(Marshal.GetLastWin32Error());
                using (WindowsIdentity current = WindowsIdentity.GetCurrent())
                    if (current.Owner.Value != sid.Value) throw new InvalidOperationException("Runtime token owner does not match its service SID.");
            }
            finally
            {
                if (token != IntPtr.Zero) CloseHandle(token);
                Marshal.FreeHGlobal(ownerBuffer); Marshal.FreeHGlobal(sidBuffer);
            }
        }

        private readonly RoleDefinition role;
        private readonly object sync = new object();
        private Process child;
        private IntPtr job = IntPtr.Zero;
        private NamedPipeServerStream coreStopPipe;
        private Task coreStopConnection;
        private bool stopping;

        public HyperWatchService(RoleDefinition roleDefinition)
        {
            role = roleDefinition;
            ServiceName = role.ServiceName;
            CanStop = true;
            CanShutdown = true;
            AutoLog = false;
        }

        protected override void OnStart(string[] args)
        {
            lock (sync)
            {
                stopping = false;
                if (role.IsCredentialProbe || role.ServiceName == "HyperWatchCollector") CollectorTokenPolicy.AssertCurrent();
                SetRuntimeObjectOwner();
                if (!role.IsCredentialProbe) StartManagedChild();
            }
        }

        protected override void OnStop()
        {
            StopManagedChild();
        }

        protected override void OnShutdown()
        {
            StopManagedChild();
            base.OnShutdown();
        }

        private static string PackageRoot()
        {
            string executable = Assembly.GetExecutingAssembly().Location;
            string serviceDirectory = Path.GetDirectoryName(executable);
            if (string.IsNullOrEmpty(serviceDirectory)) throw new InvalidOperationException("Service executable directory is unavailable.");
            DirectoryInfo runtime = Directory.GetParent(serviceDirectory);
            if (runtime == null || runtime.Parent == null) throw new InvalidOperationException("Service host is not inside the expected package runtime tree.");
            return Path.GetFullPath(runtime.Parent.FullName);
        }

        private static void RequireRegularFile(string path, string label)
        {
            string full = Path.GetFullPath(path);
            string root = Path.GetPathRoot(full);
            string current = root;
            string relative = full.Substring(root.Length);
            string[] segments = relative.Split(
                new char[] { Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar },
                StringSplitOptions.RemoveEmptyEntries
            );
            foreach (string segment in segments)
            {
                current = Path.Combine(current, segment);
                if (!File.Exists(current) && !Directory.Exists(current)) continue;
                FileAttributes currentAttributes = File.GetAttributes(current);
                if ((currentAttributes & FileAttributes.ReparsePoint) != 0)
                    throw new InvalidOperationException(label + " path contains a reparse point: " + current);
            }
            if (!File.Exists(full)) throw new FileNotFoundException(label + " was not found.", full);
            FileAttributes attributes = File.GetAttributes(full);
            if ((attributes & FileAttributes.Directory) != 0) throw new InvalidOperationException(label + " must be a regular file.");
        }

        private static string WindowsPowerShell()
        {
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string executable = Path.Combine(windows, @"System32\WindowsPowerShell\v1.0\powershell.exe");
            RequireRegularFile(executable, "Windows PowerShell");
            return executable;
        }

        private static IntPtr CreateKillOnCloseJob()
        {
            IntPtr createdJob = CreateJobObject(IntPtr.Zero, null);
            if (createdJob == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "Unable to create HyperWatch service job object.");

            try
            {
                ExtendedLimitInformation limits = new ExtendedLimitInformation();
                limits.BasicLimitInformation.LimitFlags = JobObjectLimitKillOnJobClose;
                int size = Marshal.SizeOf(typeof(ExtendedLimitInformation));
                IntPtr buffer = Marshal.AllocHGlobal(size);
                try
                {
                    Marshal.StructureToPtr(limits, buffer, false);
                    if (!SetInformationJobObject(createdJob, JobObjectExtendedLimitInformation, buffer, (uint)size))
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "Unable to configure HyperWatch service job object.");
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
                return createdJob;
            }
            catch
            {
                CloseHandle(createdJob);
                throw;
            }
        }

        private static NamedPipeServerStream OpenCoreStopPipe(string name)
        {
            var core = (SecurityIdentifier)new NTAccount("NT SERVICE", "HyperWatchCore").Translate(typeof(SecurityIdentifier));
            var security = new PipeSecurity();
            security.SetAccessRuleProtection(true, false);
            security.SetOwner(core);
            security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
            security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new PipeAccessRule(core, PipeAccessRights.FullControl, AccessControlType.Allow));
            return new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 0, 0, security);
        }

        private void StartManagedChild()
        {
            string root = PackageRoot();
            string launcher = Path.GetFullPath(Path.Combine(root, role.LauncherRelativePath));
            string scriptsRoot = Path.GetFullPath(Path.Combine(root, "scripts")) + Path.DirectorySeparatorChar;
            if (!launcher.StartsWith(scriptsRoot, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Service launcher escaped the package scripts directory.");
            RequireRegularFile(launcher, "HyperWatch service launcher");

            string powershell = WindowsPowerShell();

            StartupInfo startup = new StartupInfo();
            startup.cb = Marshal.SizeOf(typeof(StartupInfo));
            ProcessInformation processInfo = new ProcessInformation();
            StringBuilder commandLine = new StringBuilder(
                Quote(powershell) +
                " -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File " +
                Quote(launcher)
            );

            IntPtr createdJob = IntPtr.Zero;
            Process managed = null;
            try
            {
                createdJob = CreateKillOnCloseJob();
                if (role.ServiceName == "HyperWatchCore")
                {
                    string pipeName = "HyperWatchCoreStop-" + Guid.NewGuid().ToString("N");
                    coreStopPipe = OpenCoreStopPipe(pipeName);
                    coreStopConnection = coreStopPipe.WaitForConnectionAsync();
                    commandLine.Append(" -ServiceStopPipe ").Append(Quote(pipeName));
                }
                bool createdSuspended = CreateProcess(
                    powershell,
                    commandLine,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    false,
                    CreateSuspended | CreateNoWindow,
                    IntPtr.Zero,
                    root,
                    ref startup,
                    out processInfo
                );
                if (!createdSuspended)
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Unable to create the HyperWatch service launcher.");

                // The primary thread is suspended, so no descendant can escape
                // before the launcher is bound to this kill-on-close job.
                if (!AssignProcessToJobObject(createdJob, processInfo.hProcess))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Unable to bind the HyperWatch launcher to the service job object.");

                managed = Process.GetProcessById((int)processInfo.dwProcessId);
                managed.EnableRaisingEvents = true;
                managed.Exited += ChildExited;
                child = managed;
                job = createdJob;
                createdJob = IntPtr.Zero;

                if (ResumeThread(processInfo.hThread) == UInt32.MaxValue)
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Unable to resume the HyperWatch service launcher.");
            }
            catch
            {
                // Failed startup is fail-closed. Mark the service as stopping
                // before terminating the suspended/assigned child so its Exited
                // callback cannot convert a controlled startup failure into a race.
                stopping = true;
                if (processInfo.hProcess != IntPtr.Zero)
                {
                    try { TerminateProcess(processInfo.hProcess, 1); } catch { }
                }
                if (createdJob != IntPtr.Zero)
                {
                    CloseHandle(createdJob);
                    createdJob = IntPtr.Zero;
                }
                if (job != IntPtr.Zero)
                {
                    CloseHandle(job);
                    job = IntPtr.Zero;
                }
                if (coreStopPipe != null) coreStopPipe.Dispose();
                coreStopPipe = null;
                coreStopConnection = null;
                if (managed != null)
                {
                    try { managed.Dispose(); } catch { }
                }
                child = null;
                throw;
            }
            finally
            {
                if (processInfo.hThread != IntPtr.Zero) CloseHandle(processInfo.hThread);
                if (processInfo.hProcess != IntPtr.Zero) CloseHandle(processInfo.hProcess);
            }
        }

        private static string Quote(string value)
        {
            if (value == null || value.IndexOf('"') >= 0)
                throw new InvalidOperationException("HyperWatch service path contains an invalid quote.");
            return "\"" + value + "\"";
        }

        private void ChildExited(object sender, EventArgs args)
        {
            lock (sync)
            {
                if (stopping) return;
                int exitCode = 1;
                try { if (child != null) exitCode = child.ExitCode; } catch { }
                Environment.Exit(exitCode == 0 ? 1 : exitCode);
            }
        }

        private void StopManagedChild()
        {
            Process prior = null;
            IntPtr priorJob = IntPtr.Zero;
            NamedPipeServerStream stopPipe = null;
            Task stopConnection = null;
            lock (sync)
            {
                stopping = true;
                prior = child;
                child = null;
                priorJob = job;
                job = IntPtr.Zero;
                stopPipe = coreStopPipe;
                coreStopPipe = null;
                stopConnection = coreStopConnection;
                coreStopConnection = null;
            }

            try
            {
                if (stopPipe != null && prior != null && !prior.HasExited)
                {
                    // The Core must close its owned gateway while the Host Helper is still available.
                    // The retained job is the fallback if there is no connection or cleanup stalls.
                    try { RequestAdditionalTime(CoreStopConnectMilliseconds + CoreStopExitMilliseconds + 15000); }
                    catch (InvalidOperationException) { } // SCM shutdown may not report STOP_PENDING.
                    if (stopConnection.Wait(CoreStopConnectMilliseconds))
                    {
                        stopPipe.WriteByte((byte)'S');
                        prior.WaitForExit(CoreStopExitMilliseconds);
                    }
                }
            }
            catch (IOException) { }
            catch (AggregateException) { } // An exiting or unconnected Core can close the pipe.
            finally
            {
                if (priorJob != IntPtr.Zero) CloseHandle(priorJob);
                if (stopPipe != null) stopPipe.Dispose();
                if (prior != null)
                {
                    try { prior.WaitForExit(15000); } catch { }
                    prior.Dispose();
                }
            }
        }
    }

    internal static class Program
    {
        private static int Main(string[] args)
        {
            try
            {
                if (args == null || args.Length != 1) throw new ArgumentException("Exactly one service role argument is required.");
                RoleDefinition role = RoleDefinition.Parse(args[0]);
                ServiceBase.Run(new HyperWatchService(role));
                return 0;
            }
            catch (Exception error)
            {
                try { EventLog.WriteEntry("Application", "HyperWatch Service Host failed: " + error.Message, EventLogEntryType.Error); } catch { }
                return 1;
            }
        }
    }
}
