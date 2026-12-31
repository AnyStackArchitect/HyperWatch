// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.Processes
{
    // Current-token process adapter. Create suspended; inherit exactly the three
    // owned stream handles; assign a kill-on-close job before any user code.
    public sealed class OwnedProcess : IDisposable
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct Security { internal int Length;internal IntPtr Descriptor;[MarshalAs(UnmanagedType.Bool)]internal bool Inherit; }
        [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
        private struct Startup
        {
            internal int Size;internal string Reserved,Desktop,Title;
            internal uint X,Y,XSize,YSize,XChars,YChars,Fill,Flags;
            internal short Show,ReservedSize;internal IntPtr ReservedBytes,Input,Output,Error;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct StartupEx { internal Startup Startup;internal IntPtr Attributes; }
        [StructLayout(LayoutKind.Sequential)]
        private struct ProcessInfo { internal IntPtr Process,Thread;internal int ProcessId,ThreadId; }
        [StructLayout(LayoutKind.Sequential)]
        private struct BasicLimits
        {
            internal long ProcessTime,JobTime;internal uint Flags;
            internal UIntPtr Minimum,Maximum;internal uint Active;internal UIntPtr Affinity;internal uint Priority,Scheduling;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct Io { internal ulong ReadOps,WriteOps,OtherOps,ReadBytes,WriteBytes,OtherBytes; }
        [StructLayout(LayoutKind.Sequential)]
        private struct Limits { internal BasicLimits Basic;internal Io Io;internal UIntPtr ProcessMemory,JobMemory,PeakProcessMemory,PeakJobMemory; }
        [StructLayout(LayoutKind.Sequential)]
        private struct Accounting { internal long User,Kernel,PeriodUser,PeriodKernel;internal uint Faults,Total,Active,Terminated; }
        [DllImport("kernel32.dll",SetLastError=true)]private static extern bool CreatePipe(out IntPtr read,out IntPtr write,ref Security security,uint size);
        [DllImport("kernel32.dll",SetLastError=true)]private static extern bool SetHandleInformation(IntPtr handle,uint mask,uint flags);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]private static extern IntPtr CreateJobObjectW(IntPtr attributes,string name);
        [DllImport("kernel32.dll",SetLastError=true)]private static extern bool SetInformationJobObject(IntPtr job,int kind,ref Limits limits,uint size);
        [DllImport("kernel32.dll",SetLastError=true)]private static extern bool QueryInformationJobObject(IntPtr job,int kind,out Accounting info,uint size,out uint returned);
        [DllImport("kernel32.dll",SetLastError=true)]private static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
        [DllImport("kernel32.dll",SetLastError=true)]private static extern bool TerminateJobObject(IntPtr job,uint code);
        [DllImport("kernel32.dll",SetLastError=true)]private static extern bool TerminateProcess(IntPtr process,uint code);
        [DllImport("kernel32.dll",SetLastError=true)]private static extern uint ResumeThread(IntPtr thread);
        [DllImport("kernel32.dll",SetLastError=true)]private static extern uint WaitForSingleObject(IntPtr handle,uint milliseconds);
        [DllImport("kernel32.dll",SetLastError=true)]private static extern bool GetExitCodeProcess(IntPtr process,out uint code);
        [DllImport("kernel32.dll",SetLastError=true)]private static extern bool GetProcessTimes(IntPtr process,out long created,out long exited,out long kernel,out long user);
        [DllImport("kernel32.dll",SetLastError=true)]private static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]private static extern IntPtr CreateFileW(string path,uint access,uint share,ref Security security,uint mode,uint flags,IntPtr template);
        [DllImport("kernel32.dll",SetLastError=true)]private static extern bool InitializeProcThreadAttributeList(IntPtr list,int count,uint flags,ref IntPtr size);
        [DllImport("kernel32.dll",SetLastError=true)]private static extern bool UpdateProcThreadAttribute(IntPtr list,uint flags,IntPtr attribute,IntPtr value,IntPtr size,IntPtr previous,IntPtr returned);
        [DllImport("kernel32.dll")]private static extern void DeleteProcThreadAttributeList(IntPtr list);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        private static extern bool CreateProcessW(string application,StringBuilder command,IntPtr processAttributes,IntPtr threadAttributes,bool inherit,uint flags,IntPtr environment,string directory,ref StartupEx startup,out ProcessInfo process);

        private IntPtr job,process;
        public Stream StandardInput { get; private set; }
        public Stream StandardOutput { get; private set; }
        public Stream StandardError { get; private set; }
        public int Id { get; private set; }
        public DateTime StartTime { get; private set; }
        public bool HasExited { get { if(process==IntPtr.Zero)throw new ObjectDisposedException("OwnedProcess");return WaitForSingleObject(process,0)==0; } }
        public int ExitCode { get { uint code;if(!HasExited || !GetExitCodeProcess(process,out code))throw new InvalidOperationException("VALIDATION_EXIT_UNCONFIRMED");return unchecked((int)code); } }
        public uint ActiveProcesses { get { Accounting info;uint returned;if(job==IntPtr.Zero || !QueryInformationJobObject(job,1,out info,(uint)Marshal.SizeOf(typeof(Accounting)),out returned))throw new InvalidOperationException("VALIDATION_JOB_QUERY");return info.Active; } }
        public bool WaitForExit(int milliseconds) { if(milliseconds<0)throw new ArgumentException("milliseconds");return WaitForSingleObject(process,(uint)milliseconds)==0; }
        public bool Cleanup(int milliseconds)
        {
            if(process==IntPtr.Zero)return ActiveProcesses==0;
            if(ActiveProcesses==0 && HasExited)return true;
            if(!TerminateJobObject(job,995))return false;
            Stopwatch age=Stopwatch.StartNew();
            while(age.ElapsedMilliseconds<milliseconds){if(ActiveProcesses==0 && HasExited)return true;Thread.Sleep(5);}
            return ActiveProcesses==0 && HasExited;
        }
        public static OwnedProcess Start(string application,string arguments,string directory,string stdout,string stderr)
        { return StartCore(application,arguments,directory,stdout,stderr,false); }
        public static OwnedProcess StartPipes(string application,string arguments,string directory)
        { return StartCore(application,arguments,directory,null,null,true); }
        private static OwnedProcess StartCore(string application,string arguments,string directory,string stdout,string stderr,bool pipes)
        {
            var result=new OwnedProcess();IntPtr input=IntPtr.Zero,output=IntPtr.Zero,error=IntPtr.Zero,list=IntPtr.Zero,handles=IntPtr.Zero;
            IntPtr parentInput=IntPtr.Zero,parentOutput=IntPtr.Zero,parentError=IntPtr.Zero;
            ProcessInfo child=new ProcessInfo();bool initialized=false,assigned=false;
            try
            {
                result.job=CreateJobObjectW(IntPtr.Zero,null);
                Limits limits=new Limits();limits.Basic.Flags=0x2000;
                if(result.job==IntPtr.Zero || !SetInformationJobObject(result.job,9,ref limits,(uint)Marshal.SizeOf(typeof(Limits))))throw new InvalidOperationException("VALIDATION_JOB_CREATE");
                Security security=new Security{Length=Marshal.SizeOf(typeof(Security)),Inherit=true};
                if(pipes){
                    if(!CreatePipe(out input,out parentInput,ref security,4096) ||
                       !CreatePipe(out parentOutput,out output,ref security,4096) ||
                       !CreatePipe(out parentError,out error,ref security,4096))throw new InvalidOperationException("VALIDATION_PIPE_CREATE");
                    foreach(IntPtr handle in new IntPtr[]{parentInput,parentOutput,parentError})if(!SetHandleInformation(handle,1,0))throw new InvalidOperationException("VALIDATION_PARENT_HANDLE");
                }else{
                    input=CreateFileW("NUL",0x80000000,3,ref security,3,0x80,IntPtr.Zero);
                    output=CreateFileW(stdout,0x40000000,3,ref security,2,0x80,IntPtr.Zero);
                    error=CreateFileW(stderr,0x40000000,3,ref security,2,0x80,IntPtr.Zero);
                }
                foreach(IntPtr handle in new IntPtr[]{input,output,error})if(handle==IntPtr.Zero || handle==new IntPtr(-1))throw new InvalidOperationException("VALIDATION_STREAM_OPEN");
                IntPtr size=IntPtr.Zero;InitializeProcThreadAttributeList(IntPtr.Zero,1,0,ref size);
                if(size.ToInt64()<1 || size.ToInt64()>65536)throw new InvalidOperationException("VALIDATION_ATTRIBUTE_SIZE");
                list=Marshal.AllocHGlobal(size);
                if(!InitializeProcThreadAttributeList(list,1,0,ref size))throw new InvalidOperationException("VALIDATION_ATTRIBUTE_INIT");
                initialized=true;handles=Marshal.AllocHGlobal(IntPtr.Size*3);
                Marshal.WriteIntPtr(handles,0,input);Marshal.WriteIntPtr(handles,IntPtr.Size,output);Marshal.WriteIntPtr(handles,IntPtr.Size*2,error);
                if(!UpdateProcThreadAttribute(list,0,new IntPtr(0x20002),handles,new IntPtr(IntPtr.Size*3),IntPtr.Zero,IntPtr.Zero))throw new InvalidOperationException("VALIDATION_HANDLE_LIST");
                StartupEx startup=new StartupEx{Startup=new Startup{Size=Marshal.SizeOf(typeof(StartupEx)),Flags=0x101,Input=input,Output=output,Error=error},Attributes=list};
                string executable=Path.GetFullPath(application);
                if(executable.Contains("\""))throw new ArgumentException("VALIDATION_APPLICATION");
                if(!CreateProcessW(executable,new StringBuilder("\""+executable+"\" "+arguments),IntPtr.Zero,IntPtr.Zero,true,0x08080004,IntPtr.Zero,directory,ref startup,out child))throw new InvalidOperationException("VALIDATION_PROCESS_CREATE");
                result.process=child.Process;result.Id=child.ProcessId;
                if(!AssignProcessToJobObject(result.job,child.Process))throw new InvalidOperationException("VALIDATION_JOB_ASSIGN");
                assigned=true;long created,exited,kernel,user;
                if(!GetProcessTimes(child.Process,out created,out exited,out kernel,out user))throw new InvalidOperationException("VALIDATION_PROCESS_TIME");
                result.StartTime=DateTime.FromFileTimeUtc(created);
                if(pipes){
                    result.StandardInput=new FileStream(new SafeFileHandle(parentInput,true),FileAccess.Write,4096,false);parentInput=IntPtr.Zero;
                    result.StandardOutput=new FileStream(new SafeFileHandle(parentOutput,true),FileAccess.Read,4096,false);parentOutput=IntPtr.Zero;
                    result.StandardError=new FileStream(new SafeFileHandle(parentError,true),FileAccess.Read,4096,false);parentError=IntPtr.Zero;
                }
                if(ResumeThread(child.Thread)==0xffffffff)throw new InvalidOperationException("VALIDATION_PROCESS_RESUME");
                return result;
            }
            catch
            {
                if(child.Process!=IntPtr.Zero && !assigned){TerminateProcess(child.Process,995);WaitForSingleObject(child.Process,1000);}
                result.Dispose();throw;
            }
            finally
            {
                if(child.Thread!=IntPtr.Zero)CloseHandle(child.Thread);
                foreach(IntPtr handle in new IntPtr[]{input,output,error,parentInput,parentOutput,parentError})if(handle!=IntPtr.Zero && handle!=new IntPtr(-1))CloseHandle(handle);
                if(initialized)DeleteProcThreadAttributeList(list);
                if(handles!=IntPtr.Zero)Marshal.FreeHGlobal(handles);
                if(list!=IntPtr.Zero)Marshal.FreeHGlobal(list);
            }
        }
        private static bool DisposeStream(Stream stream,ref Exception failure)
        {
            if(stream==null)return true;
            try{stream.Dispose();return true;}
            catch(Exception error){if(failure==null)failure=error;return false;}
        }
        public void Dispose()
        {
            bool complete=true;Exception failure=null;
            try{if(job!=IntPtr.Zero)complete=Cleanup(1000);}
            catch(Exception error){complete=false;failure=error;}
            finally{
                if(job!=IntPtr.Zero){CloseHandle(job);job=IntPtr.Zero;}
                try{
                    if(!DisposeStream(StandardInput,ref failure))complete=false;
                    if(!DisposeStream(StandardOutput,ref failure))complete=false;
                    if(!DisposeStream(StandardError,ref failure))complete=false;
                }finally{
                    if(process!=IntPtr.Zero){CloseHandle(process);process=IntPtr.Zero;}
                }
            }
            if(!complete)throw new InvalidOperationException("VALIDATION_CLEANUP_UNCONFIRMED",failure);
        }
    }
}

