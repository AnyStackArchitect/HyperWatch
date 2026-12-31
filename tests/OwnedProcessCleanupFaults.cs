// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using HyperWatch.Processes;

internal static class OwnedProcessCleanupFaults
{
    [DllImport("kernel32.dll",SetLastError=true)]private static extern bool GetHandleInformation(IntPtr handle,out uint flags);
    private sealed class FaultStream : Stream
    {
        private readonly Stream inner;
        private readonly bool fail;
        internal int Disposals;
        internal FaultStream(Stream value,bool poison){inner=value;fail=poison;}
        public override bool CanRead {get{return inner.CanRead;}}
        public override bool CanWrite {get{return inner.CanWrite;}}
        public override bool CanSeek {get{return false;}}
        public override long Length {get{throw new NotSupportedException();}}
        public override long Position {get{throw new NotSupportedException();}set{throw new NotSupportedException();}}
        public override void Flush(){inner.Flush();}
        public override int Read(byte[] b,int o,int c){return inner.Read(b,o,c);}
        public override void Write(byte[] b,int o,int c){inner.Write(b,o,c);}
        public override long Seek(long o,SeekOrigin s){throw new NotSupportedException();}
        public override void SetLength(long value){throw new NotSupportedException();}
        protected override void Dispose(bool disposing)
        {
            Disposals++;inner.Dispose();
            if(fail)throw new IOException("HOSTILE_STREAM_DETAIL");
        }
    }
    private static void Set(OwnedProcess child,string name,Stream stream)
    {typeof(OwnedProcess).GetProperty(name).GetSetMethod(true).Invoke(child,new object[]{stream});}
    private static IntPtr Handle(OwnedProcess child,string name)
    {return (IntPtr)typeof(OwnedProcess).GetField(name,BindingFlags.Instance|BindingFlags.NonPublic).GetValue(child);}
    private static void Check(string node,string directory,int mask)
    {
        OwnedProcess child=OwnedProcess.StartPipes(node,"-e \"setInterval(()=>{},1000)\"",directory);
        Stream input=child.StandardInput,output=child.StandardOutput,error=child.StandardError;
        FaultStream a=new FaultStream(input,(mask&1)!=0),b=new FaultStream(output,(mask&2)!=0),c=new FaultStream(error,(mask&4)!=0);
        IntPtr job=Handle(child,"job"),process=Handle(child,"process");
        try{
            Set(child,"StandardInput",a);Set(child,"StandardOutput",b);Set(child,"StandardError",c);
            Exception failure=null;try{child.Dispose();}catch(Exception problem){failure=problem;}
            if(a.Disposals!=1 || b.Disposals!=1 || c.Disposals!=1)throw new Exception("OwnedProcess skipped a later stream");
            if(Handle(child,"job")!=IntPtr.Zero || Handle(child,"process")!=IntPtr.Zero)throw new Exception("Raw handles were retained");
            uint flags;
            if(GetHandleInformation(job,out flags) || Marshal.GetLastWin32Error()!=6)throw new Exception("Job handle remains open");
            if(GetHandleInformation(process,out flags) || Marshal.GetLastWin32Error()!=6)throw new Exception("Process handle remains open");
            if(!(failure is InvalidOperationException) || failure.Message!="VALIDATION_CLEANUP_UNCONFIRMED")throw new Exception("Cleanup failure classification changed");
            try{using(Process observed=Process.GetProcessById(child.Id)){if(!observed.WaitForExit(1000))throw new Exception("Owned child survived cleanup");}}
            catch(ArgumentException){/* PID is already absent. */}
        }finally{
            // Restore the actual owned streams so even the old broken source
            // can close every remaining resource after a failing assertion.
            Set(child,"StandardInput",input);Set(child,"StandardOutput",output);Set(child,"StandardError",error);
            input.Dispose();output.Dispose();error.Dispose();child.Dispose();
        }
    }
    public static int Main(string[] args)
    {
        try{
            foreach(int mask in new int[]{1,2,4,7})Check(args[0],args[1],mask);
            Console.WriteLine("PASS_OWNED_PROCESS_CLEANUP_FAULTS_4");return 0;
        }catch(Exception error){Console.Error.WriteLine(error.Message);return 1;}
    }
}
