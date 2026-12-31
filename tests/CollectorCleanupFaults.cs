// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Threading;

namespace HyperWatch.Processes
{
    // Fault injection for the real CollectorProcess.Run cleanup path. No child
    // is launched; real job/handle cleanup is tested by the companion fixture.
    public sealed class OwnedProcess : IDisposable
    {
        internal static int Faults;
        internal static bool Running, CleanupThrows;
        internal static int Disposals;
        internal static FaultStream Output, Error;
        public Stream StandardInput { get; private set; }
        public Stream StandardOutput { get { return Output; } }
        public Stream StandardError { get { return Error; } }
        public bool HasExited { get { return !Running; } }
        public int ExitCode { get { return 0; } }
        public static OwnedProcess StartPipes(string executable,string arguments,string directory)
        {
            Output=new FaultStream((Faults&1)!=0);Error=new FaultStream((Faults&2)!=0);
            return new OwnedProcess{StandardInput=new MemoryStream()};
        }
        public bool Cleanup(int milliseconds)
        {
            if(CleanupThrows)throw new IOException("HOSTILE_CLEANUP_DETAIL");
            return (Faults&8)==0;
        }
        public void Dispose()
        {
            Disposals++;StandardInput.Dispose();
            if((Faults&4)!=0)throw new IOException("HOSTILE_PROCESS_DETAIL");
        }
        internal sealed class FaultStream : MemoryStream
        {
            private readonly bool fail;
            internal int Disposals;
            internal FaultStream(bool value){fail=value;}
            protected override void Dispose(bool disposing)
            {
                Disposals++;base.Dispose(disposing);
                if(fail)throw new IOException("HOSTILE_STREAM_DETAIL");
            }
        }
    }
}

internal static class CollectorCleanupFaults
{
    private static void Check(int faults,bool timeout,bool cleanupThrows)
    {
        HyperWatch.Processes.OwnedProcess.Faults=faults;
        HyperWatch.Processes.OwnedProcess.Running=timeout;
        HyperWatch.Processes.OwnedProcess.CleanupThrows=cleanupThrows;
        HyperWatch.Processes.OwnedProcess.Disposals=0;
        Exception failure=null;
        try{HyperWatch.CollectorProcess.Run("unused","unused","unused","{}",timeout?100:3000,CancellationToken.None);}
        catch(Exception error){failure=error;}
        if(HyperWatch.Processes.OwnedProcess.Output.Disposals!=1 ||
           HyperWatch.Processes.OwnedProcess.Error.Disposals!=1 ||
           HyperWatch.Processes.OwnedProcess.Disposals!=1)
            throw new Exception("Cleanup skipped a later resource");
        if(faults==0 && !cleanupThrows){
            if(timeout ? !(failure is TimeoutException) : failure!=null)throw new Exception("Original operation outcome changed");
        }else{
            if(!(failure is InvalidOperationException) || failure.Message!="Collector worker cleanup unconfirmed.")
                throw new Exception("Cleanup failure lacks finite classification");
            if(timeout && !(failure.InnerException is TimeoutException))throw new Exception("Primary timeout was lost");
            if(failure.Message.Contains("HOSTILE"))throw new Exception("Raw cleanup detail escaped");
        }
    }
    public static int Main()
    {
        try{
            Check(0,false,false);Check(1,false,false);Check(2,false,false);
            Check(3,false,false);Check(4,false,false);Check(8,false,false);
            Check(3,true,false);Check(0,true,false);Check(0,true,true);
            Console.WriteLine("PASS_COLLECTOR_CLEANUP_FAULTS_9");return 0;
        }catch(Exception error){Console.Error.WriteLine(error.Message);return 1;}
    }
}
