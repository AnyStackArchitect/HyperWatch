// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using HyperWatch.Processes;
[assembly:System.Reflection.AssemblyVersion("1.3.9.0")]

namespace HyperWatch
{
    public sealed class CollectorProcessResult
    {
        public int ExitCode { get; internal set; }
        public string Output { get; internal set; }
        public string Error { get; internal set; }
    }
    public static class CollectorProcess
    {
        private sealed class Reader : IDisposable
        {
            private readonly Stream stream;
            private readonly int limit;
            private readonly Task<string> pending;
            private string text;
            internal bool Complete { get; private set; }
            internal Reader(Stream value,int maximum)
            {
                stream=value;limit=maximum;
                pending=Task.Factory.StartNew<string>(Read,CancellationToken.None,TaskCreationOptions.LongRunning,TaskScheduler.Default);
            }
            private string Read()
            {
                byte[] buffer=new byte[8192];
                using(var output=new MemoryStream()){
                    for(;;){
                        int count=stream.Read(buffer,0,buffer.Length);
                        if(count==0)return new UTF8Encoding(false,true).GetString(output.ToArray());
                        if(output.Length+count>limit)throw new InvalidOperationException("Collector worker output limit exceeded.");
                        output.Write(buffer,0,count);
                    }
                }
            }
            internal bool Poll()
            {
                if(Complete || !pending.IsCompleted)return false;
                text=pending.GetAwaiter().GetResult();Complete=true;return true;
            }
            internal string Text() { if(!Complete)throw new InvalidOperationException("Collector worker drain incomplete.");return text; }
            public void Dispose()
            {
                stream.Dispose();
                try{if(!pending.Wait(1000))throw new InvalidOperationException("Collector worker drain cleanup unconfirmed.");}
                catch(AggregateException){/* The operation already retains its finite failure. */}
            }
        }
        private static async Task WriteRequest(Stream stream,string input)
        {
            byte[] bytes=new UTF8Encoding(false,true).GetBytes(input);
            await stream.WriteAsync(bytes,0,bytes.Length).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);
        }
        private static bool DisposeResource(IDisposable resource,ref Exception failure)
        {
            if(resource==null)return true;
            try{resource.Dispose();return true;}
            catch(Exception error){if(failure==null)failure=error;return false;}
        }
        public static CollectorProcessResult Run(string executable,string arguments,string directory,string input,int timeoutMilliseconds)
        { return Run(executable,arguments,directory,input,timeoutMilliseconds,CancellationToken.None); }
        public static CollectorProcessResult Run(string executable,string arguments,string directory,string input,int timeoutMilliseconds,CancellationToken cancellation)
        {
            if(timeoutMilliseconds<1 || timeoutMilliseconds>615000 || Encoding.UTF8.GetByteCount(input)>1048576)throw new ArgumentException("Collector worker budget is invalid.");
            Stopwatch age=Stopwatch.StartNew();OwnedProcess process=null;Reader stdout=null,stderr=null;Exception operationFailure=null;
            try
            {
                cancellation.ThrowIfCancellationRequested();
                process=OwnedProcess.StartPipes(executable,arguments,directory);
                stdout=new Reader(process.StandardOutput,25165824);
                stderr=new Reader(process.StandardError,1048576);
                Task write=WriteRequest(process.StandardInput,input);bool inputClosed=false;
                for(;;)
                {
                    cancellation.ThrowIfCancellationRequested();
                    if(age.ElapsedMilliseconds>=timeoutMilliseconds)throw new TimeoutException("Collector worker timed out.");
                    bool progress=stdout.Poll();progress=stderr.Poll() || progress;
                    if(!inputClosed && write.IsCompleted){write.GetAwaiter().GetResult();process.StandardInput.Close();inputClosed=true;}
                    if(inputClosed && process.HasExited && stdout.Complete && stderr.Complete)
                        return new CollectorProcessResult{ExitCode=process.ExitCode,Output=stdout.Text(),Error=stderr.Text()};
                    if(!progress)Thread.Sleep(1);
                }
            }
            catch(Exception error){operationFailure=error;throw;}
            finally
            {
                bool confirmed=true;Exception cleanupFailure=null;
                try{if(process!=null)confirmed=process.Cleanup(1000);}
                catch(Exception error){confirmed=false;cleanupFailure=error;}
                finally{
                    // A failed reader must not skip the remaining reader or
                    // the final owned job/process handle release.
                    if(!DisposeResource(stdout,ref cleanupFailure))confirmed=false;
                    if(!DisposeResource(stderr,ref cleanupFailure))confirmed=false;
                    if(!DisposeResource(process,ref cleanupFailure))confirmed=false;
                }
                if(!confirmed)throw new InvalidOperationException("Collector worker cleanup unconfirmed.",operationFailure??cleanupFailure);
            }
        }
    }
}
