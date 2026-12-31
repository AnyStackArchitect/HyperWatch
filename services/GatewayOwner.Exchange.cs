// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
namespace HyperWatch.GatewayOwner
{
    // An operation-wide age, created before source/input acquisition. This
    // transport has no authority to launch, configure or initialize anything.
    internal sealed class GatewayExchangeDeadline
    {
        // Native package checks and suspended-process setup share this original
        // parent budget. The configuration child's API budget remains 5 seconds.
        internal const int ConfigurationParentMilliseconds=30000;
        // The Linux initializer has its own shorter window of one minute.
        // Preparation, a cold WSL boot and reply validation share this window.
        // A busy server needed more than 30 seconds to boot WSL.
        // Verified shutdown also includes up to three 15-second WSL controls
        // and 65 seconds of owner-process retirement, plus native close work.
        // Both windows use the same original elapsed clock; neither renews it.
        internal const int InitializationResponseMilliseconds=120000;
        internal const int InitializationParentMilliseconds=300000;
        private readonly Func<long> elapsed;private readonly int maximum;private long last;
        private readonly GatewayExchangeDeadline completionParent;
        internal int MaximumMilliseconds{get{return maximum;}}
        internal GatewayExchangeDeadline(Func<long> clock,int milliseconds):this(clock,milliseconds,null){}
        private GatewayExchangeDeadline(Func<long> clock,int milliseconds,GatewayExchangeDeadline completion)
        {
            // The response window exists only as part of its original parent.
            bool allowed=completion!=null?milliseconds==InitializationResponseMilliseconds:milliseconds==5000 || milliseconds==10000 || milliseconds==ConfigurationParentMilliseconds || milliseconds==InitializationParentMilliseconds;
            if(clock==null || !allowed)throw new OwnerFailure("GW_EXCHANGE_CLOCK");
            elapsed=clock;maximum=milliseconds;completionParent=completion;last=elapsed();if(last<0 || last>=maximum)throw new OwnerFailure("GW_EXCHANGE_CLOCK");
        }
        internal GatewayExchangeDeadline InitializationResponseWindow()
        {if(maximum!=InitializationParentMilliseconds || completionParent!=null)throw new OwnerFailure("GW_EXCHANGE_CLOCK");Remaining();return new GatewayExchangeDeadline(elapsed,InitializationResponseMilliseconds,this);}
        internal bool IsInitializationResponseOf(GatewayExchangeDeadline parent)
        {return completionParent!=null && Object.ReferenceEquals(completionParent,parent);}
        internal bool IsInitializationResponseWindow{get{return completionParent!=null;}}
        internal int CompletionRemaining(){if(completionParent==null)return Remaining();long now=elapsed();if(now<last)throw new OwnerFailure("GW_EXCHANGE_DEADLINE");last=now;return completionParent.Remaining();}
        internal int Remaining(){long now=elapsed();if(now<last || now>=maximum)throw new OwnerFailure("GW_EXCHANGE_DEADLINE");last=now;return maximum-(int)now;}
        internal int TransferRemaining(){return Math.Min(Remaining(),BoundedPipe.MaximumTransferMilliseconds);}
    }
    internal sealed class GatewayExchangeCapture
    {
        private readonly Action forward;private readonly BoundedPipe input;private readonly Drain output,error;private byte[] request;private bool used,closed;
        internal GatewayExchangeCapture(BoundedPipe stdin,BoundedPipe stdout,BoundedPipe stderr,byte[] packet,int maximumReply):this(stdin,stdout,stderr,packet,maximumReply,delegate(Thread thread){thread.Start();}){}
        internal GatewayExchangeCapture(BoundedPipe stdin,BoundedPipe stdout,BoundedPipe stderr,byte[] packet,int maximumReply,Action<Thread> start)
            :this(stdin,stdout,stderr,packet,maximumReply,start,null){}
        internal GatewayExchangeCapture(BoundedPipe stdin,BoundedPipe stdout,BoundedPipe stderr,byte[] packet,int maximumReply,Action<Thread> start,Action finalForward)
        {
            if(stdin==null || stdout==null || stderr==null || packet==null || packet.Length<1 || packet.Length>4097 || (maximumReply!=1024 && maximumReply!=4097) || start==null)throw new OwnerFailure("GW_EXCHANGE_ARGUMENT");
            forward=finalForward;input=stdin;request=(byte[])packet.Clone();output=new Drain(stdout,maximumReply,start);error=new Drain(stderr,0,start);
        }
        internal static GatewayExchangeCapture ForCore(BoundedPipe stdin,BoundedPipe stdout,BoundedPipe stderr,byte[] packet,int maximumReply,GatewayCoreLifetimeChannel.NativeClaim actual)
        {if(actual==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");actual.Check();return new GatewayExchangeCapture(stdin,stdout,stderr,packet,maximumReply,delegate(Thread thread){thread.Start();},actual.Check);}
        private void Fence(GatewayExchangeDeadline age){age.Remaining();if(forward!=null)forward();age.Remaining();}
        internal byte[] Collect(GatewayExchangeDeadline age,Func<int,uint> wait,Func<uint> exit)
        {
            if(used || closed || age==null || wait==null || exit==null)throw new OwnerFailure("GW_EXCHANGE_USED");used=true;
            Fence(age);output.Start();error.Start();Fence(age);
            // Both drains are already active before any request byte is sent.
            if(forward==null)input.Transfer(true,request,request.Length,age.TransferRemaining());
            else{
                // Keep the outer exchange's original clock across queue wait.
                // The final callback under the pipe gate is pure: no source
                // reads, owner locks, process creation or PowerShell dispatch.
                System.Diagnostics.Stopwatch transfer=System.Diagnostics.Stopwatch.StartNew();int remaining=age.TransferRemaining();
                input.TransferGuarded(request,request.Length,remaining,transfer,delegate{Fence(age);});
            }
            Fence(age);input.CancelAndClose();Fence(age);
            uint state=wait(age.Remaining());age.Remaining();if(state!=0)throw new OwnerFailure("GW_EXCHANGE_WAIT");
            uint code=exit();age.Remaining();output.Finish(age.Remaining());age.Remaining();error.Finish(age.Remaining());age.Remaining();
            byte[] reply=output.Copy();if(code!=0)throw new OwnerFailure("GW_EXCHANGE_EXIT_"+code.ToString("X8",System.Globalization.CultureInfo.InvariantCulture)+Reason(reply));
            try{Fence(age);return reply;}catch{Array.Clear(reply,0,reply.Length);throw;}
        }
        // The Linux initializer ends a failure with one of its own fixed reason
        // codes. Only that exact shape is recorded, never any other output.
        private static string Reason(byte[] reply)
        {
            Match match=Regex.Match(Encoding.ASCII.GetString(reply),"\\A\\{\"state\":\"initialization-blocked\",\"reason\":\"([a-z0-9]+(?:-[a-z0-9]+)*)\"\\}\\n\\z");
            Array.Clear(reply,0,reply.Length);
            return match.Success && match.Groups[1].Length<=64?"_"+match.Groups[1].Value.Replace('-','_').ToUpperInvariant():"";
        }
        // The retaining process owner must FIRST confirm Windows process/job
        // termination. Failed completion/join keeps this object and its buffers
        // alive for explicit retry; a cancellation request is not completion.
        internal void CancelAndJoin()
        {
            if(closed)return;input.CancelAndClose();output.Close();error.Close();
            Array.Clear(request,0,request.Length);request=null;closed=true;
        }
        private sealed class Drain
        {
            private readonly BoundedPipe pipe;private readonly int limit;private readonly byte[] bytes;private readonly Action<Thread> start;
            private readonly ManualResetEvent cancel=new ManualResetEvent(false);private Thread thread;
            private readonly byte[] readBuffer=new byte[4097];private int length;private bool eof,failed,closed;
            internal Drain(BoundedPipe actual,int maximum,Action<Thread> begin){pipe=actual;limit=maximum;bytes=new byte[maximum+1];start=begin;}
            internal void Start()
            {
                if(thread!=null || closed)throw new OwnerFailure("GW_EXCHANGE_DRAIN_USED");thread=new Thread(Read);thread.IsBackground=true;thread.Name="HyperWatch finite owner exchange";
                try{start(thread);if((thread.ThreadState & ThreadState.Unstarted)!=0)throw new OwnerFailure("GW_EXCHANGE_DRAIN_UNSTARTED");}catch{failed=true;throw new OwnerFailure("GW_EXCHANGE_DRAIN_START");}
            }
            private void Read()
            {
                try
                {
                    for(;;)
                    {
                        int count=pipe.Observe(readBuffer,Math.Min(readBuffer.Length,limit-length+1),cancel);
                        if(count<0)return;if(count==0){eof=true;return;}
                        if(count>limit-length)throw new OwnerFailure("GW_EXCHANGE_OUTPUT_LIMIT");
                        Buffer.BlockCopy(readBuffer,0,bytes,length,count);length+=count;
                    }
                }
                catch{failed=true;}
                finally
                {
                    // A failed cancellation can still own a pending read. The
                    // pipe itself roots that buffer; never wipe it prematurely.
                    if(!pipe.Pending)Array.Clear(readBuffer,0,readBuffer.Length);
                }
            }
            internal void Finish(int milliseconds){if(thread==null || milliseconds<1 || !thread.Join(milliseconds) || failed || !eof)throw new OwnerFailure("GW_EXCHANGE_OUTPUT_UNCONFIRMED");}
            internal byte[] Copy(){if(!eof || failed || closed)throw new OwnerFailure("GW_EXCHANGE_OUTPUT_UNCONFIRMED");byte[] result=new byte[length];Buffer.BlockCopy(bytes,0,result,0,length);return result;}
            internal void Close()
            {
                if(closed)return;cancel.Set();pipe.CancelAndClose();if(thread!=null && (thread.ThreadState & ThreadState.Unstarted)==0 && !thread.Join(2000))throw new OwnerFailure("GW_EXCHANGE_JOIN_UNCONFIRMED");
                Array.Clear(readBuffer,0,readBuffer.Length);Array.Clear(bytes,0,bytes.Length);cancel.Dispose();closed=true;
            }
        }
    }
}
