// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    internal interface IPipeRequest : IDisposable
    {
        bool Ready(int milliseconds);
        int End();
        void Cancel();
    }
    internal interface IPipeDriver
    {
        IPipeRequest Begin(bool write, byte[] buffer, int count);
        void Close();
    }

    // One operation per handle. Timed-out/partial transfers poison the channel:
    // never retry a possibly delivered frame. Completion, not CancelIoEx's
    // return value, determines when buffers/handles may be released.
    internal sealed class BoundedPipe
    {
        internal const int MaximumTransferMilliseconds = 8500;
        private static readonly HashSet<BoundedPipe> roots = new HashSet<BoundedPipe>();
        private readonly object gate = new object();
        private readonly IPipeDriver driver;
        private IPipeRequest pending;
        private bool inCall, poisoned, closed, ended;
        internal BoundedPipe(IPipeDriver value) { driver = value; }
        internal bool Pending { get { lock (gate) return pending != null; } }
        internal static int RetainedCount { get { lock (roots) return roots.Count; } }
        private void Release()
        {
            pending.Dispose(); pending = null;
            lock (roots) roots.Remove(this);
        }
        private bool Drain()
        { int completed; Exception failure; return Drain(out completed,out failure); }
        private bool Drain(out int completed, out Exception failure)
        {
            completed=-2; failure=null;
            try { pending.Cancel(); } catch { /* Completion still needs checking. */ }
            try { if (!pending.Ready(500)) return false; } catch { return false; }
            if (!ended) { ended = true; try { completed=pending.End(); } catch(Exception error) { failure=error; } }
            Release(); return true;
        }
        internal int Transfer(bool write, byte[] buffer, int count, int milliseconds)
        { return TransferCore(write, buffer, count, milliseconds, null); }
        internal int ReadStartupReply(byte[] buffer, int count, int milliseconds)
        { return TransferCore(false, buffer, count, milliseconds, null, maximum:WorkerProtocol.StartupMilliseconds); }
        internal int TransferGuarded(byte[] buffer,int count,int milliseconds,Stopwatch original,Action beforeBegin)
        {
            if(original==null || beforeBegin==null)throw new OwnerFailure("GW_PIPE_ARGUMENT");
            return TransferCore(true,buffer,count,milliseconds,null,beforeBegin,original);
        }
        internal int TransferGuarded(bool write,byte[] buffer,int count,int milliseconds,Stopwatch original,Action beforeBegin)
        {
            if(original==null || beforeBegin==null)throw new OwnerFailure("GW_PIPE_ARGUMENT");
            return TransferCore(write,buffer,count,milliseconds,null,beforeBegin,original);
        }
        // One pending byte for the lifetime of the stderr observation. Silence
        // is not an I/O timeout. Cancellation still requires actual completion.
        internal int Observe(WaitHandle stop)
        { return Observe(new byte[1], 1, stop); }
        internal int Observe(byte[] buffer, int count, WaitHandle stop)
        {
            if (stop == null) throw new OwnerFailure("GW_PIPE_ARGUMENT");
            return TransferCore(false, buffer, count, 100, stop);
        }
        private int TransferCore(bool write, byte[] buffer, int count, int milliseconds, WaitHandle observationStop,Action beforeBegin=null,Stopwatch original=null,int maximum=MaximumTransferMilliseconds)
        {
            if (buffer == null || count < 1 || count > 4097 || count > buffer.Length || milliseconds < 1 || milliseconds > maximum)
                throw new OwnerFailure("GW_PIPE_ARGUMENT");
            Stopwatch timer = original??Stopwatch.StartNew(); IPipeRequest request;
            int gateLeft=milliseconds-(int)Math.Min(timer.ElapsedMilliseconds,Int32.MaxValue);
            if(!timer.IsRunning || gateLeft<1 || !Monitor.TryEnter(gate,gateLeft))throw new OwnerFailure("GW_PIPE_TIMEOUT");
            try
            {
                if (closed || poisoned) throw new OwnerFailure("GW_PIPE_CLOSED_OR_POISONED");
                if (inCall || pending != null) throw new OwnerFailure("GW_PIPE_BUSY");
                inCall = true; lock (roots) roots.Add(this);
                try {
                    // The same original age includes queue wait and the final
                    // captured admission check. No IO begins after either dies.
                    if(!timer.IsRunning || timer.ElapsedMilliseconds>=milliseconds)throw new OwnerFailure("GW_PIPE_TIMEOUT");
                    if(beforeBegin!=null)beforeBegin();
                    if(closed || poisoned || !timer.IsRunning || timer.ElapsedMilliseconds>=milliseconds)throw new OwnerFailure("GW_PIPE_TIMEOUT");
                    request = pending = driver.Begin(write, buffer, count); if (request == null) throw new OwnerFailure("GW_PIPE_BEGIN"); ended = false;
                }
                catch(Exception cause) { inCall = false; lock (roots) roots.Remove(this);Monitor.PulseAll(gate);throw new OwnerFailure("GW_PIPE_BEGIN",PipeDiagnostic(cause)); }
            }finally{Monitor.Exit(gate);}
            bool observationCanceled = false;
            try
            {
                if (observationStop == null)
                {
                    int left = milliseconds - (int)Math.Min(timer.ElapsedMilliseconds, Int32.MaxValue);
                    if (left <= 0 || !request.Ready(left) || timer.ElapsedMilliseconds >= milliseconds) throw new OwnerFailure("GW_PIPE_TIMEOUT");
                }
                else
                {
                    while (!request.Ready(100))
                        if (observationStop.WaitOne(0)) { observationCanceled = true; throw new OwnerFailure("GW_PIPE_OBSERVATION_CANCELED"); }
                }
                lock (gate)
                {
                    int completed;
                    // Ready is the managed asynchronous completion boundary.
                    // End must run exactly once even when it reports failure.
                    try { ended = true; completed = request.End(); }
                    finally { Release(); }
                    if (poisoned) throw new OwnerFailure("GW_PIPE_CANCELED");
                    if (completed < 0 || completed > count || (write && completed != count)) throw new OwnerFailure("GW_PIPE_PARTIAL");
                    return completed;
                }
            }
            catch(Exception cause)
            {
                int completed=-2; Exception failure=null;
                lock (gate)
                {
                    poisoned = true;
                    if (pending != null && !Drain(out completed,out failure)) throw new OwnerFailure("GW_PIPE_CANCEL_UNCONFIRMED");
                }
                if (observationCanceled)
                {
                    // Cancellation is only a request. If a read won the race,
                    // preserve its actual byte/EOF rather than erasing output.
                    if(failure==null && completed>=0 && completed<=count) return completed;
                    if(failure is OperationCanceledException || (failure is IOException && (failure.HResult & 0xffff)==995)) return -1;
                }
                throw new OwnerFailure("GW_PIPE_TRANSFER_FAILED",PipeDiagnostic(cause));
            }
            finally { lock (gate) { inCall = false; Monitor.PulseAll(gate); } }
        }
        private static string PipeDiagnostic(Exception cause)
        {
            OwnerFailure known=cause as OwnerFailure;
            switch(known==null?"":known.Message)
            {
                case "GW_PIPE_TIMEOUT": return "GW_PIPE_DEADLINE";
                case "GW_PIPE_PARTIAL": return "GW_PIPE_PARTIAL";
                case "GW_PIPE_CANCELED": return "GW_PIPE_CANCELED";
                case "GW_PROTOCOL_FORWARD_REJECTED": return "GW_PIPE_FORWARD";
                default: return "GW_PIPE_UNKNOWN";
            }
        }
        internal void CancelAndClose()
        {
            lock (gate)
            {
                if (closed) return;
                poisoned = true;
                if (pending != null)
                {
                    try { pending.Cancel(); } catch { }
                    Stopwatch timer = Stopwatch.StartNew();
                    while (inCall)
                    {
                        int left = 1000 - (int)timer.ElapsedMilliseconds;
                        if (left <= 0) throw new OwnerFailure("GW_PIPE_CANCEL_UNCONFIRMED");
                        Monitor.Wait(gate, left);
                    }
                    if (pending != null && !Drain()) throw new OwnerFailure("GW_PIPE_CANCEL_UNCONFIRMED");
                }
                driver.Close(); closed = true;
            }
        }
    }

    // Data-only/fakeable output custody, not native authority. The concrete
    // native wrapper below supplies only its captured typed request fence.
    // No StreamWriter buffer, second frame or retry can outlive a denied reply.
    internal sealed class GatewayHostReplyTransfer:IDisposable
    {
        private static readonly HashSet<GatewayHostReplyTransfer> roots=new HashSet<GatewayHostReplyTransfer>();
        private readonly object reservation=new object(),cleanup=new object();private readonly BoundedPipe pipe;private readonly Action fence;
        private byte[] body,piece;private int used,writing,closing,closed,written;
        internal static int RetainedCount{get{lock(roots)return roots.Count;}}
        internal GatewayHostReplyTransfer(IPipeDriver driver,Action beforeBegin)
        {if(driver==null || beforeBegin==null)throw new OwnerFailure("GW_HOST_REPLY");pipe=new BoundedPipe(driver);fence=beforeBegin;lock(roots)roots.Add(this);}
        private void Check()
        {if(Volatile.Read(ref closing)!=0 || Volatile.Read(ref closed)!=0)throw new OwnerFailure("GW_HOST_REPLY");fence();if(Volatile.Read(ref closing)!=0)throw new OwnerFailure("GW_HOST_REPLY");}
        internal bool Written{get{return Volatile.Read(ref written)!=0;}}
        internal void Write(byte[] line)
        {
            Stopwatch age=Stopwatch.StartNew();lock(reservation){if(used!=0 || closing!=0 || closed!=0)throw new OwnerFailure("GW_HOST_REPLY");used=1;Volatile.Write(ref writing,1);}
            try{
                if(line==null || line.Length<2 || line.Length>262144)throw new OwnerFailure("GW_HOST_REPLY");body=(byte[])line.Clone();
                if(body[body.Length-1]!=10)throw new OwnerFailure("GW_HOST_REPLY");for(int i=0;i<body.Length-1;i++)if(body[i]==0 || body[i]==10 || body[i]==13)throw new OwnerFailure("GW_HOST_REPLY");
                new System.Text.UTF8Encoding(false,true).GetString(body);int offset=0;
                while(offset<body.Length){int count=Math.Min(4096,body.Length-offset);piece=new byte[count];Buffer.BlockCopy(body,offset,piece,0,count);
                    pipe.TransferGuarded(piece,count,5000,age,Check);Array.Clear(piece,0,piece.Length);piece=null;offset+=count;Check();}
                Check();if(!age.IsRunning || age.ElapsedMilliseconds>=5000)throw new OwnerFailure("GW_HOST_REPLY");Volatile.Write(ref written,1);
            }catch{throw new OwnerFailure("GW_HOST_REPLY");}finally{Volatile.Write(ref writing,0);}
        }
        public void Dispose()
        {
            lock(cleanup){if(Volatile.Read(ref closed)!=0)return;Interlocked.Exchange(ref closing,1);
                // Cancel/close the exact actual pipe before disposing any outer
                // handshake writer. Pending bytes stay rooted until End/drain.
                try{pipe.CancelAndClose();}catch{throw new OwnerFailure("GW_HOST_REPLY_CLEANUP");}
                lock(reservation){if(Volatile.Read(ref writing)!=0)throw new OwnerFailure("GW_HOST_REPLY_CLEANUP");
                    if(piece!=null){Array.Clear(piece,0,piece.Length);piece=null;}if(body!=null){Array.Clear(body,0,body.Length);body=null;}
                    Volatile.Write(ref closed,1);lock(roots)roots.Remove(this);}
            }
        }
    }
    // Internal concrete output owner only, constructed by the eventual fixed
    // authenticated helper request. Caller metadata cannot issue a Core claim.
    // Response retention deliberately holds NO NativeClaim.Enter work lease.
    internal sealed class NativeGatewayHostReply:IDisposable
    {
        private readonly GatewayCoreLifetimeChannel channel;private readonly GatewayHostRequestBudget request;private readonly GatewayHostReplyTransfer transfer;private int submitted,complete;
        private NativeGatewayHostReply(NamedPipeServerStream pipe,GatewayCoreLifetimeChannel owner,GatewayHostRequestBudget age)
        {channel=owner;request=age;transfer=new GatewayHostReplyTransfer(new ManagedPipeDriver(pipe,false),Fence);}
        internal static NativeGatewayHostReply Create(NamedPipeServerStream pipe,GatewayCoreLifetimeChannel owner,GatewayHostRequestBudget age)
        {
            if(pipe==null || owner==null || age==null)throw new OwnerFailure("GW_HOST_REPLY");owner.CheckResponse(age);
            if(!pipe.IsConnected || !pipe.CanWrite)throw new OwnerFailure("GW_HOST_REPLY");return new NativeGatewayHostReply(pipe,owner,age);
        }
        private void Fence(){channel.CheckResponse(request);}
        internal void Write(byte[] line)
        {
            if(Interlocked.CompareExchange(ref submitted,1,0)!=0)throw new OwnerFailure("GW_HOST_REPLY");
            try{transfer.Write(line);channel.CompleteRequest(request);Volatile.Write(ref complete,1);}
            catch{channel.AbandonRequest(request);channel.Deny();throw new OwnerFailure("GW_HOST_REPLY");}
        }
        public void Dispose()
        {
            if(Volatile.Read(ref complete)==0){channel.AbandonRequest(request);channel.Deny();}
            try{transfer.Dispose();}catch{channel.Deny();throw;}
        }
    }

    internal sealed class ManagedPipeRequest : IPipeRequest
    {
        private readonly IAsyncResult result;
        private readonly Func<IAsyncResult, int> end;
        private readonly SafePipeHandle handle;
        internal ManagedPipeRequest(IAsyncResult value, Func<IAsyncResult, int> finish, SafePipeHandle pipe)
        { result = value; end = finish; handle = pipe; }
        public bool Ready(int milliseconds) { return result.IsCompleted || result.AsyncWaitHandle.WaitOne(milliseconds); }
        public int End() { return end(result); }
        public void Cancel()
        {
            if (!PipeNative.CancelIoEx(handle, IntPtr.Zero) && Marshal.GetLastWin32Error() != 1168)
                throw new OwnerFailure("GW_PIPE_CANCEL_FAILED");
        }
        public void Dispose() { if (!result.IsCompleted) throw new OwnerFailure("GW_PIPE_CANCEL_UNCONFIRMED"); result.AsyncWaitHandle.Close(); }
    }
    internal sealed class ManagedPipeDriver : IPipeDriver
    {
        private readonly NamedPipeServerStream stream;
        private readonly bool connection;
        internal ManagedPipeDriver(NamedPipeServerStream value, bool connect) { stream = value; connection = connect; }
        public IPipeRequest Begin(bool write, byte[] buffer, int count)
        {
            if (connection)
                return new ManagedPipeRequest(stream.BeginWaitForConnection(null, null), delegate(IAsyncResult result) { stream.EndWaitForConnection(result); return 0; }, stream.SafePipeHandle);
            if (write)
                return new ManagedPipeRequest(stream.BeginWrite(buffer, 0, count, null, null), delegate(IAsyncResult result) { stream.EndWrite(result); return count; }, stream.SafePipeHandle);
            return new ManagedPipeRequest(stream.BeginRead(buffer, 0, count, null, null), stream.EndRead, stream.SafePipeHandle);
        }
        public void Close() { if (!connection) stream.Dispose(); }
    }

    internal static class PipeNative
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern IntPtr CreateNamedPipeW(string name, uint access, uint mode, uint instances, uint outputBytes, uint inputBytes, uint timeout, ref WorkerNative.SecurityAttributes security);
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool CancelIoEx(SafePipeHandle handle, IntPtr overlapped);
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool GetNamedPipeClientProcessId(SafePipeHandle handle, out uint pid);
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool GetNamedPipeServerProcessId(SafePipeHandle handle, out uint pid);
        internal static string Nonce()
        { byte[] bytes = new byte[32]; using (RandomNumberGenerator random = RandomNumberGenerator.Create()) random.GetBytes(bytes); return BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant(); }
    }

    // The child receives a connected synchronous endpoint; only the parent
    // endpoint is overlapped. No remote peers or arbitrary client names/SIDs.
    internal sealed class LocalPipePair
    {
        private static readonly HashSet<LocalPipePair> roots = new HashSet<LocalPipePair>();
        private readonly object gate = new object();
        private NamedPipeServerStream server;
        private NamedPipeClientStream client;
        private BoundedPipe connection;
        internal BoundedPipe Parent { get; private set; }
        private bool closed;
        internal static int RetainedCount { get { lock (roots) return roots.Count; } }
        internal static LocalPipePair Open(bool parentWrites)
        {
            LocalPipePair pair = new LocalPipePair(); lock (roots) roots.Add(pair);
            try { pair.Initialize(parentWrites); return pair; }
            catch { try { pair.Close(); } catch { throw new PipeRecoveryRequired(pair); } throw; }
        }
        private void Initialize(bool parentWrites)
        {
            using (WindowsIdentity impersonated = WindowsIdentity.GetCurrent(true)) if (impersonated != null) throw new OwnerFailure("GW_PIPE_IMPERSONATION");
            string sid; using (WindowsIdentity identity = WindowsIdentity.GetCurrent()) sid = identity.User.Value;
            RawSecurityDescriptor acl = new RawSecurityDescriptor("O:" + sid + "D:P(A;;GA;;;" + sid + ")");
            byte[] bytes = new byte[acl.BinaryLength]; acl.GetBinaryForm(bytes, 0);
            IntPtr descriptor = Marshal.AllocHGlobal(bytes.Length); string name = "HyperWatch-Owner-" + PipeNative.Nonce();
            SafePipeHandle handle = null;
            try
            {
                Marshal.Copy(bytes, 0, descriptor, bytes.Length);
                WorkerNative.SecurityAttributes attributes = new WorkerNative.SecurityAttributes(); attributes.Size = Marshal.SizeOf(typeof(WorkerNative.SecurityAttributes)); attributes.Descriptor = descriptor;
                IntPtr raw = PipeNative.CreateNamedPipeW("\\\\.\\pipe\\" + name, (parentWrites ? 2u : 1u) | 0x40080000, 8, 1, 8192, 8192, 1000, ref attributes);
                if (raw == IntPtr.Zero || raw == new IntPtr(-1)) throw new OwnerFailure("GW_PIPE_CREATE");
                handle = new SafePipeHandle(raw, true);
                server = new NamedPipeServerStream(parentWrites ? PipeDirection.Out : PipeDirection.In, true, false, handle); handle = null;
            }
            finally { if (handle != null) handle.Dispose(); Marshal.FreeHGlobal(descriptor); }
            client = new NamedPipeClientStream(".", name, parentWrites ? PipeDirection.In : PipeDirection.Out, PipeOptions.None, TokenImpersonationLevel.Anonymous);
            client.Connect(1000);
            connection = new BoundedPipe(new ManagedPipeDriver(server, true)); connection.Transfer(false, new byte[1], 1, 1000); connection.CancelAndClose();
            uint clientPid, serverPid;
            using (Process process = Process.GetCurrentProcess())
                if (!PipeNative.GetNamedPipeClientProcessId(server.SafePipeHandle, out clientPid) || !PipeNative.GetNamedPipeServerProcessId(client.SafePipeHandle, out serverPid) ||
                    clientPid != process.Id || serverPid != process.Id) throw new OwnerFailure("GW_PIPE_PEER");
            Parent = new BoundedPipe(new ManagedPipeDriver(server, false));
        }
        internal void DuplicateChild(ref IntPtr duplicate)
        {
            lock (gate)
            {
                if (closed || client == null || duplicate != IntPtr.Zero) throw new OwnerFailure("GW_PIPE_CHILD_CLOSED");
                // Transfer ownership into the caller's field before disposing
                // the original endpoint; a close failure cannot lose a duplicate.
                OwnerNative.Check(WorkerNative.DuplicateHandle(new IntPtr(-1), client.SafePipeHandle.DangerousGetHandle(), new IntPtr(-1), out duplicate, 0, true, 2), "GW_PIPE_DUPLICATE");
                client.Dispose(); client = null;
            }
        }
        // Test-owned endpoint access; native worker code only duplicates it.
        internal Stream TestPeer { get { return client; } }
        internal void Close()
        {
            lock (gate)
            {
            if (closed) return;
            if (connection != null) connection.CancelAndClose();
            if (Parent != null) Parent.CancelAndClose();
            if (client != null) { client.Dispose(); client = null; }
            if (server != null) { server.Dispose(); server = null; }
            closed = true; lock (roots) roots.Remove(this);
            }
        }
    }
    internal sealed class PipeRecoveryRequired : Exception
    {
        internal readonly LocalPipePair Pair;
        internal PipeRecoveryRequired(LocalPipePair pair) : base("GW_PIPE_RECOVERY_REQUIRED") { Pair = pair; }
    }
}
