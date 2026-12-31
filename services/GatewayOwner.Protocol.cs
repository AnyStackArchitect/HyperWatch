// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace HyperWatch.GatewayOwner
{
    // Historical acknowledgement of this session's exact start exchange only.
    // It confers neither gateway readiness nor independent Linux stop proof.
    internal sealed class WorkerStartupReceipt
    {
        internal readonly OwnerBinding Binding;
        internal readonly string Session, WebCertificateSha256;
        internal WorkerStartupReceipt(OwnerBinding binding, string session, string webCertificateSha256)
        {
            if(binding==null || !Regex.IsMatch(session ?? "", "\\A[0-9a-f]{64}\\z")
                    || !Regex.IsMatch(webCertificateSha256 ?? "", "\\A[0-9a-f]{64}\\z")) throw new OwnerFailure("GW_STARTUP_RECEIPT");
            Binding=binding; Session=session; WebCertificateSha256=webCertificateSha256;
        }
    }

    internal sealed class WorkerProtocol
    {
        internal const long MaxSequence = 9007199254740991L;
        // The first reply includes cold WSL launch and Linux supervisor startup. On a
        // server without a free processor that alone took more than 45 seconds.
        internal const int StartupMilliseconds = 120000;
        internal const int LeaseMilliseconds = 10000;
        // A heartbeat is due every two seconds, so this is the rest of the lease.
        private const int HeartbeatExchangeMilliseconds = 8000;
        private readonly OwnerBinding binding;
        internal readonly string Session;
        private string state = "new", webCertificateSha256;
        private long sent, acknowledged = -1, statusSequence, deadline, lastClock, sentAt;
        internal string State { get { return state; } }
        internal bool LinuxStopProven { get { return false; } }
        internal WorkerStartupReceipt StartupReceipt()
        {
            if(state!="running" || sent!=0 || acknowledged!=0 || statusSequence!=1) throw new OwnerFailure("GW_STARTUP_NOT_ACKNOWLEDGED");
            return new WorkerStartupReceipt(binding,Session,webCertificateSha256);
        }
        internal WorkerProtocol(OwnerBinding owner) : this(owner, PipeNative.Nonce()) { }
        internal WorkerProtocol(OwnerBinding owner, string nonce)
        { if (owner == null || !Regex.IsMatch(nonce ?? "", "\\A[0-9a-f]{64}\\z")) throw new OwnerFailure("GW_PROTOCOL_BINDING"); binding = owner; Session = nonce; }
        private void Clock(long now)
        {
            if (now < 0 || now < lastClock || now > Int64.MaxValue - StartupMilliseconds || (state != "new" && now >= deadline)) Reject();
            lastClock = now;
        }
        private void Reject() { state = "faulted"; throw new OwnerFailure("GW_PROTOCOL_REJECTED"); }
        internal void Fail() { state = "faulted"; }
        private byte[] Bytes(string value) { byte[] bytes = Encoding.UTF8.GetBytes(value); if (bytes.Length > 4096) Reject(); return bytes; }
        internal byte[] Start(long now)
        {
            if (state != "new") Reject(); Clock(now); sentAt = now; deadline = now + StartupMilliseconds; state = "starting";
            return Bytes("{\"bundleSha256\":\"" + binding.BundleSha256 + "\",\"installationId\":\"" + binding.InstallationId + "\",\"operation\":\"start\",\"session\":\"" + Session +
                "\",\"sourceCommit\":\"" + binding.SourceCommit + "\",\"sourceTree\":\"" + binding.SourceTree + "\",\"windowsOwnerSid\":\"" + binding.OwnerSid + "\"}");
        }
        internal byte[] Next(string operation, long now)
        {
            if (state != "running" || acknowledged != sent || (operation != "heartbeat" && operation != "stop") || sent >= MaxSequence - 1) Reject();
            Clock(now); sent++; sentAt = now;
            // Validate the existing lease before granting a single stop reply
            // window. Python accepts stop under that same live lease.
            if (operation == "stop") { deadline = now + LeaseMilliseconds; state = "stopping"; }
            return Bytes("{\"operation\":\"" + operation + "\",\"sequence\":" + sent.ToString(CultureInfo.InvariantCulture) + ",\"session\":\"" + Session + "\"}");
        }
        // One budget across the write and reply. A brief scheduling stall may
        // delay I/O, but it cannot extend the previous lease or replay a frame.
        internal int HeartbeatRemaining(long now)
        {
            if(state!="running" || acknowledged==sent)Reject();
            Clock(now);
            long remaining=Math.Min(deadline,sentAt+HeartbeatExchangeMilliseconds)-now;
            if(remaining<=0)throw new OwnerFailure("GW_PIPE_DEADLINE");
            return (int)remaining;
        }
        internal void Accept(byte[] raw, long now)
        {
            try
            {
                if (state == "new" || state == "faulted" || state == "stopped" || raw == null || raw.Length == 0 || raw.Length > 4096) Reject();
                if(state=="running")HeartbeatRemaining(now);else Clock(now);
                string text = new UTF8Encoding(false, true).GetString(raw);
                // Canonical ASCII JSON only. Fixed full shape/order prevents
                // duplicate keys, ignored extras, escapes and ambiguous numbers.
                string prefix = "{\"bundleSha256\":\"" + binding.BundleSha256 + "\",\"controlSequence\":";
                string middle = ",\"gatewayVerified\":false,\"guestSessionVerified\":false,\"installationId\":\"" + binding.InstallationId +
                    "\",\"kind\":\"managed-gateway-supervisor\",\"packageVersion\":\"1.3.7\",\"schemaVersion\":9,\"session\":\"" + Session +
                    "\",\"sourceCommit\":\"" + binding.SourceCommit + "\",\"sourceTree\":\"" + binding.SourceTree + "\",\"state\":\"";
                string suffix = ",\"windowsOwnerSid\":\"" + binding.OwnerSid + "\"}";
                Match match = Regex.Match(text, "\\A" + Regex.Escape(prefix) + "(0|[1-9][0-9]{0,15})" + Regex.Escape(middle) +
                    "(running-unverified|lease-ack|stopped)\",\"statusSequence\":([1-9][0-9]{0,15}),\"webCertificateSha256\":\"([0-9a-f]{64})\"" + Regex.Escape(suffix) + "\\z");
                long control = 0, status = 0;
                if (!match.Success || !Int64.TryParse(match.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out control) ||
                    !Int64.TryParse(match.Groups[3].Value, NumberStyles.None, CultureInfo.InvariantCulture, out status) || control != sent || status != statusSequence + 1 || status > MaxSequence || acknowledged == sent) Reject();
                string expected = state == "starting" ? "running-unverified" : state == "stopping" ? "stopped" : "lease-ack";
                if (match.Groups[2].Value != expected) Reject();
                // The first acknowledged worker supplies the actual retained web
                // certificate digest. Every later status must bind the same leaf.
                // This receipt is historical custody, never TLS/readiness proof.
                string incomingPin=match.Groups[4].Value;
                if(webCertificateSha256!=null && incomingPin!=webCertificateSha256) Reject();
                webCertificateSha256=incomingPin;
                statusSequence = status; acknowledged = sent;
                deadline = (state == "starting" ? now : sentAt) + LeaseMilliseconds;
                state = expected == "stopped" ? "stopped" : "running";
            }
            catch { state = "faulted"; throw new OwnerFailure("GW_PROTOCOL_REJECTED"); }
        }
    }

    internal sealed class FramedPipe
    {
        private readonly BoundedPipe pipe;
        private byte[] remainder = new byte[0];
        private bool failed;
        internal FramedPipe(BoundedPipe value) { pipe = value; }
        internal void Write(byte[] frame, int timeout,Action forward=null)
        {
            try
            {
                if (failed || frame == null || frame.Length == 0 || frame.Length > 4096 || Array.IndexOf(frame, (byte)10) >= 0 || Array.IndexOf(frame, (byte)13) >= 0) throw new OwnerFailure("GW_FRAME_SIZE");
                Stopwatch age=Stopwatch.StartNew();
                byte[] bytes = new byte[frame.Length + 1]; Buffer.BlockCopy(frame, 0, bytes, 0, frame.Length); bytes[frame.Length] = 10;
                if(timeout<1 || timeout>BoundedPipe.MaximumTransferMilliseconds)throw new OwnerFailure("GW_FRAME_TIMEOUT");
                if(forward!=null)pipe.TransferGuarded(bytes,bytes.Length,timeout,age,forward);
                else{
                    long left=timeout-age.ElapsedMilliseconds;if(left<1)throw new OwnerFailure("GW_FRAME_TIMEOUT");
                    pipe.Transfer(true,bytes,bytes.Length,(int)left);
                }
                if(forward!=null)forward();if(age.ElapsedMilliseconds>=timeout)throw new OwnerFailure("GW_FRAME_TIMEOUT");
            }
            catch { failed = true; throw; }
        }
        internal byte[] Read(int timeout, bool startupReply=false)
        {
            try { if (failed) throw new OwnerFailure("GW_FRAME_FAILED"); return ReadCore(timeout,startupReply); }
            catch { failed = true; throw; }
        }
        private byte[] ReadCore(int timeout,bool startupReply)
        {
            int maximum=startupReply?WorkerProtocol.StartupMilliseconds:BoundedPipe.MaximumTransferMilliseconds;
            if (timeout < 1 || timeout > maximum) throw new OwnerFailure("GW_FRAME_TIMEOUT");
            Stopwatch timer = Stopwatch.StartNew();
            using (MemoryStream frame = new MemoryStream())
            {
                for (;;)
                {
                    if (timer.ElapsedMilliseconds >= timeout) throw new OwnerFailure("GW_FRAME_TIMEOUT");
                    byte[] chunk = remainder; remainder = new byte[0];
                    if (chunk.Length == 0)
                    {
                        int left = timeout - (int)timer.ElapsedMilliseconds;
                        if (left <= 0) throw new OwnerFailure("GW_FRAME_TIMEOUT");
                        byte[] buffer = new byte[512];
                        int count = startupReply?pipe.ReadStartupReply(buffer,buffer.Length,left):pipe.Transfer(false,buffer,buffer.Length,left);
                        if (count == 0) throw new OwnerFailure("GW_FRAME_EOF");
                        chunk = new byte[count]; Buffer.BlockCopy(buffer, 0, chunk, 0, count);
                    }
                    for (int index = 0; index < chunk.Length; index++)
                    {
                        if (chunk[index] == 10)
                        {
                            if (timer.ElapsedMilliseconds >= timeout) throw new OwnerFailure("GW_FRAME_TIMEOUT");
                            if (frame.Length == 0) throw new OwnerFailure("GW_FRAME_EMPTY");
                            remainder = new byte[chunk.Length - index - 1]; Buffer.BlockCopy(chunk, index + 1, remainder, 0, remainder.Length); return frame.ToArray();
                        }
                        if (chunk[index] == 13 || frame.Length >= 4096) throw new OwnerFailure("GW_FRAME_SIZE");
                        frame.WriteByte(chunk[index]);
                    }
                }
            }
        }
    }

    // Synchronous bounded exchanges for the future HostHelper lease scheduler.
    // No readiness/guest-control claim and no independent Linux stop proof.
    internal sealed class WorkerConversation
    {
        private readonly object gate = new object();
        private readonly WorkerProtocol protocol;
        private readonly FramedPipe input, output;
        private readonly Func<long> clock;private readonly Action forward;private readonly Action<GatewayWorkerStartupPhase> startupDiagnostic;
        internal WorkerConversation(WorkerProtocol binding, BoundedPipe stdin, BoundedPipe stdout, Func<long> monotonic,Action forwardFence=null,Action<GatewayWorkerStartupPhase> diagnostic=null)
        { protocol = binding; input = new FramedPipe(stdin); output = new FramedPipe(stdout); clock = monotonic;forward=forwardFence;startupDiagnostic=diagnostic; }
        private void TraceStartup(GatewayWorkerStartupPhase phase)
        {try{if(startupDiagnostic!=null)startupDiagnostic(phase);}catch{} }
        private void Forward(){if(forward!=null)forward();}
        internal WorkerStartupReceipt StartupReceipt() { lock(gate){Forward();WorkerStartupReceipt receipt=protocol.StartupReceipt();Forward();return receipt;} }
        internal void Exchange(string operation)
        {
            lock (gate)
            {
                string stage="FORWARD";
                try
                {
                    bool safetyStop=operation=="stop";if(!safetyStop)Forward();
                    bool heartbeat=operation=="heartbeat";
                    stage="CLOCK";
                    long sentAt=clock();
                    stage="COMMAND";
                    byte[] frame = operation == "start" ? protocol.Start(sentAt) : protocol.Next(operation, sentAt);
                    // Stop reports follow 2s TERM grace and at most two 3s
                    // reaps. The independent source-bound lease still applies.
                    // Autonomous start/heartbeat must carry their captured
                    // admission to the actual write, not a thread-local lookup.
                    // The fixed safety stop remains usable after forward death.
                    stage="WRITE";
                    int writeMilliseconds=heartbeat?protocol.HeartbeatRemaining(clock()):1000;
                    input.Write(frame,writeMilliseconds,safetyStop?null:(Action)delegate{try{Forward();}catch{throw new OwnerFailure("GW_PROTOCOL_FORWARD_REJECTED");}});
                    if(operation=="start")TraceStartup(GatewayWorkerStartupPhase.StartWritten);
                    int replyMilliseconds=BoundedPipe.MaximumTransferMilliseconds;
                    bool starting=operation=="start";
                    if(starting)
                    {
                        TraceStartup(GatewayWorkerStartupPhase.ReplyReadBeginning);
                        // Windows can wait for WSL to boot before Linux accepts
                        // start. Charge write time to the fixed startup window.
                        stage="CLOCK";long now=clock();
                        if(now<sentAt || now>=sentAt+WorkerProtocol.StartupMilliseconds)throw new OwnerFailure("GW_PROTOCOL_REJECTED","GW_PIPE_DEADLINE");
                        replyMilliseconds=(int)(sentAt+WorkerProtocol.StartupMilliseconds-now);
                    }
                    stage="READ";
                    if(heartbeat)replyMilliseconds=protocol.HeartbeatRemaining(clock());
                    byte[] reply=output.Read(replyMilliseconds,starting);
                    if(operation=="start")TraceStartup(GatewayWorkerStartupPhase.ReplyReadCompleted);
                    stage="FORWARD";if(!safetyStop)Forward();
                    stage="FRAME";protocol.Accept(reply,clock());
                    stage="FORWARD";if(!safetyStop)Forward();
                }
                catch(Exception cause) {
                    string diagnostic=Diagnostic(stage,cause);
                    if(operation=="start" && diagnostic=="GW_PROTOCOL_READ_DEADLINE")TraceStartup(GatewayWorkerStartupPhase.ReplyReadDeadline);
                    protocol.Fail(); throw new OwnerFailure("GW_PROTOCOL_TRANSPORT_FAILED",diagnostic);
                }
            }
        }
        private static string Diagnostic(string stage,Exception cause)
        {
            string reason="UNKNOWN";OwnerFailure known=cause as OwnerFailure;
            if(stage=="FORWARD")return "GW_PROTOCOL_FORWARD_FENCE";
            if(known!=null)
            {
                switch(known.DiagnosticCode??known.Message)
                {
                    case "GW_PIPE_DEADLINE": case "GW_FRAME_TIMEOUT": reason="DEADLINE";break;
                    case "GW_FRAME_EOF": reason="EOF";break;
                    case "GW_PIPE_FORWARD": case "GW_PROTOCOL_FORWARD_REJECTED": return "GW_PROTOCOL_FORWARD_FENCE";
                    case "GW_PROTOCOL_REJECTED": reason="REJECTED";break;
                    case "GW_FRAME_SIZE": case "GW_FRAME_EMPTY": reason="FRAME";break;
                    case "GW_PIPE_PARTIAL": reason="PARTIAL";break;
                    case "GW_PIPE_CANCEL_UNCONFIRMED": reason="CANCEL_UNCONFIRMED";break;
                    case "GW_PIPE_CANCELED": reason="CANCELED";break;
                }
            }
            // Both operands come from fixed local labels, never exception text.
            return "GW_PROTOCOL_"+stage+"_"+reason;
        }
    }

    // Finite wire policy only: no launch, registration, storage or stop authority.
    // The caller owns/clears the returned secret frame and must send it on a
    // private pipe with exactly one appended LF, then close writers for EOF.
    // Start itself returns JSON bytes without LF. An ACK is not readiness.
    internal enum GatewayInitializationRejection {None,State,ClockFailure,ClockInvalid,Deadline,OutputShape,ChildFailure,ResponseMismatch,Internal}
    internal sealed class GatewayInitializationExchange : IDisposable
    {
        internal sealed class Receipt
        {
            internal readonly OwnerBinding Binding;
            internal readonly string OperationId,KeyGeneration,Nonce;
            internal Receipt(OwnerBinding binding,string operation,string generation,string nonce)
            {Binding=binding;OperationId=operation;KeyGeneration=generation;Nonce=nonce;}
        }
        private readonly object gate=new object();
        private readonly OwnerBinding binding;
        private readonly string operation,generation,nonce,installation;
        private readonly Func<long> clock;
        private readonly GatewayExchangeDeadline originalParent;
        private byte[] key;
        private long last=-1,deadline;
        private string state="new";
        private GatewayInitializationRejection rejection;
        internal GatewayInitializationRejection Rejection {get{lock(gate)return rejection;}}
        private OwnerFailure Reject(GatewayInitializationRejection reason)
        {rejection=reason;return new OwnerFailure("GW_INITIALIZE_REJECTED");}
        private void RecordRejection()
        {
            if(rejection==GatewayInitializationRejection.None)rejection=GatewayInitializationRejection.Internal;
            // Only a fixed category is recorded. Never record wire bytes, key
            // material, exception text or secret-derived comparison offsets.
            GatewayNativeEvidence.WriteFailure("initialize-response",new OwnerFailure("GW_INITIALIZE_"+rejection.ToString().ToUpperInvariant()));
        }
        internal string State {get{lock(gate)return state;}}
        private static void Uuid(string value)
        {
            Guid parsed;
            if(!Guid.TryParseExact(value,"D",out parsed) || parsed.ToString("D")!=value || value[14]!='4' || "89ab".IndexOf(value[19])<0)
                throw new OwnerFailure("GW_INITIALIZE_ARGUMENT");
        }
        internal GatewayInitializationExchange(GatewayRecord intent,byte[] expectedKey,string keyGeneration,string sessionNonce,Func<long> monotonic,GatewayExchangeDeadline parent=null)
        {
            if(intent==null || expectedKey==null || expectedKey.Length!=16 || monotonic==null ||
                (parent!=null && !parent.IsInitializationResponseWindow))throw new OwnerFailure("GW_INITIALIZE_ARGUMENT");
            intent=new GatewayImportInputPlan(intent).Record;Uuid(intent.OperationId);Uuid(keyGeneration);
            if(!Regex.IsMatch(sessionNonce??"","\\A[0-9a-f]{64}\\z"))throw new OwnerFailure("GW_INITIALIZE_ARGUMENT");
            int nonzero=0;foreach(byte item in expectedKey)nonzero|=item;if(nonzero==0)throw new OwnerFailure("GW_INITIALIZE_ARGUMENT");
            binding=intent.Binding();operation=intent.OperationId;generation=keyGeneration;nonce=sessionNonce;clock=monotonic;originalParent=parent;
            installation="{\"bundleSha256\":\""+binding.BundleSha256+"\",\"formatVersion\":1,\"installationId\":\""+binding.InstallationId+
                "\",\"packageVersion\":\"1.3.7\",\"runGid\":10001,\"runUid\":10001,\"schemaVersion\":9,\"sourceCommit\":\""+binding.SourceCommit+
                "\",\"sourceTree\":\""+binding.SourceTree+"\",\"windowsOwnerSid\":\""+binding.OwnerSid+"\"}";
            key=(byte[])expectedKey.Clone();
        }
        private long Clock()
        {
            long now;try{now=clock();}catch{throw Reject(GatewayInitializationRejection.ClockFailure);}
            if(now<0 || now<last || now>Int64.MaxValue-10000)throw Reject(GatewayInitializationRejection.ClockInvalid);
            // A cold WSL boot precedes initialize_main's independent Linux
            // ten-second window. Production retains the already-running Windows
            // response window (GatewayExchangeDeadline) across preparation, boot and reply
            // validation. Verified teardown uses its linked original parent.
            // Never create or renew either clock when the reply arrives.
            if(originalParent!=null){try{originalParent.Remaining();}catch{throw Reject(GatewayInitializationRejection.Deadline);}}
            else if(state=="awaiting" && now>=deadline)throw Reject(GatewayInitializationRejection.Deadline);
            last=now;return now;
        }
        private void ClearKey(){if(key!=null){Array.Clear(key,0,key.Length);key=null;}}
        internal byte[] Start()
        {
            lock(gate)
            {
                byte[] frame=null;
                try
                {
                    rejection=GatewayInitializationRejection.None;
                    if(state!="new")throw Reject(GatewayInitializationRejection.State);deadline=Clock()+10000;state="awaiting";
                    byte[] prefix=Encoding.ASCII.GetBytes("{\"installation\":"+installation+",\"keyGeneration\":\""+generation+"\",\"nonce\":\""+nonce+
                        "\",\"operation\":\"initialize\",\"operationId\":\""+operation+"\",\"secretKey\":\"");
                    byte[] suffix=Encoding.ASCII.GetBytes("\"}");frame=new byte[prefix.Length+32+suffix.Length];Buffer.BlockCopy(prefix,0,frame,0,prefix.Length);
                    const string hex="0123456789abcdef";
                    for(int i=0;i<16;i++){frame[prefix.Length+i*2]=(byte)hex[key[i]>>4];frame[prefix.Length+i*2+1]=(byte)hex[key[i]&15];}
                    Buffer.BlockCopy(suffix,0,frame,prefix.Length+32,suffix.Length);if(frame.Length>4096)throw new OwnerFailure("GW_INITIALIZE_REJECTED");Clock();return frame;
                }
                catch{if(frame!=null)Array.Clear(frame,0,frame.Length);ClearKey();state="faulted";RecordRejection();throw new OwnerFailure("GW_INITIALIZE_REJECTED");}
            }
        }
        internal Receipt Accept(byte[] completeOutput,uint exitCode,bool hasErrorOutput)
        {
            lock(gate)
            {
                try
                {
                    rejection=GatewayInitializationRejection.None;
                    if(state!="awaiting")throw Reject(GatewayInitializationRejection.State);
                    if(completeOutput==null || completeOutput.Length==0 || completeOutput.Length>4097)throw Reject(GatewayInitializationRejection.OutputShape);
                    if(exitCode!=0 || hasErrorOutput)throw Reject(GatewayInitializationRejection.ChildFailure);Clock();
                    byte[] purpose=Encoding.ASCII.GetBytes(String.Join("\0",new string[]{"HyperWatch-1.3.7-initialize",nonce,operation,generation,
                        binding.InstallationId,binding.SourceCommit,binding.SourceTree,binding.BundleSha256,binding.OwnerSid}));
                    byte[] digest;using(System.Security.Cryptography.HMACSHA256 hmac=new System.Security.Cryptography.HMACSHA256(key))digest=hmac.ComputeHash(purpose);
                    string proof=BitConverter.ToString(digest).Replace("-","").ToLowerInvariant();
                    byte[] expected=Encoding.ASCII.GetBytes("{\"formatVersion\":1,\"gatewayVerified\":false,\"guestSessionVerified\":false,\"installation\":"+installation+
                        ",\"keyGeneration\":\""+generation+"\",\"keyProof\":\""+proof+"\",\"nonce\":\""+nonce+"\",\"operationId\":\""+operation+
                        "\",\"packageVersion\":\"1.3.7\",\"schemaVersion\":9,\"state\":\"initialized-unverified\"}\n");
                    // Length is public. Compare every equal-length byte without
                    // an early return on secret-derived proof differences.
                    int difference=completeOutput.Length^expected.Length;
                    if(difference==0)for(int i=0;i<expected.Length;i++)difference|=completeOutput[i]^expected[i];
                    Clock();if(difference!=0)throw Reject(GatewayInitializationRejection.ResponseMismatch);
                    state="accepted";return new Receipt(binding,operation,generation,nonce);
                }
                catch{ClearKey();state="faulted";RecordRejection();throw new OwnerFailure("GW_INITIALIZE_REJECTED");}
                finally{ClearKey();}
            }
        }
        public void Dispose(){lock(gate){ClearKey();state="closed";}}
    }

}
