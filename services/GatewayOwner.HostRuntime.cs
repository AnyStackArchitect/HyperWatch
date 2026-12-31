// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Text.RegularExpressions;
using System.Text;
using System.Globalization;
using System.Threading;
using System.Security.Cryptography;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    internal enum GatewayNativeStage {CoreAuthenticated=1,InstalledSelectionAccepted=2,BundleVerificationBeginning=3,BundleVerified=4,RuntimeStarted=5,OwnerClosed=6,OwnerRemoved=7}
    internal enum GatewayWorkerStartupPhase {ResumeEntered,ResumeReturned,StartWritten,ReplyReadBeginning,ReplyReadCompleted,ReplyReadDeadline}
    // Bounded operational evidence only. Never includes an authorization
    // receipt, Core nonce, helper epoch, credential, path or target. Logging
    // failure changes neither native authority nor cleanup obligations.
    internal static class GatewayNativeEvidence
    {
        [ThreadStatic] private static Guid currentAudit;
        private sealed class Scope:IDisposable
        {
            private readonly Guid previous;private bool closed;
            internal Scope(Guid audit){previous=currentAudit;currentAudit=audit;}
            public void Dispose(){if(!closed){closed=true;currentAudit=previous;}}
        }
        internal static IDisposable Begin(Guid audit){return new Scope(audit);}
        internal static Guid CurrentAudit {get{return currentAudit;}}
        // Fixed phase and capped monotonic age only. Neither this observation nor
        // its audit identifier is a launch, deadline or recovery capability.
        internal static string FormatWorkerStartupPhase(GatewayWorkerStartupPhase phase,long elapsedMilliseconds,Guid audit,GatewayBuildIdentity build,int process)
        {
            if(!Enum.IsDefined(typeof(GatewayWorkerStartupPhase),phase) || elapsedMilliseconds<0 || elapsedMilliseconds>660000 || audit==Guid.Empty || build==null || process<1)throw new OwnerFailure("GW_NATIVE_EVIDENCE_FIELDS");
            return "HW_GATEWAY_WORKER_PHASE|1.3.9|9|"+build.Commit+"|"+build.Tree+"|"+process.ToString(CultureInfo.InvariantCulture)+"|"+audit.ToString("D")+"|"+phase.ToString()+"|elapsedMsCapped="+elapsedMilliseconds.ToString(CultureInfo.InvariantCulture);
        }
        internal static void WriteWorkerStartupPhase(GatewayWorkerStartupPhase phase,long elapsedMilliseconds,Guid audit)
        {
            try{if(audit==Guid.Empty || !EventLog.SourceExists("Application"))return;
                using(Process process=Process.GetCurrentProcess())EventLog.WriteEntry("Application",FormatWorkerStartupPhase(phase,Math.Min(660000,elapsedMilliseconds),audit,GatewayBuildIdentity.Current(),process.Id),EventLogEntryType.Information,1371);
            }catch{} // Diagnostic failure never changes protocol or closure.
        }
        internal static string Format(GatewayNativeStage stage,Guid audit,GatewayBuildIdentity build,int process)
        {
            if(!Enum.IsDefined(typeof(GatewayNativeStage),stage) || audit==Guid.Empty || build==null || process<1)throw new OwnerFailure("GW_NATIVE_EVIDENCE_FIELDS");
            return "HW_GATEWAY_NATIVE|1.3.9|9|"+build.Commit+"|"+build.Tree+"|"+process.ToString(System.Globalization.CultureInfo.InvariantCulture)+"|"+audit.ToString("D")+"|"+stage.ToString();
        }
        internal static void Write(GatewayNativeStage stage){Write(stage,currentAudit);}
        internal static void Write(GatewayNativeStage stage,Guid audit)
        {
            try{if(audit==Guid.Empty || !EventLog.SourceExists("Application"))return;
                using(Process process=Process.GetCurrentProcess())EventLog.WriteEntry("Application",Format(stage,audit,GatewayBuildIdentity.Current(),process.Id),EventLogEntryType.Information,1360+(int)stage);
            }catch{} // Diagnostic uncertainty is not a successful qualification.
        }
        internal static string FormatFailure(string phase,Exception failure,Guid audit,GatewayBuildIdentity build,int process)
        {
            if(failure==null || !Regex.IsMatch(phase??"","\\A[a-z][a-z-]{0,31}\\z") || audit==Guid.Empty || build==null || process<1)throw new OwnerFailure("GW_NATIVE_EVIDENCE_FIELDS");
            string code=FailureCode(failure);
            return "HW_GATEWAY_FAILURE|1.3.9|9|"+build.Commit+"|"+build.Tree+"|"+process.ToString(CultureInfo.InvariantCulture)+"|"+audit.ToString("D")+"|"+phase+"|"+code;
        }
        internal static string FailureCode(Exception failure)
                {
            // Bounded diagnostic traversal grants no cleanup/start authority.
            for(int depth=0;failure!=null && depth<16;depth++,failure=failure.InnerException)
                if(failure is OwnerFailure)return Regex.IsMatch(failure.Message??"","\\AGW_[A-Z0-9_]{1,96}\\z")?failure.Message:"GW_NATIVE_FAILURE_UNCLASSIFIED";
            return "GW_NATIVE_FAILURE_UNCLASSIFIED";
        }
        internal static string RequestFailurePhase(string operation)
        {
            switch(operation){case "GatewayRuntimeInstall":return "runtime-install";case "GatewayRuntimeOpen":return "runtime-open";case "GatewayRuntimeStart":return "runtime-start";default:return "runtime-request";}
        }
        internal static string FormatCommandFailure(string phase,WslControlResult result,Guid audit,GatewayBuildIdentity build,int process)
        {
            if(!Regex.IsMatch(phase??"","\\A[a-z][a-z-]{0,31}\\z") || audit==Guid.Empty || build==null || process<1)throw new OwnerFailure("GW_NATIVE_EVIDENCE_FIELDS");
            int output=result==null || result.Output==null?-1:result.Output.Length;
            return "HW_GATEWAY_COMMAND_FAILURE|1.3.9|9|"+build.Commit+"|"+build.Tree+"|"+process.ToString(CultureInfo.InvariantCulture)+"|"+audit.ToString("D")+"|"+phase+
                "|exit="+(result==null?"unknown":result.ExitCode.ToString(CultureInfo.InvariantCulture))+
                "|stdoutBytes="+output.ToString(CultureInfo.InvariantCulture)+"|stderrBytes="+(result==null?-1:result.ErrorByteCount).ToString(CultureInfo.InvariantCulture)+
                "|stdoutOdd="+(output<0?-1:(output&1)).ToString(CultureInfo.InvariantCulture);
        }
        internal static void WriteCommandFailure(string phase,WslControlResult result)
        {
            try{if(currentAudit==Guid.Empty || !EventLog.SourceExists("Application"))return;
                using(Process process=Process.GetCurrentProcess())EventLog.WriteEntry("Application",FormatCommandFailure(phase,result,currentAudit,GatewayBuildIdentity.Current(),process.Id),EventLogEntryType.Error,1369);
            }catch{} // Numeric diagnostics grant no authority and cannot mask failure.
        }
        internal static void WriteFailure(string phase,Exception failure)
        {WriteFailure(phase,failure,currentAudit);}
        internal static void WriteFailure(string phase,Exception failure,Guid audit)
        {
            try{if(audit==Guid.Empty || !EventLog.SourceExists("Application"))return;
                using(Process process=Process.GetCurrentProcess())EventLog.WriteEntry("Application",FormatFailure(phase,failure,audit,GatewayBuildIdentity.Current(),process.Id),EventLogEntryType.Error,1368);
            }catch{} // Fixed diagnostic codes never become native authority.
        }
    }
    // Source/offline protocol primitive for the future retained Core lifetime
    // channel. A live protocol is NOT native/installation/pipe authority.
    // The actual channel must retain this instance and bind its exact epoch
    // into every native forward fence before installed activation is possible.
    internal sealed class GatewayCoreProtocol
    {
        internal const long MaximumSequence=9007199254740991L;
        private readonly object gate=new object();
        private readonly Func<long> clock;
        private readonly Func<bool> running;
        private readonly Func<string> nonce;
        private readonly string prefix;
        private long last=-1,sentAt,deadline,sent=-1,acknowledged=-1;
        private string state="new";
        private string challengeNonce;
        private bool confirmedSent;
        private long acceptedDeadline;private int acceptedLease;
        internal bool HasAcceptedLease {get{return Volatile.Read(ref acceptedLease)!=0;}}
        internal long AcceptedDeadline {get{return Interlocked.Read(ref acceptedDeadline);}}
        private int dead;
        internal GatewayCoreProtocol(GatewayBuildIdentity build,string coreNonce,string helperEpoch,Func<long> monotonic,Func<bool> active,Func<string> freshNonce)
        {
            try {
                if(build==null || monotonic==null || active==null || freshNonce==null)throw new OwnerFailure("GW_CORE_LIFETIME_PROTOCOL");
                GatewayHostBuildPolicy.Arguments(build.Commit,build.Tree);
                GatewayBundleManifest.Digest(coreNonce);GatewayBundleManifest.Digest(helperEpoch);
                prefix="HWGCL1|1.3.7|9|"+build.Commit+"|"+build.Tree+"|"+coreNonce+"|"+helperEpoch+"|";
                clock=monotonic;running=active;nonce=freshNonce;
            }catch {throw new OwnerFailure("GW_CORE_LIFETIME_PROTOCOL");}
        }
        internal bool Revoked {get{return Volatile.Read(ref dead)!=0;}}
        // Does not wait for owner/native locks, I/O, callbacks or cleanup.
        // Later healthy frames can never clear this latch.
        internal bool Revoke(){return Interlocked.Exchange(ref dead,1)==0;}
        private void CheckLatch(){if(Revoked)throw new OwnerFailure("GW_CORE_LIFETIME_PROTOCOL");}
        private long Now()
        {
            CheckLatch();bool active=running();long now=clock();CheckLatch();
            if(!active || now<0 || now<last || now>Int64.MaxValue-10000 || (state!="new" && now>=deadline))
                throw new OwnerFailure("GW_CORE_LIFETIME_PROTOCOL");
            last=now;return now;
        }
        private byte[] Frame(string kind)
        {return Encoding.ASCII.GetBytes(prefix+challengeNonce+"|"+sent.ToString(CultureInfo.InvariantCulture)+"|"+kind);}
        internal byte[] Challenge()
        {
            try {CheckLatch();lock(gate){
                long now=Now();
                if(state=="new") {sent=0;deadline=now+10000;state="starting";}
                else {
                    if(state!="live" || acknowledged!=sent || sent>=MaximumSequence-1 || now-sentAt<2000)
                        throw new OwnerFailure("GW_CORE_LIFETIME_PROTOCOL");
                    sent++;
                }
                // The concrete channel must supply its private CSPRNG. Fresh
                // challenges prevent prequeued predictable future ACKs from
                // keeping a dead/hung Core apparently alive.
                sentAt=now;confirmedSent=false;string fresh=nonce();GatewayBundleManifest.Digest(fresh);
                if(fresh==challengeNonce)throw new OwnerFailure("GW_CORE_LIFETIME_PROTOCOL");
                challengeNonce=fresh;byte[] result=Frame("CHALLENGE");Now();CheckLatch();return result;
            }}catch {Revoke();throw new OwnerFailure("GW_CORE_LIFETIME_PROTOCOL");}
        }
        internal void ConfirmSent()
        {
            try {CheckLatch();lock(gate){Now();if(sent<0 || acknowledged==sent || confirmedSent)throw new OwnerFailure("GW_CORE_LIFETIME_PROTOCOL");Now();confirmedSent=true;CheckLatch();}}
            catch {Revoke();throw new OwnerFailure("GW_CORE_LIFETIME_PROTOCOL");}
        }
        internal void Accept(byte[] frame)
        {
            try {CheckLatch();lock(gate){
                Now();
                if((state!="starting" && state!="live") || !confirmedSent || acknowledged==sent || frame==null || frame.Length>512 ||
                    !GatewayImportAttemptLog.Equal(frame,Frame("ACK")))throw new OwnerFailure("GW_CORE_LIFETIME_PROTOCOL");
                // Receipt latency never extends the corresponding send lease.
                Now();deadline=sentAt+10000;acknowledged=sent;state="live";CheckLatch();
                Interlocked.Exchange(ref acceptedDeadline,deadline);Volatile.Write(ref acceptedLease,1);CheckLatch();
            }}catch {Revoke();throw new OwnerFailure("GW_CORE_LIFETIME_PROTOCOL");}
        }
        internal void AssertLive()
        {
            try {CheckLatch();lock(gate){Now();if(state!="live")throw new OwnerFailure("GW_CORE_LIFETIME_PROTOCOL");Now();CheckLatch();}}
            catch {Revoke();throw new OwnerFailure("GW_CORE_LIFETIME_PROTOCOL");}
        }
    }
    // Fixed-purpose wire authentication only. The concrete channel supplies
    // the protected helper key and independently compiled source identity.
    // No caller-selected purpose, endpoint or arbitrary signing API exists.
    internal sealed class GatewayCoreAuthentication
    {
        private readonly GatewayBuildIdentity build;
        private readonly string helperEpoch;
        private int used;
        internal string CoreNonce {get;private set;}
        internal GatewayCoreAuthentication(GatewayBuildIdentity source,string epoch)
        {
            try{if(source==null)throw new Exception();GatewayHostBuildPolicy.Arguments(source.Commit,source.Tree);GatewayBundleManifest.Digest(epoch);build=source;helperEpoch=epoch;}
            catch{throw new OwnerFailure("GW_CORE_LIFETIME_AUTH");}
        }
        internal byte[] Accept(byte[] frame,byte[] key)
        {
            try{
                if(Interlocked.Exchange(ref used,1)!=0 || frame==null || frame.Length<1 || frame.Length>512 || key==null || key.Length!=32)throw new Exception();
                for(int i=0;i<frame.Length;i++)if(frame[i]<32 || frame[i]>126)throw new Exception();
                string prefix="HWGCLAUTH1|1.3.7|9|"+build.Commit+"|"+build.Tree+"|";
                string text=Encoding.ASCII.GetString(frame);
                if(text.Length!=prefix.Length+64 || !text.StartsWith(prefix,StringComparison.Ordinal))throw new Exception();
                string core=text.Substring(prefix.Length);GatewayBundleManifest.Digest(core);
                string proof;
                using(HMACSHA256 mac=new HMACSHA256(key))proof=Convert.ToBase64String(mac.ComputeHash(Encoding.ASCII.GetBytes(
                    "HyperWatch-Gateway-CoreLifetime-auth-v1|1.3.7|9|"+build.Commit+"|"+build.Tree+"|"+core+"|"+helperEpoch)));
                byte[] result=Encoding.ASCII.GetBytes("HWGCLAUTH1|"+helperEpoch+"|"+proof);CoreNonce=core;return result;
            }catch{throw new OwnerFailure("GW_CORE_LIFETIME_AUTH");}
        }
    }
    // Nonblocking epoch observation. A watchdog must not wait for the protocol
    // monitor (or any native/owner lock) to publish irreversible loss. A stale
    // published lease can only shorten permission, never extend it.
    internal sealed class GatewayCoreEpoch
    {
        private readonly GatewayCoreProtocol protocol;
        private readonly Func<long> clock;
        private readonly long started;
        private long last;private int initialConfirmed,confirming;
        internal GatewayCoreEpoch(GatewayCoreProtocol actual,Func<long> monotonic)
        {
            if(actual==null || monotonic==null)throw new OwnerFailure("GW_CORE_LIFETIME_EPOCH");
            protocol=actual;clock=monotonic;
            try{started=clock();if(started<0 || started>Int64.MaxValue-10000)throw new Exception();last=started;}
            catch{protocol.Revoke();throw new OwnerFailure("GW_CORE_LIFETIME_EPOCH");}
        }
        internal bool Revoked {get{return protocol.Revoked;}}
        internal void Revoke(){protocol.Revoke();}
        private long Time()
        {
            if(Revoked)throw new Exception();long previous=Interlocked.Read(ref last),now=clock();
            if(now<previous || now<0 || now>Int64.MaxValue-10000)throw new Exception();
            // Atomic maximum prevents concurrent observers from rolling the
            // shared clock backwards. No monitor acquisition occurs.
            while(now>previous){long changed=Interlocked.CompareExchange(ref last,now,previous);if(changed==previous)break;previous=changed;}
            if(Revoked)throw new Exception();return now;
        }
        private void Check(long now,bool requireLive)
        {
            bool confirmed=Volatile.Read(ref initialConfirmed)!=0;
            if((!confirmed && (requireLive || now-started>=5000)) ||
                (confirmed && (!protocol.HasAcceptedLease || now>=protocol.AcceptedDeadline)) || Revoked)throw new Exception();
        }
        private void Observe(bool requireLive)
        {
            try{Check(Time(),requireLive);Check(Time(),requireLive);}
            catch{Revoke();throw new OwnerFailure("GW_CORE_LIFETIME_EPOCH");}
        }
        // The concrete channel calls this only after actual first ACK receipt
        // and the protocol's successful Accept, before any native effect.
        internal void ConfirmInitial()
        {
            try{
                if(Interlocked.Exchange(ref confirming,1)!=0)throw new Exception();
                long now=Time();if(now-started>=5000 || !protocol.HasAcceptedLease || now>=protocol.AcceptedDeadline)throw new Exception();
                now=Time();if(now-started>=5000 || now>=protocol.AcceptedDeadline)throw new Exception();
                now=Time();if(now-started>=5000 || now>=protocol.AcceptedDeadline)throw new Exception();
                // All callbacks and deadline work precede publication. Only a
                // nonblocking irreversible-latch check follows this write.
                Volatile.Write(ref initialConfirmed,1);if(Revoked)throw new Exception();
            }catch{Revoke();throw new OwnerFailure("GW_CORE_LIFETIME_EPOCH");}
        }
        internal void Watch(){Observe(false);}
        internal void AssertLive(){Observe(true);}
    }

    // Inert until Open. The eventual retained channel assigns this instance
    // BEFORE Open, and owns it until all asynchronous I/O is actually drained.
    // This fixed endpoint alone is not a native gateway lifetime capability.
    internal sealed class GatewayCoreLifetimePipe:IDisposable
    {
        internal const int CoreAccess=0x0012019f;
        internal const uint ServerAccess=3u|0x40080000u,ServerMode=8,ServerInstances=1;
        // An exchange starts two seconds into the ten-second lease and may take the
        // rest of it. The caller passes what is left.
        internal const int MaximumMilliseconds=8000;
        private readonly object operations=new object();private GatewayCoreLifetimeChannel owner;
        private SafePipeHandle handle;private NamedPipeServerStream server;
        private BoundedPipe connection,traffic;private bool begun,closed,inOperation;
        private int poisoned,closing;private byte[] remainder=new byte[0];
        internal GatewayCoreLifetimePipe(){}
        internal void BindOwner(GatewayCoreLifetimeChannel actual)
        {if(actual==null || Interlocked.CompareExchange(ref owner,actual,null)!=null)throw new OwnerFailure("GW_CORE_LIFETIME_PIPE");}
        private void Check(){if(closed || Volatile.Read(ref closing)!=0 || Volatile.Read(ref poisoned)!=0)throw new OwnerFailure("GW_CORE_LIFETIME_PIPE");GatewayCoreLifetimeChannel actual=owner;if(actual!=null)actual.CheckPipe();}
        private static int Remaining(Stopwatch clock,int maximum)
        {long left=maximum-clock.ElapsedMilliseconds;if(!clock.IsRunning || left<1 || left>MaximumMilliseconds)throw new OwnerFailure("GW_CORE_LIFETIME_PIPE_DEADLINE");return (int)left;}
        private int LiveRemaining(Stopwatch clock,int maximum){Check();Remaining(clock,maximum);Check();return Remaining(clock,maximum);}
        private T Operation<T>(int milliseconds,Func<Stopwatch,T> action)
        {
            Stopwatch age=Stopwatch.StartNew();bool entered=false;
            try{
                Check();if(milliseconds<1 || milliseconds>MaximumMilliseconds)throw new OwnerFailure("GW_CORE_LIFETIME_PIPE");
                if(!Monitor.TryEnter(operations,LiveRemaining(age,milliseconds)))throw new OwnerFailure("GW_CORE_LIFETIME_PIPE_DEADLINE");entered=true;
                LiveRemaining(age,milliseconds);if(inOperation)throw new OwnerFailure("GW_CORE_LIFETIME_PIPE");inOperation=true;
                try{T result=action(age);LiveRemaining(age,milliseconds);return result;}finally{inOperation=false;}
            }catch{Interlocked.Exchange(ref poisoned,1);throw;}
            finally{if(entered)Monitor.Exit(operations);}
        }
        internal void Open(){Operation<int>(5000,OpenCore);}
        private int OpenCore(Stopwatch age)
        {
            if(begun || owner==null)throw new OwnerFailure("GW_CORE_LIFETIME_PIPE");begun=true;
            new NativeOwnerPlatform().AssertHelper();GatewayBuildIdentity.Current();
            string core=((SecurityIdentifier)new NTAccount("NT SERVICE","HyperWatchCore").Translate(typeof(SecurityIdentifier))).Value;
            // Pinned Node/libuv opens with GENERIC_READ|GENERIC_WRITE, whose
            // mapping includes FILE_CREATE_PIPE_INSTANCE. This bit is allowed
            // ONLY for the trusted Core service SID. First-instance + max-one
            // refuse preexisting/concurrent servers; no epoch reconnect exists.
            RawSecurityDescriptor acl=new RawSecurityDescriptor("O:SYG:SYD:P(D;;GA;;;NU)(A;;0x"+CoreAccess.ToString("x8",CultureInfo.InvariantCulture)+";;;"+core+")");
            byte[] bytes=new byte[acl.BinaryLength];acl.GetBinaryForm(bytes,0);IntPtr descriptor=Marshal.AllocHGlobal(bytes.Length);
            try{
                Marshal.Copy(bytes,0,descriptor,bytes.Length);
                WorkerNative.SecurityAttributes attributes=new WorkerNative.SecurityAttributes();attributes.Size=Marshal.SizeOf(typeof(WorkerNative.SecurityAttributes));attributes.Descriptor=descriptor;
                LiveRemaining(age,5000);
                IntPtr raw=PipeNative.CreateNamedPipeW("\\\\.\\pipe\\HyperWatchGatewayCoreLifetime",ServerAccess,ServerMode,ServerInstances,1024,1024,1000,ref attributes);
                if(raw==IntPtr.Zero || raw==new IntPtr(-1))throw new OwnerFailure("GW_CORE_LIFETIME_PIPE");
                handle=new SafePipeHandle(raw,true);server=new NamedPipeServerStream(PipeDirection.InOut,true,false,handle);
                connection=new BoundedPipe(new ManagedPipeDriver(server,true));return 0;
            }finally{Marshal.FreeHGlobal(descriptor);}
        }
        internal void Connect(int milliseconds)
        {Operation<int>(milliseconds,delegate(Stopwatch age){
            if(connection==null || traffic!=null)throw new OwnerFailure("GW_CORE_LIFETIME_PIPE");
            connection.TransferGuarded(false,new byte[1],1,milliseconds,age,Check);LiveRemaining(age,milliseconds);
            connection.CancelAndClose();connection=null;LiveRemaining(age,milliseconds);traffic=new BoundedPipe(new ManagedPipeDriver(server,false));return 0;
        });}
        internal byte[] ReadFrame(int milliseconds)
        {return Operation<byte[]>(milliseconds,delegate(Stopwatch age){
            if(traffic==null)throw new OwnerFailure("GW_CORE_LIFETIME_PIPE");
            for(;;){
                LiveRemaining(age,milliseconds);int newline=Array.IndexOf(remainder,(byte)10);
                if(newline>=0){
                    if(newline<1 || newline>512)throw new OwnerFailure("GW_CORE_LIFETIME_PIPE_FRAME");
                    byte[] frame=new byte[newline],rest=new byte[remainder.Length-newline-1];Array.Copy(remainder,frame,newline);Array.Copy(remainder,newline+1,rest,0,rest.Length);
                    if(Array.IndexOf(frame,(byte)13)>=0)throw new OwnerFailure("GW_CORE_LIFETIME_PIPE_FRAME");remainder=rest;return frame;
                }
                if(remainder.Length>512)throw new OwnerFailure("GW_CORE_LIFETIME_PIPE_FRAME");
                byte[] buffer=new byte[513];int count=traffic.TransferGuarded(false,buffer,buffer.Length,milliseconds,age,Check);LiveRemaining(age,milliseconds);
                if(count<1 || remainder.Length+count>1026)throw new OwnerFailure("GW_CORE_LIFETIME_PIPE_FRAME");
                byte[] combined=new byte[remainder.Length+count];Array.Copy(remainder,combined,remainder.Length);Array.Copy(buffer,0,combined,remainder.Length,count);remainder=combined;
            }
        });}
        internal void WriteFrame(byte[] frame,int milliseconds)
        {Operation<int>(milliseconds,delegate(Stopwatch age){
            if(traffic==null || frame==null || frame.Length<1 || frame.Length>512 || Array.IndexOf(frame,(byte)10)>=0 || Array.IndexOf(frame,(byte)13)>=0)throw new OwnerFailure("GW_CORE_LIFETIME_PIPE_FRAME");
            byte[] bytes=new byte[frame.Length+1];Array.Copy(frame,bytes,frame.Length);bytes[bytes.Length-1]=10;
            traffic.TransferGuarded(true,bytes,bytes.Length,milliseconds,age,Check);return 0;
        });}
        public void Dispose()
        {
            // Publish irreversible denial before waiting for any operation or
            // native I/O. A racing successful completion must fail its final fence.
            Interlocked.Exchange(ref closing,1);Interlocked.Exchange(ref poisoned,1);Stopwatch age=Stopwatch.StartNew();
            if(!Monitor.TryEnter(operations,Remaining(age,5000)))throw new OwnerFailure("GW_CORE_LIFETIME_PIPE_CLEANUP");
            try{
                if(closed)return;if(inOperation)throw new OwnerFailure("GW_CORE_LIFETIME_PIPE_CLEANUP");bool complete=true;
                try{if(connection!=null){connection.CancelAndClose();connection=null;}}catch{complete=false;}
                try{if(traffic!=null){traffic.CancelAndClose();traffic=null;}}catch{complete=false;}
                if(!complete)throw new OwnerFailure("GW_CORE_LIFETIME_PIPE_CLEANUP");
                Remaining(age,5000);if(server!=null){server.Dispose();server=null;}if(handle!=null){handle.Dispose();handle=null;}
                Remaining(age,5000);remainder=new byte[0];closed=true;
            }finally{Monitor.Exit(operations);}
        }
    }
    internal static class GatewayHostBuildPolicy
    {
        internal static void Arguments(string commit,string tree)
        {if(!Regex.IsMatch(commit??"","\\A[0-9a-f]{40}\\z") || !Regex.IsMatch(tree??"","\\A[0-9a-f]{40}\\z"))throw new OwnerFailure("GW_HOST_EXPECTED_BUILD");}
        internal static void Assert(string commit,string tree,GatewayBuildIdentity actual)
        {Arguments(commit,tree);if(actual==null || actual.Commit!=commit || actual.Tree!=tree)throw new OwnerFailure("GW_HOST_EXPECTED_BUILD");}
    }
    // Private authenticated Core IPC response only. Never browser/status data.
    // Construction is internal and every use must revalidate its retained ID.
    public sealed class GatewayHostGrantReceipt
    {
        public string GrantId {get;private set;}
        public string InstallationId {get;private set;}
        public string SourceCommit {get;private set;}
        public string SourceTree {get;private set;}
        public string BundleSha256 {get;private set;}
        public string WorkerSession {get;private set;}
        public string KeyGeneration {get;private set;}
        public string WebCertificateSha256 {get;private set;}
        public string WebAdmission {get;private set;}
        public string EncryptedToken {get;private set;}
        internal GatewayHostGrantReceipt(string id,GatewayTransportGrant grant)
        {
            GrantId=id;InstallationId=grant.Context.Binding.InstallationId;SourceCommit=grant.Context.Binding.SourceCommit;
            SourceTree=grant.Context.Binding.SourceTree;BundleSha256=grant.Context.Binding.BundleSha256;
            WorkerSession=grant.Context.Session;KeyGeneration=grant.Context.KeyGeneration;
            WebCertificateSha256=grant.Context.WebCertificateSha256;WebAdmission=grant.WebAdmission;EncryptedToken=grant.EncryptedToken;
        }
    }
    // Pure sampled deadline state, never a native capability. Terminal CAS
    // prevents a stale watchdog observation of A from expiring a completed A
    // after request B has registered. No callbacks, events, locks or IO here.
    internal sealed class GatewayHostRequestState
    {
        private readonly int limit;private int terminal;
        internal GatewayHostRequestState(int milliseconds)
        {if(milliseconds<1 || milliseconds>660000)throw new OwnerFailure("GW_HOST_REQUEST_DEADLINE");limit=milliseconds;}
        internal int Terminal{get{return Volatile.Read(ref terminal);}}
        internal int Observe(bool running,long elapsed,long utcLeft)
        {
            int actual=Volatile.Read(ref terminal);if(actual==1)return 0;if(actual!=0)throw new OwnerFailure("GW_HOST_REQUEST_DEADLINE");
            long left=elapsed<0 || elapsed>=limit?0:Math.Min((long)limit-elapsed,utcLeft);
            if(!running || left<1){
                actual=Interlocked.CompareExchange(ref terminal,2,0);
                if(actual==1)return 0;throw new OwnerFailure("GW_HOST_REQUEST_DEADLINE");
            }
            actual=Volatile.Read(ref terminal);if(actual==1)return 0;if(actual!=0)throw new OwnerFailure("GW_HOST_REQUEST_DEADLINE");return (int)left;
        }
        internal void Complete(bool running,long elapsed,long utcLeft)
        {if(Observe(running,elapsed,utcLeft)<1 || Interlocked.CompareExchange(ref terminal,1,0)!=0)throw new OwnerFailure("GW_HOST_REQUEST_DEADLINE");}
        internal bool Abandon(){return Interlocked.CompareExchange(ref terminal,3,0)==0;}
    }
    // Concrete original RPC clock only. Caller UTC can shorten the fixed
    // operation maximum; no later heartbeat, gate wait or wall-clock rollback
    // renews it. Construction itself and startup consume this same stopwatch.
    internal sealed class GatewayHostRequestBudget
    {
        // A grant request or a check that runs out of time ends every remote desktop,
        // because its outcome is unknown then. On a server without a free processor
        // either of them can take many seconds. HyperWatch Core pauses the sessions
        // when an answer is late, so waiting longer here does not leave them open.
        internal const int TransportMilliseconds=30000;
        private readonly Stopwatch age;private readonly DateTimeOffset deadline;private readonly GatewayHostRequestState state;internal readonly string Operation;
        private GatewayHostRequestBudget(string operation,string wireDeadline)
        {
            age=Stopwatch.StartNew();Operation=operation;int maximum;
            switch(operation){
                // Startup custody enumerates the complete installed package,
                // including cold filesystem/ACL access. Keep its own fixed cap.
                case "GatewayInstalledAdmission":maximum=30000;break;
                case "GatewayRuntimeInspect":case "GatewayRuntimeDescribe":
                    maximum=5000;break;
                case "GatewayTransportIssue":case "GatewayTransportValidate":maximum=TransportMilliseconds;break;
                case "GatewayRuntimeOpen":case "GatewayRuntimeInstall":case "GatewayRuntimeRemovalOpen":case "GatewayRuntimeRemove":case "GatewayRuntimeStart":case "GatewayRuntimeStop":
                case "GatewayRuntimeClose":case "GatewayRuntimeRecover":case "GatewayRuntimeReconcile":maximum=660000;break;
                default:throw new OwnerFailure("GW_HOST_REQUEST_OPERATION");
            }
            DateTimeOffset parsed;
            if(!DateTimeOffset.TryParseExact(wireDeadline,"yyyy-MM-ddTHH:mm:ss.fffZ",System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal,out parsed))throw new OwnerFailure("GW_HOST_REQUEST_DEADLINE");
            deadline=parsed;long utc=(long)Math.Floor((deadline-DateTimeOffset.UtcNow).TotalMilliseconds);
            if(utc<1 || utc>maximum)throw new OwnerFailure("GW_HOST_REQUEST_DEADLINE");
            // utc was sampled after age began. Adding elapsed would renew the
            // original budget; retaining the shorter value is conservative.
            state=new GatewayHostRequestState((int)utc);CheckActive();
        }
        internal static GatewayHostRequestBudget Create(string operation,string wireDeadline)
        {return new GatewayHostRequestBudget(operation,wireDeadline);}
        internal int Terminal{get{return state.Terminal;}}
        internal void CheckActive(){long utc=UtcLeft();bool running=age.IsRunning;state.Observe(running,age.ElapsedMilliseconds,utc);}
        internal int Remaining(){long utc=UtcLeft();bool running=age.IsRunning;int left=state.Observe(running,age.ElapsedMilliseconds,utc);if(left<1)throw new OwnerFailure("GW_HOST_REQUEST_DEADLINE");return left;}
        private long UtcLeft(){return (long)Math.Floor((deadline-DateTimeOffset.UtcNow).TotalMilliseconds);}
        internal void Complete(){long utc=UtcLeft();bool running=age.IsRunning;state.Complete(running,age.ElapsedMilliseconds,utc);}
        internal bool Abandon(){return state.Abandon();}
    }
    // Fixed-purpose helper-key trust policy. Pure descriptors are testable;
    // neither a caller path nor a caller-selected signer reaches the reader.
    internal static class GatewayHostKeyPolicy
    {
        private const string SystemSid="S-1-5-18",AdminSid="S-1-5-32-544",InstallerSid="S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
        private static RawSecurityDescriptor Parse(byte[] bytes)
        {try{RawSecurityDescriptor acl=new RawSecurityDescriptor(bytes,0);if(acl.Owner==null || acl.DiscretionaryAcl==null)throw new Exception();return acl;}catch{throw new OwnerFailure("GW_HOST_HELPER_KEY_TRUST");}}
        internal static void Ancestor(byte[] bytes)
        {
            RawSecurityDescriptor acl=Parse(bytes);string owner=acl.Owner.Value;
            if(owner!=SystemSid && owner!=AdminSid && owner!=InstallerSid)throw new OwnerFailure("GW_HOST_HELPER_KEY_TRUST");
            int replacement=(int)(FileSystemRights.Delete|FileSystemRights.DeleteSubdirectoriesAndFiles|FileSystemRights.ChangePermissions|FileSystemRights.TakeOwnership)|0x10000000;
            foreach(GenericAce entry in acl.DiscretionaryAcl){CommonAce ace=entry as CommonAce;if(ace==null)throw new OwnerFailure("GW_HOST_HELPER_KEY_TRUST");
                if(ace.AceQualifier!=AceQualifier.AccessAllowed || (ace.AceFlags&AceFlags.InheritOnly)!=0)continue;
                string sid=ace.SecurityIdentifier.Value;if(sid!=SystemSid && sid!=AdminSid && sid!=InstallerSid && (ace.AccessMask&replacement)!=0)throw new OwnerFailure("GW_HOST_HELPER_KEY_TRUST");}
        }
        internal static void Object(byte[] bytes,bool directory,string core,string collector)
        {
            RawSecurityDescriptor acl=Parse(bytes);
            if(acl.Owner.Value!=SystemSid && acl.Owner.Value!=AdminSid || (acl.ControlFlags&ControlFlags.DiscretionaryAclProtected)==0)throw new OwnerFailure("GW_HOST_HELPER_KEY_TRUST");
            try{if(!core.StartsWith("S-1-5-80-",StringComparison.Ordinal) || !collector.StartsWith("S-1-5-80-",StringComparison.Ordinal) || core==collector || new SecurityIdentifier(core).Value!=core || new SecurityIdentifier(collector).Value!=collector)throw new Exception();}
            catch{throw new OwnerFailure("GW_HOST_HELPER_KEY_TRUST");}
            int mutable=(int)(FileSystemRights.Write|FileSystemRights.Delete|FileSystemRights.DeleteSubdirectoriesAndFiles|FileSystemRights.ChangePermissions|FileSystemRights.TakeOwnership)|0x10000000|0x40000000;
            foreach(GenericAce entry in acl.DiscretionaryAcl){CommonAce ace=entry as CommonAce;
                if(ace==null || ace.AceQualifier!=AceQualifier.AccessAllowed || ace.IsCallback)throw new OwnerFailure("GW_HOST_HELPER_KEY_TRUST");
                string sid=ace.SecurityIdentifier.Value;if(sid==SystemSid || sid==AdminSid)continue;
                if((sid!=core && (!directory || sid!=collector)) || (ace.AccessMask&mutable)!=0)throw new OwnerFailure("GW_HOST_HELPER_KEY_TRUST");}
        }
    }
    internal static class NativeGatewayHelperKey
    {
        private static byte[] Security(string path,bool directory)
        {return (directory?(FileSystemSecurity)Directory.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access):File.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access)).GetSecurityDescriptorBinaryForm();}
        internal static byte[] Read(GatewayHostRequestBudget request)
        {
            if(request==null)throw new OwnerFailure("GW_HOST_HELPER_KEY");request.Remaining();
            new NativeOwnerPlatform().AssertHelper();GatewayBuildIdentity.Current();
            string core=((SecurityIdentifier)new NTAccount("NT SERVICE","HyperWatchCore").Translate(typeof(SecurityIdentifier))).Value;
            string collector=((SecurityIdentifier)new NTAccount("NT SERVICE","HyperWatchCollector").Translate(typeof(SecurityIdentifier))).Value;
            string root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"HyperWatch-ServiceIpc"),path=Path.Combine(root,"helper.key");
            GatewayPath.AssertAbsolute(path);string current=path;
            while(current!=null){FileAttributes attributes=File.GetAttributes(current);if((attributes&FileAttributes.ReparsePoint)!=0)throw new OwnerFailure("GW_HOST_HELPER_KEY_TRUST");
                if(current==path){if((attributes&FileAttributes.Directory)!=0)throw new OwnerFailure("GW_HOST_HELPER_KEY_TRUST");GatewayHostKeyPolicy.Object(Security(current,false),false,core,collector);}
                else if(current==root)GatewayHostKeyPolicy.Object(Security(current,true),true,core,collector);
                else GatewayHostKeyPolicy.Ancestor(Security(current,true));
                current=Path.GetDirectoryName(current);request.Remaining();}
            byte[] result=new byte[32];
            try{
                using(FileStream input=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read)){
                    string identity=GatewayStageNative.Identity(input.SafeFileHandle,false);if(input.Length!=32)throw new OwnerFailure("GW_HOST_HELPER_KEY");
                    GatewayHostKeyPolicy.Object(Security(path,false),false,core,collector);int offset=0;
                    while(offset<32){request.Remaining();int count=input.Read(result,offset,32-offset);if(count<1)throw new OwnerFailure("GW_HOST_HELPER_KEY");offset+=count;}
                    if(input.Length!=32 || GatewayStageNative.Identity(input.SafeFileHandle,false)!=identity)throw new OwnerFailure("GW_HOST_HELPER_KEY_TRUST");
                    GatewayHostKeyPolicy.Object(Security(path,false),false,core,collector);
                }
                request.Remaining();return result;
            }catch{Array.Clear(result,0,result.Length);throw new OwnerFailure("GW_HOST_HELPER_KEY");}
        }
    }
    // Pure process lifetime policy only, not native authority. The public
    // facade's private factory supplies only its actual retained resource methods.
    internal sealed class GatewayHostLifetime
    {
        private bool failed,closed;internal bool Closed {get{return closed;}}
        internal void AssertOpen(){if(failed || closed)throw new OwnerFailure("GW_HOST_RUNTIME_CLOSED");}
        internal void Fail(){failed=true;}
        internal void DisposeStopped(Action runtime)
        {AssertOpen();failed=true;if(runtime==null)throw new OwnerFailure("GW_HOST_CLEANUP_ARGUMENT");runtime();closed=true;}
        internal void Recover(Action runtime,Action setup)
        {
            if(closed)return;failed=true;
            if(runtime==null || setup==null)throw new OwnerFailure("GW_HOST_CLEANUP_ARGUMENT");
            runtime();setup();closed=true;
        }
    }
    internal static class GatewayHostGrantAge
    {
        internal static bool Expired(bool running,long milliseconds,int ttl)
        {return ttl<10 || ttl>120 || !running || milliseconds<0 || milliseconds>=ttl*1000L;}
    }
    // Immutable cleanup selector only. Possessing or constructing these bytes
    // never creates a native claim, token, open owner or forward permission.
    // It remains readable after channel death without clocks, IO or callbacks.
    public sealed class GatewayHostOwnerIdentity
    {
        public string CoreNonce{get;private set;}public string HelperEpoch{get;private set;}
        public string SourceCommit{get;private set;}public string SourceTree{get;private set;}
        internal readonly string Key;
        internal GatewayHostOwnerIdentity(string core,string helper,string commit,string tree)
        {
            GatewayBundleManifest.Digest(core);GatewayBundleManifest.Digest(helper);GatewayHostBuildPolicy.Arguments(commit,tree);
            CoreNonce=core;HelperEpoch=helper;SourceCommit=commit;SourceTree=tree;Key=commit+"|"+tree+"|"+core+"|"+helper;
        }
        internal bool Matches(GatewayHostOwnerIdentity other){return other!=null && Key==other.Key;}
    }
    // This facade is dormant until composed into the existing HostHelper.
    // Core supplies policy-derived finite token inputs; neither browser SID
    // claims nor pipe authentication substitute for Core's user/VM policy.
    public sealed class GatewayHostRuntime:IDisposable
    {
        private static readonly object admission=new object();private static GatewayHostRuntime current;
        private readonly object gate=new object();private NativeGatewayRuntime runtime;private OwnerContext.NativeSetup setup;
        private OwnerContext.NativeInitializedRollback initializedRollback;
        private OwnerContext.NativeInterruptedRemoval interruptedRemoval;
        private OwnerContext.NativeImportSession.NativeCompletion unfinishedCompletion;private GatewayCoreLifetimeChannel.NativeClaim removalCore;
        private GatewayInstalledPackageCustody package;
        private readonly Dictionary<string,RetainedGrant> grants=new Dictionary<string,RetainedGrant>(StringComparer.Ordinal);
        private readonly GatewayHostLifetime lifetime=new GatewayHostLifetime();
        private GatewayHostRuntime(){}
        // Read compiled metadata only. An expected identity constrains this
        // helper; it never creates a native capability from caller fields.
        public static void AssertExpectedBuild(string commit,string tree)
        {GatewayHostBuildPolicy.Arguments(commit,tree);GatewayHostBuildPolicy.Assert(commit,tree,GatewayBuildIdentity.Current());}
        private sealed class RetainedGrant
        {
            internal readonly GatewayTransportGrant Grant;internal readonly Stopwatch Age;internal readonly int Ttl;
            internal RetainedGrant(GatewayTransportGrant grant,Stopwatch age,int ttl){Grant=grant;Age=age;Ttl=ttl;}
            internal bool Expired {get{return GatewayHostGrantAge.Expired(Age.IsRunning,Age.ElapsedMilliseconds,Ttl);}}
        }
        public static GatewayHostRuntime OpenExisting(){return OpenClaimed(null);}
        internal static GatewayHostRuntime OpenForCore(GatewayCoreLifetimeChannel.NativeClaim core,GatewayHostRequestBudget budget=null){return OpenClaimed(core,budget);}
        internal static GatewayHostRuntime OpenRemovalForCore(GatewayCoreLifetimeChannel.NativeClaim core,GatewayHostRequestBudget budget){return OpenClaimed(core,budget,true);}
        private static GatewayHostRuntime OpenClaimed(GatewayCoreLifetimeChannel.NativeClaim core,GatewayHostRequestBudget budget=null,bool removing=false)
        {
            if(core==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");using(core.Enter()){
            // Reject unelevated/impersonated/wrong-session callers before any
            // reservation or native runtime operation. No alternate backend.
            new NativeOwnerPlatform().AssertHelper();GatewayBuildIdentity.Current();
            lock(admission)
            {
                if(current!=null)throw new OwnerFailure("GW_HOST_RUNTIME_ACTIVE");
                GatewayHostRuntime owner=new GatewayHostRuntime();current=owner;
                try {owner.CapturePackage(core,budget,removing?"remove":"open",null);
                    if(removing && owner.package.RemovalFindsInterruptedRemoval(core)){
                        // Remove continues with this owner, from the last step
                        // that the interrupted removal had recorded.
                        owner.interruptedRemoval=OwnerContext.NativeInterruptedRemoval.Reserve(core,owner.package.SelectedBundleSha256);core.Check();return owner;
                    }
                    if(removing && owner.package.RemovalFindsUnfinishedBuild(core)){
                        // Remove runs this owner. Nothing is changed before that.
                        owner.initializedRollback=OwnerContext.NativeInitializedRollback.Reserve(core,owner.package.SelectedBundleSha256,true);core.Check();return owner;
                    }
                    if(removing && owner.package.RemovalFindsUnfinishedCompletion(core)){
                        // Remove finishes the build with this owner and then opens
                        // the complete gateway. Nothing is changed before that.
                        owner.removalCore=core;owner.unfinishedCompletion=OwnerContext.NativeImportSession.NativeCompletion.ReserveForRemoval(core,owner.package.SelectedBundleSha256);core.Check();return owner;
                    }
                    owner.runtime=removing?NativeGatewayRuntime.OpenForRemoval(core,owner.package.CaptureRemovalSelection(core)):NativeGatewayRuntime.OpenForCore(core,owner.package.SelectedBundleSha256);core.Check();return owner;}
                catch(GatewayRuntimeRecoveryRequired held){owner.runtime=held.RetainedRuntime;owner.lifetime.Fail();throw new GatewayHostRecoveryRequired(owner,held);}
                catch(Exception error) {owner.lifetime.Fail();throw new GatewayHostRecoveryRequired(owner,error);}
            }}
        }
        public static GatewayHostRuntime InstallPackaged(string manifestSha256){return InstallClaimed(manifestSha256,null);}
        internal static GatewayHostRuntime InstallForCore(string manifestSha256,GatewayCoreLifetimeChannel.NativeClaim core,GatewayHostRequestBudget budget=null){return InstallClaimed(manifestSha256,core,budget);}
        private static GatewayHostRuntime InstallClaimed(string manifestSha256,GatewayCoreLifetimeChannel.NativeClaim core,GatewayHostRequestBudget budget=null)
        {
            if(core==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");using(core.Enter()){
            GatewayBundleManifest.Digest(manifestSha256);new NativeOwnerPlatform().AssertHelper();GatewayBuildIdentity.Current();
            lock(admission)
            {
                if(current!=null)throw new OwnerFailure("GW_HOST_RUNTIME_ACTIVE");
                GatewayHostRuntime owner=new GatewayHostRuntime();current=owner;
                try {
                    owner.CapturePackage(core,budget,"install",manifestSha256);
                    owner.package.RunInstallationRequest(manifestSha256,
                        delegate{owner.runtime=NativeGatewayRuntime.OpenForCore(core,owner.package.SelectedBundleSha256);},
                        delegate{owner.setup=OwnerContext.NativeSetup.Reserve(manifestSha256,core);owner.runtime=owner.setup.Run();owner.setup.Dispose();owner.setup=null;},
                        delegate{
                            // Retain the native owner before its first source,
                            // credential, stop or destructive effect. Successful
                            // rollback is not a usable/started gateway runtime.
                            owner.initializedRollback=OwnerContext.NativeInitializedRollback.Reserve(core,owner.package.SelectedBundleSha256);
                            owner.initializedRollback.Run();
                            throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_COMPLETE_RETRY_REQUIRED");
                        });
                    core.Check();return owner;
                }
                catch(GatewayRuntimeRecoveryRequired held){owner.runtime=held.RetainedRuntime;owner.lifetime.Fail();throw new GatewayHostRecoveryRequired(owner,held);}
                catch(GatewaySetupRecoveryRequired held){owner.setup=held.RetainedSetup;owner.lifetime.Fail();throw new GatewayHostRecoveryRequired(owner,held);}
                catch(Exception error) {owner.lifetime.Fail();throw new GatewayHostRecoveryRequired(owner,error);}
            }}
        }
        private void CapturePackage(GatewayCoreLifetimeChannel.NativeClaim core,GatewayHostRequestBudget budget,string operation,string bundle)
        {
            if(package!=null || budget==null)throw new OwnerFailure("GW_INSTALLED_DEADLINE");
            package=new GatewayInstalledPackageCustody();
            package.Open(delegate{budget.Remaining();core.Check();});
            if(operation=="install")package.AssertInstallationRequest(bundle);else package.AssertSelection(operation,bundle);
            GatewayNativeEvidence.Write(GatewayNativeStage.InstalledSelectionAccepted);budget.Remaining();core.Check();
        }
        private void AssertOwned(bool recovering)
        {
            lock(admission)if(lifetime.Closed || !Object.ReferenceEquals(current,this) || (!recovering && runtime==null))
                throw new OwnerFailure("GW_HOST_RUNTIME_CLOSED");
            if(!recovering)lifetime.AssertOpen();
        }
        private static void GrantId(string value)
        {Guid id;if(value==null || !Guid.TryParseExact(value,"D",out id) || id.ToString("D")!=value || value[14]!='4' || "89ab".IndexOf(value[19])<0)throw new OwnerFailure("GW_HOST_GRANT_ID");}
        private void PruneExpired()
        {
            List<string> expired=new List<string>();foreach(KeyValuePair<string,RetainedGrant> item in grants)if(item.Value.Expired)expired.Add(item.Key);
            foreach(string id in expired)grants.Remove(id);
            // Pruning is metadata disposal only, never remote revocation or
            // native stopped proof. Core must close its expired sessions.
        }
        public GatewayInspectionResult Status(){lock(gate){AssertOwned(false);return runtime.Status();}}
        public void Start(){lock(gate){AssertOwned(false);try{runtime.Start();}catch{lifetime.Fail();throw;}}}
        public void Stop()
        {lock(gate){AssertOwned(false);try{runtime.Stop();grants.Clear();}catch{lifetime.Fail();throw;}}}
        public void Remove()
        {
            lock(gate){
                bool unfinished=initializedRollback!=null || interruptedRemoval!=null,incomplete=unfinishedCompletion!=null;AssertOwned(unfinished || incomplete);if(unfinished || incomplete)lifetime.AssertOpen();
                try{
                    Stopwatch spent=Stopwatch.StartNew();
                    if(incomplete){
                        unfinishedCompletion.FinishForRemoval();unfinishedCompletion=null;
                        runtime=NativeGatewayRuntime.OpenForRemoval(removalCore,package.CaptureRemovalSelection(removalCore));
                    }
                    if(unfinished){if(interruptedRemoval!=null)interruptedRemoval.Run();else initializedRollback.Run();lifetime.DisposeStopped(CloseSetup);}
                    else{runtime.RemoveOwnedInstallation(incomplete?spent.ElapsedMilliseconds:0);lifetime.DisposeStopped(CloseStoppedRuntime);}
                    grants.Clear();Finish();
                }
                catch(GatewayRuntimeRecoveryRequired held){if(runtime==null)runtime=held.RetainedRuntime;lifetime.Fail();throw;}
                catch{lifetime.Fail();throw;}
            }
        }
        public GatewayHostGrantReceipt IssueTransport(string user,string cluster,string vm,string target,string certificate,int ttl,
                bool copy,bool paste,bool print,bool drive,bool audio,bool microphone,int remainingMilliseconds=5000)
        {
            // Input validation carries no native authority. The retained native
            // runtime supplies actual worker, audit/key and source capabilities.
            GatewayTokenDeadline requestAge=new GatewayTokenDeadline(remainingMilliseconds);
            GatewayTokenPlan plan=new GatewayTokenPlan(user,cluster,vm,target,certificate,ttl,copy,paste,print,drive,audio,microphone);
            Stopwatch age=Stopwatch.StartNew();
            using(requestAge.Enter(gate))
            {
                AssertOwned(false);PruneExpired();if(grants.Count>=256)throw new OwnerFailure("GW_HOST_GRANT_CAPACITY");
                string id=Guid.NewGuid().ToString("D");if(grants.ContainsKey(id))throw new OwnerFailure("GW_HOST_GRANT_COLLISION");
                GatewayTransportGrant grant=runtime.IssueGatewayTransportWithin(plan,requestAge);
                RetainedGrant held=new RetainedGrant(grant,age,ttl);grants.Add(id,held);
                // Root before constructing/copying the IPC response. A failed
                // response never loses the issued native context or retries it.
                GatewayHostGrantReceipt result=new GatewayHostGrantReceipt(id,grant);
                if(held.Expired)throw new OwnerFailure("GW_HOST_GRANT_EXPIRED");
                runtime.ValidateGatewayTransportWithin(held.Grant.Context,requestAge);if(held.Expired)throw new OwnerFailure("GW_HOST_GRANT_EXPIRED");requestAge.Check();return result;
            }
        }
        public void ValidateTransport(string grantId,int remainingMilliseconds=5000)
        {
            GatewayTokenDeadline requestAge=new GatewayTokenDeadline(remainingMilliseconds);GrantId(grantId);using(requestAge.Enter(gate))
            {
                AssertOwned(false);RetainedGrant held;
                if(!grants.TryGetValue(grantId,out held) || held.Expired)throw new OwnerFailure("GW_HOST_GRANT_EXPIRED");
                // The ID selects the ACTUAL retained context. No source/pin/
                // generation fields from the IPC caller become authority.
                runtime.ValidateGatewayTransportWithin(held.Grant.Context,requestAge);if(held.Expired)throw new OwnerFailure("GW_HOST_GRANT_EXPIRED");requestAge.Check();
            }
        }
        public void Dispose()
        {
            lock(gate){if(lifetime.Closed){Finish();return;}AssertOwned(false);lifetime.DisposeStopped(CloseStoppedRuntime);grants.Clear();Finish();}
        }
        public void RecoverAndClose()
        {
            lock(gate)
            {
                if(lifetime.Closed){Finish();return;}AssertOwned(true);
                lifetime.Recover(CloseRecoveringRuntime,CloseSetup);
                grants.Clear();Finish();
            }
        }
        private void CloseStoppedRuntime(){if(runtime!=null){runtime.Dispose();runtime=null;}}
        private void CloseRecoveringRuntime(){if(runtime!=null){runtime.RecoverAndClose();runtime=null;}}
        private void CloseSetup(){if(unfinishedCompletion!=null){unfinishedCompletion.Dispose();unfinishedCompletion=null;}if(interruptedRemoval!=null){interruptedRemoval.Dispose();interruptedRemoval=null;}if(initializedRollback!=null){initializedRollback.Dispose();initializedRollback=null;}if(setup!=null){setup.Dispose();setup=null;}}
        private void Finish(){if(package!=null){package.Dispose();package=null;}lock(admission){if(Object.ReferenceEquals(current,this))current=null;}}
    }
    // Concrete process root. Full helper-generated identity precedes the
    // coordinator/key/channel, so even a pre-channel failure has an exact target.
    // Native effect work and response ownership are separate retained lifetimes.
    internal sealed class GatewayHostRoot
    {
        private static readonly object admission=new object();private static GatewayHostRoot current;
        private static readonly Dictionary<string,GatewayHostOwnerIdentity> closed=new Dictionary<string,GatewayHostOwnerIdentity>(StringComparer.Ordinal);
        private static readonly Queue<string> closedOrder=new Queue<string>();
        private readonly object effects=new object();private readonly List<GatewayHostCall> calls=new List<GatewayHostCall>();
        private readonly GatewayHostOwnerIdentity identity;private readonly NativeCoreLifetimeLoss loss=new NativeCoreLifetimeLoss();
        private readonly Guid audit=Guid.NewGuid();
        private readonly GatewayHostRequestBudget initialBudget;private GatewayHostCall forward;
        private GatewayCoreLifetimeChannel channel;private GatewayHostRuntime runtime;private Thread coordinator;
        private HyperWatch.Lifecycle.NativeLease lifecycle;
        private int openingUsed,coordinatorStarted,coordinatorFinished,coordinatorJoined,work,resourcesClosed,released;
        private GatewayHostRoot(string core,string commit,string tree,GatewayHostRequestBudget request)
        {identity=new GatewayHostOwnerIdentity(core,PipeNative.Nonce(),commit,tree);initialBudget=request;}
        internal GatewayHostOwnerIdentity Identity{get{return identity;}}
        internal bool Dead{get{return loss.Denied;}}
        internal bool NativeClosed{get{return Volatile.Read(ref resourcesClosed)!=0 && Volatile.Read(ref coordinatorJoined)!=0;}}
        internal static GatewayHostOwnerIdentity Describe(string core)
        {
            lock(admission){GatewayHostRoot actual=current;if(actual==null)return null;
                if(core!=null && actual.identity.CoreNonce!=core)throw new OwnerFailure("GW_HOST_OWNER_MISMATCH");return actual.identity;}
        }
        internal static void AssertAbsent(){if(Volatile.Read(ref current)!=null)throw new OwnerFailure("GW_HOST_OWNER_MISMATCH");}
        internal static GatewayHostCall ReserveOpening(string core,string commit,string tree,GatewayHostRequestBudget request,NamedPipeServerStream pipe,string manifest,bool removing=false)
        {
            string operation=removing?"GatewayRuntimeRemovalOpen":manifest==null?"GatewayRuntimeOpen":"GatewayRuntimeInstall";
            if(request==null || pipe==null || request.Operation!=operation || (removing && manifest!=null))throw new OwnerFailure("GW_HOST_REQUEST_ARGUMENT");request.Remaining();GatewayBundleManifest.Digest(core);
            new NativeOwnerPlatform().AssertHelper();GatewayHostRuntime.AssertExpectedBuild(commit,tree);if(manifest!=null)GatewayBundleManifest.Digest(manifest);if(removing)GatewayRemovalAuthority.Assert();
            GatewayHostRoot owner=new GatewayHostRoot(core,commit,tree,request);request.Remaining();
            lock(admission){if(current!=null)throw new OwnerFailure("GW_HOST_RUNTIME_ACTIVE");request.Remaining();
                owner.lifecycle=HyperWatch.Lifecycle.NativeLease.Acquire();
                try {
                GatewayInspection.AssertPublicationRecoveryAbsent();if(!removing)GatewayInspection.AssertNoInterruptedRemoval();
                GatewayHostCall call=GatewayHostCall.Create(owner,request,pipe,operation,manifest,null);
                owner.calls.Add(call);owner.forward=call;current=owner;return call;
                } catch { owner.lifecycle.Dispose(); owner.lifecycle=null; throw; }}
        }
        private static GatewayHostRoot SelectExact(GatewayHostOwnerIdentity expected,bool allowClosed,bool onlyDead)
        {
            if(!Monitor.IsEntered(admission) || expected==null)throw new OwnerFailure("GW_HOST_OWNER_BINDING");GatewayHostRoot owner=current;
            if(owner==null || !owner.identity.Matches(expected)){if(allowClosed && closed.ContainsKey(expected.Key))return null;throw new OwnerFailure("GW_HOST_OWNER_UNKNOWN");}
            if(onlyDead && !owner.Dead)throw new OwnerFailure("GW_HOST_OWNER_HEALTHY");return owner;
        }
        internal static GatewayHostCall ReserveExact(GatewayHostOwnerIdentity expected,GatewayHostRequestBudget request,NamedPipeServerStream pipe,string operation,GatewayHostIssuePlan issue=null,string grantId=null)
        {
            if(expected==null || request==null || pipe==null || request.Operation!=operation)throw new OwnerFailure("GW_HOST_REQUEST_ARGUMENT");request.Remaining();
            switch(operation){case "GatewayRuntimeStart":case "GatewayRuntimeStop":case "GatewayRuntimeRemove":case "GatewayRuntimeInspect":case "GatewayRuntimeClose":case "GatewayRuntimeRecover":case "GatewayRuntimeReconcile":case "GatewayTransportIssue":case "GatewayTransportValidate":break;default:throw new OwnerFailure("GW_HOST_REQUEST_OPERATION");}
            if(operation=="GatewayTransportIssue" && issue==null || operation=="GatewayTransportValidate" && grantId==null)throw new OwnerFailure("GW_HOST_REQUEST_ARGUMENT");
            new NativeOwnerPlatform().AssertHelper();GatewayHostRuntime.AssertExpectedBuild(expected.SourceCommit,expected.SourceTree);
            if(operation=="GatewayRuntimeRemove")GatewayRemovalAuthority.Assert();
            bool cleanup=operation=="GatewayRuntimeRecover" || operation=="GatewayRuntimeReconcile";
            lock(admission){GatewayHostRoot owner=SelectExact(expected,cleanup || operation=="GatewayRuntimeClose",operation=="GatewayRuntimeReconcile");
                if(owner==null)return GatewayHostCall.Create(null,request,pipe,"ClosedReceipt",null,expected);
                if(owner.calls.Count>=64)throw new OwnerFailure("GW_HOST_REQUEST_CAPACITY");
                if(!cleanup && (owner.Dead || owner.forward!=null))throw new OwnerFailure("GW_HOST_REQUEST_ACTIVE");
                GatewayHostCall call=GatewayHostCall.Create(owner,request,pipe,operation,null,expected,issue,grantId);owner.calls.Add(call);if(!cleanup)owner.forward=call;return call;}
        }
        internal GatewayHostOwnerIdentity AssertStarting(NativeCoreLifetimeLoss notification,GatewayHostRequestBudget request)
        {
            if(!Object.ReferenceEquals(Volatile.Read(ref current),this) || !Object.ReferenceEquals(loss,notification) || !Object.ReferenceEquals(initialBudget,request) ||
               Volatile.Read(ref openingUsed)!=1 || channel!=null || loss.Denied || Volatile.Read(ref released)!=0)throw new OwnerFailure("GW_HOST_OWNER_BINDING");
            request.Remaining();return identity;
        }
        internal void Deny(){loss.Deny();GatewayCoreLifetimeChannel actual=Volatile.Read(ref channel);if(actual!=null)actual.Deny();}
        private void BeginCoordinator()
        {
            if(Interlocked.Exchange(ref coordinatorStarted,1)!=0)throw new OwnerFailure("GW_HOST_COORDINATOR");
            coordinator=new Thread(Watch);coordinator.IsBackground=true;coordinator.Name="HyperWatch gateway owner cleanup";coordinator.Start();
        }
        private void Watch()
        {
            try{
                while(!loss.Denied){GatewayHostCall active=Volatile.Read(ref forward);try{if(active!=null)active.Budget.CheckActive();}catch{Deny();}if(!loss.Denied)Thread.Sleep(100);}
                Deny();while(Volatile.Read(ref work)!=0)Thread.Sleep(10);
                try{CleanupResources();}catch(Exception failure){GatewayNativeEvidence.WriteFailure("cleanup",failure,audit);} // Exact retained fields survive; explicit cleanup retries, never new authority.
            }catch{Deny();}finally{Volatile.Write(ref coordinatorFinished,1);}
        }
        private void CleanupResources()
        {CleanupResourcesFor(null);}
        private void CleanupResourcesFor(GatewayHostCall acknowledgement)
        {
            lock(effects){if(Volatile.Read(ref work)!=0)throw new OwnerFailure("GW_HOST_EFFECTS_PENDING");
                if(runtime!=null){runtime.RecoverAndClose();runtime=null;}
                GatewayCoreLifetimeChannel actual=channel;if(actual!=null)actual.Dispose();
                Volatile.Write(ref resourcesClosed,1);}
            // Snapshot custody only under admission. No pipe close, deadline
            // sampling or callback runs under that metadata lock. Cleanup IO
            // remains independently retained even after native closure.
            GatewayHostCall[] retained;lock(admission)retained=calls.ToArray();
            bool pending=false;foreach(GatewayHostCall call in retained){
                if(call.CleanupReply && call.LiveCleanupAcknowledgement){
                    if(Object.ReferenceEquals(call,acknowledgement))continue;pending=true;continue;
                }
                call.CloseIo();if(call.Quiescent)Detach(call);
            }
            if(pending && acknowledgement!=null)throw new OwnerFailure("GW_HOST_REQUEST_IO_PENDING");
        }
        internal void Recover(GatewayHostRequestBudget request,GatewayHostCall acknowledgement=null)
        {
            if(acknowledgement!=null && !Object.ReferenceEquals(acknowledgement.Budget,request))throw new OwnerFailure("GW_HOST_REQUEST_ARGUMENT");
            Deny();while(Volatile.Read(ref work)!=0){request.Remaining();Thread.Sleep(10);}
            Thread held=coordinator;
            if(Volatile.Read(ref coordinatorStarted)!=0){
                // work owns the entire construction/Start attempt. Once work
                // is zero and denial is sealed, the one-use start latch rules
                // out any later Start. A constructor failure or definitively
                // Unstarted thread therefore owns no executing coordinator.
                if(held==null || (held.ThreadState&System.Threading.ThreadState.Unstarted)!=0)Volatile.Write(ref coordinatorFinished,1);
                else if(Object.ReferenceEquals(Thread.CurrentThread,held) || !held.Join(request.Remaining()))throw new OwnerFailure("GW_HOST_COORDINATOR_PENDING");
                if(Volatile.Read(ref coordinatorFinished)==0)throw new OwnerFailure("GW_HOST_COORDINATOR_PENDING");}
            Volatile.Write(ref coordinatorJoined,1);request.Remaining();CleanupResourcesFor(acknowledgement);request.Remaining();
        }
        internal object Execute(GatewayHostCall call)
        {
            call.Budget.Remaining();new NativeOwnerPlatform().AssertHelper();GatewayHostRuntime.AssertExpectedBuild(identity.SourceCommit,identity.SourceTree);
            if(call.Operation=="GatewayRuntimeRecover" || call.Operation=="GatewayRuntimeReconcile"){Recover(call.Budget,call);return true;}
            if(!Object.ReferenceEquals(Volatile.Read(ref current),this) || !Object.ReferenceEquals(Volatile.Read(ref forward),call) || loss.Denied)throw new OwnerFailure("GW_HOST_OWNER_BINDING");
            Interlocked.Increment(ref work);
            try{lock(effects){call.Budget.Remaining();if(loss.Denied)throw new OwnerFailure("GW_HOST_OWNER_BINDING");
                if(call.Operation=="GatewayRuntimeOpen" || call.Operation=="GatewayRuntimeInstall" || call.Operation=="GatewayRuntimeRemovalOpen"){
                    using(GatewayNativeEvidence.Begin(audit)){
                    if(Interlocked.Exchange(ref openingUsed,1)!=0)throw new OwnerFailure("GW_HOST_OWNER_BINDING");BeginCoordinator();byte[] key=null;
                    try{key=NativeGatewayHelperKey.Read(call.Budget);try{channel=GatewayCoreLifetimeChannel.StartNative(this,key,loss,call.Budget);}catch(GatewayCoreLifetimeRecoveryRequired held){channel=held.Retained;throw;}}
                    finally{if(key!=null)Array.Clear(key,0,key.Length);}
                    GatewayCoreLifetimeChannel.NativeClaim core=channel.CaptureNativeClaim();
                    core.Check();GatewayNativeEvidence.Write(GatewayNativeStage.CoreAuthenticated);
                    try{runtime=call.Operation=="GatewayRuntimeOpen"?GatewayHostRuntime.OpenForCore(core,call.Budget):call.Operation=="GatewayRuntimeRemovalOpen"?GatewayHostRuntime.OpenRemovalForCore(core,call.Budget):GatewayHostRuntime.InstallForCore(call.Manifest,core,call.Budget);}
                    catch(GatewayHostRecoveryRequired held){runtime=held.RetainedRuntime;throw;}
                    channel.CheckResponse(call.Budget);return true;}
                }
                if(channel==null || runtime==null)throw new OwnerFailure("GW_HOST_RUNTIME_CLOSED");channel.RegisterRequest(call.Budget);
                object result;
                switch(call.Operation){
                    case "GatewayRuntimeStart":using(GatewayNativeEvidence.Begin(audit)){runtime.Start();}GatewayNativeEvidence.Write(GatewayNativeStage.RuntimeStarted,audit);result=true;break;
                    case "GatewayRuntimeStop":runtime.Stop();result=true;break;
                    case "GatewayRuntimeRemove":runtime.Remove();GatewayNativeEvidence.Write(GatewayNativeStage.OwnerRemoved,audit);result=true;break;
                    case "GatewayRuntimeInspect":result=runtime.Status();break;
                    case "GatewayRuntimeClose":runtime.Dispose();runtime=null;Deny();result=true;break;
                    case "GatewayTransportIssue":result=call.Issue(runtime);break;
                    case "GatewayTransportValidate":runtime.ValidateTransport(call.GrantId,call.Budget.Remaining());result=true;break;
                    default:throw new OwnerFailure("GW_HOST_REQUEST_OPERATION");
                }
                if(call.Operation!="GatewayRuntimeClose")channel.CheckResponse(call.Budget);return result;
            }}catch(Exception failure){GatewayNativeEvidence.WriteFailure(GatewayNativeEvidence.RequestFailurePhase(call.Operation),failure,audit);
                if(call.Budget.Terminal==2)GatewayNativeEvidence.WriteFailure("request-deadline",new OwnerFailure("GW_HOST_REQUEST_DEADLINE"),audit);
                Deny();throw;}finally{Interlocked.Decrement(ref work);}
        }
        internal void AssertForward(GatewayHostCall call)
        {if(!Object.ReferenceEquals(Volatile.Read(ref forward),call) || channel==null || loss.Denied)throw new OwnerFailure("GW_HOST_OWNER_BINDING");channel.CheckResponse(call.Budget);}
        internal NativeGatewayHostReply Reply(GatewayHostCall call,NamedPipeServerStream pipe)
        {AssertForward(call);return NativeGatewayHostReply.Create(pipe,channel,call.Budget);}
        internal void Detach(GatewayHostCall call)
        {
            lock(admission){if(call==null || !call.Quiescent)throw new OwnerFailure("GW_HOST_REQUEST_IO_PENDING");if(!calls.Remove(call))return;Interlocked.CompareExchange(ref forward,null,call);
            }
            FinishClosed();
        }
        // A dead Core cannot send Reconcile. Observe only an already completed
        // cleanup thread; never retry effects, create a runtime, or renew a
        // request budget from this idle helper path. Uncertain cleanup stays held.
        internal static void ObserveCompletedCleanup()
        {
            GatewayHostRoot actual;lock(admission)actual=current;
            if(actual==null || !actual.Dead || Volatile.Read(ref actual.work)!=0 ||
               Volatile.Read(ref actual.resourcesClosed)==0 || Volatile.Read(ref actual.coordinatorFinished)==0)return;
            Thread held=actual.coordinator;
            if(held==null || Object.ReferenceEquals(held,Thread.CurrentThread) || !held.Join(0))return;
            Volatile.Write(ref actual.coordinatorJoined,1);actual.FinishClosed();
        }
        private void FinishClosed()
        {
            lock(admission){
                if(calls.Count!=0 || !NativeClosed || Volatile.Read(ref work)!=0 || Volatile.Read(ref released)!=0)return;
                if(!Object.ReferenceEquals(current,this))throw new OwnerFailure("GW_HOST_OWNER_BINDING");
                // Registration and final release share this finite metadata lock.
                Volatile.Write(ref released,1);if(Object.ReferenceEquals(current,this))current=null;
                closed[identity.Key]=identity;closedOrder.Enqueue(identity.Key);while(closedOrder.Count>256)closed.Remove(closedOrder.Dequeue());}
            HyperWatch.Lifecycle.NativeLease held=Interlocked.Exchange(ref lifecycle,null);if(held!=null)held.Dispose();
            GatewayNativeEvidence.Write(GatewayNativeStage.OwnerClosed,audit);
        }
    }

    internal sealed class GatewayHostIssuePlan
    {
        internal readonly string User,Cluster,Vm,Target,Certificate;internal readonly int Ttl;internal readonly bool Copy,Paste,Print,Drive,Audio,Microphone;
        internal GatewayHostIssuePlan(string user,string cluster,string vm,string target,string certificate,int ttl,bool copy,bool paste,bool print,bool drive,bool audio,bool microphone)
        {
            new GatewayTokenPlan(user,cluster,vm,target,certificate,ttl,copy,paste,print,drive,audio,microphone);
            if(user!=user.Trim() || cluster!=cluster.Trim() || vm!=vm.Trim())throw new OwnerFailure("GW_HOST_REQUEST_ARGUMENT");
            User=user;Cluster=cluster;Vm=vm;Target=target;Certificate=certificate;Ttl=ttl;Copy=copy;Paste=paste;Print=print;Drive=drive;Audio=audio;Microphone=microphone;
        }
    }
    // One immutable operation plan and its exact accepted response pipe. The
    // public fixed helper facade will wrap this internal object, never a claim.
    internal sealed class GatewayHostCall:IDisposable
    {
        private readonly GatewayHostRoot root;internal readonly GatewayHostRequestBudget Budget;internal readonly string Operation,Manifest;
        private readonly GatewayHostOwnerIdentity selected;private readonly NamedPipeServerStream pipe;private readonly object io=new object();
        private NativeGatewayHostReply nativeReply;private GatewayHostReplyTransfer cleanupReply;private object result;
        private int executed,executing,outputUsed,creating,writing,closing,ioClosed,complete;
        private readonly GatewayHostIssuePlan issue;internal readonly string GrantId;
        private GatewayHostCall(GatewayHostRoot owner,GatewayHostRequestBudget age,NamedPipeServerStream stream,string operation,string manifest,GatewayHostOwnerIdentity identity,GatewayHostIssuePlan plan,string grantId)
        {root=owner;Budget=age;pipe=stream;Operation=operation;Manifest=manifest;selected=identity;issue=plan;GrantId=grantId;}
        internal static GatewayHostCall Create(GatewayHostRoot owner,GatewayHostRequestBudget age,NamedPipeServerStream stream,string operation,string manifest,GatewayHostOwnerIdentity identity,GatewayHostIssuePlan plan=null,string grantId=null)
        {return new GatewayHostCall(owner,age,stream,operation,manifest,identity,plan,grantId);}
        internal bool Quiescent{get{return Volatile.Read(ref ioClosed)!=0 && Volatile.Read(ref executing)==0 && Volatile.Read(ref writing)==0 && Volatile.Read(ref creating)==0;}}
        internal GatewayHostOwnerIdentity Identity{get{return root==null?selected:root.Identity;}}
        internal bool CleanupReply{get{return Operation=="GatewayRuntimeRecover" || Operation=="GatewayRuntimeReconcile" || Operation=="GatewayRuntimeClose" || Operation=="ClosedReceipt" || Operation=="AbsentReceipt" || Operation=="Describe";}}
        internal bool LiveCleanupAcknowledgement{get{
            if(Volatile.Read(ref closing)!=0 || Budget.Terminal!=0)return false;
            try{Budget.CheckActive();return Volatile.Read(ref closing)==0 && Budget.Terminal==0;}catch{return false;}
        }}
        internal GatewayHostGrantReceipt Issue(GatewayHostRuntime owner)
        {if(issue==null)throw new OwnerFailure("GW_HOST_REQUEST_ARGUMENT");return owner.IssueTransport(issue.User,issue.Cluster,issue.Vm,issue.Target,issue.Certificate,issue.Ttl,issue.Copy,issue.Paste,issue.Print,issue.Drive,issue.Audio,issue.Microphone,Budget.Remaining());}
        internal void Execute()
        {
            if(Interlocked.CompareExchange(ref executed,1,0)!=0)throw new OwnerFailure("GW_HOST_REQUEST_USED");Volatile.Write(ref executing,1);
            try{Budget.Remaining();
                if(root==null){if(Operation=="AbsentReceipt")GatewayHostRoot.AssertAbsent();else if(Operation!="ClosedReceipt" && Operation!="Describe")throw new OwnerFailure("GW_HOST_REQUEST_OPERATION");result=true;}
                else{result=root.Execute(this);if(Operation=="GatewayRuntimeClose")root.Recover(Budget,this);}
                GuardOutput();
            }catch{Fail();throw;}finally{Volatile.Write(ref executing,0);}
        }
        private void GuardOutput()
        {
            if(Volatile.Read(ref closing)!=0 || Volatile.Read(ref executed)==0)throw new OwnerFailure("GW_HOST_REQUEST_CLOSED");
            if(root!=null){if(CleanupReply){if(!root.NativeClosed)throw new OwnerFailure("GW_HOST_NATIVE_CLEANUP_PENDING");}else root.AssertForward(this);}
            if(Operation=="AbsentReceipt")GatewayHostRoot.AssertAbsent();Budget.Remaining();if(Operation=="AbsentReceipt")GatewayHostRoot.AssertAbsent();
        }
        internal object Project(){if(Volatile.Read(ref executing)!=0 || result==null)throw new OwnerFailure("GW_HOST_REQUEST_PENDING");GuardOutput();return result;}
        internal void Write(byte[] line)
        {
            if(Interlocked.CompareExchange(ref outputUsed,1,0)!=0)throw new OwnerFailure("GW_HOST_REQUEST_USED");
            lock(io){if(closing!=0)throw new OwnerFailure("GW_HOST_REQUEST_CLOSED");Volatile.Write(ref creating,1);Volatile.Write(ref writing,1);}
            try{GuardOutput();
                if(CleanupReply){cleanupReply=new GatewayHostReplyTransfer(new ManagedPipeDriver(pipe,false),GuardOutput);Volatile.Write(ref creating,0);cleanupReply.Write(line);GuardOutput();Budget.Complete();}
                else{nativeReply=root.Reply(this,pipe);Volatile.Write(ref creating,0);nativeReply.Write(line);}
                Volatile.Write(ref complete,1);
            }catch{Fail();throw;}finally{Volatile.Write(ref creating,0);Volatile.Write(ref writing,0);}
        }
        internal void Fail(){if(Volatile.Read(ref ioClosed)==0 || Budget.Terminal!=1){Budget.Abandon();if(root!=null)root.Deny();}}
        internal void CloseIo()
        {
            if(Volatile.Read(ref ioClosed)!=0)return;Interlocked.Exchange(ref closing,1);
            if(nativeReply!=null)nativeReply.Dispose();else if(cleanupReply!=null)cleanupReply.Dispose();else if(pipe!=null)pipe.Dispose();
            lock(io){if(Volatile.Read(ref creating)!=0 || Volatile.Read(ref writing)!=0 || Volatile.Read(ref executing)!=0)throw new OwnerFailure("GW_HOST_REQUEST_IO_PENDING");Volatile.Write(ref ioClosed,1);}
        }
        public void Dispose()
        {
            if(Volatile.Read(ref ioClosed)!=0){if(root!=null)root.Detach(this);return;}
            if(Volatile.Read(ref complete)==0)Fail();try{CloseIo();}catch{if(root!=null)root.Deny();throw;}
            if(root!=null)root.Detach(this);
        }
    }
    // Begin immediately on authenticated dispatch, before payload validation
    // or account/source lookup. A fixed helper preloads this type before its
    // request loop; preparation consumes this exact original clock once.
    public sealed class GatewayHostRequestDeadline
    {
        private readonly GatewayHostRequestBudget budget;private int used;
        private GatewayHostRequestDeadline(GatewayHostRequestBudget actual){budget=actual;}
        public static GatewayHostRequestDeadline Begin(string operation,string deadline)
        {return new GatewayHostRequestDeadline(GatewayHostRequestBudget.Create(operation,deadline));}
        internal GatewayHostRequestBudget Consume(string operation)
        {if(budget.Operation!=operation || Interlocked.CompareExchange(ref used,1,0)!=0)throw new OwnerFailure("GW_HOST_REQUEST_DEADLINE");budget.Remaining();return budget;}
    }
    // Finite private-helper request surface. PowerShell retains this exact
    // object by ref before Execute; neither results nor identity expose a claim.
    public sealed class GatewayHostRequest:IDisposable
    {
        public static void ObserveCompletedCleanup()
        {new NativeOwnerPlatform().AssertHelper();GatewayBuildIdentity.Current();GatewayHostRoot.ObserveCompletedCleanup();}
        private readonly GatewayHostCall call;private GatewayHostRequest(GatewayHostCall actual){call=actual;}
        private static GatewayHostRequestBudget Entry(string operation,GatewayHostRequestDeadline deadline,string commit,string tree,NamedPipeServerStream pipe)
        {
            if(deadline==null)throw new OwnerFailure("GW_HOST_REQUEST_DEADLINE");GatewayHostRequestBudget age=deadline.Consume(operation);
            GatewayHostBuildPolicy.Arguments(commit,tree);if(pipe==null)throw new OwnerFailure("GW_HOST_REQUEST_ARGUMENT");
            new NativeOwnerPlatform().AssertHelper();GatewayHostRuntime.AssertExpectedBuild(commit,tree);
            if(!pipe.IsConnected || !pipe.CanWrite)throw new OwnerFailure("GW_HOST_REQUEST_ARGUMENT");age.Remaining();return age;
        }
        public static GatewayHostRequest PrepareOpen(string core,string commit,string tree,GatewayHostRequestDeadline deadline,NamedPipeServerStream pipe)
        {GatewayHostRequestBudget age=Entry("GatewayRuntimeOpen",deadline,commit,tree,pipe);return new GatewayHostRequest(GatewayHostRoot.ReserveOpening(core,commit,tree,age,pipe,null));}
        public static GatewayHostRequest PrepareRemovalOpen(string core,string commit,string tree,GatewayHostRequestDeadline deadline,NamedPipeServerStream pipe)
        {GatewayHostRequestBudget age=Entry("GatewayRuntimeRemovalOpen",deadline,commit,tree,pipe);return new GatewayHostRequest(GatewayHostRoot.ReserveOpening(core,commit,tree,age,pipe,null,true));}
        public static GatewayHostRequest PrepareInstall(string core,string commit,string tree,string manifest,GatewayHostRequestDeadline deadline,NamedPipeServerStream pipe)
        {GatewayHostRequestBudget age=Entry("GatewayRuntimeInstall",deadline,commit,tree,pipe);GatewayBundleManifest.Digest(manifest);return new GatewayHostRequest(GatewayHostRoot.ReserveOpening(core,commit,tree,age,pipe,manifest));}
        public static GatewayHostRequest PrepareExisting(string operation,string core,string helper,string commit,string tree,GatewayHostRequestDeadline deadline,NamedPipeServerStream pipe)
        {
            switch(operation){case "GatewayRuntimeStart":case "GatewayRuntimeStop":case "GatewayRuntimeRemove":case "GatewayRuntimeInspect":case "GatewayRuntimeClose":case "GatewayRuntimeRecover":case "GatewayRuntimeReconcile":break;default:throw new OwnerFailure("GW_HOST_REQUEST_OPERATION");}
            GatewayHostRequestBudget age=Entry(operation,deadline,commit,tree,pipe);GatewayHostOwnerIdentity expected=new GatewayHostOwnerIdentity(core,helper,commit,tree);
            return new GatewayHostRequest(GatewayHostRoot.ReserveExact(expected,age,pipe,operation));
        }
        public static GatewayHostRequest PrepareIssue(string core,string helper,string commit,string tree,GatewayHostRequestDeadline deadline,NamedPipeServerStream pipe,
            string user,string cluster,string vm,string target,string certificate,int ttl,bool copy,bool paste,bool print,bool drive,bool audio,bool microphone)
        {
            GatewayHostRequestBudget age=Entry("GatewayTransportIssue",deadline,commit,tree,pipe);GatewayHostIssuePlan plan=new GatewayHostIssuePlan(user,cluster,vm,target,certificate,ttl,copy,paste,print,drive,audio,microphone);
            GatewayHostCall actual=GatewayHostRoot.ReserveExact(new GatewayHostOwnerIdentity(core,helper,commit,tree),age,pipe,"GatewayTransportIssue",plan);return new GatewayHostRequest(actual);
        }
        public static GatewayHostRequest PrepareValidation(string core,string helper,string commit,string tree,string grantId,GatewayHostRequestDeadline deadline,NamedPipeServerStream pipe)
        {
            GatewayHostRequestBudget age=Entry("GatewayTransportValidate",deadline,commit,tree,pipe);Guid id;
            if(grantId==null || !Guid.TryParseExact(grantId,"D",out id) || id.ToString("D")!=grantId || grantId[14]!='4' || "89ab".IndexOf(grantId[19])<0)throw new OwnerFailure("GW_HOST_GRANT_ID");
            GatewayHostCall actual=GatewayHostRoot.ReserveExact(new GatewayHostOwnerIdentity(core,helper,commit,tree),age,pipe,"GatewayTransportValidate",null,grantId);return new GatewayHostRequest(actual);
        }
        public static GatewayHostRequest PrepareDescribe(string core,string commit,string tree,GatewayHostRequestDeadline deadline,NamedPipeServerStream pipe)
        {
            GatewayHostRequestBudget age=Entry("GatewayRuntimeDescribe",deadline,commit,tree,pipe);if(core!=null)GatewayBundleManifest.Digest(core);
            GatewayHostOwnerIdentity selected=GatewayHostRoot.Describe(core);return new GatewayHostRequest(GatewayHostCall.Create(null,age,pipe,"Describe",null,selected));
        }
        public static GatewayHostRequest PrepareAbsentReconcile(string commit,string tree,GatewayHostRequestDeadline deadline,NamedPipeServerStream pipe)
        {
            GatewayHostRequestBudget age=Entry("GatewayRuntimeReconcile",deadline,commit,tree,pipe);GatewayHostRoot.AssertAbsent();
            return new GatewayHostRequest(GatewayHostCall.Create(null,age,pipe,"AbsentReceipt",null,null));
        }
        public GatewayHostOwnerIdentity Owner{get{return call.Identity;}}
        public void Execute(){call.Execute();}
        public object ProjectResult(){return call.Project();}
        public void WriteResponse(byte[] utf8Line){call.Write(utf8Line);}
        public void FailResponse(){call.Fail();}
        public void Dispose(){call.Dispose();}
    }
    public sealed class GatewayHostRecoveryRequired:Exception
    {
        public GatewayHostRuntime RetainedRuntime {get;private set;}
        internal GatewayHostRecoveryRequired(GatewayHostRuntime runtime,Exception inner=null):base("GW_HOST_RUNTIME_CLEANUP_UNCONFIRMED",inner){RetainedRuntime=runtime;}
    }
}
