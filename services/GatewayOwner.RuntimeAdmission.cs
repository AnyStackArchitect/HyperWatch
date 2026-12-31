// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Text;
using System.Diagnostics;
using System.Threading;

namespace HyperWatch.GatewayOwner
{
    // Hash-only historical consistency. This NEVER returns a stopped record,
    // token, registration or stop authority. Actual current facts drive stop.
    internal static class GatewayRuntimeProjection
    {
        internal static string Hash(GatewayRecord actual,long historicalRevision)
        {
            if(actual==null)throw new OwnerFailure("GW_RUNTIME_PROJECTION");actual.Validate();
            if(historicalRevision<1 || actual.Revision<historicalRevision || (actual.Phase!="stopped" && actual.Phase!="imported") ||
               (actual.Pending!="" && actual.Pending!="start" && actual.Pending!="stop"))throw new OwnerFailure("GW_RUNTIME_PROJECTION");
            using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s,new UTF8Encoding(false,true)))
            {
                w.Write(0x48574731);w.Write(2);w.Write(9);Text(w,"1.3.7");w.Write(historicalRevision);
                foreach(string v in new string[]{actual.InstallationId,actual.MachineSid,actual.SourceCommit,actual.SourceTree,actual.BundleSha256,actual.OwnerSid,actual.Profile,actual.Registration,actual.Storage,actual.StorageIdentity,actual.DiskIdentity,"stopped","",""})Text(w,v);
                w.Write((byte)0);w.Write(actual.Credential.Length);w.Write(actual.Credential);w.Flush();return GatewayImportAttemptPlan.Hash(s.ToArray());
            }
        }
        private static void Text(BinaryWriter w,string value){byte[] b=new UTF8Encoding(false,true).GetBytes(value);if(b.Length>1024)throw new OwnerFailure("GW_RUNTIME_PROJECTION");w.Write(b.Length);w.Write(b);}
        internal static void AssertTransition(GatewayRecord before,GatewayRecord after,long historicalRevision)
        {
            if(after==null || before==null || after.Revision!=checked(before.Revision+1) || Hash(before,historicalRevision)!=Hash(after,historicalRevision))throw new OwnerFailure("GW_RUNTIME_TRANSITION");
            // Only established start/stop transaction shapes can use runtime
            // admission. Import, migration, unregister and removal cannot.
            bool begin=before.Pending=="" && after.Pending!="" && after.Phase==before.Phase &&
                ((after.Pending=="start" && before.Phase=="stopped" && !before.PossiblyRunning && after.PossiblyRunning) ||
                 (after.Pending=="stop" && after.PossiblyRunning==before.PossiblyRunning));
            bool recover=(before.Pending=="start" || before.Pending=="stop") && after.Pending=="stop" && before.Phase==after.Phase && before.PossiblyRunning==after.PossiblyRunning;
            bool finish=before.Pending!="" && after.Pending=="" &&
                ((before.Pending=="start" && after.Phase=="imported" && after.PossiblyRunning) || (before.Pending=="stop" && after.Phase=="stopped" && !after.PossiblyRunning));
            if(!begin && !recover && !finish)throw new OwnerFailure("GW_RUNTIME_TRANSITION");
        }
    }
    internal sealed class GatewayRuntimeAudit
    {
        internal static void AssertWitnessName(GatewayCommittedRecord witness,string actual)
        {if(witness==null || actual!=witness.Installation+"."+witness.Operation+".committed")throw new OwnerFailure("GW_RUNTIME_AUDIT_NAME");}
        internal readonly GatewayRetirementPlan Plan;private readonly GatewayRecord current;internal GatewayRecord Current{get{return current.Copy();}}internal readonly string JournalSha256;
        internal GatewayRuntimeAudit(GatewayRecord current,GatewayBuildIdentity build,string mainRoot,string witnessRoot,string witnessFile,byte[] witnessCipher,byte[] journal,GatewayRetirementObservation[] leaves,IImportTransitionCrypto crypto)
        {
            if(current==null || build==null || crypto==null || leaves==null || leaves.Length!=5)throw new OwnerFailure("GW_RUNTIME_AUDIT");
            byte[] clear=null;
            try
            {
                clear=crypto.Unprotect(witnessCipher,GatewayCommittedRecord.Entropy(current));GatewayCommittedRecord witness=GatewayCommittedRecord.Decode(clear);string[] fields=witness.Fields();
                if(build.Commit!=current.SourceCommit || build.Tree!=current.SourceTree || build.SupervisorSha256!=fields[4] || current.InstallationId!=fields[0] || current.SourceCommit!=fields[2] || current.SourceTree!=fields[3] || current.MachineSid!=fields[5] || current.OwnerSid!=fields[6] || current.BundleSha256!=fields[24] || mainRoot!=fields[14] || witnessRoot!=witness.RootId || witnessFile!=witness.FileId || GatewayRuntimeProjection.Hash(current,witness.Revision)!=witness.MainHash)throw new OwnerFailure("GW_RUNTIME_AUDIT_BINDING");
                GatewayRetirementJournal history=GatewayRetirementJournal.ReadAudit(journal,current,witness,GatewayImportAttemptPlan.Hash(witnessCipher),crypto);
                if(history.Frames!=10)throw new OwnerFailure("GW_RUNTIME_AUDIT_INCOMPLETE");history.Plan.AssertRetiredLeaves(leaves);Plan=history.Plan;this.current=current.Copy();JournalSha256=GatewayImportAttemptPlan.Hash(journal);
            }
            finally{if(clear!=null)Array.Clear(clear,0,clear.Length);}
        }
        internal string Classification{get{return "authenticated-retirement-audit-reconciliation-required";}}
        internal void AssertSame(GatewayRuntimeAudit other)
        {if(other==null || Plan.Digest!=other.Plan.Digest || JournalSha256!=other.JournalSha256 || !GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(Current),GatewayRecordCodec.Encode(other.Current)))throw new OwnerFailure("GW_RUNTIME_AUDIT_DRIFT");}
    }
    internal interface IRuntimeAdmissionAttempt : IDisposable
    {
        GatewayRecord Safety{get;}void WithEvidence(Action action);void CheckSafety(GatewayRecord expected);void CheckFresh(GatewayRecord expected);void AssertOwnerStopped();
    }
    internal sealed partial class GatewayRuntimeLifetime
    {
        private int revoked;private readonly object gate=new object();internal readonly IOwnerToken Token;private readonly GatewayCoreLifetimeChannel.NativeClaim core;
        internal GatewayRuntimeLifetime(IOwnerToken token,GatewayCoreLifetimeChannel.NativeClaim captured=null){Token=token;core=captured;}
        internal void Revoke(int quiesceMilliseconds=30000)
        {
            Interlocked.Exchange(ref revoked,1);
            if(quiesceMilliseconds<1 || quiesceMilliseconds>30000 || !Monitor.TryEnter(gate,quiesceMilliseconds))throw new OwnerFailure("GW_RUNTIME_ADMISSION_BUSY");
            Monitor.Exit(gate);
        }
        internal void Close(Action close){Revoke();close();}
        internal void Check(){if(Volatile.Read(ref revoked)!=0)throw new OwnerFailure("GW_RUNTIME_ADMISSION_REVOKED");if(core!=null)core.Check();if(Volatile.Read(ref revoked)!=0)throw new OwnerFailure("GW_RUNTIME_ADMISSION_REVOKED");}
        internal void Use(Action action){using(IDisposable lease=Acquire()){Check();action();Check();}}
        internal IDisposable Acquire()
        {
            Check();IDisposable forward=core==null?null:core.Enter();
            if(!Monitor.TryEnter(gate,30000)){if(forward!=null)forward.Dispose();throw new OwnerFailure("GW_RUNTIME_ADMISSION_BUSY");}
            try{Check();return new Lease(gate,forward);}catch{Monitor.Exit(gate);if(forward!=null)forward.Dispose();throw;}
        }
        private sealed class Lease : IDisposable
        {
            private object gate;private IDisposable forward;internal Lease(object actual,IDisposable held){gate=actual;forward=held;}
            public void Dispose(){if(gate!=null){Monitor.Exit(gate);gate=null;}if(forward!=null){forward.Dispose();forward=null;}}
        }
    }
    public sealed partial class OwnerContext
    {
        private IRuntimeAdmissionAttempt runtimeAdmissionResources;private GatewayRuntimeLifetime runtimeLifetime;
        internal GatewayRuntimeLifetime ConfirmRuntimeAdmission(IRuntimeAdmissionAttempt attempt,IOwnedWslFactory factory,GatewayCoreLifetimeChannel.NativeClaim core=null)
        {
            lock(admission)lock(sync)
            {
                if(active!=this || token==null || retained!=null || runtimeAdmissionResources!=null || importStopScope || worker!=null || control!=null || ownership!=null || recovery!=null || ownedStopRequired || attempt==null || factory==null)throw new OwnerFailure("GW_RUNTIME_ADMISSION_CONTEXT");
                if(core!=null)AssertCoreClaim(core);
                runtimeAdmissionResources=attempt;ownedStopRequired=true;retained=this;ImportStopOperationChanged();
                try
                {
                    GatewayRecord actual=attempt.Safety;actual.Validate();WslOwnershipPolicy.AssertBinding(binding,actual.Binding());if(!String.Equals(actual.Profile,ProfileDirectory,StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_RUNTIME_ADMISSION_PROFILE");
                    ownedRecord=actual.Copy();ownedFactory=factory;
                    attempt.WithEvidence(delegate{
                        StopExactOwnedRecord(actual,factory,delegate{attempt.CheckSafety(actual);});Stopwatch age=Stopwatch.StartNew();
                        custody.Check();ownership.Check();attempt.CheckFresh(actual);attempt.AssertOwnerStopped();custody.Check();ownership.Check();GatewayPublicationHold.AssertFresh(age.ElapsedMilliseconds,age.IsRunning);
                        // Retain the actual registered ownership lease through
                        // subsequent worker startup and terminal cleanup.
                        GatewayPublicationHold.AssertFresh(age.ElapsedMilliseconds,age.IsRunning);
                    });
                    if(core!=null)AssertCoreClaim(core);runtimeLifetime=new GatewayRuntimeLifetime(token,core);ownedStopRequired=false;retained=null;return runtimeLifetime;
                }
                catch{ownedStopRequired=true;retained=this;throw new OwnerRecoveryRequired(this);}
            }
        }
        internal void StopRuntimeRecord(GatewayRecord actual,IOwnedWslFactory factory,Action fresh)
        {
            lock(admission)lock(sync)
            {
                if(runtimeAdmissionResources==null || token==null || active!=this || importPublicationClosing || actual==null || factory==null || fresh==null)throw new OwnerFailure("GW_RUNTIME_ADMISSION_CONTEXT");
                actual.Validate();WslOwnershipPolicy.AssertBinding(binding,actual.Binding());ownedStopRequired=true;retained=this;
                try
                {
                    if(control!=null){control.StopAndDispose();control=null;}StopExactOwnedRecord(actual,factory,delegate{WslOwnershipPolicy.AssertBinding(binding,actual.Binding());});
                    // Source/key failure follows safety shutdown deliberately.
                    fresh();ownership.Check();custody.Check();ownedStopRequired=false;retained=null;
                }
                catch{if(runtimeLifetime!=null)runtimeLifetime.Revoke();ownedStopRequired=true;retained=this;throw new OwnerRecoveryRequired(this);}
            }
        }
    }
    // A process-retained native capability, never cold-byte or caller-bool
    // admission. Every cold reopen requires explicit fresh native shutdown.
    internal sealed partial class NativeRuntimeAdmission
    {
        private readonly NativeGatewayStore store;private readonly NativeAttempt attempt;private readonly GatewayRuntimeLifetime lifetime;private readonly GatewayCoreLifetimeChannel.NativeClaim core;
        private NativeRuntimeAdmission(NativeGatewayStore state,NativeAttempt held,GatewayRuntimeLifetime live,GatewayCoreLifetimeChannel.NativeClaim captured=null){store=state;attempt=held;lifetime=live;core=captured;}
        internal static NativeRuntimeAdmission Reconcile(OwnerContext context,NativeGatewayStore store,GatewayRecord actual)
        {
            if(context==null || store==null || actual==null)throw new OwnerFailure("GW_RUNTIME_ADMISSION_ARGUMENT");
            NativeAttempt held=new NativeAttempt(new NativeRuntimeAuditReader(store),actual);GatewayRuntimeLifetime live=context.ConfirmRuntimeAdmission(held,new NativeOwnedWslFactory(held.OpenMountRecovery));return new NativeRuntimeAdmission(store,held,live);
        }
        internal static NativeRuntimeAdmission ReconcileForCore(OwnerContext context,NativeGatewayStore store,GatewayRecord actual,GatewayCoreLifetimeChannel.NativeClaim core)
        {
            if(context==null || store==null || actual==null || core==null)throw new OwnerFailure("GW_RUNTIME_ADMISSION_ARGUMENT");context.AssertCoreClaim(core);if(!Object.ReferenceEquals(store.RequireForwardCore(),core))throw new OwnerFailure("GW_CORE_LIFETIME_BINDING");
            new NativeOwnerPlatform().AssertHelper();GatewayBuildIdentity source=GatewayBuildIdentity.Current();
            if(actual.SourceCommit!=source.Commit || actual.SourceTree!=source.Tree)throw new OwnerFailure("GW_RUNTIME_BUILD_BINDING");
            NativeAttempt held=new NativeAttempt(new NativeRuntimeAuditReader(store),actual);GatewayRuntimeLifetime live=context.ConfirmRuntimeAdmission(held,new NativeOwnedWslFactory(held.OpenMountRecovery),core);
            NativeRuntimeAdmission admitted=new NativeRuntimeAdmission(store,held,live,core);core.Check();return admitted;
        }
        internal GatewayCoreLifetimeChannel.NativeClaim CoreClaim{get{if(core==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");core.Check();return core;}}
        internal void Fence(){lifetime.Check();new NativeOwnerPlatform().AssertHelper();lifetime.Check();}
        internal void WithLive(Action action){lifetime.Use(delegate{Fence();action();Fence();});}
        internal IDisposable AcquireLive(){IDisposable lease=lifetime.Acquire();try{Fence();return lease;}catch{lease.Dispose();throw;}}
        private GatewayRuntimeAudit Audit()
        {Fence();GatewayRuntimeAudit actual=null;attempt.WithEvidence(delegate{actual=attempt.Source.Capture();});Fence();return actual;}
        internal void RevokeStore(NativeGatewayStore actual){if(!Object.ReferenceEquals(store,actual))throw new OwnerFailure("GW_RUNTIME_ADMISSION_STORE");lifetime.Revoke();}
        internal void CloseStore(NativeGatewayStore actual,Action close){if(!Object.ReferenceEquals(store,actual))throw new OwnerFailure("GW_RUNTIME_ADMISSION_STORE");lifetime.Close(close);}
        internal void AssertStore(NativeGatewayStore actual){if(!Object.ReferenceEquals(store,actual))throw new OwnerFailure("GW_RUNTIME_ADMISSION_STORE");Fence();}
        internal void AssertWrite(NativeGatewayStore actual,GatewayRecord before,GatewayRecord after)
        {AssertStore(actual);GatewayRuntimeAudit audit=Audit();if(!GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(before),GatewayRecordCodec.Encode(audit.Current)))throw new OwnerFailure("GW_RUNTIME_ADMISSION_DRIFT");GatewayRuntimeProjection.AssertTransition(before,after,audit.Plan.Witness.Revision);Fence();}
        internal void AssertLaunch(OwnerBinding binding,IOwnerToken token)
        {
            Fence();if(token!=null && !Object.ReferenceEquals(token,lifetime.Token))throw new OwnerFailure("GW_RUNTIME_ADMISSION_TOKEN");
            GatewayRecord current=Audit().Current;WslOwnershipPolicy.AssertBinding(binding,current.Binding());
            if(current.Phase!="stopped" || current.Pending!="start" || !current.PossiblyRunning)throw new OwnerFailure("GW_RUNTIME_ADMISSION_START");Fence();
        }
        internal GatewayRecord CaptureMountAuthority(OwnerBinding binding,IOwnerToken token)
        {AssertLaunch(binding,token);GatewayRecord actual=Audit().Current;AssertLaunch(binding,token);return actual;}
        internal void CheckCurrent(GatewayRecord expected)
        {GatewayRecord actual=Audit().Current;if(!GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(actual),GatewayRecordCodec.Encode(expected)))throw new OwnerFailure("GW_RUNTIME_ADMISSION_DRIFT");}
        internal GatewayRuntimeAudit CaptureForRemoval(){return Audit();}
        private sealed class NativeAttempt : IRuntimeAdmissionAttempt
        {
            internal readonly NativeRuntimeAuditReader Source;private readonly GatewayRecord safety;private readonly object claim=new object();
            internal NativeAttempt(NativeRuntimeAuditReader held,GatewayRecord actual){Source=held;safety=actual.Copy();}
            public GatewayRecord Safety{get{return safety.Copy();}}public void WithEvidence(Action action){Source.WithClaim(claim,action);}
            public void CheckSafety(GatewayRecord expected){if(!GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(safety),GatewayRecordCodec.Encode(expected)))throw new OwnerFailure("GW_RUNTIME_ADMISSION_DRIFT");}
            public void CheckFresh(GatewayRecord expected){CheckSafety(expected);GatewayRuntimeAudit audit=Source.Capture();if(!GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(expected),GatewayRecordCodec.Encode(audit.Current)))throw new OwnerFailure("GW_RUNTIME_ADMISSION_DRIFT");}
            internal GatewayVhdMountRecovery OpenMountRecovery(GatewayRecord actual)
            {
                // The admission calls this inside WithEvidence. The cleanup of a
                // failed admission calls it outside, and needs its own use.
                if(Source.Uses(claim))return OpenCheckedRecovery(actual);
                GatewayVhdMountRecovery result=null;Source.WithClaim(claim,delegate{result=OpenCheckedRecovery(actual);});return result;
            }
            private GatewayVhdMountRecovery OpenCheckedRecovery(GatewayRecord actual)
            {
                // The context owns its stop obligation by now. No caller
                // snapshot bypasses current audit.
                CheckFresh(actual);GatewayVhdMountRecovery held=GatewayVhdMountRecovery.OpenRuntime(actual);
                try{CheckFresh(actual);return held;}catch{if(held!=null)held.Dispose();throw;}
            }
            public void AssertOwnerStopped(){GatewayProvision.AssertNoOwnerProcesses(safety.OwnerSid);}public void Dispose(){Source.CloseClaim(claim);}
        }
    }
}
