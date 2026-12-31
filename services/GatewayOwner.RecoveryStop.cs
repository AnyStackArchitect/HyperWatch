// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Diagnostics;

namespace HyperWatch.GatewayOwner
{
    internal interface IPublicationRecoveryStopAttempt : IDisposable
    {
        void WithEvidence(Action action);
        GatewayImportStopPlan Capture();
        void CheckSafety(GatewayImportStopPlan plan);
        void CheckFresh(GatewayImportStopPlan plan);
        void AssertOwnerStopped();
    }
    public sealed partial class OwnerContext
    {
        private bool recoveryStopAttempted;
        private Stopwatch recoveryStopAge;
        private IPublicationRecoveryStopAttempt recoveryStopResources;
        internal long ConfirmPublicationRecoveryStop(IPublicationRecoveryStopAttempt attempt,IOwnedWslFactory factory,out GatewayImportStopPlan stopped)
        {
            lock(admission)lock(sync)
            {
                stopped=null;
                if(importPublicationClosing)throw new OwnerFailure("GW_PUBLICATION_CLOSING");
                if(active!=this || token==null || binding==null || (retained!=null && retained!=this) || attempt==null || factory==null)throw new OwnerFailure("GW_RECOVERY_STOP_CONTEXT");
                if(recoveryStopAttempted && !Object.ReferenceEquals(recoveryStopResources,attempt))throw new OwnerFailure("GW_RECOVERY_STOP_ATTEMPT_DRIFT");
                if(!recoveryStopAttempted && (importStopScope || worker!=null || ownership!=null || recovery!=null || ownedStopRequired))throw new OwnerFailure("GW_RECOVERY_STOP_CONTEXT_BUSY");
                // Ownership/possible Linux lifetime precede ALL source checks,
                // pin acquisition, native metadata inspection and construction.
                recoveryStopAttempted=true;recoveryStopResources=attempt;importStopScope=true;ownedStopRequired=true;retained=this;
                recoveryStopAge=null;long epoch=0;GatewayImportStopPlan result=null;
                try
                {
                    // The native factory cached this actual authenticated
                    // immutable history before returning the session. Preserve
                    // it before pin acquisition so a pre-pin source close can
                    // still reach independent stop-only cleanup, never proof.
                    if(ownedFactory!=null && ownedFactory.GetType()!=factory.GetType())throw new OwnerFailure("GW_IMPORT_STOP_FACTORY_DRIFT");
                    GatewayImportStopPlan safety=attempt.Capture();if(safety==null)throw new OwnerFailure("GW_IMPORT_STOP_CAPTURE");
                    WslOwnershipPolicy.AssertBinding(binding,safety.Original.Binding());if(!String.Equals(safety.Original.Profile,ProfileDirectory,StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_IMPORT_STOP_PROFILE");
                    if(importStopPlan!=null)importStopPlan.AssertSame(safety);else importStopPlan=safety;
                    ownedRecord=safety.Candidate;if(ownedFactory==null)ownedFactory=factory;
                    attempt.WithEvidence(delegate{
                        epoch=ConfirmImportStop(attempt.Capture,attempt.CheckSafety,factory,out result);recoveryStopAge=Stopwatch.StartNew();
                        AssertImportStop(result,epoch,delegate{attempt.CheckFresh(result);attempt.AssertOwnerStopped();});AssertRecoveryStopFresh();
                    });
                    stopped=result;return epoch;
                }
                catch{ImportStopOperationChanged();ownedStopRequired=true;retained=this;throw new OwnerRecoveryRequired(this);}
            }
        }
        private void AssertRecoveryStopFresh()
        {if(recoveryStopAge==null)throw new OwnerFailure("GW_RECOVERY_STOP_NOT_CONFIRMED");GatewayPublicationHold.AssertFresh(recoveryStopAge.ElapsedMilliseconds,recoveryStopAge.IsRunning);}
        internal void AssertPublicationRecoveryStop(IPublicationRecoveryStopAttempt attempt,GatewayImportStopPlan plan,long epoch)
        {
            lock(admission)lock(sync)
            {
                if(importPublicationClosing)throw new OwnerFailure("GW_RECOVERY_STOP_PROOF_REJECTED");
                try
                {
                    if(!recoveryStopAttempted || !Object.ReferenceEquals(recoveryStopResources,attempt))throw new OwnerFailure("GW_RECOVERY_STOP_ATTEMPT_DRIFT");
                    AssertRecoveryStopFresh();attempt.WithEvidence(delegate{AssertImportStop(plan,epoch,delegate{attempt.CheckFresh(plan);attempt.AssertOwnerStopped();});});AssertRecoveryStopFresh();
                }
                catch{if(token!=null){ImportStopOperationChanged();ownedStopRequired=true;retained=this;}throw new OwnerFailure("GW_RECOVERY_STOP_PROOF_REJECTED");}
            }
        }
    }
    // A native-only retained session, not a writer/COMMITTED capability. A
    // caller keeps this object to request explicit fresh proof after a failure.
    // No receipt is fabricated by the fake orchestration seam below the native
    // factory; a new successful generation invalidates the previous one.
    internal sealed partial class NativePublicationRecoveryStopSession
    {
        private readonly object gate=new object();private readonly OwnerContext context;private readonly NativeAttempt attempt;
        private long generation;private GatewayImportStopPlan plan;
        private NativePublicationRecoveryStopSession(OwnerContext owner,GatewayPublicationRecovery reader,GatewayPublicationRecoverySnapshot snapshot)
        {context=owner;attempt=new NativeAttempt(reader,snapshot);}
        internal static NativePublicationRecoveryStopSession Open(OwnerContext context,GatewayPublicationRecovery reader)
        {if(context==null || reader==null)throw new OwnerFailure("GW_RECOVERY_STOP_ARGUMENT");GatewayPublicationRecoverySnapshot snapshot=reader.NativeStopSource();return new NativePublicationRecoveryStopSession(context,reader,snapshot);}
        internal void Confirm()
        {
            lock(gate)
            {
                generation=0;plan=null;GatewayImportStopPlan stopped;
                long epoch=context.ConfirmPublicationRecoveryStop(attempt,new NativeOwnedWslFactory(),out stopped);plan=stopped;generation=epoch;
            }
        }
        internal void AssertRetainedSession()
        {lock(gate){if(plan==null || generation<1)throw new OwnerFailure("GW_RECOVERY_STOP_NOT_CONFIRMED");context.AssertPublicationRecoveryStop(attempt,plan,generation);}}
        private sealed class NativeAttempt : IPublicationRecoveryStopAttempt
        {
            private readonly GatewayPublicationRecovery reader;private readonly object claim=new object();private readonly GatewayPublicationRecoverySnapshot snapshot;
            internal NativeAttempt(GatewayPublicationRecovery held,GatewayPublicationRecoverySnapshot actual){reader=held;snapshot=actual;}
            public void WithEvidence(Action action){reader.UseStop(claim,action);}
            public GatewayImportStopPlan Capture()
            {
                return snapshot.Plan.StopPlan;
            }
            public void CheckSafety(GatewayImportStopPlan expected){expected.AssertSame(Capture());}
            internal GatewayCoreLifetimeChannel.NativeClaim RequireForwardCore(){return reader.RequireForwardCore();}
            internal GatewayPublicationRecoverySnapshot FreshSnapshot(){snapshot.AssertSame(reader.StopSnapshot());return snapshot;}
            public void CheckFresh(GatewayImportStopPlan expected){CheckSafety(expected);FreshSnapshot();}
            public void AssertOwnerStopped(){GatewayProvision.AssertNoOwnerProcesses(Capture().Original.OwnerSid);}
            public void Dispose(){reader.CloseStop(claim);}
        }
    }
}
