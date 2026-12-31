// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Text;
using System.Diagnostics;

namespace HyperWatch.GatewayOwner
{
    // Actual completed current-record authority. Never reconstruct a pending
    // record/history or turn a historical journal into current Linux-stop proof.
    internal sealed class GatewayRetirementStopPlan
    {
        private readonly GatewayRecord current;internal readonly string Digest,Manifest;
        internal GatewayRecord Current{get{return current.Copy();}}
        internal GatewayRetirementStopPlan(GatewayRetirementSnapshot actual,GatewayRetirementPlan authenticated)
        {
            if(actual==null || authenticated==null)throw new OwnerFailure("GW_RETIRE_STOP_ARGUMENT");current=actual.Witness.Current;Manifest=authenticated.Digest;
            authenticated.Witness.AssertCurrent(current,actual.Witness.MainRoot,actual.Witness.MainFile,actual.Witness.Root,actual.Witness.File,actual.Witness.Build);
            if(authenticated.WitnessSha256!=GatewayImportAttemptPlan.Hash(actual.Witness.Cipher))throw new OwnerFailure("GW_RETIRE_STOP_BINDING");
            using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s,new UTF8Encoding(false,true))){w.Write("HyperWatch/current-retirement-stop/1.3.7/schema9");w.Write(Manifest);w.Write(GatewayImportAttemptPlan.Hash(GatewayRecordCodec.Encode(current)));w.Write(authenticated.WitnessSha256);w.Flush();Digest=GatewayImportAttemptPlan.Hash(s.ToArray());}
        }
        internal void AssertSame(GatewayRetirementStopPlan other){if(other==null || Digest!=other.Digest)throw new OwnerFailure("GW_RETIRE_STOP_BINDING");}
    }
    internal sealed partial class GatewayRetirementRecovery
    {
        private void AssertHistorical(){if(!recovered || closed || snapshot==null || historicalPlan==null)throw new OwnerFailure("GW_RETIRE_STOP_NO_HISTORY");}
        internal GatewayRetirementStopPlan NativeStopSource()
        {lock(gate){if(backend.GetType()!=typeof(NativeRetirementBackend) || ((NativeRetirementBackend)backend).Preparation || crypto.GetType()!=typeof(NativeImportTransitionCrypto))throw new OwnerFailure("GW_RETIRE_STOP_NATIVE_SOURCE");stopOwner.AssertOrdinaryClose();AssertHistorical();return new GatewayRetirementStopPlan(snapshot,historicalPlan);}}
        internal GatewayRetirementStopPlan HistoricalStopPlan(){lock(gate){stopOwner.AssertAccess();AssertHistorical();return new GatewayRetirementStopPlan(snapshot,historicalPlan);}}
        internal void WithStop(object claim,Action action){stopOwner.Use(gate,claim,AssertHistorical,action);}
        internal void CheckStop(GatewayRetirementStopPlan expected){lock(gate){stopOwner.AssertAccess();Check();expected.AssertSame(new GatewayRetirementStopPlan(snapshot,historicalPlan));}}
        internal void CloseStop(object claim){stopOwner.Close(gate,claim,CloseCore);}
    }
    internal interface IRetirementStopAttempt : IDisposable
    {void WithEvidence(Action action);GatewayRetirementStopPlan Capture();void CheckSafety(GatewayRetirementStopPlan expected);void CheckFresh(GatewayRetirementStopPlan expected);void AssertOwnerStopped();}
    public sealed partial class OwnerContext
    {
        private bool retirementStopAttempted,retirementStopConfirmed;private GatewayRetirementStopPlan retirementStopPlan;private IRetirementStopAttempt retirementStopResources;private Stopwatch retirementStopAge;
        internal long ConfirmRetirementStop(IRetirementStopAttempt attempt,IOwnedWslFactory factory,out GatewayRetirementStopPlan stopped)
        {
            lock(admission)lock(sync)
            {
                stopped=null;if(importPublicationClosing)throw new OwnerFailure("GW_PUBLICATION_CLOSING");
                if(active!=this || token==null || binding==null || (retained!=null && retained!=this) || attempt==null || factory==null)throw new OwnerFailure("GW_RETIRE_STOP_CONTEXT");
                if(retirementStopAttempted && !Object.ReferenceEquals(retirementStopResources,attempt))throw new OwnerFailure("GW_RETIRE_STOP_ATTEMPT_DRIFT");
                if(!retirementStopAttempted && (importStopScope || worker!=null || ownership!=null || recovery!=null || ownedStopRequired))throw new OwnerFailure("GW_RETIRE_STOP_CONTEXT_BUSY");
                retirementStopAttempted=true;retirementStopResources=attempt;importStopScope=true;ownedStopRequired=true;retained=this;retirementStopAge=null;ImportStopOperationChanged();
                try
                {
                    GatewayRetirementStopPlan safety=attempt.Capture();if(safety==null)throw new OwnerFailure("GW_RETIRE_STOP_NO_HISTORY");
                    GatewayRecord actual=safety.Current;WslOwnershipPolicy.AssertBinding(binding,actual.Binding());if(!String.Equals(actual.Profile,ProfileDirectory,StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_RETIRE_STOP_PROFILE");
                    if(retirementStopPlan!=null)retirementStopPlan.AssertSame(safety);else retirementStopPlan=safety;
                    if(ownedFactory!=null && ownedFactory.GetType()!=factory.GetType())throw new OwnerFailure("GW_IMPORT_STOP_FACTORY_DRIFT");if(ownedFactory==null)ownedFactory=factory;else factory=ownedFactory;
                    // Cache exact registered safety authority before fallible
                    // pin or source checks; evidence loss cannot strand cleanup.
                    ownedRecord=actual;
                    attempt.WithEvidence(delegate{if(control!=null){control.StopAndDispose();control=null;}StopExactOwnedRecord(actual,factory,delegate{attempt.CheckSafety(safety);});retirementStopAge=Stopwatch.StartNew();ownedStopRequired=false;retirementStopConfirmed=true;retained=null;AssertRetirementStopCore(attempt,safety,importStopGeneration);});
                    stopped=safety;return importStopGeneration;
                }
                catch{ImportStopOperationChanged();ownedStopRequired=true;retained=this;throw new OwnerRecoveryRequired(this);}
            }
        }
        internal void AssertRetirementStop(IRetirementStopAttempt attempt,GatewayRetirementStopPlan plan,long epoch)
        {WithRetirementStop(attempt,plan,epoch,delegate{});}
        internal void WithRetirementStep(IRetirementStopAttempt attempt,GatewayRetirementStopPlan plan,long epoch,Action<Stopwatch,Action> action)
        {lock(admission)lock(sync){try{WithRetirementStop(attempt,plan,epoch,delegate(Stopwatch age){if(action==null)throw new OwnerFailure("GW_RETIRE_STOP_ARGUMENT");action(age,delegate{custody.Check();ownership.Check();attempt.AssertOwnerStopped();RetirementStopFresh();});});}finally{ImportStopOperationChanged();if(token!=null && !importPublicationClosing){ownedStopRequired=true;retained=this;}}}}
        internal void WithRetirementStop(IRetirementStopAttempt attempt,GatewayRetirementStopPlan plan,long epoch,Action<Stopwatch> action)
        {
            lock(admission)lock(sync)
            {
                if(importPublicationClosing)throw new OwnerFailure("GW_RETIRE_STOP_PROOF_REJECTED");
                try
                {
                    if(action==null)throw new OwnerFailure("GW_RETIRE_STOP_ARGUMENT");
                    attempt.WithEvidence(delegate{AssertRetirementStopCore(attempt,plan,epoch);action(retirementStopAge);AssertRetirementStopCore(attempt,plan,epoch);});
                }
                catch(Exception failure)
                {
                    if(token!=null){ImportStopOperationChanged();ownedStopRequired=true;retained=this;}
                    // The events have to show when only the time ran out.
                    throw new OwnerFailure(failure is OwnerFailure && failure.Message=="GW_PUBLICATION_PROOF_EXPIRED"?failure.Message:"GW_RETIRE_STOP_PROOF_REJECTED");
                }
            }
        }
        // Caller holds Context admission and the single evidence reservation.
        // Do not recursively acquire the non-reentrant reservation here.
        private void AssertRetirementStopCore(IRetirementStopAttempt attempt,GatewayRetirementStopPlan plan,long epoch)
        {
            if(active!=this || token==null || profile==null || retained!=null || !retirementStopConfirmed || !Object.ReferenceEquals(retirementStopResources,attempt) || retirementStopPlan==null || epoch!=importStopGeneration || ownedStopRequired || worker!=null || control!=null || recovery!=null || ownership==null)throw new OwnerFailure("GW_RETIRE_STOP_PROOF");
            retirementStopPlan.AssertSame(plan);RetirementStopFresh();custody.Check();ownership.Check();attempt.CheckFresh(plan);attempt.AssertOwnerStopped();custody.Check();ownership.Check();RetirementStopFresh();
        }
        private void RetirementStopFresh(){if(retirementStopAge==null)throw new OwnerFailure("GW_RETIRE_STOP_CLOCK");GatewayPublicationHold.AssertFresh(retirementStopAge.ElapsedMilliseconds,retirementStopAge.IsRunning);}
    }
    internal sealed partial class NativeRetirementStopSession
    {
        private readonly object gate=new object();private readonly OwnerContext context;private readonly NativeAttempt attempt;private GatewayRetirementStopPlan plan;private long epoch;
        private NativeRetirementStopSession(OwnerContext owner,GatewayRetirementRecovery reader,GatewayRetirementStopPlan actual){context=owner;attempt=new NativeAttempt(reader,actual);}
        internal static NativeRetirementStopSession Open(OwnerContext context,GatewayRetirementRecovery reader)
        {if(context==null || reader==null)throw new OwnerFailure("GW_RETIRE_STOP_ARGUMENT");return new NativeRetirementStopSession(context,reader,reader.NativeStopSource());}
        internal void Confirm(){lock(gate){plan=null;epoch=0;GatewayRetirementStopPlan actual;long generation=context.ConfirmRetirementStop(attempt,new NativeOwnedWslFactory(),out actual);plan=actual;epoch=generation;}}
        internal void AssertRetainedSession(){lock(gate){if(plan==null || epoch<1)throw new OwnerFailure("GW_RETIRE_STOP_NOT_CONFIRMED");context.AssertRetirementStop(attempt,plan,epoch);}}
        // Acquire Context before Reader before Backend. Never enter this from
        // inside native IO custody or allow arbitrary work inside the claim.
        internal void RetireNext(NativeRetirementBackend backend){NativeEffect.Run(this,backend);}
        internal sealed class NativeEffect
        {
            private readonly NativeRetirementBackend backend;private readonly GatewayRetirementRecovery reader;private readonly Stopwatch age;private readonly Action authority;
            private GatewayRetirementSnapshot source;private string journalHash;private bool bound,used;
            private NativeEffect(NativeRetirementBackend actual,GatewayRetirementRecovery held,Stopwatch stopped,Action currentAuthority){backend=actual;reader=held;age=stopped;authority=currentAuthority;}
            internal static void Run(NativeRetirementStopSession session,NativeRetirementBackend backend)
            {
                lock(session.gate)
                {
                    if(session.plan==null || session.epoch<1 || backend==null)throw new OwnerFailure("GW_RETIRE_STOP_NOT_CONFIRMED");
                    try{session.context.WithRetirementStep(session.attempt,session.plan,session.epoch,delegate(Stopwatch age,Action authority){session.attempt.RetireNext(backend,new NativeEffect(backend,session.attempt.Reader,age,authority));});}
                    finally{session.plan=null;session.epoch=0;}
                }
            }
            internal Stopwatch Clock{get{return age;}}
            internal void Bind(GatewayRetirementRecovery actual,GatewayRetirementSnapshot current,byte[] image)
            {if(bound || used || !Object.ReferenceEquals(reader,actual))throw new OwnerFailure("GW_RETIRE_STEP_PERMIT");bound=true;source=current;journalHash=GatewayImportAttemptPlan.Hash(image);}
            internal Action Consume(NativeRetirementBackend actual,GatewayRetirementSnapshot current,byte[] image)
            {if(used || !bound || !Object.ReferenceEquals(backend,actual) || !Object.ReferenceEquals(source,current) || journalHash!=GatewayImportAttemptPlan.Hash(image))throw new OwnerFailure("GW_RETIRE_STEP_PERMIT");used=true;GatewayPublicationHold.AssertFresh(age.ElapsedMilliseconds,age.IsRunning);return delegate{authority();new NativeOwnerPlatform().AssertHelper();backend.FenceForward(age);};}
        }
        private sealed class NativeAttempt : IRetirementStopAttempt
        {
            private readonly GatewayRetirementRecovery reader;private readonly GatewayRetirementStopPlan safety;private readonly object claim=new object();
            internal NativeAttempt(GatewayRetirementRecovery source,GatewayRetirementStopPlan actual){reader=source;safety=actual;}
            public void WithEvidence(Action action){reader.WithStop(claim,action);}public GatewayRetirementStopPlan Capture(){return safety;}
            public void CheckSafety(GatewayRetirementStopPlan expected){expected.AssertSame(safety);}public void CheckFresh(GatewayRetirementStopPlan expected){CheckSafety(expected);reader.CheckStop(expected);}
            public void AssertOwnerStopped(){GatewayProvision.AssertNoOwnerProcesses(safety.Current.OwnerSid);}public void Dispose(){reader.CloseStop(claim);}
            internal GatewayRetirementRecovery Reader{get{return reader;}}
            internal void RetireNext(NativeRetirementBackend backend,NativeEffect permit){reader.NativeRetireNext(backend,permit);}
        }
    }
}
