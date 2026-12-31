// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Threading;

namespace HyperWatch.GatewayOwner
{
    internal sealed partial class OwnerWorker
    {
        internal WorkerStartupReceipt AssertLiveStartup(OwnerBinding expected,WorkerStartupReceipt receipt,GatewayTokenDeadline age)
        {
            using(age.Enter(sync))
            {
                if(!started || closed || startupTerminal || stop==null || stop.WaitOne(0) || failureCode!="none" || supervisor==null || !supervisor.IsAlive || startupReceipt==null || (receipt!=null && !Object.ReferenceEquals(receipt,startupReceipt)))throw new OwnerFailure("GW_TOKEN_WORKER");
                WslOwnershipPolicy.AssertBinding(expected,startupBinding);WslOwnershipPolicy.AssertBinding(expected,startupReceipt.Binding);age.Check();return startupReceipt;
            }
        }
    }
    public sealed partial class OwnerContext
    {
        private NativeRuntimeKeyReader runtimeTokenKey;
        private void CloseRuntimeTokenKey(){if(runtimeTokenKey!=null){runtimeTokenKey.Dispose();runtimeTokenKey=null;}}
        internal string IssueGatewayToken(NativeRuntimeAdmission capability,GatewayTokenPlan plan,GatewayTokenDeadline age)
        {
            if(capability==null || plan==null || age==null)throw new OwnerFailure("GW_TOKEN_ARGUMENT");
            // Dispose uses admission -> context.sync -> lifetime. A broker
            // must enter context.sync BEFORE the lifetime; never reverse it.
            using(age.Enter(sync))return RuntimeTokenPermit.Issue(this,capability,plan,age);
        }
        internal GatewayTransportGrant IssueGatewayTransport(NativeRuntimeAdmission capability,GatewayTokenPlan plan,GatewayTokenDeadline age)
        {
            if(capability==null || plan==null || age==null)throw new OwnerFailure("GW_TRANSPORT_ARGUMENT");
            using(age.Enter(sync))return RuntimeTokenPermit.IssueTransport(this,capability,plan,age);
        }
        internal void ValidateGatewayTransport(NativeRuntimeAdmission capability,GatewayTransportContext expected,GatewayTokenDeadline age)
        {
            if(capability==null || expected==null || age==null)throw new OwnerFailure("GW_TRANSPORT_ARGUMENT");
            using(age.Enter(sync))RuntimeTokenPermit.ValidateTransport(this,capability,expected,age);
        }
        internal sealed class RuntimeTokenPermit
        {
            private readonly OwnerContext context;private readonly NativeRuntimeAdmission capability;
            private readonly OwnerWorker worker;private readonly WorkerStartupReceipt receipt;
            private RuntimeTokenPermit(OwnerContext actual,NativeRuntimeAdmission admitted,GatewayTokenDeadline age)
            {
                context=actual;capability=admitted;CheckContext(age);worker=context.worker;receipt=worker.AssertLiveStartup(context.binding,null,age);Check(age);
            }
            internal static string Issue(OwnerContext actual,NativeRuntimeAdmission admitted,GatewayTokenPlan plan,GatewayTokenDeadline age)
            {
                if(actual==null || admitted==null || plan==null || age==null || !Monitor.IsEntered(actual.sync))throw new OwnerFailure("GW_TOKEN_PERMIT");
                RuntimeTokenPermit permit=new RuntimeTokenPermit(actual,admitted,age);return admitted.IssueGatewayToken(plan,permit,age);
            }
            internal static GatewayTransportGrant IssueTransport(OwnerContext actual,NativeRuntimeAdmission admitted,GatewayTokenPlan plan,GatewayTokenDeadline age)
            {
                if(actual==null || admitted==null || plan==null || age==null || !Monitor.IsEntered(actual.sync))throw new OwnerFailure("GW_TOKEN_PERMIT");
                RuntimeTokenPermit permit=new RuntimeTokenPermit(actual,admitted,age);return admitted.IssueGatewayTransport(plan,permit,age);
            }
            internal static void ValidateTransport(OwnerContext actual,NativeRuntimeAdmission admitted,GatewayTransportContext expected,GatewayTokenDeadline age)
            {
                if(actual==null || admitted==null || expected==null || age==null || !Monitor.IsEntered(actual.sync))throw new OwnerFailure("GW_TOKEN_PERMIT");
                RuntimeTokenPermit permit=new RuntimeTokenPermit(actual,admitted,age);admitted.ValidateGatewayTransport(expected,permit,age);
            }
            internal GatewayTransportContext CaptureTransportContext(string generation,GatewayTokenDeadline age)
            {Check(age);GatewayTransportContext result=new GatewayTransportContext(context.binding,generation,receipt);Check(age);return result;}
            private void CheckContext(GatewayTokenDeadline age)
            {
                age.Check();if(!Monitor.IsEntered(context.sync) || active!=context || retained!=null || context.token==null || context.profile==null || context.custody==null || context.ownership==null || context.worker==null || context.runtimeLifetime==null || context.runtimeAdmissionResources==null || context.importPublicationClosing)throw new OwnerFailure("GW_TOKEN_CONTEXT");
                capability.AssertTokenContext(context.runtimeLifetime,context.token);context.custody.Check();context.ownership.Check();age.Check();
            }
            internal void Check(GatewayTokenDeadline age)
            {
                CheckContext(age);if(!Object.ReferenceEquals(worker,context.worker))throw new OwnerFailure("GW_TOKEN_WORKER");worker.AssertLiveStartup(context.binding,receipt,age);age.Check();
            }
            internal GatewayRuntimeKeyEnvelope ReadKey(GatewayRuntimeAudit authenticated,GatewayTokenDeadline age)
            {
                Check(age);if(authenticated==null)throw new OwnerFailure("GW_TOKEN_AUDIT");
                WslOwnershipPolicy.AssertBinding(context.binding,authenticated.Current.Binding());
                if(!String.Equals(context.ProfileDirectory,authenticated.Current.Profile,StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_TOKEN_PROFILE");
                if(context.runtimeTokenKey==null)context.runtimeTokenKey=new NativeRuntimeKeyReader(authenticated.Plan.Witness);
                GatewayRuntimeKeyEnvelope encrypted=context.runtimeTokenKey.Capture();encrypted.AssertHistoricalBinding(authenticated.Plan.Witness,authenticated.Current);Check(age);return encrypted;
            }
        }
    }
    internal sealed partial class NativeRuntimeAdmission
    {
        internal void AssertTokenContext(GatewayRuntimeLifetime actual,IOwnerToken token)
        {if(!Object.ReferenceEquals(actual,lifetime) || !Object.ReferenceEquals(token,lifetime.Token))throw new OwnerFailure("GW_TOKEN_CAPABILITY");lifetime.Check();}
        internal string IssueGatewayToken(GatewayTokenPlan plan,OwnerContext.RuntimeTokenPermit permit,GatewayTokenDeadline age)
        {
            if(plan==null || permit==null || age==null)throw new OwnerFailure("GW_TOKEN_ARGUMENT");
            // The private permit verifies that the context monitor is already
            // held. No callback below acquires it while holding lifetime.
            permit.Check(age);
            using(IDisposable held=lifetime.AcquireToken(age))
            {
                return GatewayTokenOperation.Run(plan,new TokenBackend(this,permit,age),age);
            }
        }
        internal GatewayTransportGrant IssueGatewayTransport(GatewayTokenPlan plan,OwnerContext.RuntimeTokenPermit permit,GatewayTokenDeadline age)
        {
            if(plan==null || permit==null || age==null)throw new OwnerFailure("GW_TRANSPORT_ARGUMENT");permit.Check(age);
            using(IDisposable held=lifetime.AcquireToken(age))return GatewayTransportOperation.Run(plan,new TokenBackend(this,permit,age),age);
        }
        internal void ValidateGatewayTransport(GatewayTransportContext expected,OwnerContext.RuntimeTokenPermit permit,GatewayTokenDeadline age)
        {
            if(expected==null || permit==null || age==null)throw new OwnerFailure("GW_TRANSPORT_ARGUMENT");permit.Check(age);
            using(IDisposable held=lifetime.AcquireToken(age))GatewayTransportValidationOperation.Run(expected,new ValidationBackend(this,permit,age),age);
        }
        private sealed class ValidationBackend:IGatewayTransportValidationBackend
        {
            private readonly NativeRuntimeAdmission owner;private readonly OwnerContext.RuntimeTokenPermit permit;private readonly GatewayTokenDeadline age;
            private GatewayRuntimeAudit before;private GatewayRuntimeKeyEnvelope encrypted;
            internal ValidationBackend(NativeRuntimeAdmission actual,OwnerContext.RuntimeTokenPermit bound,GatewayTokenDeadline deadline){owner=actual;permit=bound;age=deadline;}
            public void AssertLive(){owner.Fence();permit.Check(age);age.Check();}
            public GatewayTransportContext CaptureCurrentContext()
            {
                AssertLive();before=owner.Audit();GatewayRecord current=before.Current;
                GatewayTokenRunningPolicy.Assert(current.Phase,current.Pending,current.PossiblyRunning);
                encrypted=permit.ReadKey(before,age);GatewayTransportContext result=permit.CaptureTransportContext(encrypted.Generation,age);AssertLive();return result;
            }
            public void AssertUnchanged()
            {
                AssertLive();if(before==null || encrypted==null)throw new OwnerFailure("GW_TOKEN_AUDIT");
                before.AssertSame(owner.Audit());GatewayRuntimeKeyEnvelope after=permit.ReadKey(before,age);
                if(after.Sha256!=encrypted.Sha256 || after.Generation!=encrypted.Generation)throw new OwnerFailure("GW_TOKEN_KEY_DRIFT");AssertLive();
            }
        }
        private sealed class TokenBackend:IGatewayTransportBackend
        {
            private readonly NativeRuntimeAdmission owner;private readonly OwnerContext.RuntimeTokenPermit permit;private readonly GatewayTokenDeadline age;
            private GatewayRuntimeAudit before;private GatewayRuntimeKeyEnvelope encrypted;
            internal TokenBackend(NativeRuntimeAdmission actual,OwnerContext.RuntimeTokenPermit bound,GatewayTokenDeadline deadline){owner=actual;permit=bound;age=deadline;}
            public void AssertLive(){owner.Fence();permit.Check(age);age.Check();}
            public byte[] UnprotectBoundKey()
            {
                byte[] cipher=null,entropy=null;
                try
                {
                    AssertLive();before=owner.Audit();GatewayRecord current=before.Current;
                    GatewayTokenRunningPolicy.Assert(current.Phase,current.Pending,current.PossiblyRunning);
                    encrypted=permit.ReadKey(before,age);
                    // The actual sealed witness/current audit and immutable
                    // ciphertext binding precede entropy access and DPAPI.
                    age.Check();cipher=encrypted.Cipher();entropy=encrypted.Entropy();return new NativeInitializationKeyCrypto(owner.CoreClaim,age).Unprotect(cipher,entropy);
                }
                finally{foreach(byte[] b in new byte[][]{cipher,entropy})if(b!=null)Array.Clear(b,0,b.Length);}
            }
            public long UtcMilliseconds(){return checked((DateTime.UtcNow.Ticks-621355968000000000L)/10000L);}
            public GatewayTransportContext CaptureTransportContext()
            {
                AssertLive();if(before==null || encrypted==null)throw new OwnerFailure("GW_TOKEN_AUDIT");
                GatewayTransportContext result=permit.CaptureTransportContext(encrypted.Generation,age);AssertLive();return result;
            }
            public void AssertUnchanged()
            {
                before.AssertSame(owner.Audit());GatewayRuntimeKeyEnvelope after=permit.ReadKey(before,age);
                if(after.Sha256!=encrypted.Sha256 || after.Generation!=encrypted.Generation)throw new OwnerFailure("GW_TOKEN_KEY_DRIFT");AssertLive();
            }
        }
    }
    internal sealed partial class GatewayRuntimeLifetime
    {
        internal IDisposable AcquireToken(GatewayTokenDeadline age)
        {
            if(age==null)throw new OwnerFailure("GW_TOKEN_ARGUMENT");Check();IDisposable forward=core==null?null:core.Enter(),lease=null;
            try{lease=age.Enter(gate);Check();age.Check();return new TokenLease(lease,forward);}catch{if(lease!=null)lease.Dispose();if(forward!=null)forward.Dispose();throw;}
        }
        private sealed class TokenLease:IDisposable
        {
            private IDisposable gate,forward;internal TokenLease(IDisposable held,IDisposable coreWork){gate=held;forward=coreWork;}
            public void Dispose(){if(gate!=null){gate.Dispose();gate=null;}if(forward!=null){forward.Dispose();forward=null;}}
        }
    }
    internal sealed partial class NativeGatewayRuntime
    {
        internal void ValidateGatewayTransport(GatewayTransportContext expected)
        {
            if(expected==null)throw new OwnerFailure("GW_TRANSPORT_ARGUMENT");GatewayTokenDeadline age=new GatewayTokenDeadline();
            using(age.Enter(gate)){AssertOpen();if(context==null || capability==null)throw new OwnerFailure("GW_TOKEN_CONTEXT");context.ValidateGatewayTransport(capability,expected,age);age.Check();}
        }
        internal GatewayTransportGrant IssueGatewayTransportWithin(GatewayTokenPlan plan,GatewayTokenDeadline age)
        {
            if(plan==null || age==null)throw new OwnerFailure("GW_TRANSPORT_ARGUMENT");age.Check();
            using(age.Enter(gate)){AssertOpen();if(context==null || capability==null)throw new OwnerFailure("GW_TOKEN_CONTEXT");GatewayTransportGrant result=context.IssueGatewayTransport(capability,plan,age);age.Check();return result;}
        }
        internal void ValidateGatewayTransportWithin(GatewayTransportContext expected,GatewayTokenDeadline age)
        {
            if(expected==null || age==null)throw new OwnerFailure("GW_TRANSPORT_ARGUMENT");age.Check();
            using(age.Enter(gate)){AssertOpen();if(context==null || capability==null)throw new OwnerFailure("GW_TOKEN_CONTEXT");context.ValidateGatewayTransport(capability,expected,age);age.Check();}
        }
        internal GatewayTransportGrant IssueGatewayTransport(GatewayTokenPlan plan)
        {
            if(plan==null)throw new OwnerFailure("GW_TRANSPORT_ARGUMENT");GatewayTokenDeadline age=new GatewayTokenDeadline();
            using(age.Enter(gate)){AssertOpen();if(context==null || capability==null)throw new OwnerFailure("GW_TOKEN_CONTEXT");GatewayTransportGrant result=context.IssueGatewayTransport(capability,plan,age);age.Check();return result;}
        }
        internal string IssueGatewayToken(GatewayTokenPlan plan)
        {
            if(plan==null)throw new OwnerFailure("GW_TOKEN_ARGUMENT");GatewayTokenDeadline age=new GatewayTokenDeadline();
            using(age.Enter(gate)){AssertOpen();if(context==null || capability==null)throw new OwnerFailure("GW_TOKEN_CONTEXT");string result=context.IssueGatewayToken(capability,plan,age);age.Check();return result;}
        }
    }
}
