// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Threading;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private sealed class TransportBackend:IGatewayTransportBackend
    {
        internal readonly byte[] Key=TokenKey();internal readonly List<string> Calls=new List<string>();
        internal int Fault=-1;internal bool Delivered;internal bool MissingContext;internal Action<string> Callback;
        internal GatewayTransportContext Context=new GatewayTransportContext(Binding(),"33333333-3333-4333-8333-333333333333",new WorkerStartupReceipt(Binding(),new string('d',64),new string('e',64)));
        private void Step(string name){Calls.Add(name);if(Callback!=null)Callback(name);if(Fault==Calls.Count-1)throw new OwnerFailure("GW_TRANSPORT_SYNTHETIC");}
        public void AssertLive(){Step("live");}
        public byte[] UnprotectBoundKey(){Step("decrypt");Delivered=true;return Key;}
        public long UtcMilliseconds(){Step("utc");return 1700000000000L;}
        public void AssertUnchanged(){Step("unchanged");}
        public GatewayTransportContext CaptureTransportContext(){Step("context");return MissingContext?null:Context;}
    }
    private sealed class TransportValidationBackend:IGatewayTransportValidationBackend
    {
        internal readonly List<string> Calls=new List<string>();internal int Fault=-1;
        internal GatewayTransportContext Context=new GatewayTransportContext(Binding(),"33333333-3333-4333-8333-333333333333",new WorkerStartupReceipt(Binding(),new string('d',64),new string('e',64)));
        internal Action<string> Callback;
        private void Step(string name){Calls.Add(name);if(Callback!=null)Callback(name);if(Fault==Calls.Count-1)throw new OwnerFailure("GW_TRANSPORT_VALIDATION_SYNTHETIC");}
        public void AssertLive(){Step("live");}
        public GatewayTransportContext CaptureCurrentContext(){Step("capture");return Context;}
        public void AssertUnchanged(){Step("unchanged");}
    }
    private static void TransportValidationCases()
    {
        TransportValidationBackend good=new TransportValidationBackend();
        GatewayTransportValidationOperation.Run(good.Context,good,new GatewayTokenDeadline());
        Check(good.Calls.SequenceEqual(new string[]{"live","capture","live","unchanged","live"}));
        for(int fault=0;fault<good.Calls.Count;fault++)
        {
            TransportValidationBackend bad=new TransportValidationBackend{Fault=fault};
            Reject("GW_TRANSPORT_VALIDATION_SYNTHETIC",delegate{GatewayTransportValidationOperation.Run(good.Context,bad,new GatewayTokenDeadline());});
            Check(bad.Calls.Count==fault+1);
        }
        Reject("GW_TRANSPORT_ARGUMENT",delegate{GatewayTransportValidationOperation.Run(null,good,new GatewayTokenDeadline());});
        Reject("GW_TRANSPORT_ARGUMENT",delegate{GatewayTransportValidationOperation.Run(good.Context,null,new GatewayTokenDeadline());});
        Reject("GW_TRANSPORT_ARGUMENT",delegate{GatewayTransportValidationOperation.Run(good.Context,good,null);});
        Reject("GW_TRANSPORT_CONTEXT_DRIFT",delegate{good.Context.AssertSame(null);});
        for(int field=0;field<8;field++)
        {
            OwnerBinding b=Binding();OwnerBinding changed=new OwnerBinding(field==0?"44444444-4444-4444-8444-444444444444":b.InstallationId,
                field==1?"S-1-5-21-1-2-3-2999":b.OwnerSid,field==2?new string('f',40):b.SourceCommit,
                field==3?new string('f',40):b.SourceTree,field==4?new string('f',64):b.BundleSha256);
            GatewayTransportContext actual=new GatewayTransportContext(changed,field==5?"44444444-4444-4444-8444-444444444444":good.Context.KeyGeneration,
                new WorkerStartupReceipt(changed,field==6?new string('a',64):good.Context.Session,field==7?new string('a',64):good.Context.WebCertificateSha256));
            TransportValidationBackend bad=new TransportValidationBackend{Context=actual};
            Reject(field<5?"GW_WSL_BINDING":"GW_TRANSPORT_CONTEXT_DRIFT",delegate{GatewayTransportValidationOperation.Run(good.Context,bad,new GatewayTokenDeadline());});
            Check(bad.Calls.SequenceEqual(new string[]{"live","capture"}));
        }
        TransportValidationBackend missing=new TransportValidationBackend{Context=null};
        Reject("GW_TRANSPORT_CONTEXT_DRIFT",delegate{GatewayTransportValidationOperation.Run(good.Context,missing,new GatewayTokenDeadline());});
        TransportValidationBackend late=new TransportValidationBackend{Callback=delegate(string stage){if(stage=="capture")Thread.Sleep(5050);}};
        Reject("GW_TOKEN_DEADLINE",delegate{GatewayTransportValidationOperation.Run(good.Context,late,new GatewayTokenDeadline());});
        Check(late.Calls.SequenceEqual(new string[]{"live","capture"}));
        foreach(string stopAt in new string[]{"live1","live2","live3","unchanged"})
        {
            GatewayTokenDeadline stopped=new GatewayTokenDeadline();int liveCount=0;
            TransportValidationBackend backendClock=new TransportValidationBackend{Callback=delegate(string stage){
                string current=stage=="live"?"live"+(++liveCount):stage;
                if(current==stopAt)((System.Diagnostics.Stopwatch)typeof(GatewayTokenDeadline).GetField("clock",BindingFlags.Instance|BindingFlags.NonPublic).GetValue(stopped)).Stop();
            }};
            Reject("GW_TOKEN_DEADLINE",delegate{GatewayTransportValidationOperation.Run(good.Context,backendClock,stopped);});
            Check(backendClock.Calls.Last()==(stopAt=="unchanged"?"unchanged":"live"));
        }
        BindingFlags access=BindingFlags.Instance|BindingFlags.Static|BindingFlags.Public|BindingFlags.NonPublic;
        Type permit=typeof(OwnerContext.RuntimeTokenPermit),native=typeof(NativeRuntimeAdmission),backend=native.GetNestedType("ValidationBackend",access);
        Check(PublicationCallOffset(typeof(NativeGatewayRuntime),"ValidateGatewayTransport",typeof(OwnerContext).GetMethod("ValidateGatewayTransport",access))>=0);
        Check(PublicationCallOffset(typeof(OwnerContext),"ValidateGatewayTransport",permit.GetMethod("ValidateTransport",access))>=0);
        Check(PublicationCallOffset(permit,"ValidateTransport",native.GetMethod("ValidateGatewayTransport",access))>=0);
        Check(PublicationCallOffset(native,"ValidateGatewayTransport",typeof(GatewayRuntimeLifetime).GetMethod("AcquireToken",access))>=0);
        Check(PublicationCallOffset(native,"ValidateGatewayTransport",typeof(GatewayTransportValidationOperation).GetMethod("Run",access))>=0);
        Check(PublicationCallOffset(backend,"CaptureCurrentContext",permit.GetMethod("ReadKey",access))>=0);
        Check(PublicationCallOffset(backend,"AssertUnchanged",permit.GetMethod("ReadKey",access))>=0);
        Check(PublicationCallOffset(backend,"CaptureCurrentContext",native.GetMethod("Audit",access))>=0);
        Check(PublicationCallOffset(backend,"AssertUnchanged",native.GetMethod("Audit",access))>=0);
        Check(PublicationCallOffset(backend,"CaptureCurrentContext",typeof(GatewayTokenCipher).GetMethod("Encrypt",access))<0);
        Check(PublicationCallOffset(backend,"AssertUnchanged",typeof(GatewayTokenCipher).GetMethod("Encrypt",access))<0);
        Check(PublicationCallOffset(backend,"CaptureCurrentContext",typeof(NativeInitializationKeyCrypto).GetMethod("Unprotect",access))<0);
        Check(PublicationCallOffset(backend,"AssertUnchanged",typeof(NativeInitializationKeyCrypto).GetMethod("Unprotect",access))<0);
        NativeGatewayRuntime empty=(NativeGatewayRuntime)Activator.CreateInstance(typeof(NativeGatewayRuntime),true);
        Reject("GW_RUNTIME_CLOSED",delegate{empty.ValidateGatewayTransport(good.Context);});
        Reject("GW_TRANSPORT_ARGUMENT",delegate{empty.ValidateGatewayTransport(null);});
        Reject("GW_TOKEN_PERMIT",delegate{OwnerContext.RuntimeTokenPermit.ValidateTransport(null,null,good.Context,new GatewayTokenDeadline());});
        using(System.Security.SecureString password=FixturePassword())
        {
            FakePlatform platform=new FakePlatform();OwnerContext fakeContext=OwnerContext.Open(Binding(),password,platform);
            try {
                NativeRuntimeAdmission absent=(NativeRuntimeAdmission)native.GetConstructors(access).Single().Invoke(new object[]{null,null,null,null});
                Reject("GW_TOKEN_CONTEXT",delegate{fakeContext.ValidateGatewayTransport(absent,good.Context,new GatewayTokenDeadline());});
            } finally {fakeContext.Dispose();}
            Check(platform.Profile.Unloaded && platform.Reduced.Closed);
        }
    }
    private static int TransportGrantCases()
    {
        int start=checks;
        TransportBackend good=new TransportBackend();GatewayTransportGrant grant=GatewayTransportOperation.Run(TokenPlan(),good,new GatewayTokenDeadline());
        Check(good.Key.All(b=>b==0));Check(Object.ReferenceEquals(grant.Context,good.Context));
        byte[] expected=GatewayWebAdmissionCipher.Derive(Binding(),good.Context.KeyGeneration,good.Context.Session,good.Context.WebCertificateSha256,TokenKey());
        Check(grant.WebAdmission==BitConverter.ToString(expected).Replace("-","").ToLowerInvariant());Array.Clear(expected,0,expected.Length);
        Check(TokenDecrypt(grant.EncryptedToken,TokenKey()).Contains("10.20.30.40"));
        Check(good.Calls.SequenceEqual(new string[]{"live","decrypt","live","context","utc","unchanged","live","live"}));
        for(int fault=0;fault<good.Calls.Count;fault++)
        {
            TransportBackend backend=new TransportBackend{Fault=fault};
            Reject("GW_TRANSPORT_SYNTHETIC",delegate{GatewayTransportOperation.Run(TokenPlan(),backend,new GatewayTokenDeadline());});
            Check(!backend.Delivered || backend.Key.All(b=>b==0));
        }
        TransportBackend missing=new TransportBackend{MissingContext=true};
        Reject("GW_TRANSPORT_CONTEXT",delegate{GatewayTransportOperation.Run(TokenPlan(),missing,new GatewayTokenDeadline());});Check(missing.Key.All(b=>b==0));
        TransportBackend wiped=new TransportBackend();int lives=0;
        wiped.Callback=delegate(string name){if(name=="live" && ++lives==4)Check(wiped.Key.All(b=>b==0));};
        GatewayTransportOperation.Run(TokenPlan(),wiped,new GatewayTokenDeadline());Check(lives==4);
        foreach(string stage in new string[]{"context","unchanged"})
        {
            TransportBackend late=new TransportBackend();late.Callback=delegate(string name){if(name==stage)Thread.Sleep(5050);};
            Reject("GW_TOKEN_DEADLINE",delegate{GatewayTransportOperation.Run(TokenPlan(),late,new GatewayTokenDeadline());});Check(late.Key.All(b=>b==0));
        }
        foreach(string pin in new string[]{null,"",new string('f',63),new string('F',64),new string('g',64)})
            Reject("GW_STARTUP_RECEIPT",delegate{new WorkerStartupReceipt(Binding(),new string('d',64),pin);});
        Reject("GW_TRANSPORT_CONTEXT",delegate{new GatewayTransportContext(null,good.Context.KeyGeneration,new WorkerStartupReceipt(Binding(),new string('d',64),new string('e',64)));});
        Reject("GW_TOKEN_PERMIT",delegate{OwnerContext.RuntimeTokenPermit.IssueTransport(null,null,TokenPlan(),new GatewayTokenDeadline());});
        foreach(string value in new string[]{new string('a',64),new string('b',64)})
        {
            byte[] changed=GatewayWebAdmissionCipher.Derive(Binding(),good.Context.KeyGeneration,value,good.Context.WebCertificateSha256,TokenKey());
            Check(BitConverter.ToString(changed).Replace("-","").ToLowerInvariant()!=grant.WebAdmission);Array.Clear(changed,0,changed.Length);
        }
        Check(!typeof(GatewayTransportGrant).IsPublic && !typeof(GatewayTransportContext).IsPublic);
        BindingFlags access=BindingFlags.Instance|BindingFlags.Static|BindingFlags.Public|BindingFlags.NonPublic;
        Type permit=typeof(OwnerContext.RuntimeTokenPermit),native=typeof(NativeRuntimeAdmission),backendType=native.GetNestedType("TokenBackend",access);
        Check(PublicationCallOffset(typeof(NativeGatewayRuntime),"IssueGatewayTransport",typeof(OwnerContext).GetMethod("IssueGatewayTransport",access))>=0);
        Check(PublicationCallOffset(typeof(OwnerContext),"IssueGatewayTransport",permit.GetMethod("IssueTransport",access))>=0);
        Check(PublicationCallOffset(permit,"IssueTransport",native.GetMethod("IssueGatewayTransport",access))>=0);
        Check(PublicationCallOffset(native,"IssueGatewayTransport",typeof(GatewayRuntimeLifetime).GetMethod("AcquireToken",access))>=0);
        Check(PublicationCallOffset(native,"IssueGatewayTransport",typeof(GatewayTransportOperation).GetMethod("Run",access))>=0);
        Check(PublicationCallOffset(backendType,"CaptureTransportContext",permit.GetMethod("CaptureTransportContext",access))>=0);
        NativeGatewayRuntime empty=(NativeGatewayRuntime)Activator.CreateInstance(typeof(NativeGatewayRuntime),true);
        Reject("GW_RUNTIME_CLOSED",delegate{empty.IssueGatewayTransport(TokenPlan());});
        Reject("GW_TRANSPORT_ARGUMENT",delegate{empty.IssueGatewayTransport(null);});
        TransportValidationCases();
        return checks-start;
    }
}
