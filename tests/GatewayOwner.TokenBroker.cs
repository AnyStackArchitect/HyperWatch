// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using HyperWatch.GatewayOwner;
internal static partial class GatewayOwnerOffline
{
    private static GatewayTokenPlan TokenPlan(int flags=0,string target="10.20.30.40",string user="HYPERWATCH\\operator",string cluster="Cluster A",string vm="VM 01",int ttl=30,string certificate=TokenCertificate)
    {return new GatewayTokenPlan(user,cluster,vm,target,certificate,ttl,(flags&1)!=0,(flags&2)!=0,(flags&4)!=0,(flags&8)!=0,(flags&16)!=0,(flags&32)!=0);}
    private const string TokenCertificate="sha256:07:0e:15:1c:23:2a:31:38:3f:46:4d:54:5b:62:69:70:77:7e:85:8c:93:9a:a1:a8:af:b6:bd:c4:cb:d2:d9:e0";
    private static byte[] TokenKey(){return Enumerable.Range(1,16).Select(i=>(byte)i).ToArray();}
    private sealed class TokenBackend:IGatewayTokenBackend
    {
        internal readonly byte[] Key=TokenKey();internal readonly List<string> Calls=new List<string>();internal int Fault=-1;internal Action<string> Callback;internal bool Delivered;
        private void Step(string name){Calls.Add(name);if(Callback!=null)Callback(name);if(Fault==Calls.Count-1)throw new OwnerFailure("GW_TOKEN_SYNTHETIC");}
        public void AssertLive(){Step("live");}
        public byte[] UnprotectBoundKey(){Step("decrypt");Delivered=true;return Key;}
        public long UtcMilliseconds(){Step("utc");return 1700000000000L;}
        public void AssertUnchanged(){Step("unchanged");}
    }
    private static string TokenDecrypt(string output,byte[] key)
    {
        byte[] input=Convert.FromBase64String(output),clear=null;
        try
        {
            using(Aes aes=Aes.Create())
            {aes.KeySize=128;aes.Key=key;aes.IV=new byte[16];aes.Mode=CipherMode.CBC;aes.Padding=PaddingMode.PKCS7;using(ICryptoTransform transform=aes.CreateDecryptor())clear=transform.TransformFinalBlock(input,0,input.Length);}
            using(HMACSHA256 h=new HMACSHA256(key))Check(GatewayImportAttemptLog.Equal(clear.Take(32).ToArray(),h.ComputeHash(clear,32,clear.Length-32)));
            return new UTF8Encoding(false,true).GetString(clear,32,clear.Length-32);
        }
        finally{Array.Clear(input,0,input.Length);if(clear!=null)Array.Clear(clear,0,clear.Length);}
    }
    internal static int TokenBrokerCases()
    {
        int start=checks;long now=1700000000000L;
        for(int flags=0;flags<64;flags++)foreach(int ttl in new int[]{10,30,120})
        {
            GatewayTokenPlan plan=TokenPlan(flags,ttl:ttl);byte[] key=TokenKey();string data=GatewayTokenCipher.Encrypt(plan,key,now);Check(key.SequenceEqual(TokenKey()));string json=TokenDecrypt(data,key);Check(json.StartsWith("{\"username\":\"HYPERWATCH\\\\operator\",\"expires\":"+(now+ttl*1000L)+",",StringComparison.Ordinal));
            foreach(string expected in new string[]{"\"port\":\"3389\"","\"security\":\"nla\"","\"resize-method\":\"display-update\"","\"ignore-cert\":\"false\"","\"cert-fingerprints\":\""+TokenCertificate+"\"","\"protocol\":\"rdp\"","\"hostname\":\"10.20.30.40\""})Check(json.Contains(expected));
            Check(!json.Contains("password") && !json.Contains("Administrator") && !json.Contains("secret"));
        }
        foreach(string bad in new string[]{null,""," ","127.0.0.1","0.0.0.0","169.254.1.2","224.0.0.1","255.255.255.255","::1","::","::ffff:127.0.0.1","::ffff:169.254.1.2","fe80::123","ff02::1","::abcd","fe80::1%1","[2001:db8::1]","10.1","012.1.2.3","0x7f000001","2130706433","10.0.0.999","1.2.3.004","a/b","a\\b","a@b","a:b","https://vm","vm:3389","vm?x","vm#x","localhost","LOCALHOST","foo.localhost","bad..name","-bad.name","bad-.name","vm\n"," vm","vm ","vm\0x","vm\tx",new string('a',64)+".test",new string('a',256)})Reject("GW_TOKEN_TARGET",delegate{TokenPlan(target:bad);});
        foreach(string good in new string[]{"10.1.2.3","192.168.0.10","172.16.0.1","vm","vm.hyperwatch.test","VM.HYPERWATCH.TEST","2001:db8::1","fd00::23","::ffff:10.1.2.3"})Check(TokenPlan(target:good).Target.Length>0);
        Check(TokenPlan(target:"VM.HYPERWATCH.TEST").Target=="vm.hyperwatch.test" && TokenPlan(target:"::ffff:10.1.2.3").Target=="10.1.2.3");
        foreach(string bad in new string[]{null,"","\r","\0","x\ny","x\ty",new string('a',257),"\ud800","\udc00"})Reject("GW_TOKEN_TEXT",delegate{TokenPlan(user:bad);});
        foreach(int ttl in new int[]{Int32.MinValue,-1,0,9,121,Int32.MaxValue})Reject("GW_TOKEN_TTL",delegate{TokenPlan(ttl:ttl);});
        foreach(string bad in new string[]{null,"","sha256:","SHA256:"+TokenCertificate.Substring(7),TokenCertificate.ToUpperInvariant(),TokenCertificate.Substring(7),TokenCertificate+":00",TokenCertificate.Substring(0,TokenCertificate.Length-3),"sha1:"+TokenCertificate.Substring(7),TokenCertificate+"\",\"ignore-cert\":\"true",TokenCertificate+","+TokenCertificate," "+TokenCertificate})Reject("GW_TOKEN_CERTIFICATE",delegate{TokenPlan(certificate:bad);});
        foreach(byte[] bad in new byte[][]{null,new byte[0],new byte[15],new byte[16],new byte[17]})Check(RetireFails(delegate{GatewayTokenCipher.Encrypt(TokenPlan(),bad,now);}));
        foreach(long bad in new long[]{-1,9007199254740991L,Int64.MaxValue})Reject("GW_TOKEN_ARGUMENT",delegate{GatewayTokenCipher.Encrypt(TokenPlan(),TokenKey(),bad);});
        Check(TokenPlan(cluster:"",vm:" VM ").Connection=="HyperWatch - VM");Check(TokenPlan(vm:new string('x',256)).Connection.Length==180);
        Check(TokenDecrypt(GatewayTokenCipher.Encrypt(TokenPlan(user:"D\\u\"ser",cluster:"Snowman ☃",vm:"Emoji \ud83d\ude00"),TokenKey(),now),TokenKey()).Contains("Emoji \ud83d\ude00"));
        foreach(string phase in new string[]{null,"","stopped","imported","ImportED","ready","failed"})foreach(string pending in new string[]{null,"","start","stop","import"})foreach(bool running in new bool[]{false,true})
        {if(phase=="imported" && pending=="" && running){GatewayTokenRunningPolicy.Assert(phase,pending,running);Check(true);}else Reject("GW_TOKEN_NOT_RUNNING",delegate{GatewayTokenRunningPolicy.Assert(phase,pending,running);});}
        TokenBackend goodBackend=new TokenBackend();string result=GatewayTokenOperation.Run(TokenPlan(),goodBackend,new GatewayTokenDeadline());Check(result.Length>0 && goodBackend.Key.All(b=>b==0));string[] order=goodBackend.Calls.ToArray();Check(order.SequenceEqual(new string[]{"live","decrypt","live","utc","unchanged","live"}));
        for(int fault=0;fault<order.Length;fault++)
        {
            TokenBackend fake=new TokenBackend{Fault=fault};Reject("GW_TOKEN_SYNTHETIC",delegate{GatewayTokenOperation.Run(TokenPlan(),fake,new GatewayTokenDeadline());});Check(fake.Calls.Count==fault+1 && fake.Calls.SequenceEqual(order.Take(fault+1)));Check(fake.Delivered?fake.Key.All(b=>b==0):fake.Key.SequenceEqual(TokenKey()));
        }
        TokenBackend late=new TokenBackend();GatewayTokenDeadline expired=new GatewayTokenDeadline();late.Callback=delegate(string stage){if(stage=="unchanged")Thread.Sleep(5100);};Reject("GW_TOKEN_DEADLINE",delegate{GatewayTokenOperation.Run(TokenPlan(),late,expired);});Check(late.Key.All(b=>b==0) && late.Calls.Last()=="unchanged");Reject("GW_TOKEN_DEADLINE",delegate{expired.Enter(new object());});
        object outerGate=new object();using(ManualResetEvent locked=new ManualResetEvent(false))using(ManualResetEvent unlock=new ManualResetEvent(false))
        {
            Thread holder=new Thread(delegate(){lock(outerGate){locked.Set();unlock.WaitOne();}});holder.Start();Check(locked.WaitOne(5000));GatewayTokenDeadline waiting=new GatewayTokenDeadline();
            try{Reject("GW_TOKEN_DEADLINE",delegate{waiting.Enter(outerGate);});Reject("GW_TOKEN_DEADLINE",waiting.Check);}finally{unlock.Set();Check(holder.Join(5000));}
        }
        GatewayRuntimeLifetime life=new GatewayRuntimeLifetime(null);life.Revoke();Reject("GW_RUNTIME_ADMISSION_REVOKED",delegate{life.AcquireToken(new GatewayTokenDeadline());});
        foreach(string pause in new string[]{"decrypt","unchanged"})
        using(ManualResetEvent reached=new ManualResetEvent(false))using(ManualResetEvent release=new ManualResetEvent(false))
        {
            GatewayRuntimeLifetime racingLife=new GatewayRuntimeLifetime(null);TokenBackend racing=new TokenBackend();Exception failure=null;string output=null;
            racing.Callback=delegate(string stage){racingLife.Check();if(stage==pause){reached.Set();if(!release.WaitOne(5000))throw new Exception("TOKEN_PAUSE_TIMEOUT");}};
            Thread thread=new Thread(delegate(){try{GatewayTokenDeadline age=new GatewayTokenDeadline();using(racingLife.AcquireToken(age))output=GatewayTokenOperation.Run(TokenPlan(),racing,age);}catch(Exception error){failure=error;}});thread.Start();
            try{Check(reached.WaitOne(5000));Reject("GW_RUNTIME_ADMISSION_BUSY",delegate{racingLife.Revoke(50);});}finally{release.Set();Check(thread.Join(5000));}
            Check(output==null && failure is OwnerFailure && failure.Message=="GW_RUNTIME_ADMISSION_REVOKED" && racing.Key.All(b=>b==0));
        }
        BindingFlags access=BindingFlags.Instance|BindingFlags.Static|BindingFlags.Public|BindingFlags.NonPublic;
        Type permit=typeof(OwnerContext.RuntimeTokenPermit),native=typeof(NativeRuntimeAdmission),backend=native.GetNestedType("TokenBackend",access);
        Check(permit.GetConstructors(access).All(c=>c.IsPrivate));
        Check(PublicationCallOffset(typeof(OwnerContext),"IssueGatewayToken",permit.GetMethod("Issue",access))>=0);
        Check(PublicationCallOffset(native,"IssueGatewayToken",typeof(GatewayTokenOperation).GetMethod("Run",access))>=0 && PublicationCallOffset(native,"IssueGatewayToken",typeof(GatewayRuntimeLifetime).GetMethod("AcquireToken",access))>=0);
        int audited=PublicationCallOffset(backend,"UnprotectBoundKey",native.GetMethod("Audit",access)),bound=PublicationCallOffset(backend,"UnprotectBoundKey",permit.GetMethod("ReadKey",access)),entropy=PublicationCallOffset(backend,"UnprotectBoundKey",typeof(GatewayRuntimeKeyEnvelope).GetMethod("Entropy",access)),unprotect=PublicationCallOffset(backend,"UnprotectBoundKey",typeof(NativeInitializationKeyCrypto).GetMethod("Unprotect",access));Check(audited>=0 && bound>audited && entropy>bound && unprotect>entropy);
        Check(PublicationCallOffset(permit,"ReadKey",typeof(GatewayRuntimeKeyEnvelope).GetMethod("AssertHistoricalBinding",access))>=0);
        Check(PublicationCallOffset(backend,"UnprotectBoundKey",typeof(GatewayTokenRunningPolicy).GetMethod("Assert",access))>audited);
        int revoke=PublicationCallOffset(typeof(OwnerContext),"Dispose",typeof(GatewayRuntimeLifetime).GetMethod("Revoke",access)),closeKey=PublicationCallOffset(typeof(OwnerContext),"Dispose",typeof(OwnerContext).GetMethod("CloseRuntimeTokenKey",access));Check(revoke>=0 && closeKey>revoke);
        // Invalid actual entries reject before their first native action. No
        // valid native permit, DPAPI, profile, worker or WSL launch is exercised.
        NativeGatewayRuntime empty=(NativeGatewayRuntime)Activator.CreateInstance(typeof(NativeGatewayRuntime),true);Reject("GW_RUNTIME_CLOSED",delegate{empty.IssueGatewayToken(TokenPlan());});
        Reject("GW_TOKEN_ARGUMENT",delegate{empty.IssueGatewayToken(null);});
        Reject("GW_TOKEN_PERMIT",delegate{OwnerContext.RuntimeTokenPermit.Issue(null,null,TokenPlan(),new GatewayTokenDeadline());});
        OwnerWorker dormant=new OwnerWorker(new FakeWorker(new FakePlatform()));Reject("GW_TOKEN_WORKER",delegate{dormant.AssertLiveStartup(Binding(),null,new GatewayTokenDeadline());});
        // Real OwnerWorker state/locking over fake process adapters. A valid
        // worker receipt alone still cannot create a native token permit.
        using(System.Security.SecureString password=FixturePassword())
        {
            FakePlatform platform=new FakePlatform();OwnerContext fakeContext=OwnerContext.Open(Binding(),password,platform);FakeWorker fakeWorker=new FakeWorker(platform);
            fakeWorker.SupervisionScript=delegate(OwnerBinding workerBinding,WaitHandle stop,Action<WorkerStartupReceipt> acknowledged){acknowledged(new WorkerStartupReceipt(workerBinding,new string('1',64),new string('f',64)));stop.WaitOne();};
            try
            {
                fakeContext.StartWorker(fakeWorker,@"C:\Windows\System32");WorkerStartupReceipt receipt=fakeContext.WaitForWorkerStartup(5000);OwnerWorker actual=(OwnerWorker)typeof(OwnerContext).GetField("worker",access).GetValue(fakeContext);
                Check(Object.ReferenceEquals(receipt,actual.AssertLiveStartup(Binding(),receipt,new GatewayTokenDeadline())));
                Reject("GW_TOKEN_WORKER",delegate{actual.AssertLiveStartup(Binding(),new WorkerStartupReceipt(Binding(),receipt.Session,new string('f',64)),new GatewayTokenDeadline());});
                NativeRuntimeAdmission absent=(NativeRuntimeAdmission)native.GetConstructors(access).Single().Invoke(new object[]{null,null,null,null});Reject("GW_TOKEN_CONTEXT",delegate{fakeContext.IssueGatewayToken(absent,TokenPlan(),new GatewayTokenDeadline());});
                Reject("GW_TOKEN_CONTEXT",delegate{fakeContext.IssueGatewayTransport(absent,TokenPlan(),new GatewayTokenDeadline());});
                actual.StopAndDispose();Reject("GW_TOKEN_WORKER",delegate{actual.AssertLiveStartup(Binding(),receipt,new GatewayTokenDeadline());});
            }
            finally{fakeContext.Dispose();}
            Check(platform.Profile.Unloaded && platform.Reduced.Closed);
        }
        return checks-start;
    }
    internal static string TokenBrokerVectors()
    {
        List<string> output=new List<string>();for(int flags=0;flags<64;flags++)output.Add("\""+GatewayTokenCipher.Encrypt(TokenPlan(flags),TokenKey(),1700000000000L)+"\"");
        output.Add("\""+GatewayTokenCipher.Encrypt(TokenPlan(user:"D\\u\"ser",cluster:"Snowman ☃",vm:"Emoji \ud83d\ude00"),TokenKey(),1700000000000L)+"\"");return "["+String.Join(",",output.ToArray())+"]";
    }
}
