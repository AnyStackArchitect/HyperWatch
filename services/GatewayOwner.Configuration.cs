// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Text;
using System.Diagnostics;
using System.Security.Principal;
using System.Runtime.InteropServices;

namespace HyperWatch.GatewayOwner
{
    // Untrusted child request/receipt metadata, never registration/stop authority.
    // The parent must own durable configure-intent and all ambiguous effects.
    internal sealed class GatewayConfigurationRequest
    {
        internal const int MaximumBytes=4096;
        internal readonly OwnerBinding Binding;
        internal readonly string Operation,Profile,Registration,Authentication,LogonSid,Nonce,Supervisor;
        internal GatewayConfigurationRequest(OwnerBinding binding,string operation,string profile,string registration,string authentication,string logonSid,string nonce,string supervisor)
        {
            if(binding==null)throw new OwnerFailure("GW_CONFIG_REQUEST");
            GatewayImportAttemptPlan.Uuid(operation);GatewayPath.AssertAbsolute(profile);
            if(!String.Equals(Path.GetFileName(profile),binding.AccountName,StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_CONFIG_PROFILE");
            Guid id;if(!Guid.TryParseExact(registration,"B",out id) || id==Guid.Empty || id.ToString("B")!=registration)throw new OwnerFailure("GW_CONFIG_REGISTRATION");
            GatewayBundleManifest.Digest(nonce);GatewayBundleManifest.Digest(supervisor);
            if(!System.Text.RegularExpressions.Regex.IsMatch(authentication??"","\\A[0-9a-f]{16}\\z") || authentication=="0000000000000000" || authentication=="00000000000003e7")throw new OwnerFailure("GW_CONFIG_LOGON");
            string[] parts=(logonSid??"").Split('-');uint high,low;
            if(!System.Text.RegularExpressions.Regex.IsMatch(logonSid??"","\\AS-1-5-5-(?:0|[1-9][0-9]*)-(?:0|[1-9][0-9]*)\\z") || !uint.TryParse(parts[4],out high) || !uint.TryParse(parts[5],out low) || (high==0 && low==0))throw new OwnerFailure("GW_CONFIG_LOGON");
            Binding=binding;Operation=operation;Profile=profile;Registration=registration;Authentication=authentication;LogonSid=logonSid;Nonce=nonce;Supervisor=supervisor;
        }
        internal void AssertBuild(GatewayBuildIdentity actual)
        {if(actual==null || actual.Commit!=Binding.SourceCommit || actual.Tree!=Binding.SourceTree || actual.SupervisorSha256!=Supervisor)throw new OwnerFailure("GW_CONFIG_SOURCE");}
        internal byte[] Encode()
        {
            using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s,new UTF8Encoding(false,true)))
            {w.Write(0x48574351);w.Write(1);GatewayConfigurationRequest.Write(w,"1.3.7");w.Write(9);foreach(string text in new string[]{Binding.InstallationId,Binding.OwnerSid,Binding.SourceCommit,Binding.SourceTree,Binding.BundleSha256,Operation,Profile,Registration,Authentication,LogonSid,Nonce,Supervisor})Write(w,text);w.Flush();byte[] result=s.ToArray();if(result.Length>MaximumBytes)throw new OwnerFailure("GW_CONFIG_BOUNDS");return result;}
        }
        internal static void Write(BinaryWriter w,string text)
        {byte[] bytes=new UTF8Encoding(false,true).GetBytes(text);if(bytes.Length<1 || bytes.Length>1024)throw new OwnerFailure("GW_CONFIG_BOUNDS");w.Write(bytes.Length);w.Write(bytes);}
        internal static string Read(BinaryReader r)
        {int count=r.ReadInt32();if(count<1 || count>1024 || count>r.BaseStream.Length-r.BaseStream.Position)throw new OwnerFailure("GW_CONFIG_BOUNDS");return new UTF8Encoding(false,true).GetString(r.ReadBytes(count));}
        internal static GatewayConfigurationRequest Decode(byte[] bytes)
        {
            if(bytes==null || bytes.Length<20 || bytes.Length>MaximumBytes)throw new OwnerFailure("GW_CONFIG_BOUNDS");
            try{using(MemoryStream s=new MemoryStream(bytes,false))using(BinaryReader r=new BinaryReader(s,new UTF8Encoding(false,true)))
            {if(r.ReadInt32()!=0x48574351 || r.ReadInt32()!=1 || GatewayConfigurationRequest.Read(r)!="1.3.7" || r.ReadInt32()!=9)throw new OwnerFailure("GW_CONFIG_FORMAT");string[] v=new string[12];for(int i=0;i<v.Length;i++)v[i]=Read(r);GatewayConfigurationRequest result=new GatewayConfigurationRequest(new OwnerBinding(v[0],v[1],v[2],v[3],v[4]),v[5],v[6],v[7],v[8],v[9],v[10],v[11]);if(s.Position!=s.Length || !GatewayImportAttemptLog.Equal(bytes,result.Encode()))throw new OwnerFailure("GW_CONFIG_FORMAT");return result;}}
            catch(OwnerFailure){throw;}catch{throw new OwnerFailure("GW_CONFIG_FORMAT");}
        }
    }
    internal static class GatewayConfigurationPolicy
    {
        internal static void Assert(GatewayConfigurationRequest request,WslRegistrationFacts actual,bool hardened)
        {
            if(request==null || actual==null || actual.OwnerSid!=request.Binding.OwnerSid || actual.Registration!=request.Registration || actual.Name!=request.Binding.DistributionName ||
               !String.Equals(actual.BasePath,Path.Combine(NativeWslOwnership.StorageRoot,request.Binding.InstallationId),StringComparison.OrdinalIgnoreCase) || actual.VhdName!="ext4.vhdx" || actual.PackageFamily!="" || actual.Version!=2 || (actual.State!=1 && actual.State!=2) || (actual.Flags & ~15u)!=0)throw new OwnerFailure("GW_CONFIG_REGISTRATION");
            if(hardened?(actual.DefaultUid!=10001 || (actual.Flags & ~8u)!=0):(actual.DefaultUid!=0 && actual.DefaultUid!=10001))throw new OwnerFailure("GW_CONFIG_HARDENING");
        }
    }
    internal sealed class GatewayConfigurationDeadline
    {
        // Clock reports elapsed milliseconds from the original operation start,
        // including source metadata/input acquisition; construction never renews it.
        private readonly Func<long> clock;private long last;
        internal GatewayConfigurationDeadline(Func<long> monotonic){if(monotonic==null)throw new OwnerFailure("GW_CONFIG_CLOCK");clock=monotonic;last=clock();if(last<0 || last>=5000)throw new OwnerFailure("GW_CONFIG_CLOCK");}
        internal void Check(){long now=clock();if(now<last || now>=5000)throw new OwnerFailure("GW_CONFIG_DEADLINE");last=now;}
    }
    internal interface IGatewayConfigurationBackend : IDisposable
    {WslRegistrationFacts Read();void Configure();}
    internal sealed class GatewayConfigurationExecution
    {
        private bool used;
        internal byte[] Run(GatewayConfigurationRequest request,IGatewayConfigurationBackend backend,GatewayConfigurationDeadline age)
        {
            if(used)throw new OwnerFailure("GW_CONFIG_USED");used=true;if(request==null || backend==null || age==null)throw new OwnerFailure("GW_CONFIG_ARGUMENT");
            age.Check();GatewayConfigurationPolicy.Assert(request,backend.Read(),false);age.Check();backend.Configure();age.Check();WslRegistrationFacts actual=backend.Read();GatewayConfigurationPolicy.Assert(request,actual,true);age.Check();
            return Receipt(request,actual.Flags);
        }
        private static byte[] Receipt(GatewayConfigurationRequest request,uint flags)
        {using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s)){w.Write(0x48574352);w.Write(1);GatewayConfigurationRequest.Write(w,"1.3.7");w.Write(9);GatewayConfigurationRequest.Write(w,"configured-unverified");GatewayConfigurationRequest.Write(w,GatewayImportAttemptPlan.Hash(request.Encode()));GatewayConfigurationRequest.Write(w,request.Nonce);w.Write(10001u);w.Write(flags);w.Flush();return s.ToArray();}}
        internal static uint AssertReceipt(GatewayConfigurationRequest expected,byte[] bytes)
        {
            if(expected==null || bytes==null || bytes.Length<1 || bytes.Length>1024)throw new OwnerFailure("GW_CONFIG_RECEIPT");
            try{using(MemoryStream s=new MemoryStream(bytes,false))using(BinaryReader r=new BinaryReader(s)){if(r.ReadInt32()!=0x48574352 || r.ReadInt32()!=1 || GatewayConfigurationRequest.Read(r)!="1.3.7" || r.ReadInt32()!=9 || GatewayConfigurationRequest.Read(r)!="configured-unverified" || GatewayConfigurationRequest.Read(r)!=GatewayImportAttemptPlan.Hash(expected.Encode()) || GatewayConfigurationRequest.Read(r)!=expected.Nonce || r.ReadUInt32()!=10001)throw new OwnerFailure("GW_CONFIG_RECEIPT");uint flags=r.ReadUInt32();if((flags & ~8u)!=0 || s.Position!=s.Length || !GatewayImportAttemptLog.Equal(bytes,Receipt(expected,flags)))throw new OwnerFailure("GW_CONFIG_RECEIPT");return flags;}}
            catch(OwnerFailure){throw;}catch{throw new OwnerFailure("GW_CONFIG_RECEIPT");}
        }
    }
    internal static class GatewayConfigurationProgram
    {
        // The only executable mode. No parameters, secrets, generic commands,
        // service registration, tasks, profile creation or SYSTEM fallback.
        private static int Main(string[] args)
        {
            if(args==null || args.Length!=1 || args[0]!="--configure-registration")return 2;
            Stopwatch nativeAge=Stopwatch.StartNew();
            try{Run(Console.OpenStandardInput(),Console.OpenStandardOutput(),GatewayBuildIdentity.Current(),delegate(GatewayConfigurationRequest request){return new NativeGatewayConfigurationBackend(request,nativeAge);},delegate{return nativeAge.ElapsedMilliseconds;});return 0;}
            catch(Exception failure){return FailureExit(failure);}
        }
        // Failure-only diagnostics through the process exit status. Never emit
        // exception text, request bytes or credentials to either protocol pipe.
        // The high byte distinguishes these stable codes from CLR exit codes;
        // the parent still rejects every nonzero status and retains ambiguity.
        internal static int FailureExit(Exception failure)
        {
            OwnerFailure known=failure as OwnerFailure;
            if(known!=null && known.DiagnosticCode!=null)known=new OwnerFailure(known.DiagnosticCode);
            if(known==null || !System.Text.RegularExpressions.Regex.IsMatch(known.Message??"","\\AGW_[A-Z0-9_]{1,96}\\z"))
            {
                uint category=failure is DllNotFoundException?2u:failure is EntryPointNotFoundException?3u:failure is UnauthorizedAccessException?4u:failure is System.Security.SecurityException?5u:1u;
                return unchecked((int)(0xe2000000u|category));
            }
            uint hash=2166136261;unchecked{foreach(char c in known.Message){hash^=c;hash*=16777619;}}
            return unchecked((int)(0xe1000000u | (hash & 0x00ffffffu)));
        }
        internal static void Run(Stream input,Stream output,GatewayBuildIdentity build,Func<GatewayConfigurationRequest,IGatewayConfigurationBackend> factory,Func<long> clock)
        {
            if(input==null || output==null || factory==null)throw new OwnerFailure("GW_CONFIG_ARGUMENT");GatewayConfigurationDeadline age=new GatewayConfigurationDeadline(clock);byte[] buffer=new byte[GatewayConfigurationRequest.MaximumBytes+1];int offset=0;
            while(true){age.Check();int count=input.Read(buffer,offset,buffer.Length-offset);age.Check();if(count==0)break;offset+=count;if(offset>GatewayConfigurationRequest.MaximumBytes)throw new OwnerFailure("GW_CONFIG_BOUNDS");}
            byte[] packet=new byte[offset];Buffer.BlockCopy(buffer,0,packet,0,offset);GatewayConfigurationRequest request=GatewayConfigurationRequest.Decode(packet);request.AssertBuild(build);age.Check();
            using(IGatewayConfigurationBackend backend=factory(request)){age.Check();byte[] reply=new GatewayConfigurationExecution().Run(request,backend,age);age.Check();output.Write(reply,0,reply.Length);output.Flush();age.Check();}
        }
    }
    internal sealed class NativeGatewayConfigurationBackend : IGatewayConfigurationBackend
    {
        [DllImport("api-ms-win-wsl-api-l1-1-0.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int WslConfigureDistribution(string distributionName,uint defaultUid,uint flags);
        private readonly GatewayConfigurationRequest request;private readonly Stopwatch age;private NativeToken token;private NativeWslRegistration registration;private bool closed,attempted;
        internal NativeGatewayConfigurationBackend(GatewayConfigurationRequest actual,Stopwatch originalAge)
        {request=actual;age=originalAge;try{AssertActor();registration=new NativeWslRegistration(request.Binding,request.Registration);Read();}catch{Dispose();throw;}}
        private void AssertActor()
        {
            if(closed || request==null || age==null)throw new OwnerFailure("GW_CONFIG_CLOSED");GatewayPublicationHold.AssertFresh(age.ElapsedMilliseconds,age.IsRunning);request.AssertBuild(GatewayBuildIdentity.Current());
            using(WindowsIdentity impersonated=WindowsIdentity.GetCurrent(true))if(impersonated!=null)throw new OwnerFailure("GW_CONFIG_IMPERSONATION");
            if(token==null)token=OpenCurrentToken();
            TokenFacts facts=OwnerNative.Measure(token.DangerousGetHandle());OwnerPolicy.Assert(request.Binding,new SecurityIdentifier(facts.Sid).AccountDomainSid.Value,facts,true);
            if(facts.Authentication!=request.Authentication || facts.LogonSid!=request.LogonSid || new NativeOwnerPlatform().ResolveLocalAccount(request.Binding.AccountName)!=request.Binding.OwnerSid)throw new OwnerFailure("GW_CONFIG_ACTOR");
            StringBuilder path=new StringBuilder(32768);uint count=(uint)path.Capacity;OwnerNative.Check(OwnerNative.GetUserProfileDirectoryW(token,path,ref count),"GW_CONFIG_PROFILE");if(!String.Equals(path.ToString(),request.Profile,StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_CONFIG_PROFILE");
        }
        internal static NativeToken OpenCurrentToken()
        {
            // The ordinary child intentionally cannot reopen its SY/BA-only
            // process object. The kernel pseudo-handle identifies only this
            // process without requesting PROCESS_ALL_ACCESS through its DACL.
            NativeToken acquired;OwnerNative.Check(OwnerNative.OpenProcessToken(OwnerNative.GetCurrentProcess(),8,out acquired),"GW_CONFIG_TOKEN");return acquired;
        }
        public WslRegistrationFacts Read()
        {
            AssertActor();WslRegistrationFacts retained=registration.Read();using(NativeWslRegistration fresh=new NativeWslRegistration(request.Binding,request.Registration))
            {WslRegistrationFacts now=fresh.Read();GatewayConfigurationPolicy.Assert(request,retained,false);GatewayConfigurationPolicy.Assert(request,now,false);if(retained.DefaultUid!=now.DefaultUid || retained.Flags!=now.Flags || retained.State!=now.State)throw new OwnerFailure("GW_CONFIG_DRIFT");}AssertActor();return retained;
        }
        public void Configure()
        {
            if(attempted)throw new OwnerFailure("GW_CONFIG_USED");attempted=true;GatewayConfigurationPolicy.Assert(request,Read(),false);AssertActor();GatewayPublicationHold.AssertFresh(age.ElapsedMilliseconds,age.IsRunning);
            // Fixed supported API under the actual reduced owner PRIMARY token.
            // A return/timeout is not a Linux-stop or storage-ownership proof.
            if(WslConfigureDistribution(request.Binding.DistributionName,10001,0)!=0)throw new OwnerFailure("GW_CONFIG_NATIVE");AssertActor();
        }
        public void Dispose(){if(closed)return;if(registration!=null){registration.Dispose();registration=null;}if(token!=null){token.Dispose();token=null;}closed=true;}
    }
}
