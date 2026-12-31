// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.Reflection;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private static void ConfigurationProfileEnvironmentCase()
    {
        string system=Environment.GetFolderPath(Environment.SpecialFolder.System),windows=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string expectedDrive=Path.GetPathRoot(windows).TrimEnd('\\'),homeDrive=expectedDrive=="C:"?"D:":"C:";
        WorkerPlan plan=new WorkerPlan(Binding(),homeDrive+@"\Users\"+Binding().AccountName,system);
        string supplied=null;foreach(string entry in plan.EnvironmentBlock.Split(new[]{'\0'},StringSplitOptions.RemoveEmptyEntries))if(entry.StartsWith("SystemDrive=",StringComparison.Ordinal))supplied=entry.Substring("SystemDrive=".Length);
        string original=Environment.GetEnvironmentVariable("SystemDrive");
        try
        {
            Environment.SetEnvironmentVariable("SystemDrive",supplied);
            uint size=32768;var profileRoot=new System.Text.StringBuilder((int)size);Check(OwnerNative.GetProfilesDirectoryW(profileRoot,ref size));
            GatewayPath.AssertAbsolute(Path.Combine(profileRoot.ToString(),Binding().AccountName));
            Check(supplied==expectedDrive && plan.EnvironmentBlock.Contains("HOMEDRIVE="+homeDrive+"\0"));
            Console.WriteLine("{\"windowsProfileRootExpanded\":true,\"systemDriveDerivedFromWindows\":true,\"homeDriveIndependent\":true,\"registryMutated\":false,\"wslInvoked\":false}");
        }
        finally{Environment.SetEnvironmentVariable("SystemDrive",original);}
    }
    [System.Runtime.InteropServices.DllImport("ntdll.dll",EntryPoint="NtQueryObject")]
    private static extern int QueryReadRootObject(IntPtr handle,int information,byte[] buffer,int length,out int needed);
    private static void ConfigurationReadRootCase()
    {
        using(var root=NativeWslRegistration.OpenReadOnlyUsersRoot())
        {
            byte[] basic=new byte[56];int needed;int status=QueryReadRootObject(root.Handle.DangerousGetHandle(),0,basic,basic.Length,out needed);Check(status==0 && needed>=8 && needed<=basic.Length);
            uint granted=BitConverter.ToUInt32(basic,4);Check(granted==0x20019u);
            Check(root.GetAccessControl().GetSecurityDescriptorBinaryForm().Length>0);
            Console.WriteLine("{\"grantedAccess\":"+granted+",\"securityDescriptorReadable\":true,\"registryMutated\":false,\"wslInvoked\":false}");
        }
    }
    [System.Runtime.InteropServices.DllImport("advapi32.dll",EntryPoint="GetKernelObjectSecurity",SetLastError=true)]
    private static extern bool GetSelfProcessSecurity(IntPtr handle,uint information,byte[] bytes,uint length,out uint needed);
    [System.Runtime.InteropServices.DllImport("advapi32.dll",EntryPoint="SetKernelObjectSecurity",SetLastError=true)]
    private static extern bool SetSelfProcessSecurity(IntPtr handle,uint information,byte[] bytes);
    private static void ConfigurationSelfTokenCase()
    {
        // Change only this short-lived test executable's process DACL. Keep an
        // already-open handle solely to restore it, including every failure path.
        using(System.Diagnostics.Process retained=System.Diagnostics.Process.GetCurrentProcess())
        {
            IntPtr restore=retained.Handle;uint needed;byte[] original=new byte[65536];
            // An elevated test runner may have SeDebugPrivilege enabled, which
            // bypasses this DACL. Reduce privileges on a duplicate test-thread
            // token only; never change the runner's primary token or assertions.
            NativeToken primary=null,restricted=null,threadToken=null;
            var originalLevel=System.Security.Principal.WindowsIdentity.GetCurrent().ImpersonationLevel;
            try{
            Check(OwnerNative.OpenProcessToken(OwnerNative.GetCurrentProcess(),0x000a,out primary));
            Check(OwnerNative.CreateRestrictedToken(primary,1,0,IntPtr.Zero,0,IntPtr.Zero,0,IntPtr.Zero,out restricted));
            Check(OwnerNative.DuplicateTokenEx(restricted,0x000e,IntPtr.Zero,2,2,out threadToken));
            using(var thread=System.Security.Principal.WindowsIdentity.Impersonate(threadToken.DangerousGetHandle())){
            Check(GetSelfProcessSecurity(restore,4,original,(uint)original.Length,out needed) && needed>0 && needed<=original.Length);
            var deny=new System.Security.AccessControl.RawSecurityDescriptor("D:P(D;;GA;;;WD)");byte[] bytes=new byte[deny.BinaryLength];deny.GetBinaryForm(bytes,0);
            Check(SetSelfProcessSecurity(restore,4,bytes));
            try
            {
                bool denied=false;try{using(System.Diagnostics.Process reopened=System.Diagnostics.Process.GetCurrentProcess()){IntPtr unused=reopened.Handle;}}
                catch(System.ComponentModel.Win32Exception error){denied=error.NativeErrorCode==5;}
                Check(denied);
                using(NativeToken self=NativeGatewayConfigurationBackend.OpenCurrentToken())using(var actor=new System.Security.Principal.WindowsIdentity(self.DangerousGetHandle()))
                using(var expected=System.Security.Principal.WindowsIdentity.GetCurrent())Check(!self.IsInvalid && actor.User.Value==expected.User.Value);
            }
            finally{if(!SetSelfProcessSecurity(restore,4,original))throw new Exception("TEST_PROCESS_DACL_RESTORE_FAILED");}
            }
            Check(System.Security.Principal.WindowsIdentity.GetCurrent().ImpersonationLevel==originalLevel);
            }finally{if(threadToken!=null)threadToken.Dispose();if(restricted!=null)restricted.Dispose();if(primary!=null)primary.Dispose();}
        }
        Console.WriteLine("{\"selfProcessReopenDenied\":true,\"productionTokenQuerySucceeded\":true,\"processDaclRestored\":true,\"testThreadRestored\":true,\"wslInvoked\":false}");
    }
    private static GatewayConfigurationRequest ConfigurationRequest()
    {return new GatewayConfigurationRequest(Binding(),InitializationGeneration,@"C:\Users\HWG2222222222224222",ImportRegistration,Facts(true).Authentication,Facts(true).LogonSid,new string('d',64),new string('e',64));}
    private static WslRegistrationFacts ConfigurationFacts(GatewayConfigurationRequest request)
    {return new WslRegistrationFacts{OwnerSid=request.Binding.OwnerSid,Registration=request.Registration,Name=request.Binding.DistributionName,BasePath=Path.Combine(NativeWslOwnership.StorageRoot,request.Binding.InstallationId),VhdName="ext4.vhdx",PackageFamily="",Version=2,DefaultUid=0,Flags=15,State=1};}
    private sealed class ConfigurationBackend : IGatewayConfigurationBackend
    {
        internal readonly List<string> Calls=new List<string>();internal WslRegistrationFacts Facts;internal int FaultAt,Effects;internal bool Closed;internal Action BeforeRead,AfterConfigure;
        internal ConfigurationBackend(GatewayConfigurationRequest request){Facts=ConfigurationFacts(request);}
        private void Step(string name){Calls.Add(name);if(Calls.Count==FaultAt)throw new IOException("CONFIG-FAULT");}
        public WslRegistrationFacts Read(){Step("read-before");if(BeforeRead!=null)BeforeRead();WslRegistrationFacts result=new WslRegistrationFacts{OwnerSid=Facts.OwnerSid,Registration=Facts.Registration,Name=Facts.Name,BasePath=Facts.BasePath,VhdName=Facts.VhdName,PackageFamily=Facts.PackageFamily,Version=Facts.Version,DefaultUid=Facts.DefaultUid,Flags=Facts.Flags,State=Facts.State};Step("read-after");return result;}
        public void Configure(){Step("configure-before");Effects++;Facts.DefaultUid=10001;Facts.Flags&=8;if(AfterConfigure!=null)AfterConfigure();Step("configure-after");}
        public void Dispose(){Closed=true;}
    }
    private sealed class ConfigurationInput : MemoryStream
    {
        internal Action AfterRead;internal int Reads;internal bool ThrowAtEof;internal ConfigurationInput(byte[] bytes):base(bytes,false){}
        public override int Read(byte[] bytes,int offset,int count){Reads++;int n=base.Read(bytes,offset,Math.Min(count,7));if(AfterRead!=null)AfterRead();if(n==0 && ThrowAtEof)throw new IOException("EOF-NOT-PROVEN");return n;}
    }
    private static bool ConfigurationFails(Action action){try{action();return false;}catch(OwnerFailure){return true;}catch(IOException){return true;}}
    private static void ConfigurationCases()
    {
        Reject("GW_CONFIG_CLOCK",delegate{new GatewayConfigurationDeadline(delegate{return 5000;});});Reject("GW_CONFIG_CLOCK",delegate{new GatewayConfigurationDeadline(delegate{return -1;});});
        long oldAge=4999;GatewayConfigurationDeadline originalAge=new GatewayConfigurationDeadline(delegate{return oldAge;});oldAge=5000;Reject("GW_CONFIG_DEADLINE",originalAge.Check);
        GatewayConfigurationRequest request=ConfigurationRequest();byte[] bytes=request.Encode();GatewayBuildIdentity build=new GatewayBuildIdentity(request.Binding.SourceCommit,request.Binding.SourceTree,request.Supervisor);
        Check(GatewayImportAttemptLog.Equal(bytes,GatewayConfigurationRequest.Decode(bytes).Encode()));request.AssertBuild(build);checks++;
        foreach(GatewayBuildIdentity foreign in new GatewayBuildIdentity[]{new GatewayBuildIdentity(new string('f',40),build.Tree,build.SupervisorSha256),new GatewayBuildIdentity(build.Commit,new string('f',40),build.SupervisorSha256),new GatewayBuildIdentity(build.Commit,build.Tree,new string('f',64))})Reject("GW_CONFIG_SOURCE",delegate{request.AssertBuild(foreign);});
        for(int i=0;i<bytes.Length;i++)Check(ConfigurationFails(delegate{GatewayConfigurationRequest.Decode(bytes.Take(i).ToArray());}));
        Check(ConfigurationFails(delegate{GatewayConfigurationRequest.Decode(bytes.Concat(new byte[]{0}).ToArray());}));
        foreach(int count in new int[]{-1,0,1025,Int32.MaxValue}){byte[] bad=(byte[])bytes.Clone();Buffer.BlockCopy(BitConverter.GetBytes(count),0,bad,8,4);Check(ConfigurationFails(delegate{GatewayConfigurationRequest.Decode(bad);}));}
        foreach(Action<WslRegistrationFacts> change in new Action<WslRegistrationFacts>[] {
            x=>x.OwnerSid=x.OwnerSid+"1",x=>x.Registration="{66666666-6666-4666-8666-666666666666}",x=>x.Name="foreign",x=>x.BasePath=x.BasePath+"other",x=>x.VhdName="other.vhdx",x=>x.PackageFamily="foreign",x=>x.Version=1,x=>x.State=0,x=>x.Flags=16,x=>x.DefaultUid=1000})
        {WslRegistrationFacts actual=ConfigurationFacts(request);change(actual);Check(ConfigurationFails(delegate{GatewayConfigurationPolicy.Assert(request,actual,false);}));}
        foreach(uint flags in new uint[]{0,1,2,4,7,8,15})foreach(uint uid in new uint[]{0,10001})
        {WslRegistrationFacts actual=ConfigurationFacts(request);actual.Flags=flags;actual.DefaultUid=uid;GatewayConfigurationPolicy.Assert(request,actual,false);checks++;Check(ConfigurationFails(delegate{GatewayConfigurationPolicy.Assert(request,actual,true);})!=(uid==10001 && (flags&~8u)==0));}
        ConfigurationBackend good=new ConfigurationBackend(request);GatewayConfigurationExecution execution=new GatewayConfigurationExecution();byte[] receipt=execution.Run(request,good,new GatewayConfigurationDeadline(delegate{return 0;}));Check(good.Effects==1 && GatewayConfigurationExecution.AssertReceipt(request,receipt)==8);Reject("GW_CONFIG_USED",delegate{execution.Run(request,good,new GatewayConfigurationDeadline(delegate{return 0;}));});
        for(int i=0;i<receipt.Length;i++)Check(ConfigurationFails(delegate{GatewayConfigurationExecution.AssertReceipt(request,receipt.Take(i).ToArray());}));
        Check(ConfigurationFails(delegate{GatewayConfigurationExecution.AssertReceipt(request,receipt.Concat(new byte[]{0}).ToArray());}));
        GatewayConfigurationRequest other=new GatewayConfigurationRequest(request.Binding,request.Operation,request.Profile,request.Registration,request.Authentication,request.LogonSid,new string('f',64),request.Supervisor);Reject("GW_CONFIG_RECEIPT",delegate{GatewayConfigurationExecution.AssertReceipt(other,receipt);});
        for(int fault=1;fault<=good.Calls.Count;fault++)
        {ConfigurationBackend backend=new ConfigurationBackend(request){FaultAt=fault};GatewayConfigurationExecution once=new GatewayConfigurationExecution();Check(ConfigurationFails(delegate{once.Run(request,backend,new GatewayConfigurationDeadline(delegate{return 0;}));}));int effects=backend.Effects;Reject("GW_CONFIG_USED",delegate{once.Run(request,backend,new GatewayConfigurationDeadline(delegate{return 0;}));});Check(effects==backend.Effects);}
        foreach(string fault in new string[]{"read-deadline","effect-deadline","effect-backwards","readback"})
        {
            long now=0;ConfigurationBackend backend=new ConfigurationBackend(request);if(fault=="read-deadline")backend.BeforeRead=delegate{now=5000;};if(fault=="effect-deadline")backend.AfterConfigure=delegate{now=5000;};if(fault=="effect-backwards")backend.AfterConfigure=delegate{now=-1;};if(fault=="readback")backend.AfterConfigure=delegate{backend.Facts.Flags=15;};
            Check(ConfigurationFails(delegate{new GatewayConfigurationExecution().Run(request,backend,new GatewayConfigurationDeadline(delegate{return now;}));}));Check(backend.Effects==(fault=="read-deadline"?0:1));
        }
        // Production stdio orchestration rejects incomplete/late EOF and foreign
        // source before constructing any native backend. The fake sees all EOF.
        foreach(string mode in new string[]{"pass","truncated","extra","missing-eof","late-eof","backwards-eof","stale-source","factory-fail","post-effect-fail"})
        {
            long now=0;int factories=0;ConfigurationBackend backend=null;byte[] input=mode=="truncated"?bytes.Take(bytes.Length-1).ToArray():mode=="extra"?bytes.Concat(new byte[]{0}).ToArray():bytes;
            using(ConfigurationInput reader=new ConfigurationInput(input))using(MemoryStream output=new MemoryStream())
            {
                reader.ThrowAtEof=mode=="missing-eof";reader.AfterRead=delegate{if(reader.Position==reader.Length){if(mode=="late-eof")now=5000;if(mode=="backwards-eof")now=-1;}};
                bool failed=ConfigurationFails(delegate{GatewayConfigurationProgram.Run(reader,output,mode=="stale-source"?new GatewayBuildIdentity(new string('f',40),build.Tree,build.SupervisorSha256):build,delegate(GatewayConfigurationRequest actual){factories++;Check(reader.Position==reader.Length && reader.Reads>1);if(mode=="factory-fail")throw new IOException("FACTORY");backend=new ConfigurationBackend(actual);if(mode=="post-effect-fail")backend.AfterConfigure=delegate{now=5000;};return backend;},delegate{return now;});});
                Check(failed==(mode!="pass"));if(mode=="pass"){Check(factories==1 && backend.Closed && backend.Effects==1);GatewayConfigurationExecution.AssertReceipt(request,output.ToArray());checks++;}else{Check(output.Length==0);if(backend!=null)Check(backend.Closed);}if(Array.IndexOf(new string[]{"truncated","extra","missing-eof","late-eof","backwards-eof","stale-source"},mode)>=0)Check(factories==0);
            }
        }
        byte[] tooBig=new byte[GatewayConfigurationRequest.MaximumBytes+1];int opened=0;Check(ConfigurationFails(delegate{using(MemoryStream input=new MemoryStream(tooBig))using(MemoryStream output=new MemoryStream())GatewayConfigurationProgram.Run(input,output,build,delegate(GatewayConfigurationRequest value){opened++;return new ConfigurationBackend(value);},delegate{return 0;});}));Check(opened==0);
        MethodInfo entry=typeof(GatewayConfigurationProgram).GetMethod("Main",BindingFlags.NonPublic|BindingFlags.Static);Check((int)entry.Invoke(null,new object[]{new string[0]})==2);Check((int)entry.Invoke(null,new object[]{new string[]{"--arbitrary"}})==2);
        Check(GatewayConfigurationProgram.FailureExit(new OwnerFailure("GW_CONFIG_NATIVE"))==GatewayConfigurationProgram.FailureExit(new OwnerFailure("GW_CONFIG_NATIVE")));
        Check((unchecked((uint)GatewayConfigurationProgram.FailureExit(new OwnerFailure("GW_CONFIG_NATIVE"))) & 0xff000000u)==0xe1000000u);
        Check(GatewayConfigurationProgram.FailureExit(new OwnerFailure("GW_CONFIG_NATIVE"))!=GatewayConfigurationProgram.FailureExit(new OwnerFailure("GW_CONFIG_ACTOR")));
        foreach(Exception failure in new Exception[]{new IOException("private diagnostic"),new OwnerFailure("secret"),new OwnerFailure("GW_CONFIG_NATIVE\r\nprivate"),new OwnerFailure("GW_"+new string('A',97))})Check(unchecked((uint)GatewayConfigurationProgram.FailureExit(failure))==0xe2000001u);
        Check(unchecked((uint)GatewayConfigurationProgram.FailureExit(new DllNotFoundException("private path")))==0xe2000002u);
        Check(unchecked((uint)GatewayConfigurationProgram.FailureExit(new EntryPointNotFoundException("private path")))==0xe2000003u);
        Check(unchecked((uint)GatewayConfigurationProgram.FailureExit(new UnauthorizedAccessException("private path")))==0xe2000004u);
        Check(unchecked((uint)GatewayConfigurationProgram.FailureExit(new System.Security.SecurityException("private path")))==0xe2000005u);
        using(NativeToken self=NativeGatewayConfigurationBackend.OpenCurrentToken())using(System.Security.Principal.WindowsIdentity actual=new System.Security.Principal.WindowsIdentity(self.DangerousGetHandle()))
        {Check(!self.IsInvalid && actual.User.Value==System.Security.Principal.WindowsIdentity.GetCurrent().User.Value);}
        // Current stop-control allowlist remains exactly list/terminate. A
        // configuration request cannot flow through the old finite bypass.
        Check(Enum.GetValues(typeof(WslControlOperation)).Length==2);Reject("GW_WSL_COMMAND",delegate{WorkerPlan.Control(Binding(),request.Profile,@"C:\Windows\System32",(WslControlOperation)2);});
    }
}
