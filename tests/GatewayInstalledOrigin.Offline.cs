// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Text;
using System.Collections.Generic;
using System.Reflection;
using HyperWatch.GatewayOwner;
internal static class GatewayInstalledOriginOffline
{
    private static int checks;
    private static void Check(bool value){if(!value)throw new Exception("Installed-origin regression failed "+checks);checks++;}
    private static void Reject(byte[] bytes){bool rejected=false;try{GatewayInstalledOrigin.Parse(bytes);}catch{rejected=true;}Check(rejected);}
    private static byte[] Bytes(string text){return new UTF8Encoding(false,true).GetBytes(text);}
    private static void RejectAction(Action action){bool rejected=false;try{action();}catch(OwnerFailure){rejected=true;}Check(rejected);}
    private static void SelectionCases()
    {
        string origin="$env:HYPERWATCH_PUBLIC_ORIGIN='https://portal.invalid'\n",mode="$env:HYPERWATCH_GATEWAY_MODE='LocalManagedWsl'\n",bundle="$env:HYPERWATCH_GATEWAY_BUNDLE_SHA256='"+new string('a',64)+"'\n";
        GatewayInstalledSelection absent=GatewayInstalledOrigin.Read(Bytes(origin));Check(absent.Mode=="CoreOnly" && absent.BundleSha256==null && absent.Operation==null);
        Check(GatewayInstalledOrigin.Read(Bytes(origin+"$env:HYPERWATCH_GATEWAY_MODE='CoreOnly'\n")).Mode=="CoreOnly");
        foreach(string operation in new string[]{"install","open","remove"}){
            GatewayInstalledSelection selected=GatewayInstalledOrigin.Read(Bytes(origin+mode+bundle+"$env:HYPERWATCH_GATEWAY_STARTUP='"+operation+"'\n"));
            Check(selected.Origin=="https://portal.invalid" && selected.Mode=="LocalManagedWsl" && selected.BundleSha256==new string('a',64) && selected.Operation==operation);
            selected.Assert(operation,operation=="install"?new string('a',64):null);Check(true);
            RejectAction(delegate{selected.Assert(operation=="install"?"open":"install",null);});
            RejectAction(delegate{selected.Assert(operation,new string('b',64));});
        }
        string startup="$env:HYPERWATCH_GATEWAY_STARTUP='install'\n";
        foreach(string text in new string[]{mode+bundle+startup,origin+mode+startup,origin+mode+bundle,origin+mode+bundle.Replace(new string('a',64),new string('A',64))+startup,
            origin+mode+bundle+startup.Replace("'install'","'Install'"),origin+mode.Replace("'LocalManagedWsl'","'External'")+bundle+startup,
            origin+mode.Replace("'LocalManagedWsl'","'CoreOnly'")+bundle+startup,origin.Replace("portal.invalid","localhost")+mode+bundle+startup})Reject(Bytes(text));
        RejectAction(delegate{absent.Assert("install",new string('a',64));});
    }
    private static void InstallationRoutingCases()
    {
        string digest=new string('d',64);int opened=0,created=0;
        Action existing=delegate{opened++;},fresh=delegate{created++;};
        var install=new GatewayInstalledSelection("https://portal.invalid","LocalManagedWsl",digest,"install");
        var open=new GatewayInstalledSelection("https://portal.invalid","LocalManagedWsl",digest,"open");
        // A removal request counts only while the Setup that wrote it is running.
        // Left behind, it opens the gateway as usual. Nothing else changes.
        var remove=new GatewayInstalledSelection("https://portal.invalid","LocalManagedWsl",digest,"remove");
        Check(Object.ReferenceEquals(remove.Admitted(true),remove));remove.Assert("remove",null);GatewayInstalledSelection left=remove.Admitted(false);left.Assert("open",null);
        Check(left.Origin==remove.Origin && left.Mode==remove.Mode && left.BundleSha256==digest && left.Operation=="open");
        RejectAction(delegate{left.Assert("remove",null);});RejectAction(delegate{left.Assert("install",digest);});
        foreach(bool running in new bool[]{false,true}){Check(Object.ReferenceEquals(install.Admitted(running),install));Check(Object.ReferenceEquals(open.Admitted(running),open));}
        GatewayInstalledSelection none=new GatewayInstalledSelection("https://portal.invalid","CoreOnly",null,null);Check(Object.ReferenceEquals(none.Admitted(false),none));
        GatewayRemovalAuthority.Assert(delegate{return true;});
        try{GatewayRemovalAuthority.Assert(delegate{return false;});Check(false);}catch(OwnerFailure refused){Check(refused.Message=="GW_REMOVAL_NOT_AUTHORIZED");}
        install.RunInstallationRequest(digest,existing,fresh);Check(opened==0 && created==1);
        opened=created=0;open.RunInstallationRequest(digest,existing,fresh);Check(opened==1 && created==0);
        opened=created=0;
        RejectAction(delegate{open.RunInstallationRequest(digest,delegate{opened++;throw new OwnerFailure("GW_TEST_EXISTING_OPEN");},fresh);});
        Check(opened==1 && created==0); // No fresh-install fallback after failed existing-owner opening.
        opened=created=0;
        RejectAction(delegate{install.RunInstallationRequest(digest,existing,delegate{created++;throw new OwnerFailure("GW_TEST_FRESH_INSTALL");});});
        Check(opened==0 && created==1);
        opened=created=0;
        foreach(var rejected in new[]{new GatewayInstalledSelection("https://portal.invalid","CoreOnly",digest,"install"),
            new GatewayInstalledSelection("https://portal.invalid","LocalManagedWsl",digest,"remove"),
            new GatewayInstalledSelection("https://portal.invalid","LocalManagedWsl",new string('e',64),"install")})
            RejectAction(delegate{rejected.RunInstallationRequest(digest,existing,fresh);});
        RejectAction(delegate{install.RunInstallationRequest(digest,null,fresh);});
        RejectAction(delegate{install.RunInstallationRequest(digest,existing,null);});
        Check(opened==0 && created==0);
    }
    private sealed class CloseProbe:IDisposable
    {
        internal int Calls,Failures;internal readonly string Name;internal readonly List<string> Events;
        internal CloseProbe(string name,List<string> events,int failures){Name=name;Events=events;Failures=failures;}
        public void Dispose(){Calls++;Events.Add(Name);if(Failures-->0)throw new InvalidOperationException("OWNED_CLOSE_FAILURE");}
    }
    private static void ExistingSelectionCases()
    {
        GatewayBuildIdentity build=new GatewayBuildIdentity(new string('a',40),new string('b',40),new string('c',64));
        string machine="S-1-5-21-111-222-333";
        GatewayInstalledSelection selected=new GatewayInstalledSelection("https://portal.invalid","LocalManagedWsl",new string('d',64),"install");
        GatewayRecord record=new GatewayRecord{InstallationId="11111111-1111-4111-8111-111111111111",MachineSid=machine,SourceCommit=build.Commit,SourceTree=build.Tree,BundleSha256=selected.BundleSha256,
            OwnerSid=machine+"-1001",Credential=new byte[]{1,2,3},Phase="stopped",Registration="{33333333-3333-4333-8333-333333333333}",StorageIdentity="12345678:0000000000000001:0123456789abcdef",DiskIdentity="12345678:0000000000000002:0123456789abcdef"};
        record.Profile=@"C:\Users\"+record.AccountName;record.Storage=@"C:\ProgramData\HyperWatch-GatewayData\"+record.InstallationId;record.Validate();
        byte[] original=GatewayRecordCodec.Encode(record);
        GatewayInstalledSelection existing=selected.ForExisting(record,build,machine);
        Check(existing.Operation=="open" && existing.BundleSha256==selected.BundleSha256 && existing.Origin==selected.Origin && existing.Mode==selected.Mode);
        Check(selected.Operation=="install");existing.Assert("open",null);Check(true);
        RejectAction(delegate{existing.Assert("install",selected.BundleSha256);});
        Check(Convert.ToBase64String(original)==Convert.ToBase64String(GatewayRecordCodec.Encode(record)));
        foreach(string pending in new string[]{"start","stop"}){
            GatewayRecord interrupted=record.Copy();interrupted.Pending=pending;interrupted.OperationId="22222222-2222-4222-8222-222222222222";interrupted.PossiblyRunning=true;
            Check(selected.ForExisting(interrupted,build,machine).Operation=="open");
            Check(interrupted.Pending==pending && interrupted.PossiblyRunning); // No normalization or stopped proof.
        }
        GatewayRecord running=record.Copy();running.Phase="imported";running.PossiblyRunning=true;Check(selected.ForExisting(running,build,machine).Operation=="open");
        foreach(string field in new string[]{"SourceCommit","SourceTree","BundleSha256","MachineSid"}){
            GatewayRecord foreign=record.Copy();typeof(GatewayRecord).GetField(field,BindingFlags.Instance|BindingFlags.NonPublic).SetValue(foreign,
                field=="MachineSid"?"S-1-5-21-444-555-666":new string('e',field=="BundleSha256"?64:40));
            RejectAction(delegate{selected.ForExisting(foreign,build,machine);});
        }
        GatewayRecord removing=record.Copy();removing.Pending="unregister";removing.OperationId="22222222-2222-4222-8222-222222222222";
        RejectAction(delegate{selected.ForExisting(removing,build,machine);});
        foreach(string phase in new string[]{"reserved","owner-disabled","owner","profile","removed"}){
            GatewayRecord partial=record.Copy();partial.Phase=phase;partial.Registration="";partial.Storage="";partial.StorageIdentity="";partial.DiskIdentity="";
            if(phase=="reserved"){partial.OwnerSid="";partial.Credential=new byte[0];partial.Profile="";}
            if(phase=="owner-disabled" || phase=="owner")partial.Profile="";
            if(phase=="removed")partial.Credential=new byte[0];
            partial.Validate();RejectAction(delegate{selected.ForExisting(partial,build,machine);});
        }
        RejectAction(delegate{selected.ForExisting(null,build,machine);});RejectAction(delegate{selected.ForExisting(record,null,machine);});
        RejectAction(delegate{existing.ForExisting(record,build,machine);});
        RejectAction(delegate{new GatewayInstalledSelection("https://portal.invalid","CoreOnly",null,null).ForExisting(record,build,machine);});
    }
    private static void CustodyCleanup()
    {
        GatewayInstalledPackageCustody holder=new GatewayInstalledPackageCustody();
        List<IDisposable> slots=(List<IDisposable>)typeof(GatewayInstalledPackageCustody).GetField("held",BindingFlags.NonPublic|BindingFlags.Instance).GetValue(holder);
        List<string> events=new List<string>();CloseProbe first=new CloseProbe("first",events,0),last=new CloseProbe("last",events,1);
        slots.Add(first);slots.Add(last);bool failed=false;try{holder.Dispose();}catch(InvalidOperationException){failed=true;}
        Check(failed && slots.Count==2 && first.Calls==0 && last.Calls==1);
        holder.Dispose();Check(slots.Count==0 && first.Calls==1 && last.Calls==2 && String.Join(",",events)=="last,last,first");
        holder.Dispose();Check(first.Calls==1 && last.Calls==2);
        bool rejected=false;try{holder.Open(delegate{});}catch(OwnerFailure){rejected=true;}Check(rejected);
        rejected=false;try{holder.View(new string('a',64));}catch(OwnerFailure){rejected=true;}Check(rejected);
    }
    private static void Main()
    {
        Check(GatewayInstalledOrigin.Parse(Bytes("$env:PORT = '8787'\n"))=="");
        Check(GatewayInstalledOrigin.Parse(Bytes("# fixture\r\n$env:HYPERWATCH_PUBLIC_ORIGIN = 'https://portal.example.invalid'\r\n$env:HYPERWATCH_OTHER = 'owner''s literal'\r\n"))=="https://portal.example.invalid");
        Check(GatewayInstalledOrigin.Parse(Bytes("\uFEFF$env:hyperwatch_public_origin='https://localhost' # metadata only\n"))=="https://localhost");
        foreach(string origin in new string[]{"http://portal.invalid","https://PORTAL.invalid","https://portal.invalid/","https://portal.invalid:443","https://portal.invalid:8443","https://portal.invalid/?x=1","https://portal.invalid/#x","https://user:password@portal.invalid","https://[::1]"," https://portal.invalid","https://portal..invalid","https://portal.invalid\0"})
            Reject(Bytes("$env:HYPERWATCH_PUBLIC_ORIGIN='"+origin+"'\n"));
        foreach(string text in new string[]{"$env:HYPERWATCH_PUBLIC_ORIGIN='https://a.invalid'\n$env:hyperwatch_public_origin='https://b.invalid'", "$env:PORT='1'\n$env:port='2'", "$env:PATH='bad'", "$env:HYPERWATCH_PUBLIC_ORIGIN=\"https://a.invalid\"", "$env:HYPERWATCH_PUBLIC_ORIGIN='https://a.invalid'; Start-Process bad", "& 'bad.ps1'", "$env:HYPERWATCH_PUBLIC_ORIGIN='https://a.invalid'\nWrite-Output bad"})Reject(Bytes(text));
        Reject(new byte[]{0xc3,0x28});Reject(new byte[0]);Reject(new byte[65537]);
        CustodyCleanup();
        SelectionCases();
        InstallationRoutingCases();
        ExistingSelectionCases();
        GatewayBuildIdentity build=new GatewayBuildIdentity(new string('a',40),new string('b',40),new string('c',64));Guid audit=Guid.NewGuid();
        foreach(GatewayNativeStage stage in Enum.GetValues(typeof(GatewayNativeStage))){
            string message=GatewayNativeEvidence.Format(stage,audit,build,1234);
            Check(message=="HW_GATEWAY_NATIVE|1.3.9|9|"+build.Commit+"|"+build.Tree+"|1234|"+audit.ToString("D")+"|"+stage.ToString() && !message.Contains(build.SupervisorSha256));
        }
        RejectAction(delegate{GatewayNativeEvidence.Format((GatewayNativeStage)0,audit,build,1234);});
        RejectAction(delegate{GatewayNativeEvidence.Format(GatewayNativeStage.OwnerClosed,Guid.Empty,build,1234);});
        RejectAction(delegate{GatewayNativeEvidence.Format(GatewayNativeStage.OwnerClosed,audit,null,1234);});
        RejectAction(delegate{GatewayNativeEvidence.Format(GatewayNativeStage.OwnerClosed,audit,build,0);});
        string failure=GatewayNativeEvidence.FormatFailure("installation-staging",new OwnerFailure("GW_BUNDLE_ALREADY_USED"),audit,build,1234);
        Check(failure=="HW_GATEWAY_FAILURE|1.3.9|9|"+build.Commit+"|"+build.Tree+"|1234|"+audit.ToString("D")+"|installation-staging|GW_BUNDLE_ALREADY_USED");
        // Exercise real production formatting across a retained-context wrapper.
        Exception retainedCause=new OwnerRecoveryRequired(null,new System.IO.IOException("password=PRIVATE; C:\\secret\\state",new OwnerFailure("GW_WSL_STORAGE_ACL")));
        failure=GatewayNativeEvidence.FormatFailure(GatewayNativeEvidence.RequestFailurePhase("GatewayRuntimeStart"),retainedCause,audit,build,1234);
        Check(failure.EndsWith("|runtime-start|GW_WSL_STORAGE_ACL",StringComparison.Ordinal) && !failure.Contains("PRIVATE") && !failure.Contains("secret"));
        Check(GatewayNativeEvidence.RequestFailurePhase("GatewayRuntimeInstall")=="runtime-install" && GatewayNativeEvidence.RequestFailurePhase("GatewayRuntimeOpen")=="runtime-open");
        Check(GatewayNativeEvidence.RequestFailurePhase("PRIVATE\r\noperation")=="runtime-request");
        // Install/Open keep the actual cause chain while the production formatter
        // still emits only the bounded public code, never a private message/path.
        GatewayHostRuntime retainedHost=(GatewayHostRuntime)Activator.CreateInstance(typeof(GatewayHostRuntime),true);
        foreach(string operation in new string[]{"GatewayRuntimeInstall","GatewayRuntimeOpen"}){
            Exception original=new System.IO.IOException("password=PRIVATE; C:\\secret\\state",new OwnerFailure("GW_WSL_STORAGE_ACL"));
            GatewayHostRecoveryRequired held=new GatewayHostRecoveryRequired(retainedHost,original);
            Check(Object.ReferenceEquals(held.RetainedRuntime,retainedHost) && Object.ReferenceEquals(held.InnerException,original));
            failure=GatewayNativeEvidence.FormatFailure(GatewayNativeEvidence.RequestFailurePhase(operation),held,audit,build,1234);
            string phase=operation=="GatewayRuntimeInstall"?"runtime-install":"runtime-open";
            Check(failure.EndsWith("|"+phase+"|GW_WSL_STORAGE_ACL",StringComparison.Ordinal) && !failure.Contains("PRIVATE") && !failure.Contains("secret"));
        }
        Exception noPublicCode=new GatewayHostRecoveryRequired(retainedHost,new InvalidOperationException("password=PRIVATE; C:\\secret\\state"));
        failure=GatewayNativeEvidence.FormatFailure("runtime-open",noPublicCode,audit,build,1234);
        Check(failure.EndsWith("|runtime-open|GW_NATIVE_FAILURE_UNCLASSIFIED",StringComparison.Ordinal) && !failure.Contains("PRIVATE") && !failure.Contains("secret"));
        // Production typed wrappers preserve the primary chain. Retained nulls here
        // are formatter-only metadata, never native cleanup or opening authority.
        Exception deepOriginal=new System.IO.IOException("password=PRIVATE; C:\\secret\\state",new OwnerFailure("GW_WSL_STORAGE_ACL"));
        GatewayInstallationRecoveryRequired deepInstallation=new GatewayInstallationRecoveryRequired(null,deepOriginal);
        GatewaySetupRecoveryRequired deepSetup=new GatewaySetupRecoveryRequired(null,deepInstallation);
        Exception deepSecondary=new OwnerFailure("GW_SECONDARY_CLEANUP_MUST_NOT_OVERRIDE");
        AggregateException deepErrors=new AggregateException(deepSetup,deepSecondary);
        GatewayRuntimeRecoveryRequired deepRuntime=new GatewayRuntimeRecoveryRequired(null,deepErrors);
        GatewayHostRecoveryRequired deepHost=new GatewayHostRecoveryRequired(retainedHost,deepRuntime);
        Check(Object.ReferenceEquals(deepInstallation.InnerException,deepOriginal) && Object.ReferenceEquals(deepSetup.InnerException,deepInstallation) && Object.ReferenceEquals(deepRuntime.InnerException,deepErrors));
        Check(deepErrors.InnerExceptions.Count==2 && Object.ReferenceEquals(deepErrors.InnerExceptions[0],deepSetup) && Object.ReferenceEquals(deepErrors.InnerExceptions[1],deepSecondary));
        foreach(string operation in new string[]{"GatewayRuntimeInstall","GatewayRuntimeOpen"})
        {
            string phase=GatewayNativeEvidence.RequestFailurePhase(operation);
            failure=GatewayNativeEvidence.FormatFailure(phase,deepHost,audit,build,1234);
            Check(failure.EndsWith("|"+phase+"|GW_WSL_STORAGE_ACL",StringComparison.Ordinal) && !failure.Contains("PRIVATE") && !failure.Contains("secret") && !failure.Contains("SECONDARY"));
        }
        Exception secondaryOnly=new GatewayHostRecoveryRequired(retainedHost,new GatewayRuntimeRecoveryRequired(null,new AggregateException(new InvalidOperationException("PRIVATE primary"),deepSecondary)));
        failure=GatewayNativeEvidence.FormatFailure("runtime-open",secondaryOnly,audit,build,1234);
        Check(failure.EndsWith("|runtime-open|GW_NATIVE_FAILURE_UNCLASSIFIED",StringComparison.Ordinal) && !failure.Contains("PRIVATE") && !failure.Contains("SECONDARY"));
        Exception typedOutsideBound=new OwnerFailure("GW_WSL_STORAGE_ACL");
        for(int depth=0;depth<16;depth++)typedOutsideBound=new GatewaySetupRecoveryRequired(null,typedOutsideBound);
        failure=GatewayNativeEvidence.FormatFailure("setup",typedOutsideBound,audit,build,1234);
        Check(failure.EndsWith("|setup|GW_NATIVE_FAILURE_UNCLASSIFIED",StringComparison.Ordinal) && !failure.Contains("PRIVATE"));
        Exception outsideBound=new OwnerFailure("GW_WSL_STORAGE_ACL");for(int depth=0;depth<16;depth++)outsideBound=new Exception("PRIVATE",outsideBound);
        failure=GatewayNativeEvidence.FormatFailure("runtime-start",outsideBound,audit,build,1234);Check(failure.EndsWith("|runtime-start|GW_NATIVE_FAILURE_UNCLASSIFIED",StringComparison.Ordinal) && !failure.Contains("PRIVATE"));
        foreach(Exception error in new Exception[]{new Exception("password=PRIVATE; C:\\secret\\state"),new OwnerFailure("GW_BAD|credential=PRIVATE"),new OwnerFailure("GW_BAD\r\nforged")}){
            failure=GatewayNativeEvidence.FormatFailure("setup",error,audit,build,1234);
            Check(failure.EndsWith("|setup|GW_NATIVE_FAILURE_UNCLASSIFIED",StringComparison.Ordinal) && !failure.Contains("PRIVATE") && !failure.Contains("credential") && !failure.Contains("secret"));
        }
        foreach(string phase in new string[]{null,"","staging|pass","staging\r\npass",new string('a',33)})RejectAction(delegate{GatewayNativeEvidence.FormatFailure(phase,new OwnerFailure("GW_TEST"),audit,build,1234);});
        RejectAction(delegate{GatewayNativeEvidence.FormatFailure("setup",null,audit,build,1234);});
        RejectAction(delegate{GatewayNativeEvidence.FormatFailure("setup",new OwnerFailure("GW_TEST"),Guid.Empty,build,1234);});
        RejectAction(delegate{GatewayNativeEvidence.FormatFailure("setup",new OwnerFailure("GW_TEST"),audit,null,1234);});
        RejectAction(delegate{GatewayNativeEvidence.FormatFailure("setup",new OwnerFailure("GW_TEST"),audit,build,0);});
        Console.WriteLine("{\"verdict\":\"PASS_PURE_INSTALLED_ORIGIN_PARSER\",\"checks\":"+checks+",\"windowsCustodyExecuted\":false,\"nativeQualified\":false}");
    }
}
