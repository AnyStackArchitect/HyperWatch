// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Reflection;
using System.IO;
using System.Collections.Generic;
using Microsoft.Win32;
using System.Security.AccessControl;
using System.Security.Principal;
using HyperWatch.GatewayOwner;
internal static partial class GatewayOwnerOffline
{
    private sealed class ImportNamespaceView : IImportNamespaceView
    {
        internal readonly List<string> Calls=new List<string>();internal bool Present=true,Closed,Headless;internal int FaultAt,Values,Reads,Names;internal string[] Keys=new string[0];internal string[] LaterKeys;internal WslRegistrationFacts Raw;
        private void Step(string label){Calls.Add(label);if(Calls.Count==FaultAt)throw new IOException("NAMESPACE-FAULT");}
        public bool Open(){Step("open");return Present;}
        public void Check(){Step("check");}
        public string[] Registrations(){Step("names");return ++Names>1 && LaterKeys!=null?LaterKeys:Keys;}
        public int ValueCount{get{Step("values");return Values;}}
        public bool CanonicalHeadless{get{return Headless;}}
        public WslRegistrationFacts ReadSole(string actual){Step("read");Reads++;GatewayOwnerOffline.Check(actual==ImportRegistration);return Raw;}
        public void Dispose(){Step("close");Closed=true;}
    }
    private static void ImportNamespaceCases()
    {
        GatewayRecord record=InitializationRecord();GatewayImportNamespacePlan plan=new GatewayImportNamespacePlan(record);
        plan.AssertBuild(new GatewayBuildIdentity(record.SourceCommit,record.SourceTree,new string('f',64)));checks++;
        Reject("GW_IMPORT_NAMESPACE_SOURCE",delegate{plan.AssertBuild(null);});
        Reject("GW_IMPORT_NAMESPACE_SOURCE",delegate{plan.AssertBuild(new GatewayBuildIdentity(new string('e',40),record.SourceTree,new string('f',64)));});
        Reject("GW_IMPORT_NAMESPACE_SOURCE",delegate{plan.AssertBuild(new GatewayBuildIdentity(record.SourceCommit,new string('e',40),new string('f',64)));});
        record.SourceCommit=new string('e',40);Check(plan.Binding.SourceCommit!=record.SourceCommit);record=InitializationRecord();
        Reject("GW_IMPORT_ATTEMPT_ARGUMENT",delegate{new GatewayImportNamespacePlan(null);});
        GatewayImportNamespacePlan.AssertEmpty(new string[0],0);checks++;
        Check(OwnerHeadlessPolicy.Canonical(new string[]{"OOBEComplete"},RegistryValueKind.DWord,1));
        Check(OwnerHeadlessPolicy.Canonical(new string[]{"oobecomplete"},RegistryValueKind.DWord,1));
        foreach(object value in new object[]{null,0,2,-1,1L,"1",true})Check(!OwnerHeadlessPolicy.Canonical(new string[]{"OOBEComplete"},RegistryValueKind.DWord,value));
        Check(!OwnerHeadlessPolicy.Canonical(new string[]{"OOBEComplete"},RegistryValueKind.String,1));
        foreach(string[] names in new string[][]{null,new string[0],new string[]{"foreign"},new string[]{"OOBEComplete","foreign"}})Check(!OwnerHeadlessPolicy.Canonical(names,RegistryValueKind.DWord,1));
        GatewayImportNamespacePlan.AssertUnregistered(new string[0],1,true);checks++;
        foreach(int values in new int[]{-1,2,int.MaxValue})Reject("GW_IMPORT_NAMESPACE_OCCUPIED",delegate{GatewayImportNamespacePlan.AssertUnregistered(new string[0],values,true);});
        Reject("GW_IMPORT_NAMESPACE_OCCUPIED",delegate{GatewayImportNamespacePlan.AssertUnregistered(new string[0],1,false);});
        Reject("GW_IMPORT_NAMESPACE_OCCUPIED",delegate{GatewayImportNamespacePlan.AssertUnregistered(new string[]{ImportRegistration},1,true);});
        using(ImportNamespaceView configured=new ImportNamespaceView{Values=1,Headless=true})GatewayImportNamespaceObservation.Absent(configured);checks++;
        foreach(string[] names in new string[][]{null,new string[]{ImportRegistration},new string[]{"foreign"},new string[]{ImportRegistration,ImportRegistration}})
            Reject("GW_IMPORT_NAMESPACE_OCCUPIED",delegate{GatewayImportNamespacePlan.AssertEmpty(names,0);});
        foreach(int count in new int[]{-1,1,2,int.MaxValue,int.MinValue})Reject("GW_IMPORT_NAMESPACE_OCCUPIED",delegate{GatewayImportNamespacePlan.AssertEmpty(new string[0],count);});
        Check(GatewayImportNamespacePlan.Sole(new string[]{ImportRegistration})==ImportRegistration);
        string text="{abcdefab-cdef-4abc-8def-abcdefabcdef}";Check(GatewayImportNamespacePlan.Sole(new string[]{text.ToUpperInvariant()})==text);
        foreach(string[] names in new string[][]{null,new string[0],new string[]{null},new string[]{""},new string[]{"foreign"},new string[]{Guid.Empty.ToString("B")},new string[]{" "+text},new string[]{text+" "},new string[]{text.Trim('{','}')},new string[]{text,text},new string[]{text+"\0"}})
            Reject("GW_IMPORT_NAMESPACE_LAYOUT",delegate{GatewayImportNamespacePlan.Sole(names);});
        // Only ERROR_FILE_NOT_FOUND below an already loaded SID hive is absence.
        foreach(int status in new int[]{0,2,-1,3,5,6,8,14,87,122,234,259,1018,1314,int.MinValue,int.MaxValue})foreach(bool hive in new bool[]{false,true})
        {
            if(status==0)Check(!GatewayImportNamespacePlan.Missing(status,hive));
            else if(status==2 && !hive)Check(GatewayImportNamespacePlan.Missing(status,hive));
            else Reject("GW_IMPORT_NAMESPACE_UNREADABLE",delegate{GatewayImportNamespacePlan.Missing(status,hive);});
        }
        foreach(int status in new int[]{int.MinValue,int.MaxValue})Reject("GW_IMPORT_NAMESPACE_UNREADABLE",delegate{GatewayImportNamespacePlan.Missing(status,false);});
        GatewayConfigurationRequest request=ImportV2Request(record);WslRegistrationFacts facts=ConfigurationFacts(request);plan.AssertRaw(facts,ImportRegistration);checks++;
        foreach(uint uid in new uint[]{0,10001})foreach(uint flags in new uint[]{0,1,7,8,15})foreach(uint state in new uint[]{1,2}){facts.DefaultUid=uid;facts.Flags=flags;facts.State=state;plan.AssertRaw(facts,ImportRegistration);checks++;}
        Action<WslRegistrationFacts>[] changes={delegate(WslRegistrationFacts f){f.OwnerSid="S-1-5-18";},delegate(WslRegistrationFacts f){f.Registration="{99999999-9999-4999-8999-999999999999}";},delegate(WslRegistrationFacts f){f.Name="foreign";},delegate(WslRegistrationFacts f){f.BasePath=@"C:\Foreign";},delegate(WslRegistrationFacts f){f.Version=1;},delegate(WslRegistrationFacts f){f.VhdName="foreign.vhdx";},delegate(WslRegistrationFacts f){f.PackageFamily="foreign";},delegate(WslRegistrationFacts f){f.State=3;},delegate(WslRegistrationFacts f){f.State=0;},delegate(WslRegistrationFacts f){f.DefaultUid=1;},delegate(WslRegistrationFacts f){f.Flags=16;}};
        foreach(Action<WslRegistrationFacts> change in changes){WslRegistrationFacts changed=ConfigurationFacts(request);change(changed);Reject("GW_IMPORT_NAMESPACE_FOREIGN",delegate{plan.AssertRaw(changed,ImportRegistration);});}
        Reject("GW_IMPORT_NAMESPACE_FOREIGN",delegate{plan.AssertRaw(null,ImportRegistration);});
        Reject("GW_IMPORT_NAMESPACE_FOREIGN",delegate{plan.AssertRaw(ConfigurationFacts(request),null);});
        WslRegistrationFacts empty=ConfigurationFacts(request);empty.Registration=Guid.Empty.ToString("B");Reject("GW_IMPORT_NAMESPACE_FOREIGN",delegate{plan.AssertRaw(empty,empty.Registration);});
        foreach(bool present in new bool[]{false,true})
        {
            ImportNamespaceView view=new ImportNamespaceView{Present=present};using(view)GatewayImportNamespaceObservation.Absent(view);Check(view.Closed && view.Reads==0);
            int count=view.Calls.Count;for(int fault=1;fault<=count;fault++)
            {view=new ImportNamespaceView{Present=present,FaultAt=fault};Check(ImportV2Fails(delegate{using(view)GatewayImportNamespaceObservation.Absent(view);}));Check(view.Reads==0);}
        }
        foreach(string failure in new string[]{"occupied","values","missing","multiple","guid","foreign","null","drift"})
        {
            ImportNamespaceView view=new ImportNamespaceView{Keys=new string[]{ImportRegistration},Raw=ConfigurationFacts(request)};
            if(failure=="occupied" || failure=="values")
            {if(failure=="values"){view.Keys=new string[0];view.Values=1;}Reject("GW_IMPORT_NAMESPACE_OCCUPIED",delegate{using(view)GatewayImportNamespaceObservation.Absent(view);});Check(view.Reads==0);continue;}
            if(failure=="missing")view.Present=false;if(failure=="multiple")view.Keys=new string[]{ImportRegistration,ImportRegistration};if(failure=="guid")view.Keys=new string[]{"foreign"};
            if(failure=="foreign")view.Raw.Name="foreign";if(failure=="null")view.Raw=null;if(failure=="drift")view.LaterKeys=new string[]{"{99999999-9999-4999-8999-999999999999}"};
            Check(ImportV2Fails(delegate{using(view)GatewayImportNamespaceObservation.Read(plan,view);}));Check(view.Closed);
        }
        ImportNamespaceView good=new ImportNamespaceView{Keys=new string[]{ImportRegistration},Raw=ConfigurationFacts(request)};
        WslRegistrationFacts captured;using(good)captured=GatewayImportNamespaceObservation.Read(plan,good);good.Raw.Name="changed";Check(captured.Name==plan.Binding.DistributionName && good.Closed && good.Reads==1);
        for(int fault=1;fault<=good.Calls.Count;fault++)
        {ImportNamespaceView view=new ImportNamespaceView{Keys=new string[]{ImportRegistration},Raw=ConfigurationFacts(request),FaultAt=fault};Check(ImportV2Fails(delegate{using(view)GatewayImportNamespaceObservation.Read(plan,view);}));}
        Reject("GW_IMPORT_NAMESPACE_ARGUMENT",delegate{GatewayImportNamespaceObservation.Absent(null);});Reject("GW_IMPORT_NAMESPACE_ARGUMENT",delegate{GatewayImportNamespaceObservation.Read(null,good);});
        MethodInfo absent=typeof(NativeWslRegistration).GetMethod("AssertPendingImportNamespaceAbsent",BindingFlags.Static|BindingFlags.NonPublic),observe=typeof(NativeWslRegistration).GetMethod("ReadPendingImportRegistration",BindingFlags.Static|BindingFlags.NonPublic);
        Check(absent!=null && absent.ReturnType==typeof(void) && observe!=null && observe.ReturnType==typeof(WslRegistrationFacts));
        Check(typeof(WslControlOperation).GetEnumNames().Length==2);
    }
    private static int HeadlessRegistryNativeCases()
    {
        int before=checks;string sid=WindowsIdentity.GetCurrent().User.Value;
        string name=@"Software\HyperWatchHeadlessRegistryTest-"+Guid.NewGuid().ToString("N");
        using(RegistryKey occupied=Registry.CurrentUser.OpenSubKey(name))Check(occupied==null);
        try
        {
            using(RegistryKey root=Registry.CurrentUser.CreateSubKey(name))
            {
                RegistrySecurity acl=new RegistrySecurity();acl.SetAccessRuleProtection(true,false);acl.SetOwner(new SecurityIdentifier(sid));
                foreach(string actor in new string[]{sid,"S-1-5-18","S-1-5-32-544"})acl.AddAccessRule(new RegistryAccessRule(new SecurityIdentifier(actor),RegistryRights.FullControl,InheritanceFlags.ContainerInherit,PropagationFlags.None,AccessControlType.Allow));
                root.SetAccessControl(acl);
                using(RegistryKey valid=root.CreateSubKey("valid"))
                {
                    int fences=0;OwnerHeadlessRegistry.Create(valid,sid,delegate{fences++;});Check(fences>5);
                    using(RegistryKey leaf=valid.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Lxss")){Check(OwnerHeadlessPolicy.Canonical(leaf));Check(leaf.SubKeyCount==0 && leaf.ValueCount==1);}
                    OwnerHeadlessRegistry.Create(valid,sid,delegate{fences++;});
                    using(RegistryKey leaf=valid.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Lxss"))Check(OwnerHeadlessPolicy.Canonical(leaf));
                }
                foreach(string scenario in new string[]{"string","zero","foreign","distribution","link"})using(RegistryKey sample=root.CreateSubKey(scenario))
                {
                    using(RegistryKey leaf=sample.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Lxss"))
                    {
                        if(scenario=="string")leaf.SetValue("OOBEComplete","1",RegistryValueKind.String);
                        if(scenario=="zero")leaf.SetValue("OOBEComplete",0,RegistryValueKind.DWord);
                        if(scenario=="foreign")leaf.SetValue("foreign",1,RegistryValueKind.DWord);
                        if(scenario=="link")leaf.SetValue("SymbolicLinkValue","not-followed",RegistryValueKind.String);
                        if(scenario=="distribution")using(RegistryKey child=leaf.CreateSubKey(ImportRegistration)){}
                    }
                    Reject(scenario=="link"?"GW_OWNER_HEADLESS_LINK":"GW_OWNER_HEADLESS_OCCUPIED",delegate{OwnerHeadlessRegistry.Create(sample,sid,delegate{});});
                    using(RegistryKey leaf=sample.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Lxss")){if(scenario=="zero")Check((int)leaf.GetValue("OOBEComplete")==0);if(scenario=="string")Check(leaf.GetValueKind("OOBEComplete")==RegistryValueKind.String);if(scenario=="distribution")Check(leaf.SubKeyCount==1);}
                }
                using(RegistryKey fenced=root.CreateSubKey("revoked"))
                {Reject("TEST_HEADLESS_REVOKED",delegate{OwnerHeadlessRegistry.Create(fenced,sid,delegate{throw new OwnerFailure("TEST_HEADLESS_REVOKED");});});Check(fenced.SubKeyCount==0);}
            }
        }
        finally{Registry.CurrentUser.DeleteSubKeyTree(name,false);}
        using(RegistryKey removed=Registry.CurrentUser.OpenSubKey(name))Check(removed==null);
        return checks-before;
    }
}
