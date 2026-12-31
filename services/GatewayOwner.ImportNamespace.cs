// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    // Read-only admission/discovery metadata, never a retained session permit,
    // import success, stop proof, hardening grant, adoption or cleanup authority.
    internal sealed class GatewayImportNamespacePlan
    {
        private readonly GatewayImportAttemptPlan plan;private readonly GatewayRecord pending;
        internal readonly OwnerBinding Binding;
        internal readonly string Profile;
        internal GatewayImportNamespacePlan(GatewayRecord pending)
        {plan=new GatewayImportAttemptPlan(pending);this.pending=new GatewayImportInputPlan(pending).Record;Binding=this.pending.Binding();Profile=this.pending.Profile;}
        internal void AssertBuild(GatewayBuildIdentity build)
        {if(build==null || build.Commit!=plan.Commit || build.Tree!=plan.Tree)throw new OwnerFailure("GW_IMPORT_NAMESPACE_SOURCE");}
        internal static bool Missing(int status,bool profileHive)
        {
            if(status==0)return false;
            if(status==2 && !profileHive)return true;
            throw new OwnerFailure("GW_IMPORT_NAMESPACE_UNREADABLE");
        }
        internal static void AssertEmpty(string[] registrations,int values)
        {if(registrations==null || registrations.Length!=0 || values!=0)throw new OwnerFailure("GW_IMPORT_NAMESPACE_OCCUPIED");}
        internal static void AssertUnregistered(string[] registrations,int values,bool canonicalHeadless)
        {AssertEmpty(registrations,canonicalHeadless && values==1?0:values);}
        internal static string Sole(string[] registrations)
        {
            Guid id;if(registrations==null || registrations.Length!=1 || registrations[0]==null || registrations[0].Length!=38 || !Guid.TryParseExact(registrations[0],"B",out id) || id==Guid.Empty)throw new OwnerFailure("GW_IMPORT_NAMESPACE_LAYOUT");
            // Registry key names are case-insensitive; the journal identity is
            // canonical lowercase. This never renames or adopts a registration.
            return id.ToString("B");
        }
        internal void AssertRaw(WslRegistrationFacts facts,string registration)
        {
            Guid id;if(facts==null || !Guid.TryParseExact(registration,"B",out id) || id==Guid.Empty || id.ToString("B")!=registration)throw new OwnerFailure("GW_IMPORT_NAMESPACE_FOREIGN");
            if(facts.OwnerSid!=Binding.OwnerSid || facts.Registration!=registration || facts.Name!=Binding.DistributionName ||
               !String.Equals(facts.BasePath,System.IO.Path.Combine(NativeWslOwnership.StorageRoot,Binding.InstallationId),StringComparison.OrdinalIgnoreCase) || facts.Version!=2 || facts.VhdName!="ext4.vhdx" || facts.PackageFamily!="" ||
               (facts.State!=1 && facts.State!=2) || (facts.DefaultUid!=0 && facts.DefaultUid!=10001) || (facts.Flags & ~15u)!=0)throw new OwnerFailure("GW_IMPORT_NAMESPACE_FOREIGN");
        }
        // An import that stopped can leave its registration marked as still
        // installing (3). Everything else must match a complete import.
        internal void AssertInterrupted(WslRegistrationFacts facts,string registration)
        {
            if(facts==null)throw new OwnerFailure("GW_IMPORT_NAMESPACE_FOREIGN");
            AssertRaw(new WslRegistrationFacts{OwnerSid=facts.OwnerSid,Registration=facts.Registration,Name=facts.Name,BasePath=facts.BasePath,VhdName=facts.VhdName,PackageFamily=facts.PackageFamily,Version=facts.Version,DefaultUid=facts.DefaultUid,Flags=facts.Flags,State=facts.State==3?1:facts.State},registration);
        }
        internal void CheckOwner()
        {
            AssertBuild(GatewayBuildIdentity.Current());new NativeOwnerPlatform().AssertHelper();plan.Assert(pending);GatewayProvision.AssertOwner(pending);
            new NativeOwnerPlatform().ValidateProfile(Profile,Binding.OwnerSid);
        }
        internal static GatewayImportNamespacePlan Native(GatewayRecord record)
        {GatewayImportNamespacePlan result=new GatewayImportNamespacePlan(record);result.AssertBuild(GatewayBuildIdentity.Current());result.CheckOwner();return result;}
    }
    internal interface IImportNamespaceView : IDisposable
    {
        bool Open();void Check();string[] Registrations();int ValueCount{get;}bool CanonicalHeadless{get;}WslRegistrationFacts ReadSole(string registration);
    }
    internal static class GatewayImportNamespaceObservation
    {
        internal static void Absent(IImportNamespaceView view)
        {
            if(view==null)throw new OwnerFailure("GW_IMPORT_NAMESPACE_ARGUMENT");bool present=view.Open();view.Check();
            if(present)GatewayImportNamespacePlan.AssertUnregistered(view.Registrations(),view.ValueCount,view.CanonicalHeadless);view.Check();
        }
        internal static WslRegistrationFacts Read(GatewayImportNamespacePlan plan,IImportNamespaceView view)
        {
            if(plan==null || view==null)throw new OwnerFailure("GW_IMPORT_NAMESPACE_ARGUMENT");
            if(!view.Open())throw new OwnerFailure("GW_IMPORT_NAMESPACE_MISSING");view.Check();string registration=GatewayImportNamespacePlan.Sole(view.Registrations());
            WslRegistrationFacts raw=view.ReadSole(registration);if(raw==null)throw new OwnerFailure("GW_IMPORT_NAMESPACE_FOREIGN");
            WslRegistrationFacts observed=new WslRegistrationFacts{OwnerSid=raw.OwnerSid,Registration=raw.Registration,Name=raw.Name,BasePath=raw.BasePath,VhdName=raw.VhdName,PackageFamily=raw.PackageFamily,Version=raw.Version,DefaultUid=raw.DefaultUid,Flags=raw.Flags,State=raw.State};
            view.Check();if(GatewayImportNamespacePlan.Sole(view.Registrations())!=registration)throw new OwnerFailure("GW_IMPORT_NAMESPACE_DRIFT");view.Check();plan.AssertRaw(observed,registration);return observed;
        }
    }
    internal sealed partial class NativeWslRegistration
    {
        private NativeWslRegistration(OwnerBinding expected,bool namespaceOnly)
        {if(expected==null || !namespaceOnly)throw new OwnerFailure("GW_IMPORT_NAMESPACE_ARGUMENT");binding=expected;registration="";}
        private bool OpenImportNamespace()
        {
            RegistryKey current=OpenReadOnlyUsersRoot();keys.Add(current);ValidateKey(current,true);
            string[] path={binding.OwnerSid,"Software","Microsoft","Windows","CurrentVersion","Lxss"};
            for(int index=0;index<path.Length;index++)
            {
                SafeRegistryHandle handle;int status=RegOpenKeyExW(current.Handle,path[index],8,0x20119,out handle);
                if(status!=0)
                {if(handle!=null)handle.Dispose();if(GatewayImportNamespacePlan.Missing(status,index==0))return false;}
                try{current=RegistryKey.FromHandle(handle,RegistryView.Registry64);keys.Add(current);}catch{handle.Dispose();throw;}
                ValidateKey(current,false);
            }
            return true;
        }
        private void CheckImportKeys(){if(closed || keys.Count==0)throw new OwnerFailure("GW_IMPORT_NAMESPACE_CLOSED");for(int index=0;index<keys.Count;index++)ValidateKey(keys[index],index==0);}
        private sealed class ImportNamespaceView : IImportNamespaceView
        {
            private readonly NativeWslRegistration reader;private bool used,complete,disposed;
            internal ImportNamespaceView(OwnerBinding owner){reader=new NativeWslRegistration(owner,true);}
            public bool Open(){if(used || disposed)throw new OwnerFailure("GW_IMPORT_NAMESPACE_USED");used=true;complete=reader.OpenImportNamespace();return complete;}
            public void Check(){if(!used || disposed)throw new OwnerFailure("GW_IMPORT_NAMESPACE_CLOSED");reader.CheckImportKeys();}
            private RegistryKey Root{get{Check();if(!complete)throw new OwnerFailure("GW_IMPORT_NAMESPACE_MISSING");return reader.keys[reader.keys.Count-1];}}
            public string[] Registrations(){return Names(Root,false);}
            public int ValueCount{get{return Root.ValueCount;}}
            public bool CanonicalHeadless{get{return OwnerHeadlessPolicy.Canonical(Root);}}
            public WslRegistrationFacts ReadSole(string actual){Check();using(NativeWslRegistration leaf=new NativeWslRegistration(reader.binding,actual)){return leaf.Read();}}
            public void Dispose(){if(disposed)return;reader.Dispose();disposed=true;}
        }
        internal static void AssertPendingImportNamespaceAbsent(GatewayRecord current)
        {
            GatewayImportNamespacePlan plan=GatewayImportNamespacePlan.Native(current);GatewayProvision.AssertNoOwnerProcesses(plan.Binding.OwnerSid);
            // Independent named-path readbacks; this is still observation, not
            // an atomic exclusion claim. The eventual retained session must
            // fence its actual owner/process/namespace again before submission.
            using(ImportNamespaceView first=new ImportNamespaceView(plan.Binding))GatewayImportNamespaceObservation.Absent(first);
            plan.CheckOwner();GatewayProvision.AssertNoOwnerProcesses(plan.Binding.OwnerSid);
            using(ImportNamespaceView fresh=new ImportNamespaceView(plan.Binding))GatewayImportNamespaceObservation.Absent(fresh);
            plan.CheckOwner();GatewayProvision.AssertNoOwnerProcesses(plan.Binding.OwnerSid);
        }
        // The retained suspended import client is expected to exist here.
        // This is namespace observation only, never process/safety authority.
        internal static void ObservePendingImportNamespaceAbsent(GatewayRecord current)
        {
            GatewayImportNamespacePlan plan=GatewayImportNamespacePlan.Native(current);
            using(ImportNamespaceView first=new ImportNamespaceView(plan.Binding))GatewayImportNamespaceObservation.Absent(first);
            plan.CheckOwner();
            using(ImportNamespaceView fresh=new ImportNamespaceView(plan.Binding))GatewayImportNamespaceObservation.Absent(fresh);
            plan.CheckOwner();
        }
        internal static WslRegistrationFacts ReadPendingImportRegistration(GatewayRecord current)
        {
            GatewayImportNamespacePlan plan=GatewayImportNamespacePlan.Native(current);
            using(ImportNamespaceView reader=new ImportNamespaceView(plan.Binding))
            {
                WslRegistrationFacts facts=GatewayImportNamespaceObservation.Read(plan,reader);
                plan.CheckOwner();return facts;
            }
        }
    }
}
