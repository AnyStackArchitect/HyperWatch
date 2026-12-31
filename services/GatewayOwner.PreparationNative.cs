// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Security;
using System.Text;
using Microsoft.Win32;

namespace HyperWatch.GatewayOwner
{
    internal static partial class GatewayProvision
    {
        internal static GatewayPreparationOperation PrepareNativeEffect(GatewayPreparationKind kind,NativeGatewayStore store,GatewayRecord result)
        {return PrepareNativeEffect(kind,store,result,null);}
        internal static GatewayPreparationOperation PrepareNativeEffect(GatewayPreparationKind kind,NativeGatewayStore store,GatewayRecord result,OwnerContext.NativeInstallation.Claim claim)
        {return new GatewayPreparationOperation(kind,new PreparationBackend(kind,store,result,claim));}
        // Pure constructor: its caller retains the operation/backend before
        // account, token, profile mapping, file or custody effects can occur.
        private sealed class PreparationBackend:IGatewayPreparationBackend
        {
            private readonly GatewayPreparationKind kind;private readonly GatewayRecord record,result;private readonly byte[] original;private readonly NativeGatewayStore store;private readonly OwnerContext.NativeInstallation.Claim installationClaim;
            private SecureString password;private IOwnerToken token;private GatewayPathCustody profiles;
            private NativeProfileCustody profile;private NativeOwnerConfigFile config;private OwnerConfigLease configLease;private RegistryKey mapping;
            private string expected;private bool resourcesClosed;
            internal PreparationBackend(GatewayPreparationKind operation,NativeGatewayStore actual,GatewayRecord outcome,OwnerContext.NativeInstallation.Claim claim)
            {if(outcome==null || actual==null)throw new OwnerFailure("GW_PREPARATION_ARGUMENT");kind=operation;installationClaim=claim;result=outcome;original=GatewayRecordCodec.Encode(outcome);record=GatewayRecordCodec.Decode(original);store=actual;}
            private void Source()
            {
                new NativeOwnerPlatform().AssertHelper();if(!GatewayImportAttemptLog.Equal(original,GatewayRecordCodec.Encode(store.Read())))throw new OwnerFailure("GW_PREPARATION_DRIFT");
                GatewayBuildIdentity build=GatewayBuildIdentity.Current();if(build.Commit!=record.SourceCommit || build.Tree!=record.SourceTree)throw new OwnerFailure("GW_PREPARATION_SOURCE");if(installationClaim!=null)installationClaim.AssertOwnerEffect(store);
            }
            private void Live(){if(resourcesClosed)throw new OwnerFailure("GW_PREPARATION_CLOSED");Source();}
            public void AssertIntent()
            {
                Live();if(!GatewayImportAttemptLog.Equal(original,GatewayRecordCodec.Encode(record)))throw new OwnerFailure("GW_PREPARATION_DRIFT");
                string phase=kind==GatewayPreparationKind.CreateOwner?"reserved":kind==GatewayPreparationKind.EnableOwner?"owner-disabled":"owner";
                string pending=kind==GatewayPreparationKind.CreateOwner?"create-owner":kind==GatewayPreparationKind.EnableOwner?"enable-owner":"prepare-profile";
                if(record.Phase!=phase || record.Pending!=pending || record.PossiblyRunning || record.MachineSid!=new NativeOwnerPlatform().MachineSid())throw new OwnerFailure("GW_PREPARATION_INTENT");
                if(kind!=GatewayPreparationKind.CreateOwner)GatewayProvision.AssertOwner(record);
            }
            private void FinalEffect(){store.AssertForwardCore();if(installationClaim!=null)installationClaim.FenceOwnerEffect(store);}
            private sealed class BoundCreation:IAccountCreation
            {
                private readonly PreparationBackend owner;private readonly NativeAccountCreation native;
                internal BoundCreation(PreparationBackend actual){owner=actual;native=new NativeAccountCreation(owner.FinalEffect);}
                public void AssertHelper(){owner.Live();native.AssertHelper();}public string MachineSid(){owner.Live();return native.MachineSid();}
                public void AssertFresh(string name){owner.Live();native.AssertFresh(name);}public SecureString NewPassword(){owner.Live();return native.NewPassword();}
                public void CreateDisabled(string name,string installation,SecureString password){owner.Live();native.CreateDisabled(name,installation,password);}
                public string ResolveSid(string name){owner.Live();return native.ResolveSid(name);}public void AssertDisabled(string name){owner.Live();native.AssertDisabled(name);}
                public void SetAndVerifyRights(string sid){owner.Live();native.SetAndVerifyRights(sid);}public byte[] Protect(GatewayRecord record,SecureString password){owner.Live();return native.Protect(record,password);}
            }
            public void CreateOwner(){Live();GatewayProvision.CreateOwner(record,new BoundCreation(this));}
            public void RecoverCredential(){Live();password=GatewayCredential.Unprotect(record,FinalEffect);}
            public void EnableOwner()
            {
                Live();if(kind!=GatewayPreparationKind.EnableOwner || password==null)throw new OwnerFailure("GW_PREPARATION_INTENT");
                uint flags=EnabledFlags,parameter;FinalEffect();if(NetUserSetInfo(null,record.AccountName,1008,ref flags,out parameter)!=0 || Flags(record.AccountName,false)!=EnabledFlags)throw new OwnerFailure("GW_PROVISION_ENABLE");
            }
            public void Logon(){Live();if(password==null || token!=null)throw new OwnerFailure("GW_PREPARATION_TOKEN");token=installationClaim==null?new NativeOwnerPlatform().BatchLogon(record.AccountName,password):new NativeOwnerPlatform().BatchLogonForInstallation(record.AccountName,password,installationClaim,store);}
            public void MeasureToken(){Live();OwnerPolicy.Assert(record.Binding(),record.MachineSid,new NativeOwnerPlatform().Measure(token),false);}
            public void CheckFreshProfile()
            {
                Live();StringBuilder root=new StringBuilder(32768);uint length=(uint)root.Capacity;OwnerNative.Check(OwnerNative.GetProfilesDirectoryW(root,ref length),"GW_PROVISION_PROFILES");
                expected=Path.Combine(root.ToString(),record.AccountName);GatewayPath.AssertAbsolute(expected);
                profiles=new GatewayPathCustody();profiles.Acquire(root.ToString(),true,false);
                mapping=Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\"+record.OwnerSid,false);
                if(mapping!=null || Directory.Exists(expected) || File.Exists(expected))throw new OwnerFailure("GW_PROVISION_PROFILE_COLLISION");
            }
            public void CreateProfile()
            {
                Live();if(expected==null || profiles==null)throw new OwnerFailure("GW_PREPARATION_PROFILE");
                GatewayProvision.CreateExactProfile(record.OwnerSid,record.AccountName,expected,FinalEffect);
            }
            public void OpenProfileCustody()
            {Live();profile=new NativeProfileCustody();profile.Acquire(record.AccountName,record.OwnerSid,(NativeToken)token);profile.Check();if(!String.Equals(profile.Directory,expected,StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_PROVISION_PROFILE_DRIFT");}
            public void CreateConfig()
            {
                Live();config=new NativeOwnerConfigFile(expected,record.OwnerSid);if(installationClaim==null)config.Acquire(true);else config.AcquireForInstallation(true,installationClaim,store);configLease=new OwnerConfigLease(config,record.OwnerSid);configLease.Check();profile.Check();
            }
            public void VerifyProfile()
            {Live();profile.Check();configLease.Check();if(!String.Equals(profile.Directory,expected,StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_PROVISION_PROFILE_DRIFT");record.Profile=expected;}
            public void CloseResources()
            {
                if(resourcesClosed)return;
                // Each field is cleared only after confirmed managed closure.
                // No pending-only source fence runs during cleanup.
                if(configLease!=null){configLease.Dispose();configLease=null;}
                if(config!=null){config.Dispose();config=null;}
                if(profile!=null){profile.Dispose();profile=null;}
                if(mapping!=null){mapping.Dispose();mapping=null;}
                if(profiles!=null){profiles.Dispose();profiles=null;}
                if(token!=null){token.Dispose();token=null;}
                if(password!=null){password.Dispose();password=null;}
                resourcesClosed=true;
            }
            public void PublishResult()
            {
                if(!resourcesClosed)throw new OwnerFailure("GW_PREPARATION_CLEANUP_REQUIRED");Source();
                if(!GatewayImportAttemptLog.Equal(original,GatewayRecordCodec.Encode(result)))throw new OwnerFailure("GW_PREPARATION_DRIFT");
                if(kind==GatewayPreparationKind.CreateOwner){result.OwnerSid=record.OwnerSid;result.Credential=(byte[])record.Credential.Clone();}
                else if(kind==GatewayPreparationKind.PrepareProfile)result.Profile=record.Profile;
            }
        }
    }
}
