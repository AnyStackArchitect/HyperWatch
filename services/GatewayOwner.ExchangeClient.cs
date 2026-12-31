// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Security.Principal;
namespace HyperWatch.GatewayOwner
{
    internal interface IGatewayExchangePlatform
    {
        void Fence();void Prepare(GatewayExchangeDeadline age);void CreateSuspended(GatewayExchangeDeadline age);
        TokenFacts MeasureChild();void AssignJob();void VerifyJob();void CloseChildPipeEnds();
        void BeforeSubmission();void Resume(GatewayExchangeDeadline age);byte[] Collect(GatewayExchangeDeadline age);
        void StopWindowsAndConfirm();void ConfirmLinuxStopped();void Close();
    }
    internal static class GatewayExchangeSubmission
    {
        internal static void Run(GatewayExchangeDeadline age,Action fence,Func<IntPtr> prepare,Action<IntPtr> effect)
        {
            if(age==null || fence==null || prepare==null || effect==null)throw new OwnerFailure("GW_EXCHANGE_SUBMISSION_ARGUMENT");IntPtr thread=IntPtr.Zero;
            Run(age,delegate{fence();thread=prepare();},delegate{effect(thread);});
        }

        internal static void Run(GatewayExchangeDeadline age,Action fence,Action effect)
        {if(age==null || fence==null || effect==null)throw new OwnerFailure("GW_EXCHANGE_ARGUMENT");age.Remaining();fence();age.Remaining();effect();age.Remaining();}
    }
    internal sealed class GatewayExchangeClient
    {
        private readonly IGatewayExchangePlatform platform;private readonly object gate=new object();
        private bool used,submitted,windowsStopped,linuxStopped,closed,failed,completed;
        internal bool PossiblySubmitted{get{lock(gate)return submitted;}}
        internal bool Completed{get{lock(gate)return completed && !failed && closed;}}
        internal bool Closed{get{lock(gate)return closed;}}
        internal GatewayExchangeClient(IGatewayExchangePlatform actual){if(actual==null)throw new OwnerFailure("GW_EXCHANGE_ARGUMENT");platform=actual;}
        internal byte[] Run(OwnerBinding binding,TokenFacts expected,GatewayExchangeDeadline age)
        {return Run(binding,expected,age,null);}
        internal byte[] Run(OwnerBinding binding,TokenFacts expected,GatewayExchangeDeadline age,Action<byte[]> validateReply)
        {
            lock(gate)
            {
                if(used || closed)throw new OwnerFailure("GW_EXCHANGE_USED");used=true;bool cleanupAttempted=false;byte[] reply=null;string phase="exchange-admission";
                try
                {
                    if(binding==null || expected==null || age==null)throw new OwnerFailure("GW_EXCHANGE_ARGUMENT");
                    age.Remaining();platform.Fence();age.Remaining();phase="exchange-prepare";platform.Prepare(age);age.Remaining();platform.Fence();age.Remaining();phase="exchange-create";platform.CreateSuspended(age);age.Remaining();
                    phase="exchange-child";TokenFacts actual=platform.MeasureChild();OwnerPolicy.Assert(binding,new SecurityIdentifier(binding.OwnerSid).AccountDomainSid.Value,actual,true);
                    if(actual.Authentication!=expected.Authentication || actual.LogonSid!=expected.LogonSid)throw new OwnerFailure("GW_EXCHANGE_TOKEN_DRIFT");
                    age.Remaining();platform.AssignJob();platform.VerifyJob();platform.CloseChildPipeEnds();age.Remaining();platform.Fence();age.Remaining();
                    phase="exchange-submit";platform.BeforeSubmission();age.Remaining();submitted=true;platform.Resume(age);age.Remaining();phase="exchange-collect";reply=platform.Collect(age);age.Remaining();
                    if(reply==null || reply.Length>4097)throw new OwnerFailure("GW_EXCHANGE_REPLY");
                    // Validate a child's response in its original response window.
                    // The callback grants no durable authority: verified teardown,
                    // the parent deadline and final custody fence must still pass.
                    if(validateReply!=null){phase="exchange-validate";validateReply(reply);age.Remaining();}
                    phase="exchange-stop";try{StopAndDispose();}finally{cleanupAttempted=true;}age.CompletionRemaining();phase="exchange-final-fence";platform.Fence();age.CompletionRemaining();completed=true;return reply;
                }
                catch(Exception failure){GatewayNativeEvidence.WriteFailure(phase,failure);GatewayNativeEvidence.WriteFailure("exchange",failure);if(reply!=null)Array.Clear(reply,0,reply.Length);failed=true;completed=false;throw;}
                finally{if(!cleanupAttempted)try{StopAndDispose();}catch(Exception failure){GatewayNativeEvidence.WriteFailure("exchange-cleanup",failure);failed=true;completed=false;throw;}}
            }
        }
        internal void StopAndDispose()
        {
            lock(gate)
            {
                if(closed)return;if(!windowsStopped){platform.StopWindowsAndConfirm();windowsStopped=true;}
                if(submitted && !linuxStopped){platform.ConfirmLinuxStopped();linuxStopped=true;}platform.Close();closed=true;
            }
        }
    }
    internal static class GatewayConfiguredRegistration
    {
        private static WslRegistrationFacts Copy(WslRegistrationFacts f)
        {if(f==null)throw new OwnerFailure("GW_CONFIG_PARENT_REGISTRY");return new WslRegistrationFacts{OwnerSid=f.OwnerSid,Registration=f.Registration,Name=f.Name,BasePath=f.BasePath,VhdName=f.VhdName,PackageFamily=f.PackageFamily,Version=f.Version,DefaultUid=f.DefaultUid,Flags=f.Flags,State=f.State};}
        private static void Same(WslRegistrationFacts a,WslRegistrationFacts b)
        {if(a.OwnerSid!=b.OwnerSid || a.Registration!=b.Registration || a.Name!=b.Name || !String.Equals(a.BasePath,b.BasePath,StringComparison.OrdinalIgnoreCase) || a.VhdName!=b.VhdName || a.PackageFamily!=b.PackageFamily || a.Version!=b.Version || a.DefaultUid!=b.DefaultUid || a.Flags!=b.Flags || a.State!=b.State)throw new OwnerFailure("GW_CONFIG_PARENT_REGISTRY_DRIFT");}
        internal static WslRegistrationFacts Read(GatewayConfigurationRequest request,Func<WslRegistrationFacts> retained,Func<WslRegistrationFacts> fresh,bool configured)
        {
            if(request==null || retained==null || fresh==null)throw new OwnerFailure("GW_CONFIG_PARENT_REGISTRY");
            WslRegistrationFacts first=Copy(retained());GatewayConfigurationPolicy.Assert(request,first,configured);
            WslRegistrationFacts named=Copy(fresh());GatewayConfigurationPolicy.Assert(request,named,configured);Same(first,named);
            WslRegistrationFacts last=Copy(retained());GatewayConfigurationPolicy.Assert(request,last,configured);Same(first,last);return last;
        }
    }
}
