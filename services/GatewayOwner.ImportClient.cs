// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Security.Principal;

namespace HyperWatch.GatewayOwner
{
    // This client is separate from stop-only WslControlOperation. It grants no
    // publication/hardening permission: the native session must retain actual
    // source, owner, storage and journal custody before constructing its adapter.
    internal interface IImportClientPlatform
    {
        void Fence();
        void Prepare(GatewayImportDeadline age);
        void CreateSuspended(GatewayImportDeadline age);
        TokenFacts MeasureChild();
        void AssignJob();
        void VerifyJob();
        void CloseChildPipeEnds();
        void BeforeSubmission();
        void Resume(GatewayImportDeadline age);
        WslControlResult Collect(GatewayImportDeadline age);
        void StopWindowsAndConfirm();
        void ConfirmLinuxStopped();
        void Close();
    }
    internal static class GatewayImportSessionClosure
    {
        // The protected store exclusion outlives profile, custody and token.
        // A late close fault must retain that exclusion for explicit retry.
        internal static void Run(Action closeContext,Action releaseStore)
        {if(closeContext==null || releaseStore==null)throw new OwnerFailure("GW_IMPORT_CLOSE_ARGUMENT");closeContext();releaseStore();}
    }
    internal sealed class GatewayImportSessionState
    {
        private bool ready,failed,used;
        internal void Prepared(){if(ready || failed || used)throw new OwnerFailure("GW_IMPORT_SESSION_PREPARATION");ready=true;}
        internal void PreparationFailed(){failed=true;ready=false;}
        internal void AssertForward(){if(!ready || failed)throw new OwnerFailure("GW_IMPORT_SESSION_NOT_READY");}
        internal void Begin(){if(!ready || failed || used)throw new OwnerFailure("GW_IMPORT_SESSION_NOT_READY");used=true;}
    }
    internal sealed class GatewayImportDeadline
    {
        internal const int MaximumMilliseconds=180000;
        private readonly Func<long> clock;private long last;
        // Reports elapsed time from BEFORE import namespace/storage/process
        // preparation (after source-bundle preparation), never from
        // Collect(). A blocking native call cannot renew the deadline.
        internal GatewayImportDeadline(Func<long> elapsed)
        {if(elapsed==null)throw new OwnerFailure("GW_IMPORT_CLOCK");clock=elapsed;last=clock();if(last<0 || last>=MaximumMilliseconds)throw new OwnerFailure("GW_IMPORT_CLOCK");}
        internal int Remaining()
        {long now=clock();if(now<last)throw new OwnerFailure("GW_IMPORT_CLOCK");last=now;if(now>=MaximumMilliseconds)throw new OwnerFailure("GW_IMPORT_TIMEOUT");return MaximumMilliseconds-(int)now;}
    }
    internal static class GatewayImportSubmission
    {
        internal static void Run(GatewayImportDeadline age,Action fence,Func<IntPtr> prepare,Action<IntPtr> effect)
        {
            if(age==null || fence==null || prepare==null || effect==null)throw new OwnerFailure("GW_IMPORT_SUBMISSION_ARGUMENT");IntPtr thread=IntPtr.Zero;
            Run(age,delegate{fence();thread=prepare();},delegate{effect(thread);});
        }

        // The final blocking proof must not carry the effect past the original
        // deadline. This seam is used by the actual native Resume path.
        internal static void Run(GatewayImportDeadline age,Action fence,Action effect)
        {
            if(age==null || fence==null || effect==null)throw new OwnerFailure("GW_IMPORT_SUBMISSION_ARGUMENT");
            age.Remaining();fence();age.Remaining();effect();age.Remaining();
        }
    }
    internal sealed class GatewayImportClient
    {
        private readonly object gate=new object();private readonly IImportClientPlatform platform;
        private bool used,submitted,executionConfirmed,completed,windowsStopped,linuxStopped,closed,failed;
        internal bool PossiblySubmitted{get{lock(gate)return submitted;}}
        internal bool Completed{get{lock(gate)return completed && !failed && closed;}}
        internal bool Closed{get{lock(gate)return closed;}}
        // Cleanup classification only. A failed Run remains failed and cannot
        // publish, harden, retry import or become Completed after later cleanup.
        internal bool ConfirmedExecutionAndClosed{get{lock(gate)return executionConfirmed && closed;}}
        internal GatewayImportClient(IImportClientPlatform actual)
        {if(actual==null)throw new OwnerFailure("GW_IMPORT_CLIENT_ARGUMENT");platform=actual;}
        internal void Run(OwnerBinding binding,TokenFacts expected,GatewayImportDeadline age)
        {
            lock(gate)
            {
                if(used || closed)throw new OwnerFailure("GW_IMPORT_CLIENT_USED");used=true;bool cleanupAttempted=false;Exception primary=null;
                try
                {
                    if(binding==null || expected==null || age==null)throw new OwnerFailure("GW_IMPORT_CLIENT_ARGUMENT");
                    age.Remaining();platform.Fence();age.Remaining();platform.Prepare(age);age.Remaining();
                    platform.Fence();age.Remaining();platform.CreateSuspended(age);age.Remaining();
                    TokenFacts child=platform.MeasureChild();
                    OwnerPolicy.Assert(binding,new SecurityIdentifier(binding.OwnerSid).AccountDomainSid.Value,child,true);
                    if(child.Authentication!=expected.Authentication || child.LogonSid!=expected.LogonSid)throw new OwnerFailure("GW_IMPORT_TOKEN_DRIFT");
                    age.Remaining();platform.AssignJob();platform.VerifyJob();platform.CloseChildPipeEnds();
                    age.Remaining();platform.Fence();age.Remaining();
                    // Durable attempted/readback precedes the first possible
                    // execution. Failed/late resume is always ambiguous.
                    platform.BeforeSubmission();age.Remaining();submitted=true;platform.Resume(age);age.Remaining();
                    WslControlResult result=platform.Collect(age);age.Remaining();
                    if(result==null || result.Output==null || result.Output.Length>WslControlOutput.MaximumBytes || result.ExitCode!=0 || result.HasErrorOutput)
                    {GatewayNativeEvidence.WriteCommandFailure("import",result);throw new OwnerFailure("GW_IMPORT_CLIENT_RESULT");}
                    executionConfirmed=true;
                    try{StopAndDispose();}finally{cleanupAttempted=true;}age.Remaining();platform.Fence();age.Remaining();completed=true;
                }
                catch(Exception error){primary=error;failed=true;completed=false;GatewayNativeEvidence.WriteFailure("import-primary",error);throw;}
                finally
                {
                    try{if(!cleanupAttempted)StopAndDispose();}
                    catch(Exception cleanup)
                    {
                        failed=true;completed=false;GatewayNativeEvidence.WriteFailure("import-cleanup",cleanup);
                        if(primary==null)throw;
                        // Retain the original exception/stack. A secondary close
                        // failure keeps custody unconfirmed and is recorded as
                        // a bounded code, never an arbitrary exception payload.
                        try{primary.Data["HyperWatchGatewayCleanupCode"]=GatewayNativeEvidence.FailureCode(cleanup);}catch{}
                    }
                }
            }
        }
        // Source/registry/VHD loss must not prevent cleanup of the already held
        // client and exact owner/name. Forward fencing is deliberately absent.
        internal void StopAndDispose()
        {
            lock(gate)
            {
                if(closed)return;
                if(!windowsStopped){platform.StopWindowsAndConfirm();windowsStopped=true;}
                if(submitted && !linuxStopped){platform.ConfirmLinuxStopped();linuxStopped=true;}
                platform.Close();closed=true;
            }
        }
    }
    internal sealed class GatewayImportCapture
    {
        private readonly BoundedPipe input;private readonly WslOutputDrain output,error;private bool used;
        internal GatewayImportCapture(BoundedPipe stdin,BoundedPipe stdout,BoundedPipe stderr)
        {if(stdin==null || stdout==null || stderr==null)throw new OwnerFailure("GW_IMPORT_CAPTURE_ARGUMENT");input=stdin;output=new WslOutputDrain(stdout);error=new WslOutputDrain(stderr);}
        internal WslControlResult Collect(GatewayImportDeadline age,Func<int,uint> wait,Func<uint> exit)
        {
            if(used || age==null || wait==null || exit==null)throw new OwnerFailure("GW_IMPORT_CAPTURE_ARGUMENT");used=true;
            age.Remaining();output.Start();error.Start();input.CancelAndClose();
            uint state=wait(age.Remaining());if(state!=0)throw new OwnerFailure(state==258?"GW_IMPORT_TIMEOUT":"GW_IMPORT_WAIT");
            age.Remaining();uint code=exit();age.Remaining();byte[] stdout=output.Finish(age.Remaining()),stderr=error.Finish(age.Remaining());age.Remaining();
            return new WslControlResult(code,stdout,stderr.Length);
        }
        internal void CancelAndJoin(){output.CancelAndJoin();error.CancelAndJoin();}
    }
}
