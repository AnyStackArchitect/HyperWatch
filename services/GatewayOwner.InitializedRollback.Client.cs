// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
namespace HyperWatch.GatewayOwner
{
    public sealed partial class OwnerContext
    {
        private sealed class InitializedRemovalClient
        {
            private readonly OwnerContext context;private readonly NativeInitializedRollback claim;
            private readonly NativeOwnerProcessKernel kernel=new NativeOwnerProcessKernel();
            private GatewayImportCapture capture;private bool used,submitted,windowsStopped,closed;
            internal bool Closed{get{return closed;}}
            internal bool Submitted{get{return submitted;}}
            internal void CloseKnown(){Close(claim);}
            internal InitializedRemovalClient(OwnerContext actual,NativeInitializedRollback owner){context=actual;claim=owner;}
            internal void Submit(NativeInitializedRollback actual)
            {
                if(!Object.ReferenceEquals(actual,claim) || used || closed)throw new OwnerFailure("GW_REMOVAL_CLIENT_USED");used=true;
                GatewayImportDeadline deadline=claim.Deadline;Exception primary=null;
                try{
                    claim.AssertContext(context,false);context.custody.Check();GatewayRecord record=claim.Record;
                    OwnerProcessPlan plan=OwnerProcessPlan.InitializedRemoval(claim,record,Environment.GetFolderPath(Environment.SpecialFolder.System));
                    deadline.Remaining();kernel.BindCore(claim.Core);kernel.HoldExecutable(plan);kernel.Prepare(plan);
                    deadline.Remaining();kernel.Create((NativeToken)context.token,plan,delegate{claim.AssertContext(context,false);context.custody.Check();},deadline);
                    TokenFacts child=kernel.MeasureChild();OwnerPolicy.Assert(record.Binding(),record.MachineSid,child,true);
                    if(child.Authentication!=context.ownerFacts.Authentication || child.LogonSid!=context.ownerFacts.LogonSid)throw new OwnerFailure("GW_REMOVAL_CHILD_TOKEN_DRIFT");
                    kernel.AssignJob();kernel.VerifyJob();kernel.CloseChildPipeEnds();
                    GatewayImportSubmission.Run(deadline,delegate{claim.AssertContext(context,false);context.custody.Check();},delegate{
                        submitted=true;
                        if(WorkerNative.ResumeThread(kernel.TakeResumeThread())!=1)throw new OwnerFailure("GW_REMOVAL_RESUME");
                    });
                    capture=new GatewayImportCapture(kernel.Input,kernel.Output,kernel.Error);
                    WslControlResult result=capture.Collect(deadline,
                        delegate(int milliseconds){return WorkerNative.WaitForSingleObject(kernel.ProcessHandle,(uint)milliseconds);},
                        delegate{uint code;OwnerNative.Check(WorkerNative.GetExitCodeProcess(kernel.ProcessHandle,out code),"GW_REMOVAL_CLIENT_EXIT");return code;});
                    deadline.Remaining();claim.AssertContext(context,false);
                    if(result.ExitCode!=0 || result.HasErrorOutput || result.Output==null || result.Output.Length>WslControlOutput.MaximumBytes)throw new OwnerFailure("GW_REMOVAL_CLIENT_RESULT");
                }catch(Exception error){primary=error;throw;}
                finally{try{Close(claim);}catch(Exception cleanup){if(primary!=null)throw new AggregateException("GW_REMOVAL_CLIENT_CLEANUP_UNCONFIRMED",primary,cleanup);throw;}}
            }
            internal void Close(NativeInitializedRollback actual)
            {
                if(!Object.ReferenceEquals(actual,claim))throw new OwnerFailure("GW_REMOVAL_CONTEXT_CLAIM");
                // Cleanup only: never require a still-live Core or repeat the
                // unregister command to close already created Windows objects.
                new NativeOwnerPlatform().AssertHelper();if(closed)return;
                if(!windowsStopped){kernel.StopWindowsAndConfirm();windowsStopped=true;}
                if(capture!=null){capture.CancelAndJoin();capture=null;}kernel.Close();closed=true;
            }
        }
    }
}
