// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Diagnostics;
namespace HyperWatch.GatewayOwner
{
    internal static class GatewayInitializationPacket
    {
        internal static byte[] Create(GatewayInitializationExchange exchange)
        {
            if(exchange==null)throw new OwnerFailure("GW_INITIALIZE_PARENT_FRAME");byte[] frame=null,packet=null;
            try
            {
                frame=exchange.Start();if(frame.Length<1 || frame.Length>4096 || frame[frame.Length-1]==10)throw new OwnerFailure("GW_INITIALIZE_PARENT_FRAME");
                packet=new byte[frame.Length+1];Buffer.BlockCopy(frame,0,packet,0,frame.Length);packet[packet.Length-1]=10;return packet;
            }
            catch{if(packet!=null)Array.Clear(packet,0,packet.Length);throw;}
            finally{if(frame!=null)Array.Clear(frame,0,frame.Length);}
        }
    }
    internal interface IGatewayInitializationParentBackend
    {
        void Fence();byte[] Run(GatewayExchangeDeadline age);GatewayInitializationExchange.Receipt Accept(byte[] reply);void Record(GatewayInitializationExchange.Receipt receipt);
    }
    internal sealed class GatewayInitializationParentStep
    {
        private bool used;
        internal void Run(IGatewayInitializationParentBackend backend,GatewayExchangeDeadline age)
        {
            if(used)throw new OwnerFailure("GW_INITIALIZE_PARENT_USED");used=true;
            if(backend==null || age==null || age.MaximumMilliseconds!=GatewayExchangeDeadline.InitializationParentMilliseconds)throw new OwnerFailure("GW_INITIALIZE_PARENT_ARGUMENT");byte[] reply=null;
            try
            {
                age.Remaining();backend.Fence();age.Remaining();reply=backend.Run(age);age.Remaining();GatewayInitializationExchange.Receipt receipt=backend.Accept(reply);age.Remaining();
                if(receipt==null)throw new OwnerFailure("GW_INITIALIZE_PARENT_RECEIPT");backend.Fence();age.Remaining();backend.Record(receipt);age.Remaining();backend.Fence();age.Remaining();
            }
            finally{if(reply!=null)Array.Clear(reply,0,reply.Length);}
        }
    }
    public sealed partial class OwnerContext
    {
        internal sealed partial class NativeImportSession
        {
            private GatewayInitializationParentStep initializationStep;private GatewayExchangeClient initializationClient;private InitializationProcess initializationProcess;private GatewayInitializationExchange initializationExchange;private bool initialized;
            private void AssertInitialized()
            {if(!initialized || initializationClient==null || !initializationClient.Completed || initializationExchange==null || initializationExchange.State!="accepted")throw new OwnerFailure("GW_INITIALIZE_PARENT_INCOMPLETE");AssertConfiguredRegistration();if(history.ReadV2Progress(pending).Common.Phase!="initialized")throw new OwnerFailure("GW_INITIALIZE_PARENT_HISTORY");}
            private void CloseInitializationClient()
            {
                if(initializationClient!=null)initializationClient.StopAndDispose();
                if(initializationClient!=null && initializationClient.PossiblySubmitted && !initializationClient.Completed)throw new OwnerFailure("GW_INITIALIZE_AMBIGUOUS_RETAINED");
                if(initializationExchange!=null){initializationExchange.Dispose();initializationExchange=null;}
            }
            internal void InitializeDistribution()
            {
                using(ForwardWork())lock(admission)
                {
                    if(closed || current!=this || context==null || initializationStep!=null)throw new OwnerFailure("GW_INITIALIZE_PARENT_SESSION");
                    lock(context.sync)
                    {
                        initializationStep=new GatewayInitializationParentStep();
                        try
                        {
                            AssertConfiguredRegistration();process.ConfirmLinuxStopped();
                            Stopwatch clock=Stopwatch.StartNew();GatewayExchangeDeadline age=new GatewayExchangeDeadline(delegate{return clock.ElapsedMilliseconds;},GatewayExchangeDeadline.InitializationParentMilliseconds);
                            GatewayExchangeDeadline responseAge=age.InitializationResponseWindow();
                            GatewayProvision.AssertNoOwnerProcesses(pending.OwnerSid);age.Remaining();AssertConfiguredRegistration();age.Remaining();
                            initializationExchange=key.CreateExchange(history,PipeNative.Nonce(),responseAge);responseAge.Remaining();
                            initializationProcess=new InitializationProcess(this,responseAge);initializationClient=new GatewayExchangeClient(initializationProcess);
                            initializationStep.Run(initializationProcess,age);age.Remaining();initialized=true;
                        }
                        catch(Exception failure){GatewayNativeEvidence.WriteFailure("initialize",failure);lifecycle.PreparationFailed();initialized=false;throw new NativeImportRecoveryRequired(this);}
                    }
                }
            }
            private sealed class InitializationProcess : IGatewayExchangePlatform,IGatewayInitializationParentBackend
            {
                private readonly NativeImportSession session;private readonly NativeOwnerProcessKernel kernel=new NativeOwnerProcessKernel();
                private OwnerProcessPlan plan;private GatewayExchangeCapture capture;private GatewayVhdMountLease mount;private bool submitted,windowsStopped,mountStopped;
                private GatewayInitializationExchange.Receipt acceptedReply;private byte[] validatedOutput;
                private readonly GatewayExchangeDeadline responseAge;
                internal InitializationProcess(NativeImportSession actual,GatewayExchangeDeadline response){session=actual;responseAge=response;kernel.BindCore(actual.core);}
                public void Fence(){session.AssertConfiguredStorage();}
                public void Prepare(GatewayExchangeDeadline age)
                {Fence();age.Remaining();plan=OwnerProcessPlan.Initialize(session.pending,Environment.GetFolderPath(Environment.SpecialFolder.System));kernel.HoldExecutable(plan);age.Remaining();kernel.Prepare(plan);age.Remaining();}
                public void CreateSuspended(GatewayExchangeDeadline age){Fence();age.Remaining();mount=new GatewayVhdMountLease(session.pending,"initialize",session.hardenedSnapshot.Registration,session.hardenedSnapshot.Storage,session.hardenedSnapshot.Disk,(NativeToken)session.context.token,session.core,Fence);mount.GrantUnderForwardClaim();age.Remaining();kernel.Create((NativeToken)session.context.token,plan,Fence,null,age);}
                public TokenFacts MeasureChild(){return kernel.MeasureChild();}public void AssignJob(){kernel.AssignJob();}public void VerifyJob(){kernel.VerifyJob();}public void CloseChildPipeEnds(){kernel.CloseChildPipeEnds();}
                public void BeforeSubmission()
                {Fence();if(session.history.ReadV2Progress(session.pending).Common.Phase!="initialize-intent" || session.initializationExchange==null || session.initializationExchange.State!="new")throw new OwnerFailure("GW_INITIALIZE_PARENT_INTENT");Fence();}
                private void ResumeFence(){if(submitted)throw new OwnerFailure("GW_INITIALIZE_PARENT_SUBMITTED");BeforeSubmission();}
                public void Resume(GatewayExchangeDeadline age)
                {GatewayExchangeSubmission.Run(age,ResumeFence,kernel.TakeResumeThread,delegate(IntPtr thread){submitted=true;if(WorkerNative.ResumeThread(thread)!=1)throw new OwnerFailure("GW_INITIALIZE_PARENT_RESUME");});}
                public byte[] Collect(GatewayExchangeDeadline age)
                {
                    byte[] packet=null;
                    try
                    {
                        age.Remaining();packet=GatewayInitializationPacket.Create(session.initializationExchange);age.Remaining();
                        capture=GatewayExchangeCapture.ForCore(kernel.Input,kernel.Output,kernel.Error,packet,4097,session.core);
                    }
                    finally{if(packet!=null)Array.Clear(packet,0,packet.Length);}
                    return capture.Collect(age,delegate(int milliseconds){return WorkerNative.WaitForSingleObject(kernel.ProcessHandle,(uint)milliseconds);},delegate{uint code;OwnerNative.Check(WorkerNative.GetExitCodeProcess(kernel.ProcessHandle,out code),"GW_INITIALIZE_PARENT_EXIT");return code;});
                }
                public void StopWindowsAndConfirm(){kernel.StopWindowsAndConfirm();if(capture!=null)capture.CancelAndJoin();windowsStopped=true;}
                public void ConfirmLinuxStopped(){if(mountStopped)return;if(!windowsStopped)throw new OwnerFailure("GW_INITIALIZE_PARENT_WINDOWS_STOP");session.process.ConfirmLinuxStopped();if(mount!=null)mount.ConfirmStopped(delegate{if(!windowsStopped)throw new OwnerFailure("GW_INITIALIZE_PARENT_WINDOWS_STOP");session.storage.Check();});mountStopped=true;}
                public void Close(){if(mount!=null){if(!mountStopped)ConfirmLinuxStopped();mount.Dispose();}kernel.Close();}
                public byte[] Run(GatewayExchangeDeadline age)
                {
                    if(responseAge==null || !responseAge.IsInitializationResponseOf(age))throw new OwnerFailure("GW_INITIALIZE_PARENT_ARGUMENT");
                    try{return session.initializationClient.Run(session.pending.Binding(),session.context.ownerFacts,responseAge,delegate(byte[] reply){
                        acceptedReply=session.initializationExchange.Accept(reply,0,false);validatedOutput=reply;
                    });}
                    catch{acceptedReply=null;validatedOutput=null;throw;}
                }
                public GatewayInitializationExchange.Receipt Accept(byte[] reply)
                {
                    Fence();
                    if(acceptedReply==null || !Object.ReferenceEquals(reply,validatedOutput) || !session.initializationClient.Completed)throw new OwnerFailure("GW_INITIALIZE_PARENT_RECEIPT");
                    GatewayInitializationExchange.Receipt result=acceptedReply;acceptedReply=null;validatedOutput=null;return result;
                }
                public void Record(GatewayInitializationExchange.Receipt receipt){Fence();session.AssertConfiguredRegistration();session.history.RecordInitialization(receipt);Fence();}
            }
        }
    }
}
