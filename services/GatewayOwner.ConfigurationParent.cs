// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Diagnostics;
namespace HyperWatch.GatewayOwner
{
    internal interface IGatewayConfigurationParentBackend
    {
        void Fence();void AssertRaw();void BeforeConfiguration();byte[] Run(GatewayExchangeDeadline age);
        WslRegistrationFacts ReadConfigured();void RecordConfigured(WslRegistrationFacts measured);
    }
    internal sealed class GatewayConfigurationParentStep
    {
        private bool used;
        internal void Run(GatewayConfigurationRequest request,IGatewayConfigurationParentBackend backend,GatewayExchangeDeadline age)
        {
            if(used)throw new OwnerFailure("GW_CONFIG_PARENT_USED");used=true;
            if(request==null || backend==null || age==null || age.MaximumMilliseconds!=GatewayExchangeDeadline.ConfigurationParentMilliseconds)throw new OwnerFailure("GW_CONFIG_PARENT_ARGUMENT");
            age.Remaining();backend.Fence();backend.AssertRaw();age.Remaining();backend.BeforeConfiguration();age.Remaining();byte[] receipt=null;
            try
            {
                receipt=backend.Run(age);age.Remaining();GatewayConfigurationExecution.AssertReceipt(request,receipt);age.Remaining();WslRegistrationFacts configured=backend.ReadConfigured();
                GatewayConfigurationPolicy.Assert(request,configured,true);age.Remaining();backend.RecordConfigured(configured);age.Remaining();backend.Fence();age.Remaining();
            }
            finally{if(receipt!=null)Array.Clear(receipt,0,receipt.Length);}
        }
    }
    public sealed partial class OwnerContext
    {
        internal sealed partial class NativeImportSession
        {
            private GatewayConfigurationParentStep configurationStep;private GatewayExchangeClient configurationClient;private ConfigurationProcess configurationProcess;private bool configured;
            private void AssertConfiguredRegistration()
            {if(!configured || configurationClient==null || !configurationClient.Completed || configurationProcess==null)throw new OwnerFailure("GW_CONFIG_PARENT_INCOMPLETE");configurationProcess.ReadConfigured();}
            private void AssertConfiguredStorage()
            {if(!configured || configurationClient==null || !configurationClient.Completed || configurationProcess==null)throw new OwnerFailure("GW_CONFIG_PARENT_INCOMPLETE");configurationProcess.ReadConfigured(false);}
            private void CloseConfigurationClient()
            {
                if(configurationClient!=null)configurationClient.StopAndDispose();
                if(configurationClient!=null && configurationClient.PossiblySubmitted && !configurationClient.Completed)throw new OwnerFailure("GW_CONFIG_AMBIGUOUS_RETAINED");
            }
            internal void ConfigureRegistration()
            {
                using(ForwardWork())lock(admission)
                {
                    if(closed || current!=this || context==null || configurationStep!=null)throw new OwnerFailure("GW_CONFIG_PARENT_SESSION");
                    lock(context.sync)
                    {
                        configurationStep=new GatewayConfigurationParentStep();
                        try
                        {
                            AssertHardenedStorage();process.ConfirmLinuxStopped();
                            Stopwatch clock=Stopwatch.StartNew();GatewayExchangeDeadline age=new GatewayExchangeDeadline(delegate{return clock.ElapsedMilliseconds;},GatewayExchangeDeadline.ConfigurationParentMilliseconds);
                            GatewayProvision.AssertNoOwnerProcesses(pending.OwnerSid);age.Remaining();
                            NativeConfigurationImage image=NativeConfigurationImage.Acquire(this);age.Remaining();
                            GatewayConfigurationRequest request=new GatewayConfigurationRequest(pending.Binding(),pending.OperationId,context.ProfileDirectory,hardenedSnapshot.Registration,context.ownerFacts.Authentication,context.ownerFacts.LogonSid,PipeNative.Nonce(),GatewayBuildIdentity.Current().SupervisorSha256);
                            configurationProcess=new ConfigurationProcess(this,request,image);configurationClient=new GatewayExchangeClient(configurationProcess);age.Remaining();
                            configurationStep.Run(request,configurationProcess,age);age.Remaining();configured=true;
                        }
                        catch(Exception failure){GatewayNativeEvidence.WriteFailure("configure",failure);lifecycle.PreparationFailed();configured=false;throw new NativeImportRecoveryRequired(this);}
                    }
                }
            }
            private sealed class ConfigurationProcess : IGatewayExchangePlatform,IGatewayConfigurationParentBackend
            {
                private readonly NativeImportSession session;private readonly GatewayConfigurationRequest request;private readonly NativeConfigurationImage image;
                private readonly NativeOwnerProcessKernel kernel=new NativeOwnerProcessKernel();private OwnerProcessPlan plan;private GatewayExchangeCapture capture;private bool submitted,windowsStopped;
                internal ConfigurationProcess(NativeImportSession actual,GatewayConfigurationRequest operation,NativeConfigurationImage actualImage){session=actual;request=operation;image=actualImage;kernel.BindCore(actual.core);}
                private WslRegistrationFacts Registration(bool configured)
                {
                    if(session.rawRegistration==null)throw new OwnerFailure("GW_CONFIG_PARENT_REGISTRY");
                    return GatewayConfiguredRegistration.Read(request,session.rawRegistration.Read,delegate{using(NativeWslRegistration fresh=new NativeWslRegistration(session.pending.Binding(),request.Registration))return fresh.Read();},configured);
                }
                public void Fence(){session.AssertHardenedStorage();image.Check();Registration(false);}
                public void AssertRaw()
                {
                    // The retained, measured suspended helper is expected to
                    // exist at the final submission fence. The no-owner-process
                    // admission check belongs before its creation.
                    Fence();
                    WslRegistrationFacts raw=GatewayRetainedRawRegistration.Read(session.pending,session.rawRegistration.Read,delegate{return NativeWslRegistration.ReadPendingImportRegistration(session.pending);});
                    session.hardenedSnapshot.AssertSame(session.storage.SnapshotMetadata(raw));
                }
                public void Prepare(GatewayExchangeDeadline age)
                {Fence();age.Remaining();plan=OwnerProcessPlan.Configure(image,session.pending,Environment.GetFolderPath(Environment.SpecialFolder.System));kernel.HoldExecutable(plan);age.Remaining();kernel.Prepare(plan);age.Remaining();}
                public void CreateSuspended(GatewayExchangeDeadline age){Fence();age.Remaining();kernel.Create((NativeToken)session.context.token,plan,Fence,null,age);}
                public TokenFacts MeasureChild(){return kernel.MeasureChild();}public void AssignJob(){kernel.AssignJob();}public void VerifyJob(){kernel.VerifyJob();}public void CloseChildPipeEnds(){kernel.CloseChildPipeEnds();}
                public void BeforeConfiguration(){AssertRaw();session.history.BeforeConfiguration(request);AssertRaw();}
                public void BeforeSubmission()
                {AssertRaw();GatewayImportHistoryV2Frame intent=session.history.ReadV2Progress(session.pending);if(intent.Common.Phase!="configure-intent" || intent.ConfigurationNonce!=request.Nonce || intent.ConfigurationRequestSha256!=GatewayImportAttemptPlan.Hash(request.Encode()))throw new OwnerFailure("GW_CONFIG_PARENT_INTENT");AssertRaw();}
                private void ResumeFence(){if(submitted)throw new OwnerFailure("GW_CONFIG_PARENT_SUBMITTED");AssertRaw();}
                public void Resume(GatewayExchangeDeadline age)
                {GatewayExchangeSubmission.Run(age,ResumeFence,kernel.TakeResumeThread,delegate(IntPtr thread){submitted=true;if(WorkerNative.ResumeThread(thread)!=1)throw new OwnerFailure("GW_CONFIG_PARENT_RESUME");});}
                public byte[] Collect(GatewayExchangeDeadline age)
                {
                    capture=GatewayExchangeCapture.ForCore(kernel.Input,kernel.Output,kernel.Error,request.Encode(),1024,session.core);
                    return capture.Collect(age,delegate(int milliseconds){return WorkerNative.WaitForSingleObject(kernel.ProcessHandle,(uint)milliseconds);},delegate{uint code;OwnerNative.Check(WorkerNative.GetExitCodeProcess(kernel.ProcessHandle,out code),"GW_CONFIG_PARENT_EXIT");return code;});
                }
                public void StopWindowsAndConfirm(){kernel.StopWindowsAndConfirm();if(capture!=null)capture.CancelAndJoin();windowsStopped=true;}
                public void ConfirmLinuxStopped(){if(!windowsStopped)throw new OwnerFailure("GW_CONFIG_PARENT_WINDOWS_STOP");session.process.ConfirmLinuxStopped();}
                public void Close(){kernel.Close();}
                public byte[] Run(GatewayExchangeDeadline age){return session.configurationClient.Run(session.pending.Binding(),session.context.ownerFacts,age);}
                public WslRegistrationFacts ReadConfigured(){return ReadConfigured(true);}
                internal WslRegistrationFacts ReadConfigured(bool requireStopped){Fence();WslRegistrationFacts actual=Registration(true);if(requireStopped && actual.State!=1)throw new OwnerFailure("GW_CONFIG_PARENT_RUNNING");return actual;}
                public void RecordConfigured(WslRegistrationFacts measured)
                {
                    GatewayConfigurationPolicy.Assert(request,measured,true);WslRegistrationFacts actual=ReadConfigured();
                    if(measured.DefaultUid!=actual.DefaultUid || measured.Flags!=actual.Flags || measured.State!=actual.State)throw new OwnerFailure("GW_CONFIG_PARENT_REGISTRY_DRIFT");
                    session.history.RecordConfiguredReadback(request,actual,session.hardenedSnapshot.Storage,session.hardenedSnapshot.Disk,session.storage.AssertHardened(session.hardenedSnapshot));ReadConfigured();
                }
            }
        }
    }
}
