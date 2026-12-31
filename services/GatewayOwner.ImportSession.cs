// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    public sealed partial class OwnerContext
    {
        private NativeImportSession nativeImportSession;
        // Dormant concrete composition. No HostHelper/Setup/HTTP route calls it.
        // A strong process root precedes every fallible source/context factory.
        internal sealed partial class NativeImportSession : IDisposable
        {
            private static NativeImportSession current;private bool openingContext;
            internal static bool Exists{get{return current!=null;}}
            internal static bool BlocksOpen{get{return current!=null && !current.openingContext;}}
            private GatewayCoreLifetimeChannel.NativeClaim core;private NativeGatewayStore store;private GatewayBundleLease bundle;
            private GatewayImportOrigin origin;private GatewayImportAttempt history;
            private GatewayInitializationKey key;private GatewayImportInput input;
            private OwnerContext context;private GatewayRecord pending;private GatewayImportInputPlan plan;
            private NativeImportStorage storage;private ImportProcess process;private GatewayImportClient client;
            private CachedSafetyAuthority safety;private bool closed;private readonly GatewayImportSessionState lifecycle=new GatewayImportSessionState();
            private NativeImportSession(){}
            internal static NativeImportSession Prepare(){return PrepareClaimed(null);}
            internal static NativeImportSession PrepareForInstallation(NativeInstallation.Claim claim)
            {if(claim==null)throw new OwnerFailure("GW_INSTALLATION_CLAIM");return PrepareClaimed(claim);}
            private static NativeImportSession PrepareClaimed(NativeInstallation.Claim claim)
            {
                lock(admission)
                {
                    if(claim==null)NativeInstallation.AssertOrdinaryAdmission();else claim.AssertOpening();
                    if(current!=null || tearingDown)throw new OwnerFailure("GW_IMPORT_SESSION_ACTIVE");
                    if(claim==null)AssertNoOwnerContext();else AssertNoOwnerContextForInstallation(claim);
                    NativeImportSession held=new NativeImportSession();if(claim==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");held.core=claim.Core;held.CheckCore();claim.ReserveCandidate(held);current=held;
                    try
                    {
                        held.CheckCore();held.store=NativeGatewayStore.OpenExisting();held.store.BindCore(held.core);held.CheckCore();held.pending=held.store.Read();if(claim!=null)claim.Accept(held,held.pending);held.plan=new GatewayImportInputPlan(held.pending);
                        GatewayBuildIdentity build=GatewayBuildIdentity.Current();
                        if(build.Commit!=held.pending.SourceCommit || build.Tree!=held.pending.SourceTree)throw new OwnerFailure("GW_IMPORT_SESSION_SOURCE");
                        // Verify actual delivered input before credential access.
                        held.bundle=new GatewayBundleLease(new DeferredNativeGatewayImportBundle(held.pending.BundleSha256),build,held.pending);held.bundle.Verify();held.bundle.Check();
                        held.origin=GatewayImportOrigin.OpenNative(held.store);held.origin.Preserve();
                        held.history=GatewayImportAttempt.PrepareNative(held.store);held.history.Begin();
                        held.key=GatewayInitializationKey.PrepareNative(held.store,Guid.NewGuid().ToString("D"));held.key.Prepare();
                        held.input=GatewayImportInput.PrepareNative(held.store);held.input.Prepare();held.FenceSources();
                        held.openingContext=true;
                        try{using(SecureString password=GatewayCredential.Unprotect(held.pending,held.CheckCore))held.context=OwnerContext.OpenForCore(held.pending.Binding(),password,held.core);}
                        catch(OwnerRecoveryRequired failure){held.context=failure.RetainedContext;held.context.nativeImportSession=held;throw;}
                        finally{held.openingContext=false;}
                        held.context.nativeImportSession=held;
                        held.safety=new CachedSafetyAuthority(held.context,held.pending.Binding());held.safety.Check();held.FenceSources();held.lifecycle.Prepared();held.CheckCore();return held;
                    }
                    catch(Exception failure){GatewayNativeEvidence.WriteFailure("import-prepare",failure);held.lifecycle.PreparationFailed();throw new NativeImportRecoveryRequired(held);}
                }
            }
            private IDisposable ForwardWork(){CheckCore();return core.Enter();}
            private void CheckCore(){if(core==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");core.Check();}
            private void FenceSources()
            {
                CheckCore();if(closed || pending==null || store==null || plan==null)throw new OwnerFailure("GW_IMPORT_SESSION_CLOSED");
                if(installationDirectories!=null)installationDirectories.Check();
                plan.Assert(store.Read());GatewayBuildIdentity build=GatewayBuildIdentity.Current();
                if(build.Commit!=pending.SourceCommit || build.Tree!=pending.SourceTree)throw new OwnerFailure("GW_IMPORT_SESSION_SOURCE");
                plan.Assert(origin.ReadOriginal());key.AssertPendingRecord(pending);input.AssertInput(pending);bundle.Check();history.ReadV2Progress(pending);plan.Assert(store.Read());CheckCore();
            }
            internal void Import()
            {
                using(ForwardWork())lock(admission)
                {
                    if(closed || current!=this || context==null)throw new OwnerFailure("GW_IMPORT_SESSION_USED");lifecycle.Begin();
                    lock(context.sync)
                    {
                        try
                        {
                            Stopwatch clock=Stopwatch.StartNew();GatewayImportDeadline age=new GatewayImportDeadline(delegate{return clock.ElapsedMilliseconds;});
                            FenceSources();safety.Check();GatewayProvision.AssertNoOwnerProcesses(pending.OwnerSid);NativeWslRegistration.AssertPendingImportNamespaceAbsent(pending);
                            // Bootstrap WSL in the private profile already held by this import.
                            // Reuse the import's logon and profile cleanup for the registry work.
                            NativeProfile loadedProfile = context.profile as NativeProfile;
                            if (loadedProfile == null) throw new OwnerFailure("GW_OWNER_HEADLESS_PROFILE");
                            loadedProfile.CreateHeadlessBootstrap(pending.OwnerSid, context.custody, delegate
                            {
                                FenceSources();
                                safety.Check();
                            });
                            FenceSources();
                            // Own the object before its first filesystem effect.
                            storage=new NativeImportStorage(pending,core);storage.Create();history.RecordReservedStorage(storage.Identity,storage.AclHash);
                            process=new ImportProcess(this);client=new GatewayImportClient(process);
                            client.Run(pending.Binding(),context.ownerFacts,age);
                            // This stage deliberately cannot publish or harden.
                            // A later concrete stage must acquire fresh raw
                            // registration/VHD proof on these retained resources.
                            if(!client.Completed)throw new OwnerFailure("GW_IMPORT_COMPLETION_UNCONFIRMED");
                        }
                        catch(Exception failure){GatewayNativeEvidence.WriteFailure("import",failure);throw new NativeImportRecoveryRequired(this);}
                    }
                }
            }
            internal void StopKnownImportClients()
            {
                lifecycle.PreparationFailed();
                if(client!=null)client.StopAndDispose();
                // An empty later inventory does not prove an ambiguously
                // submitted service RPC cannot still complete. Retain HOLD.
                if(client!=null && client.PossiblySubmitted && !client.Completed && !client.ConfirmedExecutionAndClosed)throw new OwnerFailure("GW_IMPORT_AMBIGUOUS_RETAINED");
                CloseInitializationClient();
                CloseConfigurationClient();
                if(process!=null)process.CloseSafety();
            }
            internal void CleanupBeforeProfile()
            {
                StopKnownImportClients();
                CloseRawRegistration();
                if(storage!=null){storage.Dispose();storage=null;}
                CloseSources();
            }
            private void CloseSources()
            {
                CloseRuntimeKeyCopy();
                CloseConfigurationImage();
                if(input!=null){input.Dispose();input=null;}if(key!=null){key.Dispose();key=null;}
                if(history!=null){history.Dispose();history=null;}if(origin!=null){origin.Dispose();origin=null;}
                if(bundle!=null){bundle.Dispose();bundle=null;}
                if(installationDirectories!=null){installationDirectories.Dispose();installationDirectories=null;}
            }
            public void Dispose()
            {
                lock(admission)
                {
                    if(closed)return;
                    GatewayImportSessionClosure.Run(delegate{if(context!=null){context.Dispose();context=null;}else CleanupBeforeProfile();},delegate{if(store!=null){store.Dispose();store=null;}});
                    closed=true;if(current==this)current=null;
                }
            }
            // Safety authority caches the admitted logon/profile/name, never a
            // fabricated registered record. Registry/VHD/source loss cannot
            // revoke targeted stop. It never authorizes import/worker launch.
    private sealed partial class NativeImportStorage : IDisposable
    {
        private readonly GatewayCoreLifetimeChannel.NativeClaim core;private readonly GatewayRecord pending;private readonly string path;private GatewayPathCustody parent;private SafeFileHandle directory;private bool used,closed;
        internal string Identity{get;private set;}internal string AclHash{get;private set;}
        internal NativeImportStorage(GatewayRecord actual,GatewayCoreLifetimeChannel.NativeClaim captured){if(captured==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");captured.Check();core=captured;pending=new GatewayImportInputPlan(actual.Copy()).Record;path=Path.Combine(NativeWslOwnership.StorageRoot,pending.InstallationId);GatewayPath.AssertAbsolute(path);}

        internal void Create()
        {
            if(used || closed)throw new OwnerFailure("GW_IMPORT_STORAGE_USED");used=true;core.Check();parent=new GatewayPathCustody(NativeWslOwnership.StorageRoot,true,true);
            byte[] bytes=GatewayImportStoragePolicy.Security(pending.OwnerSid);IntPtr descriptor=Marshal.AllocHGlobal(bytes.Length);
            try{Marshal.Copy(bytes,0,descriptor,bytes.Length);WorkerNative.SecurityAttributes attributes=new WorkerNative.SecurityAttributes{Size=Marshal.SizeOf(typeof(WorkerNative.SecurityAttributes)),Descriptor=descriptor};core.Check();OwnerNative.Check(GatewayStageNative.CreateDirectoryW(path,ref attributes),"GW_IMPORT_STORAGE_CREATE_NEW");}
            finally{Marshal.FreeHGlobal(descriptor);}
            directory=GatewayStageNative.CreateFileW(path,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
            if(directory.IsInvalid)throw new OwnerFailure("GW_IMPORT_STORAGE_HANDLE");Identity=GatewayStageNative.Identity(directory,true);byte[] measured=ReadAcl();GatewayImportStoragePolicy.Assert(measured,pending.OwnerSid);AclHash=GatewayImportAttemptPlan.Hash(measured);Check();core.Check();
        }
        internal void Check()
        {
            if(closed || directory==null || directory.IsInvalid || GatewayStageNative.Identity(directory,true)!=Identity)throw new OwnerFailure("GW_IMPORT_STORAGE_DRIFT");
            using(SafeFileHandle fresh=GatewayStageNative.CreateFileW(path,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero))
                if(fresh.IsInvalid || GatewayStageNative.Identity(fresh,true)!=Identity)throw new OwnerFailure("GW_IMPORT_STORAGE_DRIFT");
            byte[] acl=ReadAcl();GatewayImportStoragePolicy.Assert(acl,pending.OwnerSid);if(GatewayImportAttemptPlan.Hash(acl)!=AclHash)throw new OwnerFailure("GW_IMPORT_STORAGE_ACL");
        }
        private byte[] ReadAcl(){return Directory.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Group|AccessControlSections.Access).GetSecurityDescriptorBinaryForm();}

        public void Dispose(){if(closed)return;CloseDisk();if(directory!=null){directory.Dispose();directory=null;}if(parent!=null){parent.Dispose();parent=null;}closed=true;}
    }
            internal sealed class CachedSafetyAuthority : IWslOwnershipAuthority
            {
                private readonly OwnerContext owner;private readonly OwnerBinding binding;private bool closed;
                internal CachedSafetyAuthority(OwnerContext actual,OwnerBinding expected){owner=actual;binding=expected;}
                public void AssertBinding(OwnerBinding expected){WslOwnershipPolicy.AssertBinding(binding,expected);Check();}
                public void Check()
                {
                    NativeToken token=owner.token as NativeToken;
                    if(closed || token==null || token.IsInvalid || token.IsClosed || owner.profile==null || owner.custody==null)throw new OwnerFailure("GW_IMPORT_SAFETY_CLOSED");
                    owner.custody.Check();TokenFacts actual=OwnerNative.Measure(token.DangerousGetHandle());
                    OwnerPolicy.Assert(binding,new SecurityIdentifier(binding.OwnerSid).AccountDomainSid.Value,actual,true);
                    if(actual.Authentication!=owner.ownerFacts.Authentication || actual.LogonSid!=owner.ownerFacts.LogonSid || !String.Equals(owner.ProfileDirectory,owner.custody.Directory,StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_IMPORT_SAFETY_DRIFT");
                }
                public void Dispose(){closed=true;}
            }
            private sealed class ImportProcess : IImportClientPlatform
            {
                private readonly NativeImportSession session;private readonly NativeOwnerProcessKernel kernel=new NativeOwnerProcessKernel();
                private OwnerProcessPlan plan;private GatewayImportCapture capture;private NativeWorkerPlatform safetyPlatform;
                private OwnerWorker safetyWorker;private RecoveryControl recovery;private bool windowsStopped;
                internal ImportProcess(NativeImportSession actual){session=actual;kernel.BindCore(actual.core);}
                public void Fence(){session.safety.Check();session.FenceSources();session.storage.Check();}
                public void Prepare(GatewayImportDeadline age)
                {Fence();age.Remaining();plan=OwnerProcessPlan.Import(session.pending,Environment.GetFolderPath(Environment.SpecialFolder.System));kernel.HoldExecutable(plan);age.Remaining();kernel.Prepare(plan);age.Remaining();}
                public void CreateSuspended(GatewayImportDeadline age){Fence();age.Remaining();kernel.Create((NativeToken)session.context.token,plan,Fence,age);}
                public TokenFacts MeasureChild(){return kernel.MeasureChild();}
                public void AssignJob(){kernel.AssignJob();}
                public void VerifyJob(){kernel.VerifyJob();}
                public void CloseChildPipeEnds(){kernel.CloseChildPipeEnds();}
                public void BeforeSubmission()
                {Fence();NativeWslRegistration.ObservePendingImportNamespaceAbsent(session.pending);session.history.BeforeImport();Fence();}
                public void Resume(GatewayImportDeadline age){GatewayImportSubmission.Run(age,Fence,kernel.TakeResumeThread,delegate(IntPtr thread){if(WorkerNative.ResumeThread(thread)!=1)throw new OwnerFailure("GW_IMPORT_RESUME");});}
                public WslControlResult Collect(GatewayImportDeadline age)
                {
                    capture=new GatewayImportCapture(kernel.Input,kernel.Output,kernel.Error);
                    return capture.Collect(age,delegate(int milliseconds){return WorkerNative.WaitForSingleObject(kernel.ProcessHandle,(uint)milliseconds);},
                        delegate{uint code;OwnerNative.Check(WorkerNative.GetExitCodeProcess(kernel.ProcessHandle,out code),"GW_IMPORT_EXIT");return code;});
                }
                public void StopWindowsAndConfirm(){kernel.StopWindowsAndConfirm();if(capture!=null)capture.CancelAndJoin();windowsStopped=true;}
                public void ConfirmLinuxStopped()
                {
                    if(!windowsStopped)throw new OwnerFailure("GW_IMPORT_WINDOWS_STOP_REQUIRED");session.safety.Check();
                    // Retain each cleanup object before later construction can
                    // fail. Neither this worker nor its factory can Start here.
                    if(safetyPlatform==null)safetyPlatform=new NativeWorkerPlatform(session.safety,session.pending.Binding());
                    if(recovery==null)
                    {
                        recovery=new RecoveryControl(session.pending.Binding(),session.context.token,session.context.ownerFacts,session.context.custody,
                            session.context.ProfileDirectory,Environment.GetFolderPath(Environment.SpecialFolder.System),new NativeWslControlFactory(session.safety),30000);
                        safetyPlatform.BindRecovery(recovery);
                    }
                    if(safetyWorker==null)safetyWorker=new OwnerWorker(safetyPlatform,30000,true);
                    recovery.RecoverClientCleanup();safetyWorker.StopAndDispose();safetyWorker=null;CloseSafety();
                }
                internal void CloseSafety()
                {if(safetyWorker!=null){safetyWorker.StopAndDispose();safetyWorker=null;}if(recovery!=null){recovery.Dispose();recovery=null;}safetyPlatform=null;}
                public void Close(){kernel.Close();}
            }
        }
    }
    internal sealed class NativeImportRecoveryRequired : Exception
    {
        internal readonly OwnerContext.NativeImportSession RetainedSession;
        internal NativeImportRecoveryRequired(OwnerContext.NativeImportSession actual):base("GW_IMPORT_SESSION_RECOVERY_REQUIRED"){RetainedSession=actual;}
    }

    internal static class GatewayImportStoragePolicy
    {
        internal static byte[] Security(string owner)
        {RawSecurityDescriptor sd=new RawSecurityDescriptor("O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1201bf;;;"+owner+")");byte[] bytes=new byte[sd.BinaryLength];sd.GetBinaryForm(bytes,0);return bytes;}
        internal static void Assert(byte[] bytes,string owner)
        {
            RawSecurityDescriptor actual;try{actual=new RawSecurityDescriptor(bytes,0);}catch{throw new OwnerFailure("GW_IMPORT_STORAGE_ACL");}
            if(actual.Owner==null || actual.Owner.Value!="S-1-5-18" || actual.Group==null || actual.Group.Value!="S-1-5-18" || actual.DiscretionaryAcl==null || actual.DiscretionaryAcl.Count!=3 ||
               (actual.ControlFlags&(ControlFlags.DiscretionaryAclPresent|ControlFlags.DiscretionaryAclProtected))!=(ControlFlags.DiscretionaryAclPresent|ControlFlags.DiscretionaryAclProtected))throw new OwnerFailure("GW_IMPORT_STORAGE_ACL");
            System.Collections.Generic.HashSet<string> seen=new System.Collections.Generic.HashSet<string>(StringComparer.Ordinal);
            foreach(GenericAce item in actual.DiscretionaryAcl)
            {
                CommonAce ace=item as CommonAce;
                if(ace==null || ace.IsCallback || ace.AceQualifier!=AceQualifier.AccessAllowed || ace.AceFlags!=(AceFlags.ContainerInherit|AceFlags.ObjectInherit))throw new OwnerFailure("GW_IMPORT_STORAGE_ACL");
                string sid=ace.SecurityIdentifier.Value;int mask=sid==owner?0x1201bf:0x1f01ff;
                if((sid!=owner && sid!="S-1-5-18" && sid!="S-1-5-32-544") || !seen.Add(sid) || ace.AccessMask!=mask)throw new OwnerFailure("GW_IMPORT_STORAGE_ACL");
            }
        }
    }

}
