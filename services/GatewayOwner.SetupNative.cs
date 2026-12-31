// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
namespace HyperWatch.GatewayOwner
{
    public sealed partial class OwnerContext
    {
        // End-to-end adapter retained behind the sealed HostHelper facade.
        // Only its fixed private install request can reserve this sequence.
        // The process root precedes the first fallible reservation factory.
        internal sealed class NativeSetup:IDisposable
        {
            private static NativeSetup current;
            private readonly GatewayCompletionLifetime<NativeGatewayRuntime> lifetime;
            private NativeInstallation preparation;private NativeImportSession import;
            private NativeImportSession.NativeCompletion completion;private NativeGatewayRuntime runtime;
            private bool failed,closed;private GatewayCoreLifetimeChannel.NativeClaim core;
            private NativeSetup(){lifetime=new GatewayCompletionLifetime<NativeGatewayRuntime>(new Backend(this));}
            internal static NativeSetup Reserve(string digest,GatewayCoreLifetimeChannel.NativeClaim captured=null)
            {
                GatewayBundleManifest.Digest(digest);new NativeOwnerPlatform().AssertHelper();GatewayBuildIdentity.Current();
                lock(admission)
                {
                    AssertNoOwnerContext();if(current!=null)throw new OwnerFailure("GW_SETUP_ACTIVE");
                    if(captured==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");captured.Check();NativeSetup actual=new NativeSetup();actual.core=captured;current=actual;
                    try{actual.preparation=NativeInstallation.Reserve(digest,captured);return actual;}
                    catch(GatewayInstallationRecoveryRequired retained){actual.preparation=retained.RetainedInstallation;actual.failed=true;throw new GatewaySetupRecoveryRequired(actual,retained);}
                    catch(Exception failure){actual.failed=true;throw new GatewaySetupRecoveryRequired(actual,failure);}
                }
            }
            internal NativeGatewayRuntime Run()
            {try{if(closed)throw new OwnerFailure("GW_COMPLETION_USED");if(core==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");using(core.Enter())return lifetime.Run();}catch(Exception failure){GatewayNativeEvidence.WriteFailure("setup",failure);if(closed)throw;throw new GatewaySetupRecoveryRequired(this,failure);}}
            private void AssertOwned()
            {lock(admission){if(!Object.ReferenceEquals(current,this) || failed || closed)throw new OwnerFailure("GW_SETUP_CLOSED");if(core==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");core.Check();}}
            private void Cleanup()
            {
                GatewaySetupCleanup.Run(
                    delegate{if(runtime!=null){runtime.RecoverAndClose();runtime=null;}},
                    delegate{if(completion!=null){completion.Dispose();completion=null;}},
                    delegate{if(import!=null){import.Dispose();import=null;}},
                    delegate{if(preparation!=null){preparation.Dispose();preparation=null;}},
                    delegate{lock(admission){closed=true;if(Object.ReferenceEquals(current,this))current=null;}});
            }
            public void Dispose(){lifetime.Dispose();}
            private sealed class Backend:IGatewayCompletionLifetime<NativeGatewayRuntime>,IGatewaySetupSequence<NativeGatewayRuntime>
            {
                private readonly NativeSetup owner;internal Backend(NativeSetup actual){owner=actual;}
                public NativeGatewayRuntime Complete(){owner.AssertOwned();return new GatewaySetupSequence<NativeGatewayRuntime>().Run(this);}
                public void PrepareImport()
                {
                    owner.AssertOwned();if(owner.preparation==null || owner.import!=null)throw new OwnerFailure("GW_SETUP_STAGE");
                    try{owner.import=owner.preparation.Prepare();}
                    catch(NativeImportRecoveryRequired retained){owner.import=retained.RetainedSession;owner.preparation=null;throw;}
                    // A successful preparation already transferred all resources.
                    owner.preparation.Dispose();owner.preparation=null;
                }
                public void Import(){owner.AssertOwned();owner.import.Import();}
                public void Harden(){owner.AssertOwned();owner.import.HardenStorage();}
                public void Configure(){owner.AssertOwned();owner.import.ConfigureRegistration();}
                public void Initialize(){owner.AssertOwned();owner.import.InitializeDistribution();}
                public void PreserveRuntimeKey(){owner.AssertOwned();owner.import.PreserveRuntimeKey();}
                public string Publish(){owner.AssertOwned();return owner.import.PublishInitializedImport();}
                public NativeGatewayRuntime CompletePublication()
                {
                    owner.AssertOwned();
                    try{owner.runtime=owner.import.CompletePublication();owner.import=null;return owner.runtime;}
                    catch(NativeImportSession.NativeCompletionRecoveryRequired retained){owner.completion=retained.RetainedCompletion;owner.import=null;throw;}
                }
                public void Transfer(NativeGatewayRuntime actual)
                {
                    owner.AssertOwned();if(actual==null || !Object.ReferenceEquals(actual,owner.runtime) || owner.preparation!=null || owner.import!=null || owner.completion!=null)throw new OwnerFailure("GW_SETUP_TRANSFER");
                    lock(admission){owner.AssertOwned();owner.runtime=null;owner.closed=true;current=null;}
                }
                public void Poison(){owner.failed=true;}public void Cleanup(){owner.Cleanup();}
            }
        }
    }
    internal sealed class GatewaySetupRecoveryRequired:Exception
    {internal readonly OwnerContext.NativeSetup RetainedSetup;internal GatewaySetupRecoveryRequired(OwnerContext.NativeSetup actual,Exception inner=null):base("GW_SETUP_RECOVERY_REQUIRED",inner){RetainedSetup=actual;}}
}
