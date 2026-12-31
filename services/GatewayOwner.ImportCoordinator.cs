// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
namespace HyperWatch.GatewayOwner
{
    internal interface IGatewayImportPublicationCoordinator
    {void AssertInitialized();void AssertRuntimeKeyCopied();void CloseForwardAdmission();void ConfirmStopped();string AttemptReplacement();}
    internal sealed class GatewayImportPublicationCoordinator
    {
        private bool used;
        internal string Run(IGatewayImportPublicationCoordinator backend)
        {
            if(used)throw new OwnerFailure("GW_IMPORT_COORDINATOR_USED");used=true;if(backend==null)throw new OwnerFailure("GW_IMPORT_COORDINATOR_ARGUMENT");
            backend.AssertInitialized();backend.AssertRuntimeKeyCopied();backend.CloseForwardAdmission();backend.ConfirmStopped();string result=backend.AttemptReplacement();
            if(result!="replaced-uncommitted-hold")throw new OwnerFailure("GW_IMPORT_COORDINATOR_RESULT");return result;
        }
    }
    public sealed partial class OwnerContext
    {
        internal sealed partial class NativeImportSession
        {
            private GatewayImportPublicationCoordinator publicationCoordinator;private NativeImportStopReceipt publicationStop;
            // One terminal handoff into the existing native stop/publication
            // authorities. No pending-only fence can run again after cutover.
            internal string PublishInitializedImport()
            {
                using(ForwardWork())lock(admission)
                {
                    if(closed || current!=this || context==null || publicationCoordinator!=null)throw new OwnerFailure("GW_IMPORT_COORDINATOR_SESSION");
                    lock(context.sync)
                    {
                        publicationCoordinator=new GatewayImportPublicationCoordinator();
                        try{string result=publicationCoordinator.Run(new PublicationCoordinator(this));publicationMain=GatewayRecordCodec.Encode(store.Read());publicationSucceeded=true;return result;}
                        catch(Exception failure){GatewayNativeEvidence.WriteFailure("publication",failure);lifecycle.PreparationFailed();throw new NativeImportRecoveryRequired(this);}
                    }
                }
            }
            private sealed class PublicationCoordinator : IGatewayImportPublicationCoordinator
            {
                private readonly NativeImportSession session;
                internal PublicationCoordinator(NativeImportSession actual){session=actual;}
                public void AssertInitialized(){session.AssertInitialized();}
                public void AssertRuntimeKeyCopied(){session.AssertRuntimeKeyCopied();}
                public void CloseForwardAdmission(){session.lifecycle.PreparationFailed();}
                public void ConfirmStopped()
                {
                    // Existing factory owns its stopped context before native
                    // effects; all source objects are already session-retained.
                    session.publicationStop=NativeImportStopReceipt.Confirm(session.store,session.context,session.origin,session.history,session.key);
                }
                public string AttemptReplacement(){return session.publicationStop.AttemptReplacement();}
            }
        }
    }
}
