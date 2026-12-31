// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Text.RegularExpressions;

namespace HyperWatch.GatewayOwner
{
    // In-process immutable context only. Its constructor is not authority:
    // native issuance obtains it only from the retained worker and key audit.
    internal sealed class GatewayTransportContext
    {
        internal readonly OwnerBinding Binding;
        internal readonly string KeyGeneration,Session,WebCertificateSha256;
        internal GatewayTransportContext(OwnerBinding binding,string generation,WorkerStartupReceipt receipt)
        {
            if(binding==null || receipt==null)throw new OwnerFailure("GW_TRANSPORT_CONTEXT");
            WslOwnershipPolicy.AssertBinding(binding,receipt.Binding);GatewayImportAttemptPlan.Uuid(generation);
            Binding=binding;KeyGeneration=generation;Session=receipt.Session;WebCertificateSha256=receipt.WebCertificateSha256;
        }
        internal void AssertSame(GatewayTransportContext actual)
        {
            if(actual==null)throw new OwnerFailure("GW_TRANSPORT_CONTEXT_DRIFT");
            WslOwnershipPolicy.AssertBinding(Binding,actual.Binding);
            if(KeyGeneration!=actual.KeyGeneration || Session!=actual.Session || WebCertificateSha256!=actual.WebCertificateSha256)
                throw new OwnerFailure("GW_TRANSPORT_CONTEXT_DRIFT");
        }

    }
    // Private Core-facing material, never a browser URL, public status or a
    // lasting authorization. Each use still requires current native proof.
    internal sealed class GatewayTransportGrant
    {
        internal readonly GatewayTransportContext Context;
        internal readonly string WebAdmission,EncryptedToken;
        internal GatewayTransportGrant(GatewayTransportContext context,string admission,string token)
        {
            if(context==null || !Regex.IsMatch(admission??"","\\A[0-9a-f]{64}\\z") || String.IsNullOrEmpty(token) || token.Length>16384)
                throw new OwnerFailure("GW_TRANSPORT_GRANT");
            Context=context;WebAdmission=admission;EncryptedToken=token;
        }
    }
    internal interface IGatewayTransportBackend:IGatewayTokenBackend
    {GatewayTransportContext CaptureTransportContext();}
    internal static class GatewayTransportOperation
    {
        // The same exact key decrypt/audit window covers both outputs. No
        // caller-provided context, endpoint, pin or signing payload is accepted.
        internal static GatewayTransportGrant Run(GatewayTokenPlan plan,IGatewayTransportBackend backend,GatewayTokenDeadline age)
        {
            if(plan==null || backend==null || age==null)throw new OwnerFailure("GW_TRANSPORT_ARGUMENT");
            byte[] key=null,admission=null;GatewayTransportGrant output;
            try
            {
                age.Check();backend.AssertLive();age.Check();key=backend.UnprotectBoundKey();age.Check();backend.AssertLive();age.Check();
                GatewayTransportContext context=backend.CaptureTransportContext();age.Check();
                if(context==null)throw new OwnerFailure("GW_TRANSPORT_CONTEXT");
                admission=GatewayWebAdmissionCipher.Derive(context.Binding,context.KeyGeneration,context.Session,context.WebCertificateSha256,key);
                string token=GatewayTokenCipher.Encrypt(plan,key,backend.UtcMilliseconds());age.Check();
                string header=BitConverter.ToString(admission).Replace("-","").ToLowerInvariant();
                output=new GatewayTransportGrant(context,header,token);age.Check();backend.AssertUnchanged();age.Check();backend.AssertLive();age.Check();
            }
            finally
            {
                if(admission!=null)Array.Clear(admission,0,admission.Length);
                if(key!=null)Array.Clear(key,0,key.Length);
            }
            // Publication follows wiping and a final original-deadline/live
            // fence. No context/lifetime monitor escapes to a network caller.
            age.Check();backend.AssertLive();age.Check();return output;
        }
    }
    internal interface IGatewayTransportValidationBackend
    {
        void AssertLive();GatewayTransportContext CaptureCurrentContext();void AssertUnchanged();
    }
    internal static class GatewayTransportValidationOperation
    {
        // Finite revalidation avoids initialization-key decryption and token minting.
        // The existing authenticated audit still unprotects sealed evidence.
        internal static void Run(GatewayTransportContext expected,IGatewayTransportValidationBackend backend,GatewayTokenDeadline age)
        {
            if(expected==null || backend==null || age==null)throw new OwnerFailure("GW_TRANSPORT_ARGUMENT");
            age.Check();backend.AssertLive();age.Check();GatewayTransportContext actual=backend.CaptureCurrentContext();
            age.Check();expected.AssertSame(actual);age.Check();backend.AssertLive();age.Check();backend.AssertUnchanged();
            age.Check();backend.AssertLive();age.Check();
        }
    }

}
