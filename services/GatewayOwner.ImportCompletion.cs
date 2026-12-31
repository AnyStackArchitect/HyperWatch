// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace HyperWatch.GatewayOwner
{
    // A strict historical consistency binding, NEVER authority that an import
    // or Linux stop occurred. Native effects must supply independent proof.
    // The original protected pending record is mandatory; never reconstruct it
    // from a later record by substituting transaction fields.
    internal sealed class GatewayImportCompletionBinding
    {
        internal const int MaximumBytes=4096;
        private readonly GatewayImportAttemptPlan original;
        private readonly byte[] anchor;
        private readonly string completedHash,historyHash,envelopeHash,generation;
        internal GatewayImportCompletionBinding(GatewayRecord pending,byte[] initializedHistory,GatewayInitializationKeyRecovery.Receipt key,GatewayRecord completed)
        {
            if(pending==null || initializedHistory==null || key==null || completed==null)throw new OwnerFailure("GW_IMPORT_COMPLETION_ARGUMENT");
            try
            {
                GatewayRecord before=new GatewayImportInputPlan(pending).Record,after=completed.Copy();
                original=new GatewayImportAttemptPlan(before);anchor=original.Encode();
                // Clone untrusted mutable buffers before inspecting or hashing.
                if(initializedHistory.Length<1 || initializedHistory.Length>GatewayImportAttemptLog.MaximumBytes)throw new OwnerFailure("GW_IMPORT_COMPLETION_HISTORY");
                byte[] history=(byte[])initializedHistory.Clone();GatewayImportAttemptFrame frame=GatewayImportHistory.Inspect(history,original);
                if(frame.Phase!="initialized" || key.Phase!="initialized" || key.HistorySha256!=GatewayImportAttemptPlan.Hash(history) ||
                    key.EnvelopeSha256!=frame.KeyEnvelopeSha256 || key.Generation!=frame.KeyGeneration)throw new OwnerFailure("GW_IMPORT_COMPLETION_KEY_HISTORY");
                if(after.Phase!="stopped" || after.Pending!="" || after.OperationId!="" || after.PossiblyRunning)throw new OwnerFailure("GW_IMPORT_COMPLETION_PHASE");
                // Only the existing import result facts and terminal transaction
                // fields may differ. Credential bytes and EVERY other field
                // remain exact, including machine/owner/profile/source/tree.
                GatewayRecord expected=before.Copy();expected.Phase="stopped";expected.Pending="";expected.OperationId="";expected.Revision=checked(before.Revision+1);
                expected.Registration=frame.Registration;expected.StorageIdentity=frame.StorageIdentity;expected.DiskIdentity=frame.DiskIdentity;
                expected.Storage=Path.Combine(NativeWslOwnership.StorageRoot,before.InstallationId);
                if(!GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(expected),GatewayRecordCodec.Encode(after)))throw new OwnerFailure("GW_IMPORT_COMPLETION_RECORD");
                completedHash=GatewayImportAttemptPlan.Hash(GatewayRecordCodec.Encode(after));historyHash=key.HistorySha256;envelopeHash=key.EnvelopeSha256;generation=key.Generation;
            }
            catch{throw new OwnerFailure("GW_IMPORT_COMPLETION_REJECTED");}
        }
        internal void AssertOriginal(GatewayRecord record)
        {try{original.Assert(record);}catch{throw new OwnerFailure("GW_IMPORT_COMPLETION_ORIGINAL");}}
        internal void AssertCompleted(GatewayRecord record)
        {
            try{if(record==null || GatewayImportAttemptPlan.Hash(GatewayRecordCodec.Encode(record))!=completedHash)throw new OwnerFailure("GW_IMPORT_COMPLETION_RECORD");}
            catch{throw new OwnerFailure("GW_IMPORT_COMPLETION_CURRENT");}
        }
        internal byte[] Encode()
        {
            using(MemoryStream stream=new MemoryStream())using(BinaryWriter writer=new BinaryWriter(stream,new UTF8Encoding(false,true)))
            {
                writer.Write(0x48574331);writer.Write(1);writer.Write("1.3.7");writer.Write(9);writer.Write(anchor.Length);writer.Write(anchor);
                foreach(string value in new string[]{completedHash,historyHash,envelopeHash,generation})writer.Write(value);writer.Flush();
                byte[] payload=stream.ToArray(),digest;using(SHA256 hash=SHA256.Create())digest=hash.ComputeHash(payload);writer.Write(digest);writer.Flush();
                byte[] result=stream.ToArray();if(result.Length>MaximumBytes)throw new OwnerFailure("GW_IMPORT_COMPLETION_BOUNDS");return result;
            }
        }
        internal void AssertEncoded(byte[] bytes)
        {
            if(bytes==null || bytes.Length<1 || bytes.Length>MaximumBytes || !GatewayImportAttemptLog.Equal(Encode(),bytes))throw new OwnerFailure("GW_IMPORT_COMPLETION_ENCODING");
        }
        // No store write, obligation clearing, stop flag, receipt of native
        // success, replay, adoption or cleanup capability is exposed here.
    }
}
