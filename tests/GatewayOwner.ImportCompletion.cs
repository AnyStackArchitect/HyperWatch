// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Collections.Generic;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private static GatewayRecord CompletedImportRecord(GatewayRecord original,byte[] history)
    {
        GatewayImportAttemptFrame frame=GatewayImportAttemptLog.Inspect(history,new GatewayImportAttemptPlan(original));GatewayRecord result=original.Copy();
        result.Phase="stopped";result.Pending="";result.OperationId="";result.Revision++;
        result.Registration=frame.Registration;result.Storage=Path.Combine(NativeWslOwnership.StorageRoot,result.InstallationId);result.StorageIdentity=frame.StorageIdentity;result.DiskIdentity=frame.DiskIdentity;return result;
    }
    private static void ImportCompletionCases()
    {
        GatewayRecord before=InitializationRecord();KeyRecoveryEffects effects=RecoveryFixture("initialized");GatewayInitializationKeyRecovery recovery=Recovery(effects);
        GatewayInitializationKeyRecovery.Receipt key=recovery.Verify();effects.Crypto.Cleared();GatewayRecord completed=CompletedImportRecord(before,effects.History);
        byte[] originalBytes=GatewayRecordCodec.Encode(before),completedBytes=GatewayRecordCodec.Encode(completed),history=(byte[])effects.History.Clone();
        GatewayImportCompletionBinding binding=new GatewayImportCompletionBinding(before,history,key,completed);byte[] canonical=binding.Encode();
        binding.AssertOriginal(before.Copy());binding.AssertCompleted(completed.Copy());binding.AssertEncoded((byte[])canonical.Clone());checks+=3;
        Check(GatewayImportAttemptLog.Equal(originalBytes,GatewayRecordCodec.Encode(before)) && GatewayImportAttemptLog.Equal(completedBytes,GatewayRecordCodec.Encode(completed)) && GatewayImportAttemptLog.Equal(history,effects.History));
        Check(!ContainsBytes(canonical,before.Credential) && !ContainsBytes(canonical,InitializationKey()));
        byte[] saved=(byte[])history.Clone();history[0]^=128;before.Credential[0]^=1;completed.Credential[0]^=2;
        binding.AssertEncoded(canonical);checks++;Reject("GW_IMPORT_COMPLETION_ORIGINAL",delegate{binding.AssertOriginal(before);});Reject("GW_IMPORT_COMPLETION_CURRENT",delegate{binding.AssertCompleted(completed);});
        before=GatewayRecordCodec.Decode(originalBytes);completed=GatewayRecordCodec.Decode(completedBytes);history=saved;
        foreach(Action<GatewayRecord> mutate in new Action<GatewayRecord>[] {
            delegate(GatewayRecord r){r.Revision++;},delegate(GatewayRecord r){r.Revision--;},delegate(GatewayRecord r){r.Pending="stop";r.OperationId=InitializationGeneration;},
            delegate(GatewayRecord r){r.Phase="imported";r.PossiblyRunning=true;},delegate(GatewayRecord r){r.PossiblyRunning=true;r.Pending="start";r.OperationId=InitializationGeneration;},
            delegate(GatewayRecord r){r.Registration="{99999999-9999-4999-8999-999999999999}";},delegate(GatewayRecord r){r.StorageIdentity=ImportDiskId;},delegate(GatewayRecord r){r.DiskIdentity=ImportDirectoryId;},
            delegate(GatewayRecord r){r.Storage=Path.Combine(@"C:\OtherGatewayData",r.InstallationId);},delegate(GatewayRecord r){r.SourceCommit=new string('e',40);},delegate(GatewayRecord r){r.SourceTree=new string('e',40);},
            delegate(GatewayRecord r){r.BundleSha256=new string('e',64);},delegate(GatewayRecord r){r.Credential=new byte[]{4,5,6};},delegate(GatewayRecord r){r.Profile=Path.Combine(@"C:\OtherProfiles",r.AccountName);},
            delegate(GatewayRecord r){r.OwnerSid=r.MachineSid+"-1002";},delegate(GatewayRecord r){r.MachineSid="S-1-5-21-1001-2002-3004";r.OwnerSid=r.MachineSid+"-1001";},
            delegate(GatewayRecord r){r.InstallationId="55555555-5555-4555-8555-555555555555";r.Profile=Path.Combine(@"C:\Users",r.AccountName);r.Storage=Path.Combine(NativeWslOwnership.StorageRoot,r.InstallationId);}
        })
        {
            GatewayRecord changed=completed.Copy();mutate(changed);Reject("GW_IMPORT_COMPLETION_REJECTED",delegate{new GatewayImportCompletionBinding(before,history,key,changed);});
            Reject("GW_IMPORT_COMPLETION_CURRENT",delegate{binding.AssertCompleted(changed);});
        }
        foreach(Action<GatewayRecord> mutate in new Action<GatewayRecord>[] {
            delegate(GatewayRecord r){r.Revision++;},delegate(GatewayRecord r){r.OperationId=InitializationGeneration;},delegate(GatewayRecord r){r.SourceCommit=new string('e',40);},
            delegate(GatewayRecord r){r.Credential=new byte[]{4,5,6};},delegate(GatewayRecord r){r.Pending="";r.OperationId="";}
        })
        {
            GatewayRecord changed=before.Copy();mutate(changed);Reject("GW_IMPORT_COMPLETION_REJECTED",delegate{new GatewayImportCompletionBinding(changed,history,key,completed);});
            Reject("GW_IMPORT_COMPLETION_ORIGINAL",delegate{binding.AssertOriginal(changed);});
        }
        foreach(string field in new string[]{"phase","history","envelope","generation"})
        {
            GatewayInitializationKeyRecovery.Receipt wrong=new GatewayInitializationKeyRecovery.Receipt(field=="history"?new string('e',64):key.HistorySha256,field=="envelope"?new string('e',64):key.EnvelopeSha256,field=="generation"?"55555555-5555-4555-8555-555555555555":key.Generation,field=="phase"?"initialize-intent":key.Phase);
            Reject("GW_IMPORT_COMPLETION_REJECTED",delegate{new GatewayImportCompletionBinding(before,history,wrong,completed);});
        }
        foreach(string phase in new string[]{"registered","initialize-intent"})
        {KeyRecoveryEffects unfinished=RecoveryFixture(phase);Reject("GW_IMPORT_COMPLETION_REJECTED",delegate{new GatewayImportCompletionBinding(before,unfinished.History,key,completed);});}
        for(int index=0;index<history.Length;index++)
        {byte[] corrupt=(byte[])history.Clone();corrupt[index]^=128;Reject("GW_IMPORT_COMPLETION_REJECTED",delegate{new GatewayImportCompletionBinding(before,corrupt,key,completed);});}
        for(int size=0;size<canonical.Length;size++)
        {byte[] partial=new byte[size];Buffer.BlockCopy(canonical,0,partial,0,size);Reject("GW_IMPORT_COMPLETION_ENCODING",delegate{binding.AssertEncoded(partial);});}
        for(int index=0;index<canonical.Length;index++)
        {byte[] corrupt=(byte[])canonical.Clone();corrupt[index]^=128;Reject("GW_IMPORT_COMPLETION_ENCODING",delegate{binding.AssertEncoded(corrupt);});}
        foreach(byte[] invalid in new byte[][]{null,new byte[4097],Join(canonical,new byte[]{0}),Join(canonical,canonical)})Reject("GW_IMPORT_COMPLETION_ENCODING",delegate{binding.AssertEncoded(invalid);});
        foreach(byte[] invalid in new byte[][]{new byte[0],new byte[16385],Join(history,new byte[]{0})})Reject("GW_IMPORT_COMPLETION_REJECTED",delegate{new GatewayImportCompletionBinding(before,invalid,key,completed);});
        Reject("GW_IMPORT_COMPLETION_ARGUMENT",delegate{new GatewayImportCompletionBinding(null,history,key,completed);});Reject("GW_IMPORT_COMPLETION_ARGUMENT",delegate{new GatewayImportCompletionBinding(before,null,key,completed);});
        Reject("GW_IMPORT_COMPLETION_ARGUMENT",delegate{new GatewayImportCompletionBinding(before,history,null,completed);});Reject("GW_IMPORT_COMPLETION_ARGUMENT",delegate{new GatewayImportCompletionBinding(before,history,key,null);});
        Reject("GW_IMPORT_COMPLETION_ORIGINAL",delegate{binding.AssertOriginal(null);});Reject("GW_IMPORT_COMPLETION_CURRENT",delegate{binding.AssertCompleted(null);});
        // A later valid start is not the exact completed-import revision. No
        // normalization/reconstruction of its original pending record is allowed.
        GatewayRecord later=completed.Copy();later.Pending="start";later.OperationId=InitializationGeneration;later.PossiblyRunning=true;later.Revision++;
        Reject("GW_IMPORT_COMPLETION_CURRENT",delegate{binding.AssertCompleted(later);});Reject("GW_IMPORT_COMPLETION_REJECTED",delegate{new GatewayImportCompletionBinding(later,history,key,completed);});
        for(int iteration=0;iteration<8;iteration++)Check(GatewayImportAttemptLog.Equal(canonical,binding.Encode()));
        recovery.Dispose();Check(effects.Closed);effects.Crypto.Cleared();
    }
}
