// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Collections.Generic;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private static GatewayImportHistoryV2Frame[] ImportV2Frames()
    {
        List<GatewayImportHistoryV2Frame> list=new List<GatewayImportHistoryV2Frame>();GatewayImportHistoryV2Frame f=new GatewayImportHistoryV2Frame();
        f.Common.Phase="intent";list.Add(f.Copy());
        f.Common.Phase="reserved";f.Common.StorageIdentity=ImportDirectoryId;f.StorageAcl=new string('a',64);list.Add(f.Copy());
        f.Common.Phase="attempted";list.Add(f.Copy());
        f.Common.Phase="observed-raw";f.Common.Registration=ImportRegistration;f.Common.DiskIdentity=ImportDiskId;f.DiskBeforeAcl=new string('b',64);list.Add(f.Copy());
        f.Common.Phase="storage-hardening-intent";f.DiskAfterAcl=new string('c',64);list.Add(f.Copy());
        f.Common.Phase="storage-hardened";list.Add(f.Copy());
        f.Common.Phase="configure-intent";f.ConfigurationNonce=new string('d',64);f.ConfigurationRequestSha256=new string('e',64);list.Add(f.Copy());
        f.Common.Phase="registered";list.Add(f.Copy());
        f.Common.Phase="initialize-intent";f.Common.KeyGeneration=InitializationGeneration;f.Common.Nonce=new string('e',64);f.Common.KeyEnvelopeSha256=new string('f',64);list.Add(f.Copy());
        f.Common.Phase="initialized";list.Add(f.Copy());return list.ToArray();
    }
    private static bool ImportV2Fails(Action action)
    {try{action();return false;}catch(OwnerFailure){return true;}catch(IOException){return true;}}
    private static void ImportHistoryV2Cases()
    {
        GatewayImportAttemptPlan plan=new GatewayImportAttemptPlan(InitializationRecord());GatewayImportHistoryV2Frame[] frames=ImportV2Frames();byte[] image;Dictionary<int,string> frontiers=new Dictionary<int,string>();
        using(MemoryStream file=new MemoryStream())
        {
            GatewayImportHistoryV2Log log=new GatewayImportHistoryV2Log(plan,file,delegate{});
            foreach(GatewayImportHistoryV2Frame f in frames){log.Append(f);byte[] prefix=file.ToArray();frontiers.Add(prefix.Length,f.Common.Phase);Check(GatewayImportHistoryV2Log.Inspect(prefix,plan).Common.Phase==f.Common.Phase);Check(GatewayImportHistory.Inspect(prefix,plan).Phase==f.Common.Phase);}
            image=file.ToArray();GatewayImportHistoryV2Frame copy=log.Latest;copy.Common.Registration="foreign";copy.ConfigurationNonce="foreign";Check(log.Latest.Common.Registration==ImportRegistration && log.Latest.ConfigurationNonce==new string('d',64));
            Reject("GW_IMPORT_HISTORY_PHASE",delegate{log.Append(frames[9]);});Reject("GW_IMPORT_HISTORY_POISONED",delegate{log.Append(frames[0]);});
        }
        Check(image.Length<GatewayImportHistoryV2Log.MaximumBytes);
        for(int i=0;i<image.Length;i++)
        {
            byte[] prefix=image.Take(i).ToArray();string phase;
            if(frontiers.TryGetValue(i,out phase))Check(GatewayImportHistory.Inspect(prefix,plan).Phase==phase);
            else Check(ImportV2Fails(delegate{GatewayImportHistory.Inspect(prefix,plan);}));
            byte[] corrupt=(byte[])image.Clone();corrupt[i]^=1;Check(ImportV2Fails(delegate{GatewayImportHistory.Inspect(corrupt,plan);}));
        }
        Check(ImportV2Fails(delegate{GatewayImportHistory.Inspect(image.Concat(new byte[]{0}).ToArray(),plan);}));
        GatewayRecord other=InitializationRecord();other.SourceTree=new string('f',40);Check(ImportV2Fails(delegate{GatewayImportHistory.Inspect(image,new GatewayImportAttemptPlan(other));}));
        GatewayImportHistoryV2Frame snapshot=GatewayImportHistoryV2Log.Inspect(image,plan);snapshot.Common.StorageIdentity="foreign";Check(GatewayImportHistoryV2Log.Inspect(image,plan).Common.StorageIdentity==ImportDirectoryId);
        // V1 bytes and six-phase behavior stay exact; neither parser silently
        // accepts the other format and V2 failures never invoke parse fallback.
        using(MemoryStream legacy=new MemoryStream())
        {
            GatewayImportAttemptLog log=new GatewayImportAttemptLog(plan.Encode(),legacy,delegate{});foreach(GatewayImportAttemptFrame f in ImportAttemptFrames())log.Append(f);
            byte[] old=legacy.ToArray();Check(GatewayImportHistory.Inspect(old,plan).Phase=="initialized");Check(ImportV2Fails(delegate{GatewayImportHistoryV2Log.Inspect(old,plan);}));Check(ImportV2Fails(delegate{GatewayImportAttemptLog.Inspect(image,plan);}));
        }
        Action<GatewayImportHistoryV2Frame>[] changes={
            f=>f.Common.Phase="foreign",f=>f.Common.StorageIdentity=RetireId(900),f=>f.Common.Registration="{66666666-6666-4666-8666-666666666666}",f=>f.Common.DiskIdentity=RetireId(901),
            f=>f.Common.KeyGeneration="77777777-7777-4777-8777-777777777777",f=>f.Common.Nonce=new string('9',64),f=>f.Common.KeyEnvelopeSha256=new string('9',64),
            f=>f.StorageAcl=new string('9',64),f=>f.DiskBeforeAcl=new string('9',64),f=>f.DiskAfterAcl=new string('9',64),f=>f.ConfigurationNonce=new string('9',64),f=>f.ConfigurationRequestSha256=new string('9',64)};
        int[] introduced={-1,1,3,3,8,8,8,1,3,4,6,6};
        for(int index=0;index<frames.Length;index++)for(int field=0;field<changes.Length;field++)
        {
            if(introduced[field]==index)continue;
            using(MemoryStream file=new MemoryStream())
            {
                GatewayImportHistoryV2Log log=new GatewayImportHistoryV2Log(plan,file,delegate{});for(int i=0;i<index;i++)log.Append(frames[i]);byte[] before=file.ToArray();GatewayImportHistoryV2Frame changed=frames[index].Copy();changes[field](changed);
                Check(ImportV2Fails(delegate{log.Append(changed);}));Check(GatewayImportAttemptLog.Equal(before,file.ToArray()));Reject("GW_IMPORT_HISTORY_POISONED",delegate{log.Append(frames[index]);});
            }
        }
        foreach(string fault in new string[]{"write-before","write-partial","write-after","flush-before","flush-after","read-before","read-zero","read-after","read-tamper"})
        foreach(int index in new int[]{0,1,4,6,8,9})
        {
            using(ImportJournalStream file=new ImportJournalStream())
            {
                bool fail=false;GatewayImportHistoryV2Log log=new GatewayImportHistoryV2Log(plan,file,delegate{if(fail && fault.StartsWith("flush"))throw new IOException("FLUSH");});
                for(int i=0;i<index;i++)log.Append(frames[i]);if(!fault.StartsWith("flush"))file.Fault=fault;fail=true;
                Check(ImportV2Fails(delegate{log.Append(frames[index]);}));Reject("GW_IMPORT_HISTORY_POISONED",delegate{log.Append(frames[index]);});
            }
        }
        using(MemoryStream file=new MemoryStream())
        {GatewayImportHistoryV2Log log=new GatewayImportHistoryV2Log(plan,file,delegate{});log.Append(frames[0]);file.Position=file.Length;file.WriteByte(0);Reject("GW_IMPORT_HISTORY_BOUNDS",delegate{log.Append(frames[1]);});}
        GatewayRecord marker=InitializationRecord();marker.Credential=Encoding.ASCII.GetBytes("SYNTHETIC-PRIVATE-CREDENTIAL-MUST-NOT-BE-WRITTEN");
        using(MemoryStream file=new MemoryStream())
        {GatewayImportHistoryV2Log log=new GatewayImportHistoryV2Log(new GatewayImportAttemptPlan(marker),file,delegate{});foreach(GatewayImportHistoryV2Frame f in frames)log.Append(f);Check(!Encoding.UTF8.GetString(file.ToArray()).Contains("SYNTHETIC-PRIVATE-CREDENTIAL"));}
        ImportHistoryV2FacadeCases();
    }

    private static GatewayConfigurationRequest ImportV2Request(GatewayRecord record)
    {return new GatewayConfigurationRequest(new OwnerBinding(record.InstallationId,record.OwnerSid,record.SourceCommit,record.SourceTree,record.BundleSha256),record.OperationId,record.Profile,ImportRegistration,Facts(true).Authentication,Facts(true).LogonSid,new string('d',64),new string('f',64));}
    private static void ImportV2Register(GatewayImportAttempt history,GatewayRecord record,Action<string> frontier)
    {
        history.Begin();frontier("intent");history.RecordReservedStorage(ImportDirectoryId,new string('a',64));frontier("reserved");history.BeforeImport();frontier("attempted");
        history.RecordRawRegistration(ImportRegistration,ImportDiskId,new string('b',64));frontier("observed-raw");history.BeforeStorageHardening(new string('c',64));frontier("storage-hardening-intent");
        history.RecordStorageHardened(new string('c',64));frontier("storage-hardened");GatewayConfigurationRequest request=ImportV2Request(record);history.BeforeConfiguration(request);frontier("configure-intent");
        WslRegistrationFacts facts=ConfigurationFacts(request);facts.DefaultUid=10001;facts.Flags=8;history.RecordConfiguredReadback(request,facts,ImportDirectoryId,ImportDiskId,new string('c',64));frontier("registered");
    }
    private static void ImportV2Complete(GatewayImportAttempt history,GatewayRecord record,KeyEffects effects)
    {
        ImportV2Register(history,record,delegate(string ignored){});
        using(GatewayInitializationKey key=new GatewayInitializationKey(record,InitializationGeneration,effects,effects))
        {key.Prepare();using(GatewayInitializationExchange exchange=key.CreateExchange(history,new string('d',64))){byte[] input=exchange.Start();Array.Clear(input,0,input.Length);history.RecordInitialization(exchange.Accept(InitializationAck(),0,false));}}
        effects.Cleared();
    }
    private static void ImportHistoryV2FacadeCases()
    {
        GatewayRecord record=InitializationRecord();ImportAttemptBackend backend=new ImportAttemptBackend();GatewayImportAttempt history=new GatewayImportAttempt(record,backend,true);
        Check(history.IsVersion2 && !history.StopObligation);ImportV2Complete(history,record,new KeyEffects());Check(history.State=="initialized" && history.StopObligation);
        GatewayImportHistoryV2Frame frame=history.ReadV2Progress(record);Check(frame.Common.Phase=="initialized" && frame.StorageAcl==new string('a',64) && frame.DiskAfterAcl==new string('c',64));
        byte[] saved=history.ReadInitializedRecord(record);int calls=backend.Calls.Count;history.Dispose();Check(backend.Closed && history.StopObligation && GatewayImportAttemptLog.Equal(saved,backend.File.ToArray()));
        for(int fault=1;fault<=calls;fault++)
        {
            backend=new ImportAttemptBackend{FaultAt=fault};history=new GatewayImportAttempt(record,backend,true);
            Check(ImportV2Fails(delegate{ImportV2Complete(history,record,new KeyEffects());history.ReadV2Progress(record);history.ReadInitializedRecord(record);}));
            Check(history.State=="blocked" && history.StopObligation);backend.FaultAt=0;history.Dispose();Check(backend.Closed && history.StopObligation);
        }
        foreach(string phase in new string[]{"intent","reserved","attempted","observed-raw","storage-hardening-intent","storage-hardened","configure-intent","registered"})
        {
            backend=new ImportAttemptBackend();history=new GatewayImportAttempt(record,backend,true);
            try{ImportV2Register(history,record,delegate(string actual){GatewayImportHistoryV2Frame current=history.ReadV2Progress(record);Check(current.Common.Phase==actual && history.State==actual && history.StopObligation);if(actual==phase)throw new IOException("STOP_AT_FRONTIER");});}catch(IOException){}
            Check(history.State==phase && history.StopObligation);history.Dispose();Check(backend.Closed && history.StopObligation);
        }
        foreach(string bad in new string[]{"legacy-storage","legacy-registration","wrong-acl","raw-readback","wrong-id","wrong-nonce","wrong-source","wrong-progress-record"})
        {
            backend=new ImportAttemptBackend();history=new GatewayImportAttempt(record,backend,true);history.Begin();
            Action attempt=delegate{history.RecordStorage(ImportDirectoryId);};
            if(bad!="legacy-storage")
            {
                history.RecordReservedStorage(ImportDirectoryId,new string('a',64));history.BeforeImport();
                if(bad=="legacy-registration")attempt=delegate{history.RecordRegistration(ImportRegistration,ImportDiskId);};
                else
                {
                    history.RecordRawRegistration(ImportRegistration,ImportDiskId,new string('b',64));history.BeforeStorageHardening(new string('c',64));
                    if(bad=="wrong-acl")attempt=delegate{history.RecordStorageHardened(new string('e',64));};
                    else
                    {
                        history.RecordStorageHardened(new string('c',64));GatewayConfigurationRequest request=ImportV2Request(record);history.BeforeConfiguration(request);WslRegistrationFacts facts=ConfigurationFacts(request);facts.DefaultUid=10001;facts.Flags=8;
                        string id=bad=="wrong-id"?ImportDiskId:ImportDirectoryId;if(bad=="raw-readback")facts.DefaultUid=0;
                        if(bad=="wrong-nonce")request=new GatewayConfigurationRequest(request.Binding,request.Operation,request.Profile,request.Registration,request.Authentication,request.LogonSid,new string('e',64),request.Supervisor);
                        if(bad=="wrong-source"){GatewayRecord foreign=record.Copy();foreign.SourceTree=new string('e',40);request=ImportV2Request(foreign);}
                        attempt=delegate{history.RecordConfiguredReadback(request,facts,id,ImportDiskId,new string('c',64));};
                        if(bad=="wrong-progress-record"){GatewayRecord changed=record.Copy();changed.Revision++;attempt=delegate{history.ReadV2Progress(changed);};}
                    }
                }
            }
            byte[] before=backend.File.ToArray();Check(ImportV2Fails(attempt));Check(history.State=="blocked" && history.StopObligation && GatewayImportAttemptLog.Equal(before,backend.File.ToArray()));history.Dispose();
        }
        // Full V2 bytes continue through the existing key, stop, completion and
        // protected transition paths. Common metadata never confers authority.
        backend=new ImportAttemptBackend();history=new GatewayImportAttempt(record,backend,true);KeyEffects keyEffects=new KeyEffects();ImportV2Complete(history,record,keyEffects);byte[] image=history.ReadInitializedRecord(record);
        KeyRecoveryEffects recoveryEffects=new KeyRecoveryEffects{History=image,Envelope=keyEffects.File.ToArray()};
        using(GatewayInitializationKeyRecovery recovery=Recovery(recoveryEffects))
        {
            GatewayInitializationKeyRecovery.Receipt key=recovery.Verify();Check(key.Phase=="initialized" && key.HistorySha256==GatewayImportAttemptPlan.Hash(image));
            GatewayImportStopPlan stop=new GatewayImportStopPlan(record,image);Check(stop.Candidate.Registration==ImportRegistration && stop.Candidate.DiskIdentity==ImportDiskId);
            GatewayRecord completed=record.Copy();completed.Phase="stopped";completed.Pending="";completed.OperationId="";completed.Revision++;completed.Registration=ImportRegistration;completed.Storage=Path.Combine(NativeWslOwnership.StorageRoot,record.InstallationId);completed.StorageIdentity=ImportDirectoryId;completed.DiskIdentity=ImportDiskId;
            GatewayImportCompletionBinding completion=new GatewayImportCompletionBinding(record,image,key,completed);completion.AssertCompleted(completed);checks++;
            TransitionBackend transitionBackend=new TransitionBackend(null){History=image,Envelope=keyEffects.File.ToArray()};TransitionCrypto crypto=new TransitionCrypto();
            using(GatewayImportTransition transition=new GatewayImportTransition(transitionBackend,crypto)){transition.Preserve();Check(transitionBackend.Created);}
            crypto.Cleared();
        }
        history.Dispose();recoveryEffects.Crypto.Cleared();
    }
}
