// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private sealed class KeyEffects : IInitializationKeyBackend,IInitializationKeyCrypto
    {
        internal readonly List<string> Calls=new List<string>();internal readonly List<byte[]> Plaintext=new List<byte[]>();internal readonly ImportJournalStream File=new ImportJournalStream();
        internal GatewayRecord Current=InitializationRecord();internal bool Created,Closed,Zero,WrongRoundtrip,Drift,VerifyBad;internal int FaultAt,CloseFailures,Fills,Unprotects;
        internal byte[] Filled;
        private void Step(string name){Calls.Add(name);if(FaultAt==Calls.Count)throw new Exception("SYNTHETIC-KEY-ERROR-DO-NOT-ECHO");}
        public void AssertIntent(GatewayInitializationKeyPlan plan){Step("intent-before");plan.Import.Assert(Current);Step("intent-after");}
        public Stream CreateNew(GatewayInitializationKeyPlan plan){Step("create-before");Created=true;Step("create-after");return File;}
        public void Flush(){Step("flush-before");Step("flush-after");}
        public void Verify(byte[] expected){Step("verify-before");if(VerifyBad || !GatewayImportAttemptLog.Equal(expected,File.ToArray()))throw new Exception("SYNTHETIC-VERIFY-DO-NOT-ECHO");if(Drift)Current.Revision++;Step("verify-after");}
        public void Fill(byte[] key){Step("fill-before");Check(Created);Fills++;Filled=key;if(!Zero)Buffer.BlockCopy(InitializationKey(),0,key,0,16);Step("fill-after");}
        public byte[] Protect(byte[] key,byte[] entropy)
        {Step("protect-before");byte[] cipher=new byte[48];Buffer.BlockCopy(entropy,0,cipher,0,32);for(int i=0;i<16;i++)cipher[32+i]=(byte)(key[i]^0xa5);Step("protect-after");return cipher;}
        public byte[] Unprotect(byte[] cipher,byte[] entropy)
        {
            Step("unprotect-before");Unprotects++;byte[] key=new byte[16];Plaintext.Add(key);
            try{if(cipher.Length!=48)throw new Exception("SYNTHETIC-CIPHER");for(int i=0;i<32;i++)Check(cipher[i]==entropy[i]);for(int i=0;i<16;i++)key[i]=(byte)(cipher[32+i]^0xa5);if(WrongRoundtrip)key[0]^=1;Step("unprotect-after");return key;}
            catch{Array.Clear(key,0,key.Length);throw;}
        }
        public void Dispose(){Step("close-before");if(CloseFailures-->0)throw new Exception("SYNTHETIC-CLOSE");File.Dispose();Closed=true;Step("close-after");}
        internal void Cleared(){if(Filled!=null)InitializationKeyCleared(Filled);foreach(byte[] value in Plaintext)InitializationKeyCleared(value);}
    }
    private static GatewayImportAttempt RegisteredKeyHistory(GatewayRecord record,out ImportAttemptBackend backend)
    {
        backend=new ImportAttemptBackend {Current=record.Copy()};GatewayImportAttempt history=new GatewayImportAttempt(record,backend);history.Begin();history.RecordStorage(ImportDirectoryId);history.BeforeImport();history.RecordRegistration(ImportRegistration,ImportDiskId);return history;
    }
    private static void InitializationKeyCases()
    {
        GatewayRecord record=InitializationRecord();GatewayInitializationKeyPlan plan=new GatewayInitializationKeyPlan(record,InitializationGeneration);
        Check(plan.Entropy().Length==32);byte[] entropy=plan.Entropy();GatewayRecord changed=record.Copy();changed.Revision++;
        Check(!GatewayImportAttemptLog.Equal(entropy,new GatewayInitializationKeyPlan(changed,InitializationGeneration).Entropy()));
        Check(!GatewayImportAttemptLog.Equal(entropy,new GatewayInitializationKeyPlan(record,"55555555-5555-4555-8555-555555555555").Entropy()));
        KeyEffects effects=new KeyEffects();GatewayInitializationKey lease=new GatewayInitializationKey(record,InitializationGeneration,effects,effects);lease.Prepare();effects.Cleared();
        Check(lease.State=="ready" && effects.Created && effects.Fills==1 && !effects.Closed);
        byte[] envelope=effects.File.ToArray(),cipher=GatewayInitializationKeyEnvelope.Decode(plan,envelope);Check(cipher.Length==48 && lease.EnvelopeSha256==GatewayImportAttemptPlan.Hash(envelope));
        Check(!ContainsBytes(envelope,InitializationKey()));int calls=effects.Calls.Count;Reject("GW_KEY_USED",lease.Prepare);Check(effects.Calls.Count==calls && effects.Fills==1);
        ImportAttemptBackend journalBackend;GatewayImportAttempt history=RegisteredKeyHistory(record,out journalBackend);
        using(GatewayInitializationExchange exchange=lease.CreateExchange(history,new string('d',64)))
        {
            Check(lease.State=="exchanged" && history.State=="initialize-intent" && history.StopObligation);
            GatewayImportAttemptFrame frame=GatewayImportAttemptLog.Inspect(journalBackend.File.ToArray(),new GatewayImportAttemptPlan(record));Check(frame.KeyEnvelopeSha256==lease.EnvelopeSha256 && frame.KeyGeneration==InitializationGeneration);
            byte[] packet=exchange.Start();Array.Clear(packet,0,packet.Length);history.RecordInitialization(exchange.Accept(InitializationAck(),0,false));Check(history.State=="initialized" && history.StopObligation);
        }
        effects.Cleared();Reject("GW_KEY_EXCHANGE_USED",delegate{lease.CreateExchange(history,new string('e',64));});lease.Dispose();history.Dispose();Check(effects.Closed && history.StopObligation);
        effects=new KeyEffects();lease=new GatewayInitializationKey(record,InitializationGeneration,effects,effects);lease.Prepare();history=RegisteredKeyHistory(record,out journalBackend);using(GatewayInitializationExchange exchange=lease.CreateExchange(history,new string('d',64))){}
        int positive=effects.Calls.Count;effects.Cleared();lease.Dispose();history.Dispose();
        for(int fault=1;fault<=positive;fault++)
        {
            effects=new KeyEffects {FaultAt=fault};lease=new GatewayInitializationKey(record,InitializationGeneration,effects,effects);history=null;
            try
            {
                lease.Prepare();history=RegisteredKeyHistory(record,out journalBackend);using(GatewayInitializationExchange exchange=lease.CreateExchange(history,new string('d',64))){}
                throw new Exception("EXPECTED_KEY_FAULT_"+fault);
            }
            catch(OwnerFailure error){Check(error.Message=="GW_KEY_PREPARATION_BLOCKED" || error.Message=="GW_KEY_EXCHANGE_BLOCKED");Check(lease.State=="blocked");}
            effects.FaultAt=0;effects.Cleared();int fills=effects.Fills;Reject("GW_KEY_USED",lease.Prepare);Check(effects.Fills==fills);lease.Dispose();if(history!=null)history.Dispose();Check(effects.Closed);
        }
        foreach(string failure in new string[]{"zero","roundtrip","drift","verify","partial","write-after","readback"})
        {
            effects=new KeyEffects();if(failure=="zero")effects.Zero=true;if(failure=="roundtrip")effects.WrongRoundtrip=true;if(failure=="drift")effects.Drift=true;if(failure=="verify")effects.VerifyBad=true;
            if(failure=="partial")effects.File.Fault="write-partial";if(failure=="write-after")effects.File.Fault="write-after";
            if(failure=="readback")effects.VerifyBad=true;
            lease=new GatewayInitializationKey(record,InitializationGeneration,effects,effects);Reject("GW_KEY_PREPARATION_BLOCKED",lease.Prepare);Check(lease.State=="blocked");effects.Cleared();effects.File.Fault="";lease.Dispose();Check(effects.Closed);
        }
        foreach(string failure in new string[]{"nonce","history","source","file","late-store","null-history","wrong-phase"})
        {
            effects=new KeyEffects();lease=new GatewayInitializationKey(record,InitializationGeneration,effects,effects);lease.Prepare();GatewayRecord journalRecord=record.Copy();if(failure=="history")journalRecord.Revision++;
            history=RegisteredKeyHistory(journalRecord,out journalBackend);int before=effects.Unprotects;
            if(failure=="source")effects.Current.Revision++;if(failure=="file")effects.File.WriteByte(1);
            if(failure=="late-store")effects.Drift=true;if(failure=="wrong-phase")history.BeforeInitialization(InitializationGeneration,new string('d',64),new string('e',64));
            Reject("GW_KEY_EXCHANGE_BLOCKED",delegate{lease.CreateExchange(failure=="null-history"?null:history,failure=="nonce"?"bad":new string('d',64));});
            Check(lease.State=="blocked" && history.StopObligation);effects.Cleared();if(failure=="history" || failure=="source" || failure=="file")Check(effects.Unprotects==before);
            lease.Dispose();history.Dispose();
        }
        for(int size=0;size<envelope.Length;size++){byte[] truncated=new byte[size];Buffer.BlockCopy(envelope,0,truncated,0,size);Reject("GW_KEY_ENVELOPE_",delegate{GatewayInitializationKeyEnvelope.Decode(plan,truncated);});}
        for(int index=0;index<envelope.Length;index++){byte[] bad=(byte[])envelope.Clone();bad[index]^=128;Reject("GW_KEY_ENVELOPE_",delegate{GatewayInitializationKeyEnvelope.Decode(plan,bad);});}
        Reject("GW_KEY_ENVELOPE_BINDING",delegate{GatewayInitializationKeyEnvelope.Decode(new GatewayInitializationKeyPlan(changed,InitializationGeneration),envelope);});
        foreach(byte[] invalid in new byte[][]{null,new byte[0],new byte[8193],Join(envelope,new byte[]{0}),Join(envelope,envelope)})Reject("GW_KEY_ENVELOPE_",delegate{GatewayInitializationKeyEnvelope.Decode(plan,invalid);});
        foreach(byte[] invalid in new byte[][]{null,new byte[0],new byte[4097]})Reject("GW_KEY_ENVELOPE_BOUNDS",delegate{GatewayInitializationKeyEnvelope.Encode(plan,invalid);});
        effects=new KeyEffects();lease=new GatewayInitializationKey(record,InitializationGeneration,effects,effects);lease.Prepare();effects.CloseFailures=1;
        try{lease.Dispose();throw new Exception("EXPECTED_KEY_CLOSE");}catch(Exception error){Check(error.Message=="SYNTHETIC-CLOSE");}
        Check(lease.State=="closing" && !effects.Closed);Reject("GW_KEY_REJECTED",delegate{string ignored=lease.EnvelopeSha256;});lease.Dispose();Check(effects.Closed);effects.Cleared();
        Reject("GW_KEY_STORE",delegate{GatewayInitializationKey.PrepareNative(null,InitializationGeneration);});Reject("GW_KEY_ARGUMENT",delegate{new GatewayInitializationKey(record,InitializationGeneration,null,new KeyEffects());});
        Reject("GW_KEY_ARGUMENT",delegate{new GatewayInitializationKeyPlan(null,InitializationGeneration);});Reject("GW_IMPORT_ATTEMPT_ID",delegate{new GatewayInitializationKeyPlan(record,"bad");});
        foreach(int size in new int[]{1,GatewayInitializationKeyEnvelope.MaximumCipherBytes})
        {byte[] opaque=new byte[size];Check(GatewayImportAttemptLog.Equal(opaque,GatewayInitializationKeyEnvelope.Decode(plan,GatewayInitializationKeyEnvelope.Encode(plan,opaque))));}
        Reject("GW_KEY_ENVELOPE_BINDING",delegate{GatewayInitializationKeyEnvelope.Decode(new GatewayInitializationKeyPlan(record,"55555555-5555-4555-8555-555555555555"),envelope);});
        effects=new KeyEffects();lease=new GatewayInitializationKey(record,InitializationGeneration,effects,effects);int successes=0,rejections=0;List<Exception> errors=new List<Exception>();
        using(ManualResetEvent start=new ManualResetEvent(false))
        {
            ThreadStart action=delegate{start.WaitOne();try{lease.Prepare();Interlocked.Increment(ref successes);}catch(OwnerFailure error){if(error.Message=="GW_KEY_USED")Interlocked.Increment(ref rejections);else lock(errors)errors.Add(error);}catch(Exception error){lock(errors)errors.Add(error);}};
            Thread first=new Thread(action),second=new Thread(action);first.Start();second.Start();start.Set();Check(first.Join(5000) && second.Join(5000));
        }
        Check(successes==1 && rejections==1 && errors.Count==0 && effects.Fills==1 && lease.State=="ready");effects.Cleared();lease.Dispose();
    }
    private static bool ContainsBytes(byte[] bytes,byte[] pattern)
    {for(int start=0;start<=bytes.Length-pattern.Length;start++){int different=0;for(int i=0;i<pattern.Length;i++)different|=bytes[start+i]^pattern[i];if(different==0)return true;}return false;}
}
