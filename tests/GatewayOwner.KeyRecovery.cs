// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Threading;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private sealed class KeyRecoveryEffects : IInitializationKeyRecoveryBackend,IInitializationKeyCrypto
    {
        internal GatewayRecord Current=InitializationRecord();internal byte[] History,Envelope;
        internal readonly List<string> Calls=new List<string>();internal readonly KeyEffects Crypto=new KeyEffects();
        internal int FaultAt,Decrypts,CloseFailures;internal bool Closed,Drift,VerifyBad,Zero,Short;
        private void Step(string name){Calls.Add(name);if(Calls.Count==FaultAt)throw new Exception("SYNTHETIC-RECOVERY-FAULT");}
        public void AssertIntent(GatewayImportAttemptPlan plan){Step("intent-before");plan.Assert(Current);Step("intent-after");}
        public byte[] OpenHistory(GatewayImportAttemptPlan plan){Step("history-before");byte[] bytes=History;Step("history-after");return bytes;}
        public void VerifyHistory(byte[] expected){Step("history-verify-before");if(VerifyBad || !GatewayImportAttemptLog.Equal(expected,History))throw new Exception("SYNTHETIC-HISTORY");Step("history-verify-after");}
        public byte[] OpenEnvelope(GatewayInitializationKeyPlan plan){Step("envelope-before");byte[] bytes=Envelope;Step("envelope-after");return bytes;}
        public void VerifyEnvelope(byte[] expected){Step("envelope-verify-before");if(VerifyBad || !GatewayImportAttemptLog.Equal(expected,Envelope))throw new Exception("SYNTHETIC-ENVELOPE");Step("envelope-verify-after");}
        public byte[] Unprotect(byte[] cipher,byte[] entropy)
        {
            Step("decrypt-before");Decrypts++;byte[] key=Crypto.Unprotect(cipher,entropy);
            try{if(Zero)Array.Clear(key,0,key.Length);if(Short){Array.Clear(key,0,key.Length);key=new byte[15];Crypto.Plaintext.Add(key);}if(Drift)Current.Revision++;Step("decrypt-after");return key;}
            catch{Array.Clear(key,0,key.Length);throw;}
        }
        public void Fill(byte[] key){throw new Exception("RECOVERY_MUST_NOT_GENERATE");}
        public byte[] Protect(byte[] key,byte[] entropy){throw new Exception("RECOVERY_MUST_NOT_PROTECT");}
        public void Dispose(){Step("close-before");if(CloseFailures-->0)throw new Exception("SYNTHETIC-RECOVERY-CLOSE");Closed=true;Step("close-after");}
    }
    private static KeyRecoveryEffects RecoveryFixture(string phase)
    {
        GatewayRecord record=InitializationRecord();KeyEffects effects=new KeyEffects();GatewayInitializationKey key=new GatewayInitializationKey(record,InitializationGeneration,effects,effects);key.Prepare();
        ImportAttemptBackend backend;GatewayImportAttempt history=RegisteredKeyHistory(record,out backend);
        if(phase!="registered")using(GatewayInitializationExchange exchange=key.CreateExchange(history,new string('d',64)))
        {if(phase=="initialized"){byte[] packet=exchange.Start();Array.Clear(packet,0,packet.Length);history.RecordInitialization(exchange.Accept(InitializationAck(),0,false));}}
        KeyRecoveryEffects result=new KeyRecoveryEffects {History=backend.File.ToArray(),Envelope=effects.File.ToArray()};key.Dispose();history.Dispose();effects.Cleared();return result;
    }
    private static GatewayInitializationKeyRecovery Recovery(KeyRecoveryEffects effects)
    {return new GatewayInitializationKeyRecovery(InitializationRecord(),effects,effects);}
    private static void KeyRecoveryCases()
    {
        foreach(string phase in new string[]{"initialize-intent","initialized"})
        {
            KeyRecoveryEffects effects=RecoveryFixture(phase);byte[] originalHistory=(byte[])effects.History.Clone(),originalEnvelope=(byte[])effects.Envelope.Clone();GatewayInitializationKeyRecovery lease=Recovery(effects);
            GatewayInitializationKeyRecovery.Receipt receipt=lease.Verify();Check(lease.State=="verified" && receipt.Phase==phase && receipt.Generation==InitializationGeneration);
            Check(receipt.HistorySha256==GatewayImportAttemptPlan.Hash(originalHistory) && receipt.EnvelopeSha256==GatewayImportAttemptPlan.Hash(originalEnvelope));
            Check(GatewayImportAttemptLog.Equal(originalHistory,effects.History) && GatewayImportAttemptLog.Equal(originalEnvelope,effects.Envelope));Check(effects.Decrypts==1);effects.Crypto.Cleared();
            int calls=effects.Calls.Count;Reject("GW_KEY_RECOVERY_USED",delegate{lease.Verify();});Check(calls==effects.Calls.Count);lease.Dispose();Check(effects.Closed);
        }
        KeyRecoveryEffects baseline=RecoveryFixture("initialized");GatewayInitializationKeyRecovery run=Recovery(baseline);run.Verify();int boundaries=baseline.Calls.Count;run.Dispose();
        for(int fault=1;fault<=boundaries;fault++)
        {
            KeyRecoveryEffects effects=RecoveryFixture("initialized");effects.FaultAt=fault;GatewayInitializationKeyRecovery lease=Recovery(effects);
            Reject("GW_KEY_RECOVERY_BLOCKED",delegate{lease.Verify();});Check(lease.State=="blocked");effects.Crypto.Cleared();effects.FaultAt=0;
            int decrypts=effects.Decrypts;Reject("GW_KEY_RECOVERY_USED",delegate{lease.Verify();});Check(decrypts==effects.Decrypts);lease.Dispose();Check(effects.Closed);
        }
        foreach(string failure in new string[]{"registered","source","verify","drift","zero","short","history-null","envelope-null","history-size","envelope-size","generation","digest"})
        {
            KeyRecoveryEffects effects=RecoveryFixture(failure=="registered"?"registered":"initialize-intent");
            if(failure=="source")effects.Current.Revision++;if(failure=="verify")effects.VerifyBad=true;if(failure=="drift")effects.Drift=true;if(failure=="zero")effects.Zero=true;if(failure=="short")effects.Short=true;
            if(failure=="history-null")effects.History=null;if(failure=="envelope-null")effects.Envelope=null;if(failure=="history-size")effects.History=new byte[16385];if(failure=="envelope-size")effects.Envelope=new byte[8193];
            if(failure=="generation" || failure=="digest")
            {
                GatewayInitializationKeyPlan plan=new GatewayInitializationKeyPlan(InitializationRecord(),failure=="generation"?"55555555-5555-4555-8555-555555555555":InitializationGeneration);
                effects.Envelope=GatewayInitializationKeyEnvelope.Encode(plan,new byte[48]);
            }
            GatewayInitializationKeyRecovery lease=Recovery(effects);Reject("GW_KEY_RECOVERY_BLOCKED",delegate{lease.Verify();});Check(lease.State=="blocked");effects.Crypto.Cleared();lease.Dispose();Check(effects.Closed);
            if(failure!="drift" && failure!="zero" && failure!="short")Check(effects.Decrypts==0);
        }
        KeyRecoveryEffects pristine=RecoveryFixture("initialized");
        foreach(bool history in new bool[]{true,false})
        {
            byte[] bytes=history?pristine.History:pristine.Envelope;
            for(int index=0;index<bytes.Length;index++)
            {
                KeyRecoveryEffects effects=new KeyRecoveryEffects {History=(byte[])pristine.History.Clone(),Envelope=(byte[])pristine.Envelope.Clone()};(history?effects.History:effects.Envelope)[index]^=128;
                GatewayInitializationKeyRecovery lease=Recovery(effects);Reject("GW_KEY_RECOVERY_BLOCKED",delegate{lease.Verify();});Check(effects.Decrypts==0);lease.Dispose();
            }
        }
        KeyRecoveryEffects closing=RecoveryFixture("initialized");GatewayInitializationKeyRecovery closeLease=Recovery(closing);closeLease.Verify();closing.CloseFailures=1;
        try{closeLease.Dispose();throw new Exception("EXPECTED_RECOVERY_CLOSE");}catch(Exception error){Check(error.Message=="SYNTHETIC-RECOVERY-CLOSE");}
        Check(closeLease.State=="closing" && !closing.Closed);Reject("GW_KEY_RECOVERY_USED",delegate{closeLease.Verify();});closeLease.Dispose();Check(closing.Closed);closing.Crypto.Cleared();
        KeyRecoveryEffects closedThenFailed=RecoveryFixture("initialized");GatewayInitializationKeyRecovery uncertain=Recovery(closedThenFailed);uncertain.Verify();closedThenFailed.FaultAt=closedThenFailed.Calls.Count+2;
        try{uncertain.Dispose();throw new Exception("EXPECTED_RECOVERY_POST_CLOSE");}catch(Exception error){Check(error.Message=="SYNTHETIC-RECOVERY-FAULT");}
        Check(uncertain.State=="closing" && closedThenFailed.Closed);Reject("GW_KEY_RECOVERY_USED",delegate{uncertain.Verify();});closedThenFailed.FaultAt=0;uncertain.Dispose();Check(uncertain.State=="closed");closedThenFailed.Crypto.Cleared();
        KeyRecoveryEffects concurrent=RecoveryFixture("initialized");GatewayInitializationKeyRecovery shared=Recovery(concurrent);int success=0,rejected=0;List<Exception> errors=new List<Exception>();
        using(ManualResetEvent start=new ManualResetEvent(false))
        {
            ThreadStart action=delegate{start.WaitOne();try{shared.Verify();Interlocked.Increment(ref success);}catch(OwnerFailure error){if(error.Message=="GW_KEY_RECOVERY_USED")Interlocked.Increment(ref rejected);else lock(errors)errors.Add(error);}catch(Exception error){lock(errors)errors.Add(error);}};
            Thread first=new Thread(action),second=new Thread(action);first.Start();second.Start();start.Set();Check(first.Join(5000) && second.Join(5000));
        }
        Check(success==1 && rejected==1 && errors.Count==0 && concurrent.Decrypts==1);concurrent.Crypto.Cleared();shared.Dispose();
        Reject("GW_KEY_RECOVERY_STORE",delegate{GatewayInitializationKeyRecovery.OpenNative(null);});Reject("GW_KEY_RECOVERY_ARGUMENT",delegate{new GatewayInitializationKeyRecovery(InitializationRecord(),null,new KeyEffects());});
        GatewayRecord later=InitializationRecord();later.Pending="";later.OperationId="";later.Revision++;
        Reject("GW_IMPORT_INPUT_INTENT",delegate{new GatewayInitializationKeyRecovery(later,new KeyRecoveryEffects(),new KeyEffects());});
    }
}
