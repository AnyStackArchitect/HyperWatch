// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Threading;
namespace HyperWatch.GatewayOwner
{
    // Reference/phase policy only, never a native claim issuer. Actual native
    // composition supplies its private process-retained root and sealed claim.
    internal static class GatewayCompletionClaimPolicy
    {
        internal static void Assert(object active,object presented,bool exists,bool failed,bool closed,string stage,bool runtime)
        {
            if(!exists){if(active!=null || failed || closed || stage!="")throw new OwnerFailure("GW_COMPLETION_STATE");if(presented!=null)throw new OwnerFailure("GW_COMPLETION_CLAIM_EXPIRED");return;}
            if(active==null || presented==null || !Object.ReferenceEquals(active,presented))throw new OwnerFailure("GW_COMPLETION_ACTIVE");
            if(failed || closed || (runtime?stage!="runtime-opening":stage!="publication-context" && stage!="retirement-context" && stage!="runtime-opening"))throw new OwnerFailure("GW_COMPLETION_CLAIM");
        }
    }
    internal static class GatewayCompletionCleanup
    {
        internal static void Run(Action runtime,Action import,Action context,Action publication,Action preparation,Action retirement,Action retirementBackend,Action store,Action release)
        {runtime();import();context();publication();preparation();retirement();retirementBackend();store();release();}
    }
    internal interface IGatewayCompletionLifetime<T> where T:class
    {T Complete();void Transfer(T actual);void Poison();void Cleanup();}
    internal sealed class GatewayCompletionLifetime<T> : IDisposable where T:class
    {
        private readonly object gate=new object();private readonly IGatewayCompletionLifetime<T> backend;private bool used,closed,failed;
        internal GatewayCompletionLifetime(IGatewayCompletionLifetime<T> retained){if(retained==null)throw new OwnerFailure("GW_COMPLETION_ARGUMENT");backend=retained;}
        internal T Run()
        {
            lock(gate)
            {
                if(used || closed || failed)throw new OwnerFailure("GW_COMPLETION_USED");used=true;
                try{T result=backend.Complete();if(result==null)throw new OwnerFailure("GW_COMPLETION_RESULT");backend.Transfer(result);closed=true;return result;}
                catch{failed=true;backend.Poison();throw;}
            }
        }
        public void Dispose(){lock(gate){if(closed)return;failed=true;backend.Poison();backend.Cleanup();closed=true;}}
    }
    internal interface IGatewayPublicationCompletion
    {
        void CloseImport();void OpenPublicationRecovery();void ConfirmPublicationStop();string WriteCommittedWitness();void ClosePublicationRecovery();
        void PrepareRetirement();void CloseRetirementPreparation();void OpenRetirement();void ConfirmRetirementStop(int slot);void RetireOne(int slot);void AssertRetired();void CloseRetirement();void OpenRuntime();
    }
    // Ordering alone grants no native authority. Each hardwired native stage
    // must own its actual handles/context before effects and use fresh proof.
    internal sealed class GatewayPublicationCompletion
    {
        private int used;
        internal string Run(IGatewayPublicationCompletion backend)
        {
            if(Interlocked.Exchange(ref used,1)!=0)throw new OwnerFailure("GW_COMPLETION_USED");if(backend==null)throw new OwnerFailure("GW_COMPLETION_ARGUMENT");
            backend.CloseImport();backend.OpenPublicationRecovery();backend.ConfirmPublicationStop();
            if(backend.WriteCommittedWitness()!="authenticated-commit-witness-hold")throw new OwnerFailure("GW_COMPLETION_WITNESS");
            backend.ClosePublicationRecovery();backend.PrepareRetirement();backend.CloseRetirementPreparation();
            Retire(backend,0);backend.OpenRuntime();return "runtime-reconciled-not-started";
        }
        // Goes on where an earlier build ended. A negative frontier starts this
        // part over, otherwise it counts the frames of the retirement journal.
        // The runtime stays closed, because only a removal does this.
        internal string Resume(IGatewayPublicationCompletion backend,int frontier)
        {
            if(Interlocked.Exchange(ref used,1)!=0)throw new OwnerFailure("GW_COMPLETION_USED");if(backend==null || frontier>9)throw new OwnerFailure("GW_COMPLETION_ARGUMENT");
            if(frontier<0)
            {
                backend.OpenPublicationRecovery();backend.ConfirmPublicationStop();
                if(backend.WriteCommittedWitness()!="authenticated-commit-witness-hold")throw new OwnerFailure("GW_COMPLETION_WITNESS");
                backend.ClosePublicationRecovery();backend.PrepareRetirement();backend.CloseRetirementPreparation();
            }
            Retire(backend,frontier<0?0:frontier/2);return "evidence-retired";
        }
        private static void Retire(IGatewayPublicationCompletion backend,int first)
        {
            backend.OpenRetirement();for(int slot=first;slot<5;slot++){backend.ConfirmRetirementStop(slot);backend.RetireOne(slot);}
            backend.AssertRetired();backend.CloseRetirement();
        }
    }
    // What the files of an ended build say about its last part.
    internal static class GatewayCompletionFrontier
    {
        // frames: those of a readable journal, or -1. leaves: evidence that is
        // still there. Evidence goes only behind its journal entry, so without
        // a readable journal all of it has to be there.
        internal static int Assert(int frames,int leaves)
        {
            if(frames>9 || leaves<0 || leaves>5)throw new OwnerFailure("GW_COMPLETION_RESUME_STATE");
            if(frames<0){if(leaves!=5)throw new OwnerFailure("GW_COMPLETION_RESUME_STATE");return -1;}
            int expected=5-frames/2;if(leaves!=expected && !(frames%2!=0 && leaves==expected-1))throw new OwnerFailure("GW_COMPLETION_RESUME_STATE");return frames;
        }
    }
}
