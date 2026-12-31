// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Threading;
namespace HyperWatch.GatewayOwner
{
    internal interface IGatewaySetupSequence<T> where T:class
    {
        void PrepareImport();void Import();void Harden();void Configure();void Initialize();void PreserveRuntimeKey();string Publish();T CompletePublication();
    }
    // Fixed ordering only. Native authority remains in the actual retained
    // installation/import/completion roots; this algorithm cannot start a worker.
    internal sealed class GatewaySetupSequence<T> where T:class
    {
        private int used;
        internal T Run(IGatewaySetupSequence<T> actual)
        {
            if(Interlocked.Exchange(ref used,1)!=0)throw new OwnerFailure("GW_SETUP_USED");
            if(actual==null)throw new OwnerFailure("GW_SETUP_ARGUMENT");
            actual.PrepareImport();actual.Import();actual.Harden();actual.Configure();actual.Initialize();actual.PreserveRuntimeKey();
            if(actual.Publish()!="replaced-uncommitted-hold")throw new OwnerFailure("GW_SETUP_PUBLICATION");
            T result=actual.CompletePublication();if(result==null)throw new OwnerFailure("GW_SETUP_RESULT");return result;
        }
    }
    internal static class GatewaySetupCleanup
    {
        internal static void Run(Action runtime,Action completion,Action import,Action preparation,Action release)
        {runtime();completion();import();preparation();release();}
    }
}
