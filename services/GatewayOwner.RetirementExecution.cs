// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    internal interface IRetirementStepEffects
    {
        void Check(GatewayRetirementSnapshot expected,byte[] journal);
        void Persist(byte[] prior,byte[] next);
        void Delete(int slot,GatewayRetirementEntry expected);
        GatewayRetirementSnapshot Capture();
        void Fence();
    }
    internal static class GatewayRetirementAppend
    {
        internal static void Write(Stream file,byte[] prior,byte[] next,Action check,Action fence,Action flush)
        {
            if(file==null || prior==null || next==null || check==null || fence==null || flush==null)throw new OwnerFailure("GW_RETIRE_STEP_ARGUMENT");
            byte[] old=(byte[])prior.Clone(),wanted=(byte[])next.Clone();
            if(old.Length<1 || wanted.Length<=old.Length || wanted.Length>GatewayRetirementFormat.MaximumJournal)throw new OwnerFailure("GW_RETIRE_STEP_BYTES");
            for(int i=0;i<old.Length;i++)if(wanted[i]!=old[i])throw new OwnerFailure("GW_RETIRE_STEP_BYTES");
            if(!GatewayImportAttemptLog.Equal(old,GatewayPublicationFileWrite.Read(file,GatewayRetirementFormat.MaximumJournal)))throw new OwnerFailure("GW_RETIRE_STEP_DRIFT");
            file.Position=file.Length;check();fence();file.Write(wanted,old.Length,wanted.Length-old.Length);fence();check();fence();flush();fence();check();
            if(!GatewayImportAttemptLog.Equal(wanted,GatewayPublicationFileWrite.Read(file,GatewayRetirementFormat.MaximumJournal)))throw new OwnerFailure("GW_RETIRE_STEP_READBACK");fence();
        }
    }
    [StructLayout(LayoutKind.Sequential,Pack=1)]internal struct GatewayRetirementDisposition{internal byte Delete;}
    internal sealed class GatewayRetirementDeletion
    {
        private int used;
        internal void Run(Action open,Action validate,Action fence,Action disposition,Action close,Action absent)
        {
            if(System.Threading.Interlocked.Exchange(ref used,1)!=0)throw new OwnerFailure("GW_RETIRE_DELETE_USED");
            if(open==null || validate==null || fence==null || disposition==null || close==null || absent==null)throw new OwnerFailure("GW_RETIRE_STEP_ARGUMENT");
            open();validate();fence();disposition();fence();close();absent();fence();
        }
    }
    // Shared ordering used by the private native effect owner and fake tests.
    // This is not a native permit or a public append/delete API.
    internal static class GatewayRetirementStep
    {
        internal static GatewayRetirementSnapshot Run(IRetirementStepEffects effects,GatewayRetirementSnapshot source,byte[] journal,IImportTransitionCrypto crypto,out byte[] completed,bool resuming=false)
        {
            completed=null;if(effects==null || source==null || crypto==null)throw new OwnerFailure("GW_RETIRE_STEP_ARGUMENT");
            GatewayRetirementJournal old=GatewayRetirementJournal.Read(journal,source.Witness,crypto);
            // A build never repeats a deletion that it has begun. Only the
            // removal of a gateway whose build ended there goes on from it.
            if(old.Frames==10 || (old.Frames%2!=0 && !resuming))throw new OwnerFailure("GW_RETIRE_STEP_FRONTIER");
            old.Plan.Classify(source,old.Frames,crypto);effects.Check(source,journal);effects.Fence();
            // The classification above has proved that the leaf is the recorded
            // one or, only behind an odd frame, already gone.
            int slot=old.Frames/2;byte[] before=journal;
            if(old.Frames%2==0){before=GatewayRetirementJournal.Advance(journal,source.Witness,crypto);effects.Persist(journal,before);effects.Check(source,before);effects.Fence();}
            if(source.Slot(slot).Entry!=null){effects.Delete(slot,old.Plan.Entry(slot));effects.Fence();}
            GatewayRetirementSnapshot absent=effects.Capture();old.Plan.Classify(absent,slot*2+2,crypto);
            // Classification requires typed2 absence for this exact leaf and
            // the original identity/ACL/bytes for every still-present leaf.
            effects.Check(absent,before);effects.Fence();
            byte[] after=GatewayRetirementJournal.Advance(before,source.Witness,crypto);
            effects.Persist(before,after);effects.Check(absent,after);effects.Fence();completed=after;return absent;
        }
    }
    internal sealed partial class GatewayRetirementRecovery
    {
        internal void NativeRetireNext(NativeRetirementBackend expected,NativeRetirementStopSession.NativeEffect permit)
        {
            lock(gate)
            {
                stopOwner.AssertAccess();
                if(permit==null || expected==null || !Object.ReferenceEquals(backend,expected) || expected.Preparation || crypto.GetType()!=typeof(NativeImportTransitionCrypto))throw new OwnerFailure("GW_RETIRE_STEP_NATIVE_SOURCE");
                try
                {
                    Check();GatewayRetirementSnapshot next;byte[] image;
                    permit.Bind(this,snapshot,journal);expected.ExecuteStep(snapshot,journal,permit,out next,out image);
                    // Only an exact successful native causal step may change
                    // the reader's expected prefix. Never auto-adopt drift.
                    snapshot=next;journal=(byte[])image.Clone();Check();
                }
                catch{blocked=true;throw new OwnerFailure("GW_RETIRE_STEP_BLOCKED");}
            }
        }
    }
    internal sealed partial class NativeRetirementBackend
    {
        private StepWriter stepWriter;private bool stepFailed;
        internal void ExecuteStep(GatewayRetirementSnapshot source,byte[] image,NativeRetirementStopSession.NativeEffect permit,out GatewayRetirementSnapshot next,out byte[] completed)
        {
            lock(gate)
            {
                // This entry alone grants nothing: only the native recovery
                // reader calls it inside its Context-owned stop reservation.
                // The native session-bound issuer below is additionally required.
                if(permit==null || preparation || closed || stepFailed || stepWriter!=null)throw new OwnerFailure("GW_RETIRE_STEP_USED");
                try{Action fence=permit.Consume(this,source,image);fence();RequireRuntimeKeyCopy(source);fence();next=GatewayRetirementStep.Run(new StepEffects(this,fence),source,image,new NativeImportTransitionCrypto(store.RequireForwardCore(),permit.Clock),out completed,resuming);}
                catch{stepFailed=true;throw;}
            }
        }
        private sealed class StepEffects : IRetirementStepEffects
        {
            private readonly NativeRetirementBackend owner;private readonly Action nativeFence;
            internal StepEffects(NativeRetirementBackend backend,Action proof){owner=backend;nativeFence=proof;}
            public void Fence(){if(owner.closed)throw new OwnerFailure("GW_RETIRE_NATIVE_CLOSED");nativeFence();owner.CheckRuntimeKeyCopy();nativeFence();}
            public GatewayRetirementSnapshot Capture(){return owner.Capture();}
            public void Check(GatewayRetirementSnapshot source,byte[] journal)
            {source.AssertSame(owner.Capture());if(!GatewayImportAttemptLog.Equal(journal,owner.ReadJournal()))throw new OwnerFailure("GW_RETIRE_STEP_DRIFT");Fence();}
            public void Persist(byte[] prior,byte[] next)
            {
                owner.stepWriter=new StepWriter(owner,prior,next,nativeFence);owner.stepWriter.Persist();owner.stepWriter.Dispose();owner.stepWriter=null;
                if(!GatewayImportAttemptLog.Equal(next,owner.ReadJournal()))throw new OwnerFailure("GW_RETIRE_STEP_READBACK");Fence();
            }
            public void Delete(int slot,GatewayRetirementEntry expected){owner.slots[slot].DeleteExact(slot,expected,Fence);}
        }
        // Held before the first fallible handoff. On failure Dispose closes
        // this exact writer; it never retries writes or advances a frame.
        private sealed class StepWriter : IDisposable
        {
            private readonly NativeRetirementBackend owner;private readonly byte[] prior,next;private readonly Action nativeFence;
            private SafeFileHandle handle;private FileStream file;private string identity,acl;private bool used,closed;
            internal StepWriter(NativeRetirementBackend backend,byte[] old,byte[] wanted,Action proof)
            {owner=backend;prior=(byte[])old.Clone();next=(byte[])wanted.Clone();nativeFence=proof;}
            private void Fence(){nativeFence();}
            internal void Persist()
            {
                if(used || closed)throw new OwnerFailure("GW_RETIRE_STEP_USED");used=true;
                if(next.Length<=prior.Length || next.Length>GatewayRetirementFormat.MaximumJournal)throw new OwnerFailure("GW_RETIRE_STEP_BYTES");
                for(int i=0;i<prior.Length;i++)if(next[i]!=prior[i])throw new OwnerFailure("GW_RETIRE_STEP_BYTES");
                owner.journal.CheckNamespace(1);identity=owner.journal.HandoffJournal(prior,out acl);
                Fence();handle=GatewayStageNative.CreateFileW(owner.journal.LeafPath,0xc0020080,0,IntPtr.Zero,3,0x08200000,IntPtr.Zero);
                if(handle.IsInvalid)throw new OwnerFailure("GW_RETIRE_STEP_OPEN");
                GatewayRetirementFileBinding.Assert(identity,GatewayStageNative.Identity(handle,false),acl,GatewayImportAttemptPlan.Hash(NativeRetirementSlot.Acl(owner.journal.LeafPath,false)));
                file=new FileStream(handle,FileAccess.ReadWrite,1,false);GatewayRetirementAppend.Write(file,prior,next,CheckFile,Fence,delegate{file.Flush(true);});
            }
            private void CheckFile()
            {owner.journal.CheckAnchor();GatewayRetirementFileBinding.Assert(identity,GatewayStageNative.Identity(handle,false),acl,GatewayImportAttemptPlan.Hash(NativeRetirementSlot.Acl(owner.journal.LeafPath,false)));WorkerNative.FileInformation f;if(!GatewayStageNative.GetFileInformationByHandle(handle,out f))throw new OwnerFailure("GW_RETIRE_STEP_FILE");GatewayRetirementNativeFacts.File(f.Attributes,f.Links,((long)f.SizeHigh<<32)|f.SizeLow,GatewayRetirementFormat.MaximumJournal,false);}
            public void Dispose(){if(closed)return;if(file!=null){file.Dispose();file=null;}if(handle!=null){handle.Dispose();handle=null;}closed=true;}
        }
    }
    internal sealed partial class NativeRetirementSlot
    {
        private DeleteCustody deletion;
        internal string HandoffJournal(byte[] expected,out string acl)
        {byte[] actual=ReadRequired();if(!GatewayImportAttemptLog.Equal(actual,expected))throw new OwnerFailure("GW_RETIRE_STEP_DRIFT");string id=leaf.Identity;acl=leaf.AclHash;leaf.Dispose();leaf=null;ExpectCreated(id);CheckAnchor();CheckNamespace(1);return id;}
        internal void DeleteExact(int slot,GatewayRetirementEntry expected,Action fence)
        {
            if(deletion!=null || expected==null || fence==null)throw new OwnerFailure("GW_RETIRE_DELETE_USED");
            expected.AssertSame(Observe(slot).Entry);CheckNamespace(1);leaf.Dispose();leaf=null;
            deletion=new DeleteCustody(this,slot,expected,fence);deletion.Delete();
        }
        private sealed class DeleteCustody : IDisposable
        {
            private readonly NativeRetirementSlot owner;private readonly int slot;private readonly GatewayRetirementEntry expected;private readonly Action fence;private SafeFileHandle handle;private FileStream file;private bool closed;
            // FILE_DISPOSITION_INFO.DeleteFile is Windows BOOLEAN, one byte.
            private GatewayRetirementDisposition disposition=new GatewayRetirementDisposition{Delete=1};private readonly uint size=(uint)Marshal.SizeOf(typeof(GatewayRetirementDisposition));private readonly GatewayRetirementDeletion use=new GatewayRetirementDeletion();
            [DllImport("kernel32.dll",SetLastError=true)]private static extern bool SetFileInformationByHandle(SafeFileHandle h,int kind,ref GatewayRetirementDisposition info,uint size);
            internal DeleteCustody(NativeRetirementSlot held,int index,GatewayRetirementEntry record,Action finalFence){owner=held;slot=index;expected=record;fence=finalFence;}
            internal void Delete()
            {if(closed)throw new OwnerFailure("GW_RETIRE_DELETE_USED");use.Run(Open,Validate,fence,Disposition,Dispose,Absent);}
            private void Open()
            {
                owner.CheckAnchor();owner.CheckNamespace(1);fence();
                handle=GatewayStageNative.CreateFileW(owner.LeafPath,0x80030080,0,IntPtr.Zero,3,0x08200000,IntPtr.Zero);if(handle.IsInvalid)throw new OwnerFailure("GW_RETIRE_DELETE_OPEN");
            }
            private void Validate()
            {
                string id=GatewayStageNative.Identity(handle,false);file=new FileStream(handle,FileAccess.Read,1,false);WorkerNative.FileInformation f;
                if(!GatewayStageNative.GetFileInformationByHandle(handle,out f))throw new OwnerFailure("GW_RETIRE_DELETE_FILE");GatewayRetirementNativeFacts.File(f.Attributes,f.Links,((long)f.SizeHigh<<32)|f.SizeLow,owner.bound,false);
                byte[] bytes=GatewayPublicationFileWrite.Read(file,owner.bound);GatewayRetirementEntry actual=new GatewayRetirementEntry(owner.rootId,GatewayImportAttemptPlan.Hash(Acl(owner.root,true)),owner.lockId,GatewayImportAttemptPlan.Hash(Acl(Path.Combine(owner.root,owner.lockName),false)),id,GatewayImportAttemptPlan.Hash(Acl(owner.LeafPath,false)),GatewayImportAttemptPlan.Hash(bytes),bytes.Length,slot);
                expected.AssertSame(actual);owner.CheckAnchor();if(GatewayStageNative.Identity(handle,false)!=id)throw new OwnerFailure("GW_RETIRE_DELETE_DRIFT");
            }
            private void Disposition(){if(!SetFileInformationByHandle(handle,4,ref disposition,size))throw new OwnerFailure("GW_RETIRE_DELETE_DISPOSITION");}
            // Independent typed2 observation only after the admitted handle
            // closes. Denied/missing-parent/sharing error is never absence.
            private void Absent(){owner.CheckNamespace(0);if(owner.Observe(slot).Entry!=null)throw new OwnerFailure("GW_RETIRE_DELETE_ABSENCE");}
            public void Dispose(){if(closed)return;if(file!=null){file.Dispose();file=null;}if(handle!=null){handle.Dispose();handle=null;}closed=true;}
        }
    }
}
