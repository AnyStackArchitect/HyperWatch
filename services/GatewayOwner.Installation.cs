// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Threading;
using System.IO;

namespace HyperWatch.GatewayOwner
{
    internal interface IGatewayFreshInstallation<T> where T:class
    {
        void VerifyInbox();void PrepareStageParents();void StageBundle();void OpenPublishedBundle();
        void CreateReservedStore();void PrepareOwnerAndImportIntent();void PrepareImportRoots();
        void CapturePending();void ClosePreparationSources();T OpenImport();
    }
    internal sealed class GatewayInstallationSequence<T> where T:class
    {
        private int used;
        internal T Run(IGatewayFreshInstallation<T> backend)
        {
            if(Interlocked.Exchange(ref used,1)!=0)throw new OwnerFailure("GW_INSTALLATION_USED");
            if(backend==null)throw new OwnerFailure("GW_INSTALLATION_ARGUMENT");
            backend.VerifyInbox();backend.PrepareStageParents();backend.StageBundle();backend.OpenPublishedBundle();
            backend.CreateReservedStore();backend.PrepareOwnerAndImportIntent();backend.PrepareImportRoots();
            backend.CapturePending();backend.ClosePreparationSources();T imported=backend.OpenImport();
            if(imported==null)throw new OwnerFailure("GW_INSTALLATION_TRANSFER");return imported;
        }
    }
    internal static class GatewayInstallationClaimPolicy
    {
        // Reference/phase consistency only. This cannot issue a native claim.
        internal static void Assert(object actual,object expected,bool failed,bool closed,bool expired,string phase,string required)
        {if(actual==null || expected==null || !Object.ReferenceEquals(actual,expected) || failed || closed || expired || phase!=required)throw new OwnerFailure("GW_INSTALLATION_CLAIM");}
    }
    internal sealed class GatewayInstallationWindow
    {
        private readonly Func<long> elapsed;private readonly Func<bool> running;private readonly object gate=new object();private long last;private bool failed;
        internal GatewayInstallationWindow(Func<long> clock,Func<bool> active)
        {if(clock==null || active==null)throw new OwnerFailure("GW_INSTALLATION_WINDOW");elapsed=clock;running=active;}
        internal void Check()
        {
            lock(gate)
            {
                long now=elapsed();if(failed || !running() || now<last || now<0 || now>=540000){failed=true;throw new OwnerFailure("GW_INSTALLATION_WINDOW");}last=now;
            }
        }
    }
    internal static class GatewayInstallationHandoff
    {
        internal static void Run(GatewayInstallationWindow window,Action prove,Action accept,Action relinquish)
        {
            if(window==null || prove==null || accept==null || relinquish==null)throw new OwnerFailure("GW_INSTALLATION_ARGUMENT");
            window.Check();prove();window.Check();
            // Both callbacks below are fixed reference assignments/guards in
            // native composition. No blocking proof follows the last fence.
            accept();relinquish();
        }
    }
    internal static class GatewayInstallationWritePolicy
    {
        internal static void Assert(GatewayRecord previous,GatewayRecord next,long revision,string owner,byte[] credential,string profile)
        {
            if(previous==null || next==null || revision!=previous.Revision || next.Revision!=checked(previous.Revision+1))throw new OwnerFailure("GW_INSTALLATION_WRITE");
            previous.Validate();next.Validate();GatewayRecord expected=previous.Copy();expected.Revision=next.Revision;
            if(previous.Pending=="")
            {
                string pending=previous.Phase=="reserved"?"create-owner":previous.Phase=="owner-disabled"?"enable-owner":previous.Phase=="owner"?"prepare-profile":previous.Phase=="profile"?"import":null;
                if(pending==null || next.Pending!=pending)throw new OwnerFailure("GW_INSTALLATION_WRITE");GatewayImportAttemptPlan.Uuid(next.OperationId);expected.Pending=pending;expected.OperationId=next.OperationId;
            }
            else
            {
                if(previous.Pending=="create-owner"){if(String.IsNullOrEmpty(owner) || credential==null || credential.Length==0)throw new OwnerFailure("GW_INSTALLATION_WRITE");expected.OwnerSid=owner;expected.Credential=(byte[])credential.Clone();expected.Phase="owner-disabled";}
                else if(previous.Pending=="enable-owner")expected.Phase="owner";
                else if(previous.Pending=="prepare-profile"){if(String.IsNullOrEmpty(profile))throw new OwnerFailure("GW_INSTALLATION_WRITE");expected.Profile=profile;expected.Phase="profile";}
                else throw new OwnerFailure("GW_INSTALLATION_WRITE");expected.Pending="";expected.OperationId="";
            }
            if(!GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(expected),GatewayRecordCodec.Encode(next)))throw new OwnerFailure("GW_INSTALLATION_WRITE");
        }
    }
    internal sealed class GatewayInstallationStream:Stream
    {
        private readonly Stream inner;private readonly Action fence;private bool closed;
        internal GatewayInstallationStream(Stream actual,Action finalFence){if(actual==null || finalFence==null)throw new OwnerFailure("GW_INSTALLATION_ARGUMENT");inner=actual;fence=finalFence;}
        private void Check(){if(closed)throw new OwnerFailure("GW_INSTALLATION_STREAM_CLOSED");fence();}
        public override bool CanRead{get{return !closed && inner.CanRead;}}public override bool CanSeek{get{return !closed && inner.CanSeek;}}public override bool CanWrite{get{return !closed && inner.CanWrite;}}
        public override long Length{get{Check();long result=inner.Length;Check();return result;}}
        public override long Position{get{Check();long result=inner.Position;Check();return result;}set{Check();inner.Position=value;Check();}}
        public override void Flush(){Check();inner.Flush();Check();}
        public override int Read(byte[] buffer,int offset,int count){Check();int read=inner.Read(buffer,offset,count);Check();return read;}
        public override void Write(byte[] buffer,int offset,int count){Check();inner.Write(buffer,offset,count);Check();}
        public override long Seek(long offset,SeekOrigin origin){Check();long position=inner.Seek(offset,origin);Check();return position;}
        public override void SetLength(long length){Check();inner.SetLength(length);Check();}
        protected override void Dispose(bool disposing){if(!closed && disposing){inner.Dispose();closed=true;}base.Dispose(disposing);}
    }
    internal static class GatewayInstallationSources
    {
        internal static void Close(Action effect,Action bundle,Action staging,Action inbox,Action store,Action parent)
        {effect();bundle();staging();inbox();store();parent();}
    }
    internal static class GatewayInstallationCleanup
    {
        internal static void Run(Action candidate,Action sources,Action directories,Action release)
        {candidate();sources();directories();release();}
    }
}
