// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    internal static class GatewayRuntimeKeyFiles
    {
        internal const string LockName=".runtime-key.lock";
        internal static string Root{get{return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"HyperWatch-HostHelper","gateway-runtime-key");}}
        internal static string Acl(string path,bool directory)
        {
            FileSystemSecurity value=directory?(FileSystemSecurity)Directory.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Group|AccessControlSections.Access):File.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Group|AccessControlSections.Access);
            byte[] bytes=value.GetSecurityDescriptorBinaryForm();GatewayPathCustody.AssertPrivate(bytes,directory);if((new RawSecurityDescriptor(bytes,0).ControlFlags&ControlFlags.DiscretionaryAclProtected)==0)throw new OwnerFailure("GW_RUNTIME_KEY_ACL");return GatewayImportAttemptPlan.Hash(bytes);
        }
        internal static void Namespace(string name,int expected)
        {
            System.Collections.Generic.List<string> entries=new System.Collections.Generic.List<string>();
            foreach(string path in Directory.EnumerateFileSystemEntries(Root)){if(entries.Count==2)throw new OwnerFailure("GW_RUNTIME_KEY_NAMESPACE");entries.Add(Path.GetFileName(path));}
            GatewayRuntimeKeyNamespace.Assert(entries.ToArray(),name,expected);
        }
        internal static void Facts(SafeFileHandle handle,int maximum,bool empty)
        {WorkerNative.FileInformation f;if(!GatewayStageNative.GetFileInformationByHandle(handle,out f))throw new OwnerFailure("GW_RUNTIME_KEY_FILE");GatewayRetirementNativeFacts.File(f.Attributes,f.Links,((long)f.SizeHigh<<32)|f.SizeLow,maximum,empty);}
        internal static SafeFileHandle OpenRead(string path,uint share,bool directory)
        {SafeFileHandle h=GatewayStageNative.CreateFileW(path,directory?0x20080u:0x80020080u,share,IntPtr.Zero,3,directory?0x02200000u:0x08200000u,IntPtr.Zero);if(h.IsInvalid){h.Dispose();throw new OwnerFailure("GW_RUNTIME_KEY_OPEN");}return h;}
    }
    // OPEN_EXISTING only, no adoption/creation, no source-store callback and no
    // DPAPI. The producer must release its exclusive lock before cold readers.
    internal sealed class NativeRuntimeKeyReader : IDisposable
    {
        private readonly string name,path;private GatewayPathCustody ancestry;private SafeFileHandle directory,reservation,handle,freshDirectory,freshHandle;private FileStream file,freshStream;
        private string directoryId,directoryAcl,lockId,lockAcl,fileId,fileAcl;private bool begun,closed,blocked;
        internal NativeRuntimeKeyReader(GatewayCommittedRecord authenticated)
        {if(authenticated==null)throw new OwnerFailure("GW_RUNTIME_KEY_BINDING");string[] f=authenticated.Fields();name=f[0]+"."+f[20]+".key";path=Path.Combine(GatewayRuntimeKeyFiles.Root,name);GatewayPath.AssertAbsolute(path);}
        private void Open()
        {
            if(begun || closed)throw new OwnerFailure("GW_RUNTIME_KEY_USED");begun=true;new NativeOwnerPlatform().AssertHelper();
            ancestry=new GatewayPathCustody(GatewayRuntimeKeyFiles.Root,true,true);directory=GatewayRuntimeKeyFiles.OpenRead(GatewayRuntimeKeyFiles.Root,3,true);directoryId=GatewayStageNative.Identity(directory,true);directoryAcl=GatewayRuntimeKeyFiles.Acl(GatewayRuntimeKeyFiles.Root,true);
            reservation=GatewayRuntimeKeyFiles.OpenRead(Path.Combine(GatewayRuntimeKeyFiles.Root,GatewayRuntimeKeyFiles.LockName),0,false);lockId=GatewayStageNative.Identity(reservation,false);lockAcl=GatewayRuntimeKeyFiles.Acl(Path.Combine(GatewayRuntimeKeyFiles.Root,GatewayRuntimeKeyFiles.LockName),false);
            GatewayRuntimeKeyFiles.Namespace(name,2);handle=GatewayRuntimeKeyFiles.OpenRead(path,1,false);fileId=GatewayStageNative.Identity(handle,false);fileAcl=GatewayRuntimeKeyFiles.Acl(path,false);file=new FileStream(handle,FileAccess.Read,4096,false);Check();
        }
        private void Check()
        {
            if(closed || file==null || GatewayStageNative.Identity(directory,true)!=directoryId || GatewayStageNative.Identity(reservation,false)!=lockId || GatewayStageNative.Identity(handle,false)!=fileId || directoryAcl!=GatewayRuntimeKeyFiles.Acl(GatewayRuntimeKeyFiles.Root,true) || lockAcl!=GatewayRuntimeKeyFiles.Acl(Path.Combine(GatewayRuntimeKeyFiles.Root,GatewayRuntimeKeyFiles.LockName),false) || fileAcl!=GatewayRuntimeKeyFiles.Acl(path,false))throw new OwnerFailure("GW_RUNTIME_KEY_DRIFT");
            GatewayRuntimeKeyFiles.Facts(reservation,0,true);GatewayRuntimeKeyFiles.Facts(handle,GatewayInitializationKeyEnvelope.MaximumBytes,false);
            freshDirectory=GatewayRuntimeKeyFiles.OpenRead(GatewayRuntimeKeyFiles.Root,3,true);if(GatewayStageNative.Identity(freshDirectory,true)!=directoryId)throw new OwnerFailure("GW_RUNTIME_KEY_DIRECTORY");freshDirectory.Dispose();freshDirectory=null;GatewayRuntimeKeyFiles.Namespace(name,2);
        }
        internal GatewayRuntimeKeyEnvelope Capture()
        {
            if(blocked || closed)throw new OwnerFailure("GW_RUNTIME_KEY_CLOSED");
            try
            {
                new NativeOwnerPlatform().AssertHelper();if(!begun)Open();Check();byte[] bytes=GatewayPublicationFileWrite.Read(file,GatewayInitializationKeyEnvelope.MaximumBytes);
                freshHandle=GatewayRuntimeKeyFiles.OpenRead(path,1,false);if(GatewayStageNative.Identity(freshHandle,false)!=fileId)throw new OwnerFailure("GW_RUNTIME_KEY_DRIFT");
                freshStream=new FileStream(freshHandle,FileAccess.Read,4096,false);if(!GatewayImportAttemptLog.Equal(bytes,GatewayPublicationFileWrite.Read(freshStream,GatewayInitializationKeyEnvelope.MaximumBytes)))throw new OwnerFailure("GW_RUNTIME_KEY_READBACK");
                CloseFreshRead();Check();return GatewayRuntimeKeyEnvelope.Read(bytes);
            }
            catch{blocked=true;throw;}
        }
        private void CloseFreshRead(){if(freshStream!=null){freshStream.Dispose();freshStream=null;}if(freshHandle!=null){freshHandle.Dispose();freshHandle=null;}if(freshDirectory!=null){freshDirectory.Dispose();freshDirectory=null;}}
        public void Dispose(){if(closed)return;blocked=true;CloseFreshRead();if(file!=null){file.Dispose();file=null;}if(handle!=null){handle.Dispose();handle=null;}if(reservation!=null){reservation.Dispose();reservation=null;}if(directory!=null){directory.Dispose();directory=null;}if(ancestry!=null){ancestry.Dispose();ancestry=null;}closed=true;}
    }
    public sealed partial class OwnerContext
    {
        internal sealed partial class NativeImportSession
        {
            private GatewayRuntimeKeyCopy runtimeKeyCopy;
            internal void PreserveRuntimeKey()
            {
                using(ForwardWork())lock(admission)
                {
                    if(closed || current!=this || context==null || runtimeKeyCopy!=null || publicationCoordinator!=null)throw new OwnerFailure("GW_RUNTIME_KEY_SESSION");
                    lock(context.sync)
                    {
                        try
                        {
                            AssertInitialized();string generation=key.AssertPendingRecord(pending);byte[] encrypted=key.ReadEncryptedTransitionEnvelope(pending);
                            GatewayRuntimeKeyCopyPlan copy=new GatewayRuntimeKeyCopyPlan(pending,generation,encrypted);
                            // Constructor is pure; the retained copy owns its
                            // private backend before any file creation occurs.
                            runtimeKeyCopy=new GatewayRuntimeKeyCopy(copy,new RuntimeCopyBackend(this));runtimeKeyCopy.Prepare();runtimeKeyCopy.AssertReady();
                        }
                        catch(Exception failure){GatewayNativeEvidence.WriteFailure("runtime-key",failure);lifecycle.PreparationFailed();throw new NativeImportRecoveryRequired(this);}
                    }
                }
            }
            private void AssertRuntimeKeyCopied(){if(runtimeKeyCopy==null)throw new OwnerFailure("GW_RUNTIME_KEY_REQUIRED");runtimeKeyCopy.AssertReady();}
            private void CloseRuntimeKeyCopy(){if(runtimeKeyCopy!=null){runtimeKeyCopy.Dispose();runtimeKeyCopy=null;}}
            private sealed class RuntimeCopyBackend : IRuntimeKeyCopyBackend
            {
                private readonly NativeImportSession session;private GatewayPathCustody ancestry;private SafeFileHandle directory,reservation,handle,freshDirectory,freshHandle;private FileStream file,freshStream;private string path,name,directoryId,directoryAcl,lockId,lockAcl,fileId,fileAcl;private bool used,closed;
                internal RuntimeCopyBackend(NativeImportSession actual){session=actual;}
                public void AssertSource(GatewayRuntimeKeyCopyPlan plan)
                {
                    new NativeOwnerPlatform().AssertHelper();if(closed || current!=session || session.closed || session.context==null)throw new OwnerFailure("GW_RUNTIME_KEY_SESSION");session.AssertInitialized();plan.Source.Import.Assert(session.store.Read());
                    if(plan.Source.Generation!=session.key.AssertPendingRecord(session.pending) || !GatewayImportAttemptLog.Equal(session.key.ReadEncryptedTransitionEnvelope(session.pending),plan.Envelope.Bytes()))throw new OwnerFailure("GW_RUNTIME_KEY_SOURCE");
                    if(file!=null)Check();
                }
                private SafeFileHandle Create(string path,uint share)
                {
                    return GatewayStageNative.WithSecurity(false,delegate(WorkerNative.SecurityAttributes a){IntPtr p=Marshal.AllocHGlobal(a.Size);try{Marshal.StructureToPtr(a,p,false);session.CheckCore();SafeFileHandle h=GatewayStageNative.CreateFileW(path,0xc0020080,share,p,1,0x08200000,IntPtr.Zero);if(h.IsInvalid){h.Dispose();throw new OwnerFailure("GW_RUNTIME_KEY_CREATE_NEW");}return h;}finally{Marshal.FreeHGlobal(p);}});
                }
                public Stream CreateNew(GatewayRuntimeKeyCopyPlan plan)
                {
                    if(used || closed)throw new OwnerFailure("GW_RUNTIME_KEY_USED");used=true;session.CheckCore();AssertSource(plan);name=plan.Envelope.Name;path=Path.Combine(GatewayRuntimeKeyFiles.Root,name);GatewayPath.AssertAbsolute(path);
                    // The installed transaction must provision this private
                    // empty root. Existing files/locks are never overwritten.
                    ancestry=new GatewayPathCustody(GatewayRuntimeKeyFiles.Root,true,true);directory=GatewayRuntimeKeyFiles.OpenRead(GatewayRuntimeKeyFiles.Root,3,true);directoryId=GatewayStageNative.Identity(directory,true);directoryAcl=GatewayRuntimeKeyFiles.Acl(GatewayRuntimeKeyFiles.Root,true);GatewayRuntimeKeyFiles.Namespace(null,0);
                    reservation=Create(Path.Combine(GatewayRuntimeKeyFiles.Root,GatewayRuntimeKeyFiles.LockName),0);lockId=GatewayStageNative.Identity(reservation,false);lockAcl=GatewayRuntimeKeyFiles.Acl(Path.Combine(GatewayRuntimeKeyFiles.Root,GatewayRuntimeKeyFiles.LockName),false);GatewayRuntimeKeyFiles.Facts(reservation,0,true);GatewayRuntimeKeyFiles.Namespace(null,1);
                    handle=Create(path,1);fileId=GatewayStageNative.Identity(handle,false);fileAcl=GatewayRuntimeKeyFiles.Acl(path,false);GatewayRuntimeKeyFiles.Facts(handle,0,true);file=new FileStream(handle,FileAccess.ReadWrite,1,false);Check();session.CheckCore();return new GatewayInstallationStream(file,session.CheckCore);
                }
                private void Check()
                {
                    if(closed || file==null || GatewayStageNative.Identity(directory,true)!=directoryId || GatewayStageNative.Identity(reservation,false)!=lockId || GatewayStageNative.Identity(handle,false)!=fileId || directoryAcl!=GatewayRuntimeKeyFiles.Acl(GatewayRuntimeKeyFiles.Root,true) || lockAcl!=GatewayRuntimeKeyFiles.Acl(Path.Combine(GatewayRuntimeKeyFiles.Root,GatewayRuntimeKeyFiles.LockName),false) || fileAcl!=GatewayRuntimeKeyFiles.Acl(path,false))throw new OwnerFailure("GW_RUNTIME_KEY_DRIFT");
                    GatewayRuntimeKeyFiles.Facts(reservation,0,true);freshDirectory=GatewayRuntimeKeyFiles.OpenRead(GatewayRuntimeKeyFiles.Root,3,true);if(GatewayStageNative.Identity(freshDirectory,true)!=directoryId)throw new OwnerFailure("GW_RUNTIME_KEY_DIRECTORY");freshDirectory.Dispose();freshDirectory=null;GatewayRuntimeKeyFiles.Namespace(name,2);
                }
                public void Flush(){Check();session.CheckCore();file.Flush(true);Check();session.CheckCore();}
                public void Verify(GatewayRuntimeKeyCopyPlan plan,byte[] expected)
                {
                    Check();GatewayRuntimeKeyFiles.Facts(handle,GatewayInitializationKeyEnvelope.MaximumBytes,false);
                    freshHandle=GatewayRuntimeKeyFiles.OpenRead(path,3,false);if(GatewayStageNative.Identity(freshHandle,false)!=fileId || file.Length!=expected.Length)throw new OwnerFailure("GW_RUNTIME_KEY_DRIFT");
                    freshStream=new FileStream(freshHandle,FileAccess.Read,4096,false);if(!GatewayImportAttemptLog.Equal(expected,GatewayPublicationFileWrite.Read(freshStream,GatewayInitializationKeyEnvelope.MaximumBytes)))throw new OwnerFailure("GW_RUNTIME_KEY_READBACK");CloseFreshRead();
                    if(!GatewayImportAttemptLog.Equal(expected,plan.Envelope.Bytes()))throw new OwnerFailure("GW_RUNTIME_KEY_BINDING");Check();session.CheckCore();
                }
                private void CloseFreshRead(){if(freshStream!=null){freshStream.Dispose();freshStream=null;}if(freshHandle!=null){freshHandle.Dispose();freshHandle=null;}if(freshDirectory!=null){freshDirectory.Dispose();freshDirectory=null;}}
                public void Dispose(){if(closed)return;CloseFreshRead();if(file!=null){file.Dispose();file=null;}if(handle!=null){handle.Dispose();handle=null;}if(reservation!=null){reservation.Dispose();reservation=null;}if(directory!=null){directory.Dispose();directory=null;}if(ancestry!=null){ancestry.Dispose();ancestry=null;}closed=true;}
            }
        }
    }
    internal sealed partial class NativeRetirementBackend
    {
        private NativeRuntimeKeyReader runtimeKey;private GatewayCommittedRecord runtimeKeyWitness;private GatewayRecord runtimeKeyCurrent;
        private void RequireRuntimeKeyCopy(GatewayRetirementSnapshot actual)
        {
            GatewayCommittedRecord authenticated=GatewayRetirementPlan.AuthenticateWitness(actual.Witness,new NativeImportTransitionCrypto());
            if(runtimeKey==null){runtimeKeyWitness=authenticated;runtimeKeyCurrent=actual.Witness.Current;runtimeKey=new NativeRuntimeKeyReader(authenticated);}
            if(!GatewayImportAttemptLog.Equal(runtimeKeyWitness.Encode(),authenticated.Encode()) || !GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(runtimeKeyCurrent),GatewayRecordCodec.Encode(actual.Witness.Current)))throw new OwnerFailure("GW_RUNTIME_KEY_BINDING");
            CheckRuntimeKeyCopy();
        }
        private void CheckRuntimeKeyCopy(){if(runtimeKey==null || runtimeKeyWitness==null || runtimeKeyCurrent==null)throw new OwnerFailure("GW_RUNTIME_KEY_REQUIRED");runtimeKey.Capture().AssertHistoricalBinding(runtimeKeyWitness,runtimeKeyCurrent);}
        private void CloseRuntimeKeyReader(){if(runtimeKey!=null){runtimeKey.Dispose();runtimeKey=null;}}
    }
}
