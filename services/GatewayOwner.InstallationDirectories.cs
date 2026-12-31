// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.AccessControl;
using Microsoft.Win32.SafeHandles;
using System.Runtime.InteropServices;

namespace HyperWatch.GatewayOwner
{
    public sealed partial class OwnerContext
    {
        internal sealed partial class NativeInstallation
        {
            // The installation's claim, not a pathname/empty observation,
            // authorizes CREATE_NEW. Failed roots are preserved permanently.
            internal sealed class Directories:IDisposable
            {
                [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]private static extern uint GetFileAttributesW(string path);
                private sealed class DirectoryEvidence
                {
                    internal readonly string Path;internal SafeFileHandle Handle,Fresh;internal string Identity,Acl;internal bool Created;private IEnumerator<string> names;
                    internal DirectoryEvidence(string path){GatewayPath.AssertAbsolute(path);Path=path;}
                    internal void Pin()
                    {Handle=Open(Path);Identity=GatewayStageNative.Identity(Handle,true);Acl=Descriptor(Path);}
                    internal void Check()
                    {
                        if(Handle==null || Fresh!=null || GatewayStageNative.Identity(Handle,true)!=Identity || Descriptor(Path)!=Acl)throw new OwnerFailure("GW_INSTALLATION_DIRECTORY_DRIFT");
                        Fresh=Open(Path);if(GatewayStageNative.Identity(Fresh,true)!=Identity)throw new OwnerFailure("GW_INSTALLATION_DIRECTORY_DRIFT");Fresh.Dispose();Fresh=null;
                    }
                    internal void AssertEmpty(){if(names!=null)throw new OwnerFailure("GW_INSTALLATION_DIRECTORY_BLOCKED");names=Directory.EnumerateFileSystemEntries(Path).GetEnumerator();if(names.MoveNext())throw new OwnerFailure("GW_INSTALLATION_DIRECTORY_NOT_EMPTY");names.Dispose();names=null;}
                    internal void Close(){if(names!=null){names.Dispose();names=null;}if(Fresh!=null){Fresh.Dispose();Fresh=null;}if(Handle!=null){Handle.Dispose();Handle=null;}}
                    private static SafeFileHandle Open(string path)
                    {SafeFileHandle result=GatewayStageNative.CreateFileW(path,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);return result;}
                    private static string Descriptor(string path)
                    {byte[] bytes=Directory.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm();GatewayPathCustody.AssertPrivate(bytes,true);return GatewayImportAttemptPlan.Hash(bytes);}
                }
                private readonly GatewayBuildIdentity build;private readonly DirectoryEvidence parent;
                private readonly DirectoryEvidence[] stage,import;private GatewayPathCustody ancestry;private bool begun,imported,blocked,closed;
                internal Directories(GatewayBuildIdentity identity)
                {
                    if(identity==null)throw new OwnerFailure("GW_INSTALLATION_ARGUMENT");build=identity;
                    string root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"HyperWatch-HostHelper");parent=new DirectoryEvidence(root);
                    stage=new DirectoryEvidence[]{new DirectoryEvidence(Path.Combine(root,"gateway-bundles")),new DirectoryEvidence(Path.Combine(root,"gateway-staging"))};
                    List<DirectoryEvidence> entries=new List<DirectoryEvidence>();
                    foreach(string path in new string[]{NativeGatewayImportOriginBackend.Root,NativeGatewayImportAttemptBackend.Root,NativeInitializationKeyBackend.Root,NativeImportTransitionBackend.Root,GatewayPublicationHold.Root,NativeCommittedFiles.Root,NativeRetirementBackend.Root,GatewayRuntimeKeyFiles.Root,NativeGatewayVhdMountIntent.Root,Path.Combine(root,"gateway-import"),NativeWslOwnership.StorageRoot})entries.Add(new DirectoryEvidence(path));import=entries.ToArray();
                }
                private void Source()
                {new NativeOwnerPlatform().AssertHelper();GatewayBuildIdentity actual=GatewayBuildIdentity.Current();if(actual.Commit!=build.Commit || actual.Tree!=build.Tree || actual.SupervisorSha256!=build.SupervisorSha256)throw new OwnerFailure("GW_INSTALLATION_SOURCE");}
                internal void Preflight(Claim claim)
                {
                    if(claim==null)throw new OwnerFailure("GW_INSTALLATION_CLAIM");claim.AssertPreflight(this);Source();
                    List<string> paths=new List<string>{NativeGatewayStore.StateRoot};foreach(DirectoryEvidence entry in stage)paths.Add(entry.Path);foreach(DirectoryEvidence entry in import)paths.Add(entry.Path);
                    foreach(string path in paths){uint attributes=GetFileAttributesW(path);if(attributes!=UInt32.MaxValue)throw new OwnerFailure("GW_INSTALLATION_EXISTING_STATE");int error=Marshal.GetLastWin32Error();if(error!=2 && error!=3)throw new OwnerFailure("GW_INSTALLATION_STATE_UNKNOWN");}claim.AssertPreflight(this);
                }
                internal void CreateStageParents(Claim claim)
                {
                    if(claim==null)throw new OwnerFailure("GW_INSTALLATION_CLAIM");claim.AssertDirectories(this,false);
                    if(begun || blocked || closed)throw new OwnerFailure("GW_INSTALLATION_DIRECTORIES_USED");begun=true;
                    try{Source();ancestry=new GatewayPathCustody();ancestry.Acquire(parent.Path,true,true);parent.Pin();foreach(DirectoryEvidence entry in stage)Create(entry,claim,false);Check();}catch{blocked=true;throw;}
                }
                internal void CreateImportRoots(Claim claim)
                {
                    if(claim==null)throw new OwnerFailure("GW_INSTALLATION_CLAIM");claim.AssertDirectories(this,true);
                    if(!begun || blocked || closed)throw new OwnerFailure("GW_INSTALLATION_DIRECTORIES_USED");
                    try{Check();foreach(DirectoryEvidence entry in import)Create(entry,claim,true);Check();imported=true;}catch{blocked=true;throw;}
                }
                private void Create(DirectoryEvidence entry,Claim claim,bool importPhase)
                {
                    if(entry.Created || entry.Handle!=null)throw new OwnerFailure("GW_INSTALLATION_DIRECTORY_USED");claim.AssertDirectories(this,importPhase);Source();parent.Check();
                    GatewayStageNative.WithSecurity(true,delegate(WorkerNative.SecurityAttributes attributes){claim.FenceDirectories(this,importPhase);OwnerNative.Check(GatewayStageNative.CreateDirectoryW(entry.Path,ref attributes),"GW_INSTALLATION_DIRECTORY_CREATE_NEW");entry.Created=true;return true;});
                    entry.Pin();entry.AssertEmpty();entry.Check();
                    if(ReservationName(entry.Path)!=null)CreateReservation(entry,claim,importPhase);
                    claim.AssertDirectories(this,importPhase);
                }
                // Recovery readers only open existing reservations. Provision
                // these two empty files under the fresh installation claim;
                // an empty/missing recovery namespace never authorizes adoption.
                internal static string ReservationName(string path)
                {if(path==NativeCommittedFiles.Root)return ".committed.lock";if(path==NativeRetirementBackend.Root)return ".retirement.lock";return null;}
                private void CreateReservation(DirectoryEvidence entry,Claim claim,bool importPhase)
                {
                    if(claim==null)throw new OwnerFailure("GW_INSTALLATION_CLAIM");
                    string name=entry==null?null:ReservationName(entry.Path);if(name==null)throw new OwnerFailure("GW_INSTALLATION_RESERVATION");
                    claim.AssertDirectories(this,importPhase);Source();entry.Check();
                    string path=Path.Combine(entry.Path,name);
                    GatewayStageNative.WithSecurity(false,delegate(WorkerNative.SecurityAttributes attributes){
                        IntPtr security=Marshal.AllocHGlobal(attributes.Size);
                        try{
                            Marshal.StructureToPtr(attributes,security,false);claim.FenceDirectories(this,importPhase);
                            using(SafeFileHandle created=GatewayStageNative.CreateFileW(path,0x80020080,0,security,1,0x08200000,IntPtr.Zero)){
                                if(created.IsInvalid)throw new OwnerFailure("GW_INSTALLATION_RESERVATION_CREATE_NEW");
                                GatewayStageNative.Identity(created,false);WorkerNative.FileInformation facts;
                                OwnerNative.Check(GatewayStageNative.GetFileInformationByHandle(created,out facts),"GW_INSTALLATION_RESERVATION_INFORMATION");
                                if(facts.SizeHigh!=0 || facts.SizeLow!=0)throw new OwnerFailure("GW_INSTALLATION_RESERVATION_NOT_EMPTY");
                                NativeCommittedCustody.Acl(path,false);
                            }
                            return true;
                        }finally{Marshal.FreeHGlobal(security);}
                    });
                    entry.Check();claim.AssertDirectories(this,importPhase);
                }
                internal void Check()
                {
                    if(!begun || blocked || closed)throw new OwnerFailure("GW_INSTALLATION_DIRECTORIES_CLOSED");
                    try{Source();parent.Check();foreach(DirectoryEvidence entry in stage)if(entry.Created)entry.Check();foreach(DirectoryEvidence entry in import)if(entry.Created)entry.Check();}catch{blocked=true;throw;}
                }
                internal void AssertComplete(){if(!imported)throw new OwnerFailure("GW_INSTALLATION_DIRECTORIES_INCOMPLETE");foreach(DirectoryEvidence entry in stage)if(!entry.Created || entry.Handle==null)throw new OwnerFailure("GW_INSTALLATION_DIRECTORIES_INCOMPLETE");foreach(DirectoryEvidence entry in import)if(!entry.Created || entry.Handle==null)throw new OwnerFailure("GW_INSTALLATION_DIRECTORIES_INCOMPLETE");Check();}
                public void Dispose()
                {
                    if(closed)return;blocked=true;for(int i=import.Length-1;i>=0;i--)import[i].Close();for(int i=stage.Length-1;i>=0;i--)stage[i].Close();parent.Close();if(ancestry!=null){ancestry.Dispose();ancestry=null;}closed=true;
                }
            }
        }
    }
}
