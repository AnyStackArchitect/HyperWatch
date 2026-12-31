// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
namespace HyperWatch.GatewayOwner
{
    public sealed partial class OwnerContext
    {
        internal sealed partial class NativeImportSession
        {
            private NativeConfigurationImage configurationImage;
            private void CloseConfigurationImage(){if(configurationImage!=null){configurationImage.Dispose();configurationImage=null;}}
            // A fixed package/read-only source capability. It is not command,
            // configure-intent, actor, stop or launch authority by itself.
            internal sealed class NativeConfigurationImage : IDisposable
            {
                private readonly NativeImportSession session;private GatewayPathCustody ancestry;
                private GatewayConfigurationResource resource;private ImageFile manifest,owner,helper;private GatewayConfigurationImageBinding binding;private bool ready,closed;
                private string root,application;private NativeConfigurationImage(NativeImportSession actual){session=actual;}
                internal static NativeConfigurationImage Acquire(NativeImportSession actual)
                {
                    lock(admission)
                    {
                        if(actual==null || current!=actual || actual.closed || actual.context==null || actual.configurationImage!=null)throw new OwnerFailure("GW_CONFIG_IMAGE_SESSION");
                        lock(actual.context.sync)
                        {
                            actual.AssertHardenedStorage();NativeConfigurationImage held=new NativeConfigurationImage(actual);actual.configurationImage=held;
                            try{held.Open();return held;}catch(Exception failure){GatewayNativeEvidence.WriteFailure("configuration-image",failure);actual.lifecycle.PreparationFailed();throw new NativeImportRecoveryRequired(actual);}
                        }
                    }
                }
                private void Open()
                {
                    new NativeOwnerPlatform().AssertHelper();session.AssertHardenedStorage();
                    string own=typeof(OwnerContext).Assembly.Location;GatewayPath.AssertAbsolute(own);string service=Path.GetDirectoryName(own),runtime=Path.GetDirectoryName(service);root=Path.GetDirectoryName(runtime);
                    if(!String.Equals(Path.GetFileName(own),"HyperWatch.GatewayOwner.dll",StringComparison.OrdinalIgnoreCase) || !String.Equals(Path.GetFileName(service),"service",StringComparison.OrdinalIgnoreCase) || !String.Equals(Path.GetFileName(runtime),"runtime",StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_CONFIG_IMAGE_LOCATION");
                    GatewayPath.AssertAbsolute(root);application=Path.Combine(service,"HyperWatch.GatewayConfigurationHelper.exe");GatewayPath.AssertAbsolute(application);
                    ancestry=new GatewayPathCustody(root,true,false);
                    manifest=new ImageFile(Path.Combine(root,"PACKAGE-MANIFEST.json"),1048576);manifest.Open();
                    binding=new GatewayConfigurationImageBinding(manifest.Read(),GatewayBuildIdentity.Current());
                    owner=new ImageFile(own,16777216);owner.Open();helper=new ImageFile(application,16777216);helper.Open();
                    if(owner.Length!=binding.OwnerBytes || helper.Length!=binding.HelperBytes || owner.Hash()!=binding.OwnerSha256 || helper.Hash()!=binding.HelperSha256)throw new OwnerFailure("GW_CONFIG_IMAGE_HASH");
                    GatewayBuildIdentity build=GatewayBuildIdentity.Current();
                    GatewayConfigurationImageMetadata.AssertAssembly(owner.Read(),"HyperWatch.GatewayOwner",true,build);
                    GatewayConfigurationImageMetadata.AssertAssembly(helper.Read(),"HyperWatch.GatewayConfigurationHelper",false,build);
                    helper.Check();resource=new GatewayConfigurationResource(new NativeGatewayConfigurationResource(application));GatewayConfigurationImageMetadata.AssertManifest(resource.ReadAndClose());helper.Check();
                    manifest.Check();owner.Check();helper.Check();ready=true;Check();
                }
                internal void AssertBinding(GatewayRecord record){Check();new GatewayImportAttemptPlan(session.pending).Assert(record);}
                internal string Application{get{Check();return application;}}
                internal void Check()
                {
                    if(!ready || closed)throw new OwnerFailure("GW_CONFIG_IMAGE_CLOSED");session.AssertHardenedStorage();manifest.Check();owner.Check();helper.Check();
                    if(owner.Length!=binding.OwnerBytes || helper.Length!=binding.HelperBytes)throw new OwnerFailure("GW_CONFIG_IMAGE_DRIFT");
                }
                public void Dispose()
                {if(closed)return;ready=false;if(resource!=null){resource.Dispose();resource=null;}if(helper!=null){helper.Dispose();helper=null;}if(owner!=null){owner.Dispose();owner=null;}if(manifest!=null){manifest.Dispose();manifest=null;}if(ancestry!=null){ancestry.Dispose();ancestry=null;}closed=true;}
                private sealed class ImageFile : IDisposable
                {
                    private readonly string path;private readonly int maximum;private GatewayPathCustody ancestry;private SafeFileHandle handle;private FileStream file;private string identity,acl;private bool opened,closed;
                    internal long Length{get;private set;}internal ImageFile(string fixedPath,int bound){path=fixedPath;maximum=bound;GatewayPath.AssertAbsolute(path);}
                    private byte[] Security(){return File.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Group|AccessControlSections.Access).GetSecurityDescriptorBinaryForm();}
                    internal void Open()
                    {
                        if(opened || closed)throw new OwnerFailure("GW_CONFIG_IMAGE_FILE_USED");opened=true;ancestry=new GatewayPathCustody(path,false,false);
                        handle=GatewayStageNative.CreateFileW(path,0x80020080,1,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
                        if(handle.IsInvalid)throw new OwnerFailure("GW_CONFIG_IMAGE_FILE_HANDLE");identity=GatewayStageNative.Identity(handle,false);
                        byte[] security=Security();ProfileAcl.Assert(security,ProfileAcl.Administrators(),unchecked((int)0x500D0156));acl=GatewayImportAttemptPlan.Hash(security);
                        file=new FileStream(handle,FileAccess.Read,65536,false);Length=file.Length;if(Length<1 || Length>maximum)throw new OwnerFailure("GW_CONFIG_IMAGE_FILE_BOUNDS");Check();
                    }
                    internal void Check()
                    {
                        if(closed || file==null || GatewayStageNative.Identity(handle,false)!=identity || file.Length!=Length || GatewayImportAttemptPlan.Hash(Security())!=acl)throw new OwnerFailure("GW_CONFIG_IMAGE_FILE_DRIFT");
                        using(SafeFileHandle fresh=GatewayStageNative.CreateFileW(path,0x20080,1,IntPtr.Zero,3,0x02200000,IntPtr.Zero))
                            if(fresh.IsInvalid || GatewayStageNative.Identity(fresh,false)!=identity)throw new OwnerFailure("GW_CONFIG_IMAGE_FILE_DRIFT");
                    }
                    internal byte[] Read()
                    {Check();byte[] bytes=new byte[(int)Length];file.Position=0;int offset=0;while(offset<bytes.Length){int n=file.Read(bytes,offset,bytes.Length-offset);if(n==0)throw new OwnerFailure("GW_CONFIG_IMAGE_FILE_READ");offset+=n;}if(file.ReadByte()!=-1)throw new OwnerFailure("GW_CONFIG_IMAGE_FILE_READ");Check();return bytes;}
                    internal string Hash(){Check();file.Position=0;string hash;using(SHA256 sha=SHA256.Create())hash=BitConverter.ToString(sha.ComputeHash(file)).Replace("-","").ToLowerInvariant();Check();return hash;}
                    public void Dispose(){if(closed)return;if(file!=null){file.Dispose();file=null;}if(handle!=null){handle.Dispose();handle=null;}if(ancestry!=null){ancestry.Dispose();ancestry=null;}closed=true;}
                }
            }
        }
    }
}
