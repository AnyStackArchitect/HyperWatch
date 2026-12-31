// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Runtime.InteropServices;

namespace HyperWatch.GatewayOwner
{
    internal sealed partial class NativeGatewayStore
    {
        private bool installationAllocated,installationCreating;private GatewayPathCustody installationParent;private OwnerContext.NativeInstallation.Claim installationClaim;
        private NativeGatewayStore(string directory){path=Path.Combine(directory,"installation.state");installationAllocated=true;}
        internal static NativeGatewayStore AllocateForInstallation(OwnerContext.NativeInstallation.Claim claim)
        {if(claim==null)throw new OwnerFailure("GW_INSTALLATION_CLAIM");claim.AssertAllocatingStore();return new NativeGatewayStore(StateRoot);}
        internal void CreateForInstallation(OwnerContext.NativeInstallation.Claim claim,GatewayRecord initial)
        {
            if(claim==null)throw new OwnerFailure("GW_INSTALLATION_CLAIM");claim.AssertStore(this,initial);
            if(!installationAllocated || installationCreating || custody!=null || reservation!=null || closed || uncertain)throw new OwnerFailure("GW_INSTALLATION_STORE_USED");installationClaim=claim;installationCreating=true;BindCore(claim.Core);
            try
            {
                GatewayPublicationHold.AssertAbsent();NativeOwnerPlatform platform=new NativeOwnerPlatform();platform.AssertHelper();initial.Validate();
                if(initial.Revision!=0 || initial.Phase!="reserved" || initial.Pending!="" || initial.OwnerSid!="" || initial.MachineSid!=platform.MachineSid())throw new OwnerFailure("GW_STATE_INITIAL");
                installationParent=new GatewayPathCustody();installationParent.Acquire(Path.GetDirectoryName(StateRoot),true,true);claim.AssertStore(this,initial);
                byte[] bytes=DirectoryAcl().GetSecurityDescriptorBinaryForm();IntPtr descriptor=Marshal.AllocHGlobal(bytes.Length);
                try{Marshal.Copy(bytes,0,descriptor,bytes.Length);WorkerNative.SecurityAttributes attributes=new WorkerNative.SecurityAttributes{Size=Marshal.SizeOf(typeof(WorkerNative.SecurityAttributes)),Descriptor=descriptor};claim.FenceCreatingStore(this);OwnerNative.Check(CreateDirectoryW(StateRoot,ref attributes),"GW_STATE_CREATE_COLLISION");}
                finally{Marshal.FreeHGlobal(descriptor);}
                custody=new GatewayPathCustody();custody.Acquire(StateRoot,true,true);AssertNamespace(null);
                claim.FenceCreatingStore(this);reservation=new FileStream(Path.Combine(StateRoot,"installation.lock"),FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None);if(reservation.Length!=0)throw new OwnerFailure("GW_STATE_LOCK_CONTENT");
                claim.AssertStore(this,initial);Write(-1,initial);claim.AssertStore(this,initial);CloseInstallationCreationParent();installationAllocated=false;installationCreating=false;
            }
            catch{uncertain=true;installationCreating=false;throw;}
        }
        private void CloseInstallationCreationParent(){if(installationParent!=null){installationParent.Dispose();installationParent=null;}}
    }
}
