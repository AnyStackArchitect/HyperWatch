// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Runtime.InteropServices;
namespace HyperWatch.GatewayOwner
{
    internal interface IGatewayConfigurationResource
    {void Open();byte[] Read();void Close();}
    internal sealed class GatewayConfigurationResource : IDisposable
    {
        private readonly IGatewayConfigurationResource backend;private bool used,closed;
        internal GatewayConfigurationResource(IGatewayConfigurationResource actual){if(actual==null)throw new OwnerFailure("GW_CONFIG_IMAGE_RESOURCE");backend=actual;}
        internal byte[] ReadAndClose()
        {
            if(used || closed)throw new OwnerFailure("GW_CONFIG_IMAGE_RESOURCE_USED");used=true;backend.Open();byte[] bytes=backend.Read();
            if(bytes==null || bytes.Length<1 || bytes.Length>65536)throw new OwnerFailure("GW_CONFIG_IMAGE_RESOURCE");byte[] copy=(byte[])bytes.Clone();Dispose();return copy;
        }
        public void Dispose(){if(closed)return;backend.Close();closed=true;}
    }
    internal sealed class NativeGatewayConfigurationResource : IGatewayConfigurationResource
    {
        private readonly string image;private IntPtr module;private bool used;
        internal NativeGatewayConfigurationResource(string fixedImage){GatewayPath.AssertAbsolute(fixedImage);image=fixedImage;}
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]private static extern IntPtr LoadLibraryExW(string path,IntPtr file,uint flags);
        [DllImport("kernel32.dll",SetLastError=true)]private static extern bool FreeLibrary(IntPtr module);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]private static extern IntPtr FindResourceW(IntPtr module,IntPtr name,IntPtr type);
        [DllImport("kernel32.dll",SetLastError=true)]private static extern uint SizeofResource(IntPtr module,IntPtr resource);
        [DllImport("kernel32.dll",SetLastError=true)]private static extern IntPtr LoadResource(IntPtr module,IntPtr resource);
        [DllImport("kernel32.dll")]private static extern IntPtr LockResource(IntPtr resource);
        public void Open()
        {
            if(used)throw new OwnerFailure("GW_CONFIG_IMAGE_RESOURCE_USED");used=true;
            // DATAFILE|IMAGE_RESOURCE: resources only, no entrypoint/DllMain.
            module=LoadLibraryExW(image,IntPtr.Zero,0x22);if(module==IntPtr.Zero)throw new OwnerFailure("GW_CONFIG_IMAGE_RESOURCE");
        }
        public byte[] Read()
        {
            if(module==IntPtr.Zero)throw new OwnerFailure("GW_CONFIG_IMAGE_RESOURCE");IntPtr resource=FindResourceW(module,new IntPtr(1),new IntPtr(24));
            uint count=resource==IntPtr.Zero?0:SizeofResource(module,resource);if(count<1 || count>65536)throw new OwnerFailure("GW_CONFIG_IMAGE_RESOURCE");
            IntPtr loaded=LoadResource(module,resource),data=loaded==IntPtr.Zero?IntPtr.Zero:LockResource(loaded);if(data==IntPtr.Zero)throw new OwnerFailure("GW_CONFIG_IMAGE_RESOURCE");
            byte[] result=new byte[(int)count];Marshal.Copy(data,result,0,result.Length);return result;
        }
        public void Close()
        {
            if(module==IntPtr.Zero)return;if(!FreeLibrary(module))throw new OwnerFailure("GW_CONFIG_IMAGE_RESOURCE_CLOSE");module=IntPtr.Zero;
        }
    }
}
