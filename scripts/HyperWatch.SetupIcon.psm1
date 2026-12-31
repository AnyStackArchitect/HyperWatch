# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

function Assert-HyperWatchSetupIcon {
    param([Parameter(Mandatory=$true)][string]$ExecutablePath,[Parameter(Mandatory=$true)][string]$LogoPath)
    if(-not ('HyperWatchSetupIconResource' -as [type])){
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class HyperWatchSetupIconResource {
    private delegate bool ResourceName(IntPtr module,IntPtr type,IntPtr name,IntPtr parameter);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] private static extern IntPtr LoadLibraryEx(string path,IntPtr file,uint flags);
    [DllImport("kernel32.dll",SetLastError=true)] private static extern bool FreeLibrary(IntPtr module);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] private static extern bool EnumResourceNames(IntPtr module,IntPtr type,ResourceName callback,IntPtr parameter);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] private static extern IntPtr FindResource(IntPtr module,IntPtr name,IntPtr type);
    [DllImport("kernel32.dll",SetLastError=true)] private static extern IntPtr LoadResource(IntPtr module,IntPtr resource);
    [DllImport("kernel32.dll",SetLastError=true)] private static extern IntPtr LockResource(IntPtr resource);
    [DllImport("kernel32.dll",SetLastError=true)] private static extern uint SizeofResource(IntPtr module,IntPtr resource);
    private static byte[] Read(IntPtr module,IntPtr name,int type){
        IntPtr resource=FindResource(module,name,new IntPtr(type));
        if(resource==IntPtr.Zero) throw new InvalidOperationException("HyperWatch Setup Windows icon resource is missing.");
        uint size=SizeofResource(module,resource);
        if(size==0 || size>1048576) throw new InvalidOperationException("HyperWatch Setup Windows icon resource size is invalid.");
        IntPtr data=LockResource(LoadResource(module,resource));
        if(data==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        byte[] bytes=new byte[size];Marshal.Copy(data,bytes,0,bytes.Length);return bytes;
    }
    public static byte[] ReadIcon(string path){
        // Load only resource data: never execute the package being inspected.
        IntPtr module=LoadLibraryEx(path,IntPtr.Zero,0x22);
        if(module==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try{
            byte[] group=null;
            ResourceName callback=delegate(IntPtr m,IntPtr t,IntPtr name,IntPtr p){group=Read(m,name,14);return false;};
            EnumResourceNames(module,new IntPtr(14),callback,IntPtr.Zero);
            GC.KeepAlive(callback);
            if(group==null || group.Length!=20 || BitConverter.ToUInt16(group,2)!=1 || BitConverter.ToUInt16(group,4)!=1)
                throw new InvalidOperationException("HyperWatch Setup must embed its single reviewed Windows icon.");
            return Read(module,new IntPtr(BitConverter.ToUInt16(group,18)),3);
        }finally{FreeLibrary(module);}
    }
}
'@
    }
    $icon=[HyperWatchSetupIconResource]::ReadIcon([IO.Path]::GetFullPath($ExecutablePath))
    $logo=[IO.File]::ReadAllBytes([IO.Path]::GetFullPath($LogoPath))
    if([Convert]::ToBase64String($icon) -ne [Convert]::ToBase64String($logo)){
        throw 'HyperWatch Setup Windows icon does not match the reviewed HyperWatch logo.'
    }
}
Export-ModuleMember -Function Assert-HyperWatchSetupIcon
