# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Grant/revoke only the service-logon right for this run's newly-created SID.
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
public static class HyperWatchFixtureLogon {
 [StructLayout(LayoutKind.Sequential)] struct Obj {public int Length;public IntPtr Root,Name;public uint Attr;public IntPtr Descriptor,Qos;}
 [StructLayout(LayoutKind.Sequential)] struct Str {public ushort Length,MaximumLength;public IntPtr Buffer;}
 [DllImport("advapi32.dll")] static extern uint LsaOpenPolicy(IntPtr system,ref Obj obj,uint access,out IntPtr handle);
 [DllImport("advapi32.dll")] static extern uint LsaAddAccountRights(IntPtr policy,byte[] sid,Str[] rights,uint count);
 [DllImport("advapi32.dll")] static extern uint LsaRemoveAccountRights(IntPtr policy,byte[] sid,bool all,Str[] rights,uint count);
 [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr handle);
 [DllImport("advapi32.dll")] static extern uint LsaNtStatusToWinError(uint status);
 public static void Set(string value,bool grant) {
  var sid=new SecurityIdentifier(value);var bytes=new byte[sid.BinaryLength];sid.GetBinaryForm(bytes,0);
  var obj=new Obj();obj.Length=Marshal.SizeOf(obj);IntPtr policy;
  uint status=LsaOpenPolicy(IntPtr.Zero,ref obj,0x810,out policy);
  if(status!=0)throw new Win32Exception((int)LsaNtStatusToWinError(status));
  var text="SeServiceLogonRight";var str=new Str();str.Buffer=Marshal.StringToHGlobalUni(text);str.Length=(ushort)(text.Length*2);str.MaximumLength=(ushort)(str.Length+2);
  try {status=grant?LsaAddAccountRights(policy,bytes,new[]{str},1):LsaRemoveAccountRights(policy,bytes,false,new[]{str},1);if(status!=0)throw new Win32Exception((int)LsaNtStatusToWinError(status));}
  finally {Marshal.FreeHGlobal(str.Buffer);LsaClose(policy);}
 }
}
'@
