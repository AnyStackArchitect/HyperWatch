// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    internal static class ProfileMapping
    {
        internal static RegistryKey Open(string sid)
        {
            using (RegistryKey machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            {
                ProfileAcl.AssertRegistryAncestor(machine.GetAccessControl().GetSecurityDescriptorBinaryForm(),false);
                RegistryKey current = machine;
                try
                {
                    foreach (string part in new string[] {"SOFTWARE", "Microsoft", "Windows NT", "CurrentVersion", "ProfileList", sid})
                    {
                        RegistryKey next = current.OpenSubKey(part, RegistryKeyPermissionCheck.ReadSubTree, RegistryRights.ReadKey);
                        if (current != machine) current.Dispose(); current = next;
                        if (current == null) throw new OwnerFailure("GW_OWNER_PROFILE_NOT_PREPARED");
                        byte[] descriptor=current.GetAccessControl().GetSecurityDescriptorBinaryForm();
                        if(part==sid)ProfileAcl.Assert(descriptor,ProfileAcl.Administrators(),0x500D0026);
                        else ProfileAcl.AssertRegistryAncestor(descriptor,part=="ProfileList");
                    }
                    RegistryKey result = current; current = null; return result;
                }
                finally { if (current != null && current != machine) current.Dispose(); }
            }
        }
        internal static void AssertValue(RegistryValueKind kind, object raw, string expected, byte[] acl)
        {
            string value = raw as string;
            if (kind != RegistryValueKind.ExpandString || value == null || value.IndexOf('%') >= 0 || !String.Equals(value, expected, StringComparison.OrdinalIgnoreCase))
                throw new OwnerFailure("GW_OWNER_PROFILE_MAPPING");
            ProfileAcl.Assert(acl, ProfileAcl.Administrators(), 0x500D0026);
        }
        internal static void Assert(RegistryKey mapping, string expected)
        {
            if (mapping == null) throw new OwnerFailure("GW_OWNER_PROFILE_MAPPING");
            AssertValue(mapping.GetValueKind("ProfileImagePath"), mapping.GetValue("ProfileImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames), expected,
                mapping.GetAccessControl().GetSecurityDescriptorBinaryForm());
        }
    }
    internal static class ProfileAcl
    {
        internal static void Assert(byte[] descriptor, HashSet<string> trusted, int dangerous)
        {AssertCore(descriptor,trusted,dangerous,false);}
        internal static void AssertRegistryAncestor(byte[] descriptor,bool controlsProfileLocation)
        {
            // A value-write permission on an ancestor cannot rewrite an
            // existing protected descendant. ProfileList itself controls the
            // profile location, so keep its value-write guard and the complete
            // mapped SID leaf guard. Never change shared Windows ACLs.
            AssertCore(descriptor,Administrators(),controlsProfileLocation?0x500D0026:0x100D0000,true);
        }
        private static void AssertCore(byte[] descriptor,HashSet<string> trusted,int dangerous,bool ancestorTemplate)
        {
            RawSecurityDescriptor raw;
            try { raw = new RawSecurityDescriptor(descriptor, 0); }
            catch { throw new OwnerFailure("GW_OWNER_PROFILE_DESCRIPTOR"); }
            if ((raw.ControlFlags & ControlFlags.DiscretionaryAclPresent) == 0 || raw.DiscretionaryAcl == null)
                throw new OwnerFailure("GW_OWNER_PROFILE_NULL_DACL");
            if (raw.Owner == null || !trusted.Contains(raw.Owner.Value)) throw new OwnerFailure("GW_OWNER_PROFILE_OWNER");
            foreach (GenericAce entry in raw.DiscretionaryAcl)
            {
                CommonAce ace = entry as CommonAce;
                if (ace == null || ace.IsCallback || (ace.AceQualifier != AceQualifier.AccessAllowed && ace.AceQualifier != AceQualifier.AccessDenied))
                    throw new OwnerFailure("GW_OWNER_PROFILE_ACE");
                // CREATOR OWNER is an inheritance placeholder, not a token
                // principal. Check each existing child and its concrete owner
                // separately; this exception never applies to mapped data.
                if(ancestorTemplate && ace.AceQualifier==AceQualifier.AccessAllowed && ace.SecurityIdentifier.Value=="S-1-3-0" &&
                   (ace.AceFlags&AceFlags.ContainerInherit)!=0)continue;
                if (ace.AceQualifier == AceQualifier.AccessAllowed && (ace.AceFlags & AceFlags.InheritOnly) == 0 && !trusted.Contains(ace.SecurityIdentifier.Value) && (ace.AccessMask & dangerous) != 0)
                    throw new OwnerFailure("GW_OWNER_PROFILE_ACL");
            }
        }
        internal static HashSet<string> Administrators()
        { return new HashSet<string>(new string[] { "S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" }); }
    }

    internal sealed class NativeProfileCustody : IProfileCustody
    {
        [StructLayout(LayoutKind.Sequential)] private struct FileIdentity
        {
            internal uint Attributes;
            internal System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
            internal uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileIdentity information);
        private sealed class Held : IDisposable
        {
            internal readonly string Path;
            internal readonly bool Directory;
            private readonly FileIdentity identity;
            private readonly SafeFileHandle handle;
            internal Held(string path, bool directory)
            {
                Path = path; Directory = directory;
                // READ_CONTROL/READ_ATTRIBUTES only; permit hive data I/O but
                // deny rename/delete while it is being validated and loaded.
                handle = CreateFileW(path, 0x20080, 3, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
                try
                {
                    OwnerNative.Check(!handle.IsInvalid && GetFileInformationByHandle(handle, out identity), "GW_OWNER_PROFILE_HANDLE");
                    Check();
                }
                catch { handle.Dispose(); throw; }
            }
            internal void Check()
            {
                FileIdentity now;
                OwnerNative.Check(!handle.IsClosed, "GW_OWNER_PROFILE_HANDLE");
                OwnerNative.Check(GetFileInformationByHandle(handle, out now), "GW_OWNER_PROFILE_HANDLE");
                if ((now.Attributes & 0x400) != 0 || ((now.Attributes & 0x10) != 0) != Directory || (!Directory && now.Links != 1) ||
                    now.Volume != identity.Volume || now.IndexHigh != identity.IndexHigh || now.IndexLow != identity.IndexLow ||
                    now.Created.dwHighDateTime != identity.Created.dwHighDateTime || now.Created.dwLowDateTime != identity.Created.dwLowDateTime)
                    throw new OwnerFailure("GW_OWNER_PROFILE_IDENTITY");
            }
            public void Dispose() { handle.Dispose(); }
        }
        private readonly List<Held> held = new List<Held>();
        private RegistryKey profileList;
        private string sid;
        private bool closed;
        public string Directory { get; private set; }

        private bool acquired;
        internal NativeProfileCustody(){}
        internal static NativeProfileCustody Open(string name,string sid,NativeToken token)
        {
            NativeProfileCustody result=new NativeProfileCustody();
            try{result.Acquire(name,sid,token);return result;}catch{result.Dispose();throw;}
        }
        // Read-only custody for closing an independently disabled owner. This
        // does not create a logon/profile, open an OwnerContext, or confer any
        // worker/admission permission. The removal caller must still prove
        // native account identity, no owner processes and an unloaded hive.
        internal static NativeProfileCustody OpenForRemoval(OwnerBinding owner)
        {
            NativeOwnerPlatform platform=new NativeOwnerPlatform();platform.AssertHelper();
            if(owner==null || new SecurityIdentifier(owner.OwnerSid).AccountDomainSid.Value!=platform.MachineSid() ||
               platform.ResolveLocalAccount(owner.AccountName)!=owner.OwnerSid)throw new OwnerFailure("GW_PROVISION_OWNER");
            NativeProfileCustody result=new NativeProfileCustody();
            try{result.AcquireMapped(owner.AccountName,owner.OwnerSid);return result;}catch{result.Dispose();throw;}
        }
        internal void Acquire(string name,string ownerSid,NativeToken token)
        {
            AcquireMapped(name,ownerSid);
            uint length=32768;StringBuilder actual=new StringBuilder((int)length);
            OwnerNative.Check(OwnerNative.GetUserProfileDirectoryW(token,actual,ref length),"GW_OWNER_PROFILE_NOT_PREPARED");
            if(!String.Equals(Directory,actual.ToString(),StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_OWNER_PROFILE_MAPPING");
        }
        private void AcquireMapped(string name,string ownerSid)
        {
            if(acquired || closed)throw new OwnerFailure("GW_OWNER_PROFILE_USED");acquired=true;sid=ownerSid;
            uint length = 32768; StringBuilder root = new StringBuilder((int)length);
            OwnerNative.Check(OwnerNative.GetProfilesDirectoryW(root, ref length), "GW_PROFILES_DIRECTORY");
            Directory = Path.Combine(Path.GetFullPath(root.ToString()), name);
            if (Directory.StartsWith("\\\\", StringComparison.Ordinal)) throw new OwnerFailure("GW_OWNER_PROFILE_PATH");
            // No profile creation/adoption is implicit in admission. A future
            // installer must prepare this exact SID mapping/hive safely first.
            profileList = ProfileMapping.Open(sid);
            CheckMapping();
            string path = Directory;
            List<string> paths = new List<string>();
            while (path != null) { paths.Add(path); DirectoryInfo parent = System.IO.Directory.GetParent(path); path = parent == null ? null : parent.FullName; }
            paths.Reverse();
            foreach (string ancestor in paths) held.Add(new Held(ancestor, true));
            held.Add(new Held(Path.Combine(Directory, "NTUSER.DAT"), false));
            Check();
        }

        private void CheckMapping()
        {
            if (closed) throw new OwnerFailure("GW_OWNER_PROFILE_MAPPING");
            ProfileMapping.Assert(profileList, Directory);
        }
        public void Check()
        {
            CheckMapping();
            new NativeOwnerPlatform().ValidateProfile(Directory, sid);
            foreach (Held entry in held)
            {
                entry.Check();
                if (!entry.Directory)
                {
                    HashSet<string> trusted = ProfileAcl.Administrators(); trusted.Add(sid);
                    FileSecurity acl = new FileInfo(entry.Path).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
                    ProfileAcl.Assert(acl.GetSecurityDescriptorBinaryForm(), trusted, 0x500D0116);
                }
            }
        }
        public void Dispose()
        {
            closed = true;
            for (int i = held.Count - 1; i >= 0; i--) held[i].Dispose();
            held.Clear();
            if (profileList != null) { profileList.Dispose(); profileList = null; }
        }
    }
}
