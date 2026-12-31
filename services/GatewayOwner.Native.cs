// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

[assembly: AssemblyTitle("HyperWatch Gateway Owner")]
[assembly: AssemblyProduct("HyperWatch")]
[assembly: AssemblyVersion("1.3.9.0")]
[assembly: AssemblyFileVersion("1.3.9.0")]

namespace HyperWatch.GatewayOwner
{
    internal sealed class NativeToken : SafeHandleZeroOrMinusOneIsInvalid, IOwnerToken
    {
        internal NativeToken() : base(true) { }
        internal NativeToken(IntPtr value) : base(true) { SetHandle(value); }
        protected override bool ReleaseHandle() { return OwnerNative.CloseHandle(handle); }
    }

    internal static class OwnerNative
    {
        [DllImport("kernel32.dll",ExactSpelling=true)]
        internal static extern IntPtr GetCurrentProcess();
        internal delegate bool InformationQuery(IntPtr token, int kind, IntPtr buffer, int length, out int required);
        [StructLayout(LayoutKind.Sequential)] internal struct Luid { internal uint Low; internal int High; }
        [StructLayout(LayoutKind.Sequential)] internal struct TokenStatistics
        { internal Luid Id, Authentication; internal long Expiration; internal int Type, Impersonation; internal uint Charged, Available, Groups, Privileges; internal Luid Modified; }
        [StructLayout(LayoutKind.Sequential)] internal struct UnicodeString { internal ushort Length, MaximumLength; internal IntPtr Buffer; }
        [StructLayout(LayoutKind.Sequential)] internal struct LogonData
        { internal uint Size; internal Luid Id; internal UnicodeString User, Domain, Package; internal uint Type, Session; internal IntPtr Sid; }
        [StructLayout(LayoutKind.Sequential)] internal struct LsaAttributes
        { internal int Length; internal IntPtr Root, Name; internal uint Attributes; internal IntPtr Security, Quality; }
        [StructLayout(LayoutKind.Sequential)] internal struct DomainInfo { internal UnicodeString Name; internal IntPtr Sid; }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] internal struct ProfileInfo
        { internal int Size, Flags; internal string User, Path, DefaultPath, Server, PolicyPath; internal IntPtr Profile; }

        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool CloseHandle(IntPtr handle);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool LogonUserW(string user, string domain, IntPtr password, int type, int provider, out NativeToken token);
        [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CreateRestrictedToken(NativeToken token, uint flags, uint disableCount, IntPtr disable, uint deleteCount, IntPtr delete, uint restrictCount, IntPtr restrict, out NativeToken result);
        [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool DuplicateTokenEx(NativeToken token, uint access, IntPtr attributes, int level, int type, out NativeToken result);
        [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetTokenInformation(IntPtr token, int kind, IntPtr buffer, int length, out int required);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool LookupPrivilegeNameW(string system, ref Luid luid, StringBuilder name, ref int length);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool LookupPrivilegeValueW(string system, string name, out Luid luid);
        [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool OpenProcessToken(IntPtr process, uint access, out NativeToken token);
        [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool AdjustTokenPrivileges(NativeToken token, bool disableAll, IntPtr state, int previousLength, IntPtr previous, out int returned);
        [DllImport("userenv.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool LoadUserProfileW(NativeToken token, ref ProfileInfo profile);
        [DllImport("userenv.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool UnloadUserProfile(NativeToken token, IntPtr profile);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] internal static extern int RegOpenKeyExW(IntPtr key, string name, uint options, uint access, out IntPtr opened);
        [DllImport("advapi32.dll")] internal static extern int RegCloseKey(IntPtr key);
        [DllImport("userenv.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetUserProfileDirectoryW(NativeToken token, StringBuilder path, ref uint length);
        [DllImport("userenv.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetProfilesDirectoryW(StringBuilder path, ref uint length);
        [DllImport("advapi32.dll")] internal static extern uint LsaOpenPolicy(IntPtr system, ref LsaAttributes attributes, uint access, out IntPtr policy);
        [DllImport("advapi32.dll")] internal static extern uint LsaQueryInformationPolicy(IntPtr policy, int information, out IntPtr data);
        [DllImport("advapi32.dll")] internal static extern uint LsaFreeMemory(IntPtr memory);
        [DllImport("advapi32.dll")] internal static extern uint LsaClose(IntPtr policy);
        [DllImport("secur32.dll")] internal static extern uint LsaGetLogonSessionData(ref Luid id, out IntPtr data);
        [DllImport("secur32.dll")] internal static extern uint LsaFreeReturnBuffer(IntPtr memory);
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)] internal static extern int DsRoleGetPrimaryDomainInformation(string server, int level, out IntPtr data);
        [DllImport("netapi32.dll")] internal static extern void DsRoleFreeMemory(IntPtr data);

        internal static void Check(bool success, string code)
        { if (!success) throw new OwnerFailure(code); }

        internal static IntPtr Info(IntPtr token, int kind, out int length)
        { return Info(token, kind, out length, GetTokenInformation); }
        internal static IntPtr Info(IntPtr token, int kind, out int length, InformationQuery query)
        {
            query(token, kind, IntPtr.Zero, 0, out length);
            if (length < 4 || length > 1048576) throw new OwnerFailure("GW_TOKEN_INFORMATION_SIZE");
            IntPtr buffer = Marshal.AllocHGlobal(length);
            try { int returned; Check(query(token, kind, buffer, length, out returned) && returned >= 4 && returned <= length, "GW_TOKEN_INFORMATION"); length = returned; return buffer; }
            catch { Marshal.FreeHGlobal(buffer); throw; }
        }
        internal static int Integer(IntPtr token, int kind)
        { return Integer(token, kind, GetTokenInformation); }
        internal static int Integer(IntPtr token, int kind, InformationQuery query)
        {
            int length; IntPtr data = Info(token, kind, out length, query);
            try { if (length != 4) throw new OwnerFailure("GW_TOKEN_INTEGER_SIZE"); return Marshal.ReadInt32(data); }
            finally { Marshal.FreeHGlobal(data); }
        }

        internal static TokenStatistics Statistics(IntPtr token, InformationQuery query)
        {
            int length; IntPtr data = Info(token, 10, out length, query); TokenStatistics stats;
            try
            {
                if (length < Marshal.SizeOf(typeof(TokenStatistics))) throw new OwnerFailure("GW_TOKEN_STATISTICS_SIZE");
                stats = (TokenStatistics)Marshal.PtrToStructure(data, typeof(TokenStatistics));
            }
            finally { Marshal.FreeHGlobal(data); }
            return stats;
        }
        internal static int PrivilegeCount(IntPtr data, int length)
        {
            if (length < 4) throw new OwnerFailure("GW_TOKEN_PRIVILEGE_SIZE");
            int count = Marshal.ReadInt32(data);
            if (count < 0 || count > 256 || count > (length - 4) / 12) throw new OwnerFailure("GW_TOKEN_PRIVILEGE_SIZE");
            return count;
        }
        internal static string BoundedSid(IntPtr data, int length, IntPtr pointer, int minimumOffset)
        {
            long offset = pointer.ToInt64() - data.ToInt64();
            if (offset < minimumOffset || offset > length - 8) throw new OwnerFailure("GW_TOKEN_SID_BOUNDS");
            int start = checked((int)offset);
            int count = Marshal.ReadByte(data, start + 1);
            int bytes = 8 + count * 4;
            if (Marshal.ReadByte(data, start) != 1 || count > 15 || bytes > length - start) throw new OwnerFailure("GW_TOKEN_SID_BOUNDS");
            byte[] value = new byte[bytes]; Marshal.Copy(pointer, value, 0, bytes);
            return new SecurityIdentifier(value, 0).Value;
        }
        internal static void Groups(IntPtr data, int length, TokenFacts facts)
        {
            int header = IntPtr.Size, stride = IntPtr.Size == 8 ? 16 : 8;
            if (length < 4) throw new OwnerFailure("GW_TOKEN_GROUP_SIZE");
            int count = Marshal.ReadInt32(data);
            if (count < 0 || count > 4096 || (count > 0 && (length < header || count > (length - header) / stride))) throw new OwnerFailure("GW_TOKEN_GROUP_SIZE");
            int end = header + count * stride;
            facts.Groups = new string[count]; facts.GroupAttributes = new uint[count]; facts.LogonSid = null;
            for (int i = 0; i < count; i++)
            {
                int offset = header + i * stride;
                string sid = BoundedSid(data, length, Marshal.ReadIntPtr(data, offset), end);
                uint attributes = unchecked((uint)Marshal.ReadInt32(data, offset + IntPtr.Size));
                facts.Groups[i] = sid; facts.GroupAttributes[i] = attributes;
                if ((attributes & 0xC0000000) != 0)
                {
                    if ((attributes & 0xC0000000) != 0xC0000000 || facts.LogonSid != null) throw new OwnerFailure("GW_TOKEN_LOGON_GROUP");
                    facts.LogonSid = sid;
                }
            }
        }
        internal static void ConfirmLogonGroup(TokenFacts groups, TokenFacts logon)
        {
            if (logon.Groups.Length > 1 || (logon.Groups.Length == 1 && logon.LogonSid == null) || groups.LogonSid != logon.LogonSid)
                throw new OwnerFailure("GW_TOKEN_LOGON_BINDING");
            if (logon.Groups.Length == 1 && ((logon.GroupAttributes[0] & 4) == 0 || (logon.GroupAttributes[0] & 16) != 0))
                throw new OwnerFailure("GW_TOKEN_LOGON_BINDING");
        }
        internal static TokenFacts Measure(IntPtr token)
        {
            TokenStatistics stats = Statistics(token, GetTokenInformation);
            int length; IntPtr data;
            TokenFacts result = new TokenFacts();
            result.Type = stats.Type;
            result.Authentication = unchecked((uint)stats.Authentication.High).ToString("x8") + stats.Authentication.Low.ToString("x8");
            result.Session = Integer(token, 12); result.ElevationType = Integer(token, 18); result.Elevated = Integer(token, 20) != 0;
            using (WindowsIdentity identity = new WindowsIdentity(token))
            {
                result.Sid = identity.User.Value;
            }
            data = Info(token, 2, out length);
            try { Groups(data, length, result); }
            finally { Marshal.FreeHGlobal(data); }
            data = Info(token, 28, out length);
            try { TokenFacts logon = new TokenFacts(); Groups(data, length, logon); ConfirmLogonGroup(result, logon); }
            finally { Marshal.FreeHGlobal(data); }
            data = Info(token, 25, out length);
            try
            {
                if (length < IntPtr.Size + 4) throw new OwnerFailure("GW_TOKEN_INTEGRITY_SIZE");
                string sid = BoundedSid(data, length, Marshal.ReadIntPtr(data), IntPtr.Size + 4);
                if (!sid.StartsWith("S-1-16-", StringComparison.Ordinal) || !int.TryParse(sid.Substring(7), out result.Integrity)) throw new OwnerFailure("GW_TOKEN_INTEGRITY");
            }
            finally { Marshal.FreeHGlobal(data); }
            data = Info(token, 3, out length);
            try
            {
                int count = PrivilegeCount(data, length);
                List<string> privileges = new List<string>();
                for (int i = 0; i < count; i++)
                {
                    Luid luid = (Luid)Marshal.PtrToStructure(IntPtr.Add(data, 4 + i * 12), typeof(Luid));
                    StringBuilder name = new StringBuilder(256); int capacity = name.Capacity;
                    Check(LookupPrivilegeNameW(null, ref luid, name, ref capacity), "GW_TOKEN_PRIVILEGE_NAME");
                    privileges.Add(name.ToString());
                }
                result.Privileges = privileges.ToArray();
            }
            finally { Marshal.FreeHGlobal(data); }
            IntPtr session = IntPtr.Zero;
            try
            {
                if (LsaGetLogonSessionData(ref stats.Authentication, out session) != 0 || session == IntPtr.Zero) throw new OwnerFailure("GW_LOGON_SESSION");
                if (unchecked((uint)Marshal.ReadInt32(session)) < Marshal.SizeOf(typeof(LogonData))) throw new OwnerFailure("GW_LOGON_SESSION_SIZE");
                LogonData logon = (LogonData)Marshal.PtrToStructure(session, typeof(LogonData));
                if (logon.Id.Low != stats.Authentication.Low || logon.Id.High != stats.Authentication.High ||
                    logon.Sid == IntPtr.Zero || new SecurityIdentifier(logon.Sid).Value != result.Sid || logon.Session != result.Session)
                    throw new OwnerFailure("GW_LOGON_SESSION_BINDING");
                result.LogonType = checked((int)logon.Type);
            }
            finally { if (session != IntPtr.Zero) LsaFreeReturnBuffer(session); }
            return result;
        }
    }

    internal static class ProfilePrivileges
    {
        internal static volatile bool Poisoned;
        internal static readonly object Gate = new object();
        internal static void Run(Action action)
        { RunCore(action, new string[] { "SeBackupPrivilege", "SeRestorePrivilege" }); }
        internal static void RunProcessCreation(Action action)
        { RunCore(action, new string[] { "SeAssignPrimaryTokenPrivilege", "SeIncreaseQuotaPrivilege" }); }
        private static void RunCore(Action action, string[] names)
        {
            lock (Gate)
            {
                if (Poisoned) throw new OwnerFailure("GW_PROFILE_IMPERSONATION_UNCONFIRMED");
                using (WindowsIdentity prior = WindowsIdentity.GetCurrent(true))
                    if (prior != null) throw new OwnerFailure("GW_PROFILE_CALLER_IMPERSONATING");
                NativeToken processToken = null, scoped = null;
                IntPtr next = IntPtr.Zero;
                WindowsImpersonationContext context = null;
                try
                {
                    using (Process process = Process.GetCurrentProcess())
                        OwnerNative.Check(OwnerNative.OpenProcessToken(process.Handle, 0xA, out processToken), "GW_PROFILE_PRIVILEGE_TOKEN");
                    OwnerNative.Check(OwnerNative.DuplicateTokenEx(processToken, 0x2E, IntPtr.Zero, 2, 2, out scoped), "GW_PROFILE_SCOPED_TOKEN");
                    next = Marshal.AllocHGlobal(28);
                    Marshal.WriteInt32(next, 2);
                    for (int i = 0; i < 2; i++)
                    {
                        OwnerNative.Luid luid;
                        OwnerNative.Check(OwnerNative.LookupPrivilegeValueW(null, names[i], out luid), "GW_PROFILE_PRIVILEGE_LOOKUP");
                        Marshal.StructureToPtr(luid, IntPtr.Add(next, 4 + i * 12), false);
                        Marshal.WriteInt32(next, 12 + i * 12, 2);
                    }
                    int returned;
                    bool adjusted = OwnerNative.AdjustTokenPrivileges(scoped, false, next, 0, IntPtr.Zero, out returned);
                    OwnerNative.Check(adjusted && Marshal.GetLastWin32Error() == 0, "GW_PROFILE_PRIVILEGE_UNAVAILABLE");
                    // Adjust only this private duplicate. The process token and
                    // every other HostHelper thread keep their original privileges.
                    context = WindowsIdentity.Impersonate(scoped.DangerousGetHandle());
                    action();
                }
                finally
                {
                    try
                    {
                        if (context != null) context.Dispose();
                        using (WindowsIdentity after = WindowsIdentity.GetCurrent(true))
                            if (after != null) { Poisoned = true; throw new OwnerFailure("GW_PROFILE_IMPERSONATION_UNCONFIRMED"); }
                    }
                    catch { Poisoned = true; throw new OwnerFailure("GW_PROFILE_IMPERSONATION_UNCONFIRMED"); }
                    finally
                    {
                        if (next != IntPtr.Zero) Marshal.FreeHGlobal(next);
                        if (scoped != null) scoped.Dispose();
                        if (processToken != null) processToken.Dispose();
                    }
                }
            }
        }
    }
    internal sealed partial class NativeProfile : IOwnerProfile
    {
        private readonly NativeToken token;
        private IntPtr profile;
        public string Directory { get; private set; }
        internal NativeProfile(NativeToken held, IntPtr handle, string directory) { token = held; profile = handle; Directory = directory; }
        public void Unload()
        {
            if (profile == IntPtr.Zero) return;
            ProfilePrivileges.Run(delegate
            {
                OwnerNative.Check(OwnerNative.UnloadUserProfile(token, profile), "GW_OWNER_PROFILE_UNLOAD");
                profile = IntPtr.Zero;
            });
        }
    }

    internal sealed class NativeOwnerPlatform : IOwnerPlatform,IOwnerForwardFence
    {
        private readonly GatewayCoreLifetimeChannel.NativeClaim core;
        internal NativeOwnerPlatform(){}
        internal NativeOwnerPlatform(GatewayCoreLifetimeChannel.NativeClaim captured){if(captured==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");captured.Check();core=captured;}
        public void AssertForward(){if(core!=null)core.Check();}

        public void AssertHelper()
        {
            if (ProfilePrivileges.Poisoned) throw new OwnerFailure("GW_PROFILE_IMPERSONATION_UNCONFIRMED");
            if (IntPtr.Size != 8 || Environment.OSVersion.Platform != PlatformID.Win32NT) throw new OwnerFailure("GW_HELPER_PLATFORM");
            using (WindowsIdentity impersonated = WindowsIdentity.GetCurrent(true))
                if (impersonated != null) throw new OwnerFailure("GW_HELPER_IMPERSONATION");
            using (Process current = Process.GetCurrentProcess())
            {
                NativeToken processToken;
                OwnerNative.Check(OwnerNative.OpenProcessToken(current.Handle, 8, out processToken), "GW_HELPER_TOKEN");
                using (processToken)
                using (WindowsIdentity identity = new WindowsIdentity(processToken.DangerousGetHandle()))
                    if (identity.User.Value != "S-1-5-18" || current.SessionId != 0) throw new OwnerFailure("GW_HELPER_IDENTITY");
            }
        }
        public string MachineSid()
        {
            IntPtr role = IntPtr.Zero;
            try
            {
                if (OwnerNative.DsRoleGetPrimaryDomainInformation(null, 1, out role) != 0 || role == IntPtr.Zero || Marshal.ReadInt32(role) < 0 || Marshal.ReadInt32(role) > 3)
                    throw new OwnerFailure("GW_LOCAL_SAM_REQUIRED");
            }
            finally { if (role != IntPtr.Zero) OwnerNative.DsRoleFreeMemory(role); }
            OwnerNative.LsaAttributes attributes = new OwnerNative.LsaAttributes(); attributes.Length = Marshal.SizeOf(typeof(OwnerNative.LsaAttributes));
            IntPtr policy = IntPtr.Zero, info = IntPtr.Zero;
            try
            {
                if (OwnerNative.LsaOpenPolicy(IntPtr.Zero, ref attributes, 1, out policy) != 0 || policy == IntPtr.Zero || OwnerNative.LsaQueryInformationPolicy(policy, 5, out info) != 0 || info == IntPtr.Zero)
                    throw new OwnerFailure("GW_MACHINE_SID");
                OwnerNative.DomainInfo domain = (OwnerNative.DomainInfo)Marshal.PtrToStructure(info, typeof(OwnerNative.DomainInfo));
                string sid = new SecurityIdentifier(domain.Sid).Value;
                if (!System.Text.RegularExpressions.Regex.IsMatch(sid, "\\AS-1-5-21-(?:[0-9]+-){2}[0-9]+\\z")) throw new OwnerFailure("GW_MACHINE_SID");
                return sid;
            }
            finally { if (info != IntPtr.Zero) OwnerNative.LsaFreeMemory(info); if (policy != IntPtr.Zero) OwnerNative.LsaClose(policy); }
        }
        public string ResolveLocalAccount(string name)
        {
            try { return ((SecurityIdentifier)new NTAccount(Environment.MachineName, name).Translate(typeof(SecurityIdentifier))).Value; }
            catch { throw new OwnerFailure("GW_OWNER_ACCOUNT_LOOKUP"); }
        }
        public IOwnerToken BatchLogon(string name,SecureString password){return BatchLogonCore(name,password,null);}
        internal IOwnerToken BatchLogonForInstallation(string name,SecureString password,OwnerContext.NativeInstallation.Claim claim,NativeGatewayStore store)
        {if(claim==null)throw new OwnerFailure("GW_INSTALLATION_CLAIM");return BatchLogonCore(name,password,delegate{claim.FenceOwnerEffect(store);});}
        private IOwnerToken BatchLogonCore(string name,SecureString password,Action finalFence)
        {
            IntPtr clear = IntPtr.Zero; NativeToken token = null;
            try
            {
                AssertForward();clear = Marshal.SecureStringToGlobalAllocUnicode(password);
                if(finalFence!=null)finalFence();AssertForward();OwnerNative.Check(OwnerNative.LogonUserW(name, ".", clear, 4, 0, out token), "GW_OWNER_BATCH_LOGON");
                AssertForward();return token;
            }
            catch { if (token != null) token.Dispose(); throw; }
            finally { if (clear != IntPtr.Zero) Marshal.ZeroFreeGlobalAllocUnicode(clear); }
        }
        public IOwnerToken Restrict(IOwnerToken token)
        {
            NativeToken restricted = null;
            try
            {
                AssertForward();OwnerNative.Check(OwnerNative.CreateRestrictedToken((NativeToken)token, 1, 0, IntPtr.Zero, 0, IntPtr.Zero, 0, IntPtr.Zero, out restricted), "GW_OWNER_RESTRICT");
                AssertForward();return restricted;
            }
            catch { if (restricted != null) restricted.Dispose(); throw; }
        }
        public TokenFacts Measure(IOwnerToken token) { return OwnerNative.Measure(((NativeToken)token).DangerousGetHandle()); }
        public IProfileCustody PrepareProfile(string name, string sid, IOwnerToken token)
        { AssertForward();return NativeProfileCustody.Open(name, sid, (NativeToken)token); }
        public IOwnerProfile LoadProfile(string name, IOwnerToken token, IProfileCustody custody)
        {
            NativeToken actual = (NativeToken)token;
            OwnerNative.ProfileInfo profile = new OwnerNative.ProfileInfo(); profile.Size = Marshal.SizeOf(typeof(OwnerNative.ProfileInfo)); profile.Flags = 1; profile.User = name;
            NativeProfile result = null;
            try
            {
                custody.Check();
                ProfilePrivileges.Run(delegate {
                    AssertForward();OwnerNative.Check(OwnerNative.LoadUserProfileW(actual, ref profile), "GW_OWNER_PROFILE_LOAD");
                    result = new NativeProfile(actual, profile.Profile, custody.Directory);AssertForward();
                });
                uint length = 32768; StringBuilder directory = new StringBuilder((int)length);
                OwnerNative.Check(OwnerNative.GetUserProfileDirectoryW(actual, directory, ref length), "GW_OWNER_PROFILE_DIRECTORY");
                custody.Check();
                if (!String.Equals(directory.ToString(), custody.Directory, StringComparison.OrdinalIgnoreCase)) throw new OwnerFailure("GW_OWNER_PROFILE_DRIFT");
                // Keep the loaded object, so an error cannot lose its handle.
                result = new NativeProfile(actual, profile.Profile, directory.ToString());
                AssertForward();return result;
            }
            catch
            {
                if (result != null) throw new PartialProfileFailure(result);
                throw;
            }
        }
        // Releases one profile load that an earlier helper process left behind.
        // Windows counts loads and only a matching release or a restart of the
        // computer unloads the hive. The caller proves that nothing uses it.
        internal void ReleaseAbandonedProfile(IOwnerToken token, string sid)
        {
            if (Measure(token).Sid != sid) throw new OwnerFailure("GW_PROVISION_OWNER");
            ProfilePrivileges.Run(delegate
            {
                IntPtr hive; int status = OwnerNative.RegOpenKeyExW(new IntPtr(unchecked((int)0x80000003)), sid, 0, 0xF003F, out hive);
                if (status == 2) return;
                if (status != 0) throw new OwnerFailure("GW_PROVISION_PROFILE_LOADED");
                // Windows closes the handle together with the load it releases.
                if (!OwnerNative.UnloadUserProfile((NativeToken)token, hive)) { OwnerNative.RegCloseKey(hive); throw new OwnerFailure("GW_PROVISION_PROFILE_LOADED"); }
            });
        }
        public void ValidateProfile(string directory, string sid)
        {
            uint length = 32768; StringBuilder root = new StringBuilder((int)length);
            OwnerNative.Check(OwnerNative.GetProfilesDirectoryW(root, ref length), "GW_PROFILES_DIRECTORY");
            string full = Path.GetFullPath(directory).TrimEnd('\\');
            if (full.StartsWith("\\\\", StringComparison.Ordinal) || full != directory.TrimEnd('\\') ||
                !String.Equals(Path.GetDirectoryName(full), Path.GetFullPath(root.ToString()).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                throw new OwnerFailure("GW_OWNER_PROFILE_PATH");
            string current = full;
            while (current != null)
            {
                DirectoryInfo item = new DirectoryInfo(current);
                if (!item.Exists || (item.Attributes & FileAttributes.ReparsePoint) != 0) throw new OwnerFailure("GW_OWNER_PROFILE_REPARSE");
                DirectorySecurity security = item.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
                HashSet<string> trusted = new HashSet<string>(new string[] { "S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" });
                if (current == full) trusted.Add(sid);
                FileSystemRights dangerous = FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership | (FileSystemRights)0x10000000;
                if (current == full) dangerous |= FileSystemRights.Write | (FileSystemRights)0x40000000;
                ProfileAcl.Assert(security.GetSecurityDescriptorBinaryForm(), trusted, (int)dangerous);
                DirectoryInfo parent = item.Parent; current = parent == null ? null : parent.FullName;
            }
        }
    }
}
