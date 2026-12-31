// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace HyperWatch.GatewayOwner
{
    internal static class GatewayOwnerProcessQuiescence
    {
        // WSL can retire service-created owner processes after its quiet
        // running-distribution inventory becomes empty. Poll only observation;
        // never exempt a process, replay WSL commands, kill it or renew authority.
        internal static void Confirm(Action inspect,Func<long> clock,Action<int> pause,int maximum,Func<int> remainingAuthority=null)
        {
            if(inspect==null || clock==null || pause==null || maximum<1 || maximum>65000)throw new OwnerFailure("GW_PROVISION_PROCESS_DRAIN_ARGUMENT");
            long start=clock(),last=start;if(start<0)throw new OwnerFailure("GW_PROVISION_PROCESS_DRAIN_CLOCK");
            for(;;){
                if(remainingAuthority!=null && remainingAuthority()<=0)throw new OwnerFailure("GW_PROVISION_PROCESS_DRAIN_TIMEOUT");
                long now=clock();if(now<last)throw new OwnerFailure("GW_PROVISION_PROCESS_DRAIN_CLOCK");last=now;
                if(now-start>=maximum)throw new OwnerFailure("GW_PROVISION_PROCESS_DRAIN_TIMEOUT");
                bool absent=false;
                try{inspect();absent=true;}
                catch(OwnerFailure failure){if(failure.Message!="GW_PROVISION_PROCESS_RETAINED")throw;}
                int authorityRemaining=remainingAuthority==null?Int32.MaxValue:remainingAuthority();
                if(authorityRemaining<=0)throw new OwnerFailure("GW_PROVISION_PROCESS_DRAIN_TIMEOUT");
                now=clock();if(now<last)throw new OwnerFailure("GW_PROVISION_PROCESS_DRAIN_CLOCK");last=now;
                if(now-start>=maximum)throw new OwnerFailure("GW_PROVISION_PROCESS_DRAIN_TIMEOUT");
                if(absent)return;
                pause((int)Math.Min(authorityRemaining,Math.Min(100,maximum-(now-start))));
            }
        }
    }
    internal static class GatewayProfileCreationResult
    {
        internal static StringBuilder Buffer(string expected)
        {
            // The profile service's CreateProfile RPC boundary is MAX_PATH,
            // not the 32K capacity supported by GetProfilesDirectoryW.
            if(String.IsNullOrEmpty(expected) || expected.Length>=260)throw new OwnerFailure("GW_PROVISION_PROFILE_BOUNDS");
            return new StringBuilder(260);
        }
        internal static void Assert(int status,string actual,string expected)
        {
            // CreateProfile returns HRESULT directly; last-error state is not
            // its result. Preserve only that numeric code, never account data.
            if(status!=0)throw new OwnerFailure("GW_PROVISION_PROFILE_CREATE_HRESULT_"+unchecked((uint)status).ToString("X8",System.Globalization.CultureInfo.InvariantCulture));
            if(!String.Equals(actual,expected,StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_PROVISION_PROFILE_DRIFT");
        }
        internal static void Create(string expected,Func<StringBuilder,uint,int> create)
        {
            if(create==null)throw new OwnerFailure("GW_PROVISION_PROFILE_CREATE_CALLBACK");
            StringBuilder path=Buffer(expected);
            int status=create(path,(uint)path.Capacity);
            Assert(status,path.ToString(),expected);
        }
    }
    internal interface IAccountCreation
    {
        void AssertHelper();
        string MachineSid();
        void AssertFresh(string name);
        SecureString NewPassword();
        void CreateDisabled(string name, string installationId, SecureString password);
        string ResolveSid(string name);
        void AssertDisabled(string name);
        void SetAndVerifyRights(string sid);
        byte[] Protect(GatewayRecord record, SecureString password);
    }
    internal static partial class GatewayProvision
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] private struct User1
        { internal string Name; internal IntPtr Password; internal uint PasswordAge, Privilege; internal string Home, Comment; internal uint Flags; internal string Script; }
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)] private static extern uint NetUserAdd(string server, uint level, ref User1 user, out uint parameter);
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)] private static extern uint NetUserGetInfo(string server, string user, uint level, out IntPtr data);
        [DllImport("netapi32.dll")] private static extern uint NetApiBufferFree(IntPtr data);
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)] private static extern uint NetUserSetInfo(string server, string user, uint level, ref uint flags, out uint parameter);
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)] private static extern uint NetUserDel(string server, string user);
        [DllImport("userenv.dll", CharSet = CharSet.Unicode, ExactSpelling = true)] private static extern int CreateProfile(string sid, string user, StringBuilder path, uint length);
        [DllImport("userenv.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DeleteProfileW(string sid, string path, string computer);
        [DllImport("advapi32.dll")] private static extern uint LsaAddAccountRights(IntPtr policy, byte[] sid, OwnerNative.UnicodeString[] rights, uint count);
        [DllImport("advapi32.dll")] private static extern uint LsaEnumerateAccountRights(IntPtr policy, byte[] sid, out IntPtr rights, out uint count);
        [DllImport("advapi32.dll")] private static extern uint LsaRemoveAccountRights(IntPtr policy, byte[] sid, [MarshalAs(UnmanagedType.Bool)] bool all, IntPtr rights, uint count);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint pid);
        [DllImport("bcrypt.dll")] private static extern int BCryptGenRandom(IntPtr algorithm, IntPtr buffer, uint length, uint flags);
        internal static readonly string[] RequiredRights = {"SeBatchLogonRight", "SeDenyInteractiveLogonRight", "SeDenyRemoteInteractiveLogonRight", "SeDenyServiceLogonRight", "SeDenyNetworkLogonRight"};
        private const uint DisabledFlags = 0x00010203; // SCRIPT|ACCOUNTDISABLE|NORMAL_ACCOUNT|DONT_EXPIRE_PASSWD
        private const uint EnabledFlags = DisabledFlags & ~2u;
        private static uint Flags(string account, bool absent)
        {
            IntPtr data = IntPtr.Zero;
            try
            {
                uint status = NetUserGetInfo(null, account, 1, out data);
                if (absent) { if (status != 2221 || data != IntPtr.Zero) throw new OwnerFailure("GW_PROVISION_COLLISION"); return 0; }
                if (status != 0 || data == IntPtr.Zero) throw new OwnerFailure("GW_PROVISION_ACCOUNT_QUERY");
                return ((User1)Marshal.PtrToStructure(data, typeof(User1))).Flags;
            }
            finally { if (data != IntPtr.Zero) NetApiBufferFree(data); }
        }
        private static byte[] Sid(string value)
        { SecurityIdentifier sid = new SecurityIdentifier(value); byte[] bytes = new byte[sid.BinaryLength]; sid.GetBinaryForm(bytes, 0); return bytes; }
        private static void Rights(string sid,bool create,Action finalFence=null)
        {
            OwnerNative.LsaAttributes attributes = new OwnerNative.LsaAttributes(); attributes.Length = Marshal.SizeOf(typeof(OwnerNative.LsaAttributes));
            IntPtr policy = IntPtr.Zero, measured = IntPtr.Zero;
            List<IntPtr> allocated = new List<IntPtr>();
            try
            {
                // VIEW_LOCAL_INFORMATION|LOOKUP_NAMES plus CREATE_ACCOUNT only
                // during this installation-owned principal's initial setup.
                if (OwnerNative.LsaOpenPolicy(IntPtr.Zero, ref attributes, create ? 0x811u : 0x801u, out policy) != 0 || policy == IntPtr.Zero)
                    throw new OwnerFailure("GW_PROVISION_POLICY");
                if (create)
                {
                    OwnerNative.UnicodeString[] rights = new OwnerNative.UnicodeString[RequiredRights.Length];
                    for (int i = 0; i < rights.Length; i++)
                    {
                        IntPtr text = Marshal.StringToHGlobalUni(RequiredRights[i]); allocated.Add(text);
                        rights[i].Buffer = text; rights[i].Length = checked((ushort)(RequiredRights[i].Length * 2)); rights[i].MaximumLength = checked((ushort)(rights[i].Length + 2));
                    }
                    byte[] ownedSid=Sid(sid);if(finalFence!=null)finalFence();if (LsaAddAccountRights(policy, ownedSid, rights, (uint)rights.Length) != 0) throw new OwnerFailure("GW_PROVISION_RIGHTS");
                }
                uint count;
                if (LsaEnumerateAccountRights(policy, Sid(sid), out measured, out count) != 0 || count != RequiredRights.Length || measured == IntPtr.Zero)
                    throw new OwnerFailure("GW_PROVISION_RIGHTS");
                HashSet<string> actual = new HashSet<string>(StringComparer.Ordinal);
                for (int i = 0; i < count; i++)
                {
                    OwnerNative.UnicodeString right = (OwnerNative.UnicodeString)Marshal.PtrToStructure(IntPtr.Add(measured, i * Marshal.SizeOf(typeof(OwnerNative.UnicodeString))), typeof(OwnerNative.UnicodeString));
                    if (right.Buffer == IntPtr.Zero || right.Length == 0 || right.Length > 256 || (right.Length & 1) != 0 || right.MaximumLength < right.Length)
                        throw new OwnerFailure("GW_PROVISION_RIGHTS");
                    if (!actual.Add(Marshal.PtrToStringUni(right.Buffer, right.Length / 2))) throw new OwnerFailure("GW_PROVISION_RIGHTS");
                }
                if (!actual.SetEquals(RequiredRights)) throw new OwnerFailure("GW_PROVISION_RIGHTS");
            }
            finally
            {
                foreach (IntPtr pointer in allocated) Marshal.FreeHGlobal(pointer);
                if (measured != IntPtr.Zero) OwnerNative.LsaFreeMemory(measured);
                if (policy != IntPtr.Zero) OwnerNative.LsaClose(policy);
            }
        }
        private static SecureString NewPassword()
        {
            const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            IntPtr bytes = Marshal.AllocHGlobal(64); SecureString password = new SecureString();
            try
            {
                if (BCryptGenRandom(IntPtr.Zero, bytes, 64, 2) != 0) throw new OwnerFailure("GW_PROVISION_RANDOM");
                for (int i = 0; i < 64; i++) password.AppendChar(alphabet[Marshal.ReadByte(bytes, i) & 63]);
                foreach (char value in new char[] {'a','Z','9','!'}) password.AppendChar(value);
                password.MakeReadOnly(); return password;
            }
            catch { password.Dispose(); throw; }
            finally { for (int i = 0; i < 64; i++) Marshal.WriteByte(bytes, i, 0); Marshal.FreeHGlobal(bytes); }
        }
        internal static void AssertNoOwnerProcesses(string sid)
        {
            // Also used from the worker recovery thread. No context/admission
            // lock may be acquired while its caller joins that thread.
            new NativeOwnerPlatform().AssertHelper();
            foreach (Process process in Process.GetProcesses())
            {
                IntPtr handle = IntPtr.Zero; NativeToken token = null;
                try
                {
                    // The two kernel pseudo-processes have no user token.
                    if (process.Id == 0 || process.Id == 4) continue;
                    handle = OpenProcess(0x1000, false, (uint)process.Id);
                    if (handle == IntPtr.Zero)
                    {
                        // A vanished process is harmless; access denied or an
                        // unknown exit is never interpreted as a different SID.
                        if (Marshal.GetLastWin32Error() == 87) continue;
                        throw new OwnerFailure("GW_PROVISION_PROCESS_UNKNOWN");
                    }
                    if (!OwnerNative.OpenProcessToken(handle, 8, out token)) throw new OwnerFailure("GW_PROVISION_PROCESS_UNKNOWN");
                    using (WindowsIdentity identity = new WindowsIdentity(token.DangerousGetHandle()))
                        if (identity.User.Value == sid) throw new OwnerFailure("GW_PROVISION_PROCESS_RETAINED");
                }
                finally { if (token != null) token.Dispose(); if (handle != IntPtr.Zero) OwnerNative.CloseHandle(handle); process.Dispose(); }
            }
        }
        internal static void WaitForNoOwnerProcesses(string sid,Func<int> remainingAuthority=null)
        {
            Stopwatch clock=Stopwatch.StartNew();
            GatewayOwnerProcessQuiescence.Confirm(delegate{AssertNoOwnerProcesses(sid);},delegate{return clock.ElapsedMilliseconds;},System.Threading.Thread.Sleep,65000,remainingAuthority);
        }
        private static void RemoveRights(string sid,bool mayBeAbsent=false)
        {
            OwnerNative.LsaAttributes attributes = new OwnerNative.LsaAttributes(); attributes.Length = Marshal.SizeOf(typeof(OwnerNative.LsaAttributes));
            IntPtr policy = IntPtr.Zero, rights = IntPtr.Zero;
            try
            {
                if (OwnerNative.LsaOpenPolicy(IntPtr.Zero, ref attributes, 0x801, out policy) != 0 || policy == IntPtr.Zero) throw new OwnerFailure("GW_PROVISION_RIGHTS_REMOVE");
                uint removed = LsaRemoveAccountRights(policy, Sid(sid), true, IntPtr.Zero, 0);
                if (removed != 0 && !(mayBeAbsent && removed == 0xC0000034u)) throw new OwnerFailure("GW_PROVISION_RIGHTS_REMOVE");
                uint count; uint status = LsaEnumerateAccountRights(policy, Sid(sid), out rights, out count);
                if (status != 0xC0000034u || rights != IntPtr.Zero || count != 0) throw new OwnerFailure("GW_PROVISION_RIGHTS_REMOVE");
            }
            finally { if (rights != IntPtr.Zero) OwnerNative.LsaFreeMemory(rights); if (policy != IntPtr.Zero) OwnerNative.LsaClose(policy); }
        }
        private sealed class NativeAccountCreation : IAccountCreation
        {
            private readonly Action finalFence;internal NativeAccountCreation():this(null){}internal NativeAccountCreation(Action fence){finalFence=fence;}
            public void AssertHelper() { new NativeOwnerPlatform().AssertHelper(); }
            public string MachineSid() { return new NativeOwnerPlatform().MachineSid(); }
            public void AssertFresh(string name) { Flags(name, true); }
            public SecureString NewPassword() { if(finalFence!=null)finalFence();SecureString result=GatewayProvision.NewPassword();try{if(finalFence!=null)finalFence();return result;}catch{result.Dispose();throw;} }
            public string ResolveSid(string name) { return new NativeOwnerPlatform().ResolveLocalAccount(name); }
            public void AssertDisabled(string name) { if (Flags(name, false) != DisabledFlags) throw new OwnerFailure("GW_PROVISION_OWNER"); }
            public void SetAndVerifyRights(string sid) { Rights(sid,true,finalFence); }
            public byte[] Protect(GatewayRecord record, SecureString password) { return GatewayCredential.Protect(record, password, finalFence); }
            public void CreateDisabled(string name, string installationId, SecureString password)
            {
                IntPtr clear = IntPtr.Zero;
                try
                {
                    clear = Marshal.SecureStringToGlobalAllocUnicode(password);
                    User1 user = new User1(); user.Name = name; user.Password = clear; user.Privilege = 1;
                    user.Comment = "HyperWatch gateway " + installationId; user.Flags = DisabledFlags;
                    uint parameter;
                    if(finalFence!=null)finalFence();if (NetUserAdd(null, 1, ref user, out parameter) != 0) throw new OwnerFailure("GW_PROVISION_CREATE");
                }
                finally { if (clear != IntPtr.Zero) Marshal.ZeroFreeGlobalAllocUnicode(clear); }
            }
        }
        internal static void CreateOwner(GatewayRecord result) { CreateOwner(result, new NativeAccountCreation()); }
        internal static void CreateOwner(GatewayRecord result, IAccountCreation platform)
        {
            platform.AssertHelper(); result.Validate();
            if (result.Pending != "create-owner" || result.Phase != "reserved" || result.OwnerSid != "" || result.MachineSid != platform.MachineSid())
                throw new OwnerFailure("GW_PROVISION_INTENT");
            platform.AssertFresh(result.AccountName);
            using (SecureString password = platform.NewPassword())
            {
                if (password == null || password.Length < 32 || password.Length > 256) throw new OwnerFailure("GW_PROVISION_SECRET");
                platform.CreateDisabled(result.AccountName, result.InstallationId, password);
                result.OwnerSid = platform.ResolveSid(result.AccountName); result.Binding();
                if (new SecurityIdentifier(result.OwnerSid).AccountDomainSid.Value != result.MachineSid) throw new OwnerFailure("GW_PROVISION_OWNER");
                platform.AssertDisabled(result.AccountName);
                platform.SetAndVerifyRights(result.OwnerSid);
                result.Credential = platform.Protect(result, password);
                if (result.Credential == null || result.Credential.Length == 0 || result.Credential.Length > 16384) throw new OwnerFailure("GW_PROVISION_SECRET");
                platform.AssertDisabled(result.AccountName);
                // Remain disabled until SID+cipher are durably committed by
                // GatewayLifecycle before its separate enable-owner intent.
            }
        }
        internal static void AssertOwner(GatewayRecord record)
        {
            NativeOwnerPlatform platform = new NativeOwnerPlatform(); platform.AssertHelper(); record.Validate();
            uint expected = record.Phase == "owner-disabled" ? DisabledFlags : EnabledFlags;
            if (platform.MachineSid() != record.MachineSid || platform.ResolveLocalAccount(record.AccountName) != record.OwnerSid || Flags(record.AccountName, false) != expected)
                throw new OwnerFailure("GW_PROVISION_OWNER");
            Rights(record.OwnerSid, false);
        }
        internal static void EnableOwner(GatewayRecord record)
        {
            AssertOwner(record);
            if (record.Pending != "enable-owner" || record.Phase != "owner-disabled") throw new OwnerFailure("GW_PROVISION_INTENT");
            using (SecureString password = GatewayCredential.Unprotect(record))
            {
                uint flags = EnabledFlags, parameter;
                if (NetUserSetInfo(null, record.AccountName, 1008, ref flags, out parameter) != 0 || Flags(record.AccountName, false) != EnabledFlags)
                    throw new OwnerFailure("GW_PROVISION_ENABLE");
                NativeOwnerPlatform platform = new NativeOwnerPlatform();
                using (IOwnerToken token = platform.BatchLogon(record.AccountName, password))
                    OwnerPolicy.Assert(record.Binding(), record.MachineSid, platform.Measure(token), false);
            }
        }
        internal static void PrepareProfile(GatewayRecord result)
        {
            AssertOwner(result);
            if (result.Pending != "prepare-profile" || result.Phase != "owner" || result.Profile != "") throw new OwnerFailure("GW_PROVISION_INTENT");
            StringBuilder profiles = new StringBuilder(32768); uint size = (uint)profiles.Capacity;
            OwnerNative.Check(OwnerNative.GetProfilesDirectoryW(profiles, ref size), "GW_PROVISION_PROFILES");
            string expected = Path.Combine(profiles.ToString(), result.AccountName); GatewayPath.AssertAbsolute(expected);
            using (new GatewayPathCustody(profiles.ToString(), true, false))
            using (RegistryKey mapping = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\" + result.OwnerSid, false))
            {
                if (mapping != null || Directory.Exists(expected) || File.Exists(expected)) throw new OwnerFailure("GW_PROVISION_PROFILE_COLLISION");
                CreateExactProfile(result.OwnerSid,result.AccountName,expected,null);
            }
            NativeOwnerPlatform platform = new NativeOwnerPlatform();
            using (SecureString password = GatewayCredential.Unprotect(result))
            using (IOwnerToken token = platform.BatchLogon(result.AccountName, password))
            {
                OwnerPolicy.Assert(result.Binding(), result.MachineSid, platform.Measure(token), false);
                using (IProfileCustody profile = platform.PrepareProfile(result.AccountName, result.OwnerSid, token))
                {
                    profile.Check(); if (!String.Equals(profile.Directory, expected, StringComparison.OrdinalIgnoreCase)) throw new OwnerFailure("GW_PROVISION_PROFILE_DRIFT");
                    OwnerConfigLease.Create(new NativeOwnerConfigCreation(expected,result.OwnerSid),result.OwnerSid);profile.Check();
                }
            }
            result.Profile = expected;
        }
        private static void CreateExactProfile(string sid,string account,string expected,Action fence)
        {
            GatewayProfileCreationResult.Create(expected,delegate(StringBuilder path,uint capacity){
                if(fence!=null)fence();
                return CreateProfile(sid,account,path,capacity);
            });
        }
        // Account deletion is deliberately separate from profile/storage
        // deletion. The lifecycle must first prove owned distro removal and
        // stop all owner clients; uncertainty retains the account/credential.
        internal static void RemoveOwner(GatewayRecord record)
        {
            using (OwnerContext.ReserveTeardown()) RemoveOwnerCore(record);
        }
        internal static void RemoveOwner(GatewayRecord record,OwnerContext.NativeInitializedRollback claim)
        {
            if(claim==null)throw new OwnerFailure("GW_INITIALIZED_ROLLBACK_NATIVE_CLAIM");claim.AssertOwnerRemoval(record);
            using(OwnerContext.ReserveTeardown())RemoveOwnerCore(record,claim);
        }
        internal static void AssertRemovalFlags(uint flags)
        {if(flags!=EnabledFlags && flags!=DisabledFlags)throw new OwnerFailure("GW_PROVISION_OWNER");}
        private static void AssertRemovalOwner(GatewayRecord record)
        {
            NativeOwnerPlatform platform=new NativeOwnerPlatform();platform.AssertHelper();record.Validate();
            if(platform.MachineSid()!=record.MachineSid || platform.ResolveLocalAccount(record.AccountName)!=record.OwnerSid)throw new OwnerFailure("GW_PROVISION_OWNER");
            AssertRemovalFlags(Flags(record.AccountName,false));Rights(record.OwnerSid,false);
        }
        private static bool HiveLoaded(string sid)
        { using (RegistryKey hive = Registry.Users.OpenSubKey(sid, false)) return hive != null; }
        // One crashed helper leaves one load. The bound only stops a loop that
        // makes no progress; it is not a number Windows defines.
        internal const int MaximumAbandonedLoads = 16;
        internal static void ReleaseAbandonedLoads(Func<bool> loaded, Action release)
        {
            if (loaded == null || release == null) throw new OwnerFailure("GW_PROVISION_REMOVE_AUTHORITY");
            for (int count = 0; loaded(); count++)
            { if (count == MaximumAbandonedLoads) throw new OwnerFailure("GW_PROVISION_PROFILE_LOADED"); release(); }
        }
        // This helper holds no context, the account runs no process and its
        // profile is deleted next. Any load that is left belongs to a helper
        // that ended without closing it, and would last until Windows restarts.
        private static void ReleaseAbandonedProfile(GatewayRecord record)
        {
            // A disabled account cannot log on, and the release needs its token.
            if (record.Profile == "" || Flags(record.AccountName, false) == DisabledFlags) throw new OwnerFailure("GW_PROVISION_PROFILE_LOADED");
            OwnerContext.AssertNoOwnerContext(); AssertNoOwnerProcesses(record.OwnerSid);
            NativeOwnerPlatform platform = new NativeOwnerPlatform();
            using (SecureString password = GatewayCredential.Unprotect(record))
            using (IOwnerToken token = platform.BatchLogon(record.AccountName, password))
                ReleaseAbandonedLoads(delegate { return HiveLoaded(record.OwnerSid); }, delegate { AssertNoOwnerProcesses(record.OwnerSid); platform.ReleaseAbandonedProfile(token, record.OwnerSid); });
        }
        private static void RemoveOwnerCore(GatewayRecord record,OwnerContext.NativeInitializedRollback initialized=null)
        {
            new NativeOwnerPlatform().AssertHelper();record.Validate();
            if (record.Pending != "remove-owner" || record.PossiblyRunning || record.Registration != "" || record.Storage != "")
                throw new OwnerFailure("GW_PROVISION_REMOVE_AUTHORITY");
            // A failed removal may already have disabled this exact owner.
            // Accept that closing state only here; ordinary owner/start
            // admission still requires its original enabled flags.
            AssertRemovalOwner(record);
            // Profile unloading and job/client closure must have completed
            // first. Do not delete a loaded hive, or infer absence from errors.
            if (HiveLoaded(record.OwnerSid)) ReleaseAbandonedProfile(record);
            ProfileRemovalCustody preparedRemoval = null;
            try
            {
                if (record.Profile != "")
                {
                    NativeOwnerPlatform platform = new NativeOwnerPlatform();
                    using (SecureString password = GatewayCredential.Unprotect(record))
                    {
                        IOwnerToken token=null;
                        try{
                            bool alreadyDisabled=Flags(record.AccountName,false)==DisabledFlags;
                            if(alreadyDisabled){OwnerContext.AssertNoOwnerContext();AssertNoOwnerProcesses(record.OwnerSid);}
                            else token=platform.BatchLogon(record.AccountName,password);
                            using(IProfileCustody profile=alreadyDisabled?NativeProfileCustody.OpenForRemoval(record.Binding()):platform.PrepareProfile(record.AccountName,record.OwnerSid,token))
                            {
                                profile.Check();
                                if(!String.Equals(profile.Directory,record.Profile,StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_PROVISION_PROFILE_DRIFT");
                                // Capture deletion-sharing identities while
                                // original custody still forbids replacement.
                                preparedRemoval=new ProfileRemovalCustody(record);
                                profile.Check();preparedRemoval.Check();
                                if(initialized!=null)preparedRemoval.AssertInitializedRollback(initialized);
                            }
                        }finally{if(token!=null)token.Dispose();}
                    }
                }
                uint disabled = DisabledFlags, parameter;
                if(initialized!=null)initialized.AssertOwnerRemoval(record);
                if (NetUserSetInfo(null, record.AccountName, 1008, ref disabled, out parameter) != 0 || Flags(record.AccountName, false) != DisabledFlags)
                    throw new OwnerFailure("GW_PROVISION_DISABLE");
                OwnerContext.AssertNoOwnerContext(); AssertNoOwnerProcesses(record.OwnerSid);
                if (HiveLoaded(record.OwnerSid)) throw new OwnerFailure("GW_PROVISION_PROFILE_LOADED");
                if (preparedRemoval != null)
                {
                    preparedRemoval.Check();
                    if(initialized!=null)preparedRemoval.AssertInitializedRollback(initialized);
                    if (!DeleteProfileW(record.OwnerSid, record.Profile, null)) throw new OwnerFailure("GW_PROVISION_PROFILE_REMOVE");
                    preparedRemoval.ConfirmDeleted();
                }
                else
                {
                    StringBuilder profiles = new StringBuilder(32768); uint size = (uint)profiles.Capacity;
                    OwnerNative.Check(OwnerNative.GetProfilesDirectoryW(profiles, ref size), "GW_PROVISION_PROFILES");
                    ProfileRemovalCustody.AssertAbsent(Path.Combine(profiles.ToString(), record.AccountName));
                }
                using (RegistryKey mapping = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\" + record.OwnerSid, false))
                    if (mapping != null) throw new OwnerFailure("GW_PROVISION_PROFILE_REMOVE");
                if(initialized!=null)initialized.RecordProfileRemoved(preparedRemoval);
            }
            finally { if (preparedRemoval != null) preparedRemoval.Dispose(); }
            if (record.Profile != "") ProfileRemovalCustody.AssertAbsent(record.Profile);
            RemoveRights(record.OwnerSid);
            if(initialized!=null)initialized.AssertOwnerRemoval(record);
            if (NetUserDel(null, record.AccountName) != 0) throw new OwnerFailure("GW_PROVISION_REMOVE");
            Flags(record.AccountName, true);
        }
    }
}
