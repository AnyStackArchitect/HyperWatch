// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Configuration;
using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web;

namespace HyperWatch.Iis
{
    public sealed class WindowsAuthBridgeModule : IHttpModule
    {
        private const string SecretSetting = "HyperWatchProxySecret";
        private const string AdminSidSetting = "HyperWatchAdminGroupSid";
        private const string OperatorSidSetting = "HyperWatchOperatorGroupSid";
        private const string ReaderSidSetting = "HyperWatchReaderGroupSid";

        public void Init(HttpApplication application)
        {
            if (application == null) throw new ArgumentNullException("application");
            application.PostAuthenticateRequest += OnPostAuthenticateRequest;
        }

        public void Dispose()
        {
        }

        private static void OnPostAuthenticateRequest(object sender, EventArgs args)
        {
            HttpApplication application = sender as HttpApplication;
            if (application == null) return;

            HttpContext context = application.Context;
            IPrincipal principal = context.User;
            IIdentity identity = principal == null ? null : principal.Identity;

            string username;
            int refusal = ReadSignedInName(identity, out username);
            if (refusal != 0)
            {
                Reject(context, refusal);
                return;
            }

            string secret = ConfigurationManager.AppSettings[SecretSetting];
            if (!ValidSecret(secret))
            {
                Reject(context, 500);
                return;
            }

            try
            {
                string adminRaw = ConfigurationManager.AppSettings[AdminSidSetting];
                string operatorRaw = ConfigurationManager.AppSettings[OperatorSidSetting];
                string readerRaw = ConfigurationManager.AppSettings[ReaderSidSetting];
                if (string.IsNullOrWhiteSpace(adminRaw) ||
                    string.IsNullOrWhiteSpace(operatorRaw) ||
                    string.IsNullOrWhiteSpace(readerRaw))
                {
                    Reject(context, 500);
                    return;
                }

                SecurityIdentifier adminSid = ParseSid(adminRaw);
                SecurityIdentifier operatorSid = ParseSid(operatorRaw);
                SecurityIdentifier readerSid = ParseSid(readerRaw);
                if (adminSid.Equals(operatorSid) || adminSid.Equals(readerSid) || operatorSid.Equals(readerSid))
                {
                    Reject(context, 500);
                    return;
                }

                WindowsIdentity windowsIdentity = identity as WindowsIdentity;
                if (windowsIdentity == null || windowsIdentity.User == null)
                {
                    Reject(context, 500);
                    return;
                }
                string role = CurrentRole(windowsIdentity, adminSid, operatorSid, readerSid);
                if (role == null)
                {
                    Reject(context, 403);
                    return;
                }

                string userSid = windowsIdentity.User.Value;
                string assertion = CreateProxyAssertion(secret, username, userSid, role);
                context.Request.ServerVariables.Set("HTTP_X_HYPERWATCH_USER", HeaderSafeName(username));
                context.Request.ServerVariables.Set("HTTP_X_HYPERWATCH_USER_SID", userSid);
                context.Request.ServerVariables.Set("HTTP_X_HYPERWATCH_ROLE", role);
                // Preserve the deployed header name for rewrite compatibility, but
                // send only a single-use assertion. The signing key never crosses
                // the IIS-to-Core transport boundary.
                context.Request.ServerVariables.Set("HTTP_X_HYPERWATCH_PROXY_SECRET", assertion);
            }
            catch
            {
                Reject(context, 500);
            }
        }

        // Returns 0, or the status to refuse with. Windows looks the name up on
        // every request, which fails once a signed-in account has been deleted.
        private static int ReadSignedInName(IIdentity identity, out string username)
        {
            username = null;
            try
            {
                if (identity == null || !identity.IsAuthenticated || string.IsNullOrWhiteSpace(identity.Name)) return 401;
                username = identity.Name.Trim();
            }
            catch (IdentityNotMappedException)
            {
                return 403;
            }
            catch
            {
                return 500;
            }
            return username.Length > 256 || HasControlCharacters(username) ? 500 : 0;
        }

        // IIS keeps a Windows sign-in for as long as the browser's connection stays
        // open, so the groups in its token can be hours old. A role applies only
        // while one of its current direct members is the user or a group in that
        // token, and only while Windows still reports the account as active and as
        // a member of that group. These checks can only take access away: nothing
        // they read adds a group the user did not sign in with.
        // Admin and Operator can change HyperWatch or open a remote desktop, so for
        // a domain user they also need the domain's own recent answer. Without one
        // the user keeps the monitoring views as Reader until the domain answers.
        private static string CurrentRole(WindowsIdentity identity, SecurityIdentifier admin, SecurityIdentifier operators, SecurityIdentifier reader)
        {
            SecurityIdentifier user = identity.User;
            DomainAccount account = null;
            bool confirmed = false;
            if (IsLocalAccount(user))
            {
                if (!Read(AccountReadings, user, ReadAccountActive)) return null;
                confirmed = true;
            }
            else if (user.AccountDomainSid != null)
            {
                account = CurrentDomainAccount(user, identity.Name);
                if (!account.Active) return null;
                confirmed = account.Confirmed;
            }
            // Deny-only groups are not part of this collection.
            Dictionary<string, bool> held = HeldGroups(user, identity.Groups, account == null ? null : account.Groups);
            if (account != null && account.Groups != null) RememberLostGroup(user, identity.Groups, held);
            if (confirmed)
            {
                Dictionary<string, bool> proven = account == null ? held : ConfirmedGroups(user, held, account.Groups);
                if (IsCurrentMember(admin, proven)) return "Admin";
                if (IsCurrentMember(operators, proven)) return "Operator";
            }
            return IsCurrentMember(admin, held) || IsCurrentMember(operators, held) || IsCurrentMember(reader, held) ? "Reader" : null;
        }

        // The groups that can carry Admin or Operator for a domain user: the user,
        // the groups the domain lists now, and Windows' own groups, which belong to
        // no domain. A group of another domain that the user's domain does not list
        // is known only from the sign-in, which can be hours old.
        private static Dictionary<string, bool> ConfirmedGroups(SecurityIdentifier user, Dictionary<string, bool> held, Dictionary<string, bool> current)
        {
            Dictionary<string, bool> proven = new Dictionary<string, bool>(StringComparer.Ordinal);
            foreach (string sid in held.Keys)
                if (sid == user.Value || current.ContainsKey(sid) || new SecurityIdentifier(sid).AccountDomainSid == null) proven[sid] = true;
            return proven;
        }

        // The user's domain can answer for its own groups. Groups of this server and
        // of other domains are taken from the sign-in.
        private static Dictionary<string, bool> HeldGroups(SecurityIdentifier user, IdentityReferenceCollection signedIn, Dictionary<string, bool> current)
        {
            Dictionary<string, bool> held = new Dictionary<string, bool>(StringComparer.Ordinal);
            foreach (IdentityReference reference in signedIn)
            {
                SecurityIdentifier group = reference as SecurityIdentifier;
                if (group == null) continue;
                if (current != null && user.AccountDomainSid.Equals(group.AccountDomainSid) && !current.ContainsKey(group.Value)) continue;
                held[group.Value] = true;
            }
            held[user.Value] = true;
            return held;
        }

        private static bool IsCurrentMember(SecurityIdentifier group, Dictionary<string, bool> held)
        {
            foreach (string member in Read(MemberReadings, group, ReadMembers))
                if (held.ContainsKey(member)) return true;
            return false;
        }

        private sealed class Reading<T>
        {
            public int At;
            public T Value;
        }

        private const int ReadingMilliseconds = 5000;
        private const int MaximumReadings = 1024;
        private static readonly object ReadingLock = new object();
        private static readonly Dictionary<string, Reading<string[]>> MemberReadings = new Dictionary<string, Reading<string[]>>(StringComparer.Ordinal);
        private static readonly Dictionary<string, Reading<bool>> AccountReadings = new Dictionary<string, Reading<bool>>(StringComparer.Ordinal);
        private static SecurityIdentifier machineSid;

        // A failed read is not remembered. It refuses this request only.
        private static T Read<T>(Dictionary<string, Reading<T>> readings, SecurityIdentifier sid, Func<SecurityIdentifier, T> read)
        {
            lock (ReadingLock)
            {
                Reading<T> known;
                if (readings.TryGetValue(sid.Value, out known) && Elapsed(known.At) < ReadingMilliseconds) return known.Value;
                int at = Environment.TickCount;
                T value = read(sid);
                if (readings.Count >= MaximumReadings) readings.Clear();
                readings[sid.Value] = new Reading<T> { At = at, Value = value };
                return value;
            }
        }

        // A domain controller has no accounts of its own: what Windows reports there
        // as the server's accounts are the domain's, and the directory decides.
        private static bool domainController = IsDomainController(Microsoft.Win32.Registry.GetValue(
            @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\ProductOptions", "ProductType", null) as string);

        // WinNT is a workstation, ServerNT a member or standalone server.
        private static bool IsDomainController(string productType)
        {
            return !"WinNT".Equals(productType, StringComparison.OrdinalIgnoreCase) && !"ServerNT".Equals(productType, StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsLocalAccount(SecurityIdentifier user)
        {
            if (domainController) return false;
            if (machineSid == null) machineSid = ReadMachineSid();
            return machineSid.Equals(user.AccountDomainSid);
        }

        // What the user's domain last said about the account. Groups stays null
        // until a domain controller has listed them.
        private sealed class DomainAccount
        {
            public int StartedAt;
            public int CheckedAt;
            public bool Checked;
            public bool Checking;
            public bool Found;
            public bool Active = true;
            public Dictionary<string, bool> Groups;
            // The domain took a group away that a sign-in can still hold.
            public bool LostGroup;
            // The last check returned the account's state, its expiry and its groups. The
            // answer is as old as the moment that check started.
            public bool Proven;
            public int ProvenAt;
            // Set only on the copy a request gets: the answer is still recent.
            public bool Confirmed;
        }

        private const int DomainReadingMilliseconds = 10000;
        private const int OldDomainAnswerMilliseconds = 30000;
        private const int FirstDomainAnswerMilliseconds = 5000;
        private const int DirectorySeconds = 5;
        private static readonly Dictionary<string, DomainAccount> DomainAccounts = new Dictionary<string, DomainAccount>(StringComparer.Ordinal);

        // A domain controller can be slow or away, so it is asked in the background
        // and no request waits for it, except briefly for the first answer about a
        // user, or the first one after a pause. Without an answer the last one
        // stands for reading, or else the Windows sign-in. Otherwise a domain outage
        // would lock everyone out of their monitoring. Neither confirms Admin or
        // Operator: a check that fails or leaves something out ends that at once.
        private static DomainAccount CurrentDomainAccount(SecurityIdentifier user, string name)
        {
            lock (DomainAccounts)
            {
                DomainAccount account;
                if (!DomainAccounts.TryGetValue(user.Value, out account))
                {
                    if (DomainAccounts.Count >= MaximumReadings) ForgetActiveAccounts();
                    account = new DomainAccount { StartedAt = Environment.TickCount };
                    DomainAccounts[user.Value] = account;
                }
                if (!account.Checking && (!account.Checked || Elapsed(account.Proven ? account.ProvenAt : account.CheckedAt) >= DomainReadingMilliseconds))
                {
                    if (account.Checked && (Elapsed(account.CheckedAt) >= OldDomainAnswerMilliseconds ||
                        (account.Proven && Elapsed(account.ProvenAt) >= OldDomainAnswerMilliseconds)))
                    {
                        account.Checked = false;
                    }
                    account.StartedAt = Environment.TickCount;
                    DomainAccount target = account;
                    // Not a pool thread: IIS needs those to serve requests while
                    // a domain controller does not answer. The thread needs this lock
                    // to finish, so it cannot reset Checking before it is set.
                    new Thread(delegate() { RefreshDomainAccount(target, user, name); }) { IsBackground = true }.Start();
                    account.Checking = true;
                }
                while (!account.Checked || (account.Checking && account.Proven && Elapsed(account.ProvenAt) >= OldDomainAnswerMilliseconds))
                {
                    uint waited = Elapsed(account.StartedAt);
                    if (waited >= FirstDomainAnswerMilliseconds) break;
                    Monitor.Wait(DomainAccounts, (int)(FirstDomainAnswerMilliseconds - waited));
                }
                return new DomainAccount
                {
                    Active = account.Active,
                    Groups = account.Groups,
                    Confirmed = account.Proven && account.Groups != null && Elapsed(account.ProvenAt) < OldDomainAnswerMilliseconds
                };
            }
        }

        // Accounts that were refused or lost a group are kept, or a domain outage
        // could give them back what an open sign-in still holds.
        private static void ForgetActiveAccounts()
        {
            foreach (string sid in new List<string>(DomainAccounts.Keys))
                if (DomainAccounts[sid].Active && !DomainAccounts[sid].LostGroup) DomainAccounts.Remove(sid);
        }

        private static void RememberLostGroup(SecurityIdentifier user, IdentityReferenceCollection signedIn, Dictionary<string, bool> held)
        {
            foreach (IdentityReference reference in signedIn)
            {
                SecurityIdentifier group = reference as SecurityIdentifier;
                if (group == null || held.ContainsKey(group.Value)) continue;
                lock (DomainAccounts)
                {
                    DomainAccount account;
                    if (DomainAccounts.TryGetValue(user.Value, out account)) account.LostGroup = true;
                }
                return;
            }
        }

        private static void RememberGroups(DomainAccount account, Dictionary<string, bool> groups)
        {
            if (account.Groups != null)
                foreach (string sid in account.Groups.Keys)
                    if (!groups.ContainsKey(sid)) account.LostGroup = true;
            account.Groups = groups;
        }

        private static uint Elapsed(int since)
        {
            return unchecked((uint)(Environment.TickCount - since));
        }

        private static void RefreshDomainAccount(DomainAccount account, SecurityIdentifier user, string name)
        {
            SearchResultEntry entry = null;
            bool missing = false;
            int startedAt = Environment.TickCount;
            try
            {
                string domain = name.Substring(0, Math.Max(0, name.IndexOf('\\')));
                try
                {
                    entry = ReadDirectory(domain, user, false);
                }
                catch (LdapException)
                {
                    // Windows can still remember a domain controller that is gone.
                    entry = ReadDirectory(domain, user, true);
                }
            }
            catch (DirectoryOperationException error)
            {
                missing = error.Response != null && error.Response.ResultCode == ResultCode.NoSuchObject;
            }
            catch (Exception)
            {
                // No answer. The account keeps its last known state.
            }
            RememberDomainAnswer(account, user, entry, missing, startedAt);
        }

        private static void RememberDomainAnswer(DomainAccount account, SecurityIdentifier user, SearchResultEntry entry, bool missing, int startedAt)
        {
            int? flags = null;
            bool? expired = null;
            Dictionary<string, bool> groups = null;
            bool? deleted = null;
            try
            {
                if (entry != null)
                {
                    DirectoryAttribute control = entry.Attributes["userAccountControl"];
                    if (control != null) flags = int.Parse((string)control.GetValues(typeof(string))[0], CultureInfo.InvariantCulture);
                    DirectoryAttribute expires = entry.Attributes["accountExpires"];
                    if (expires != null)
                    {
                        // 0 and the largest value both mean never.
                        long at = long.Parse((string)expires.GetValues(typeof(string))[0], CultureInfo.InvariantCulture);
                        expired = at > 0 && at <= DateTime.UtcNow.ToFileTimeUtc();
                    }
                    DirectoryAttribute tokens = entry.Attributes["tokenGroups"];
                    if (tokens != null)
                    {
                        groups = new Dictionary<string, bool>(StringComparer.Ordinal);
                        foreach (byte[] sid in tokens.GetValues(typeof(byte[]))) groups[new SecurityIdentifier(sid, 0).Value] = true;
                    }
                }
                // The directory also hides accounts this server may not read. Windows
                // still finds the name of such an account, but not of a deleted one.
                else if (missing) deleted = account.Found || AccountName(user) == null;
            }
            catch (Exception)
            {
                entry = null;
            }
            lock (DomainAccounts)
            {
                if (entry != null)
                {
                    account.Found = true;
                    // What this answer leaves out stays as last known.
                    if (flags.HasValue) account.Active = (flags.Value & AccountDisabled) == 0 && expired != true;
                    if (groups != null) RememberGroups(account, groups);
                }
                else if (deleted.HasValue) account.Active = !deleted.Value;
                account.Proven = entry != null && flags.HasValue && expired.HasValue && groups != null;
                account.ProvenAt = startedAt;
                account.CheckedAt = Environment.TickCount;
                account.Checked = true;
                account.Checking = false;
                Monitor.PulseAll(DomainAccounts);
            }
        }

        private static SearchResultEntry ReadDirectory(string domain, SecurityIdentifier user, bool rediscover)
        {
            TimeSpan limit = TimeSpan.FromSeconds(DirectorySeconds);
            using (LdapConnection connection = new LdapConnection(new LdapDirectoryIdentifier(DomainController(domain, rediscover), 389)))
            {
                connection.AuthType = AuthType.Negotiate;
                connection.AutoBind = false;
                connection.Timeout = limit;
                connection.SessionOptions.ProtocolVersion = 3;
                connection.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
                connection.SessionOptions.Signing = true;
                connection.SessionOptions.Sealing = true;
                connection.Bind();
                SearchRequest request = new SearchRequest("<SID=" + user.Value + ">", "(objectClass=*)", SearchScope.Base, "userAccountControl", "accountExpires", "tokenGroups");
                SearchResponse response = (SearchResponse)connection.SendRequest(request, limit);
                return response.Entries.Count == 1 ? response.Entries[0] : null;
            }
        }

        private static string DomainController(string domain, bool rediscover)
        {
            IntPtr buffer = IntPtr.Zero;
            try
            {
                uint flags = DirectoryServiceRequired | ReturnDnsName | (rediscover ? ForceRediscovery : 0);
                if (DsGetDcName(null, domain, IntPtr.Zero, null, flags, out buffer) != 0)
                    throw new InvalidOperationException("No domain controller answered.");
                return Marshal.PtrToStringUni(Marshal.ReadIntPtr(buffer)).TrimStart('\\');
            }
            finally
            {
                if (buffer != IntPtr.Zero) NetApiBufferFree(buffer);
            }
        }

        private static string AccountName(SecurityIdentifier sid)
        {
            try
            {
                string name = ((NTAccount)sid.Translate(typeof(NTAccount))).Value;
                return name.Substring(name.IndexOf('\\') + 1);
            }
            catch (IdentityNotMappedException)
            {
                return null;
            }
        }

        private static string[] ReadMembers(SecurityIdentifier group)
        {
            string name = AccountName(group);
            List<string> members = new List<string>();
            if (name == null) return members.ToArray();
            IntPtr resume = IntPtr.Zero;
            for (;;)
            {
                IntPtr buffer = IntPtr.Zero;
                try
                {
                    int count, total;
                    int status = NetLocalGroupGetMembers(null, name, 0, out buffer, -1, out count, out total, ref resume);
                    if (status == ErrorNoSuchAlias || status == NerrGroupNotFound) return new string[0];
                    if (status != 0 && status != ErrorMoreData)
                        throw new InvalidOperationException("HyperWatch role-group members could not be read.");
                    for (int i = 0; i < count; i++)
                        members.Add(new SecurityIdentifier(Marshal.ReadIntPtr(buffer, i * IntPtr.Size)).Value);
                    if (status == 0) return members.ToArray();
                }
                finally
                {
                    if (buffer != IntPtr.Zero) NetApiBufferFree(buffer);
                }
            }
        }

        private static bool ReadAccountActive(SecurityIdentifier user)
        {
            string name = AccountName(user);
            if (name == null) return false;
            IntPtr buffer = IntPtr.Zero;
            try
            {
                int status = NetUserGetInfo(null, name, 1, out buffer);
                if (status == NerrUserNotFound) return false;
                if (status != 0) throw new InvalidOperationException("The signed-in account could not be read.");
                UserInfo1 info = (UserInfo1)Marshal.PtrToStructure(buffer, typeof(UserInfo1));
                return (info.Flags & AccountDisabled) == 0;
            }
            finally
            {
                if (buffer != IntPtr.Zero) NetApiBufferFree(buffer);
            }
        }

        private static SecurityIdentifier ReadMachineSid()
        {
            IntPtr buffer = IntPtr.Zero;
            try
            {
                if (NetUserModalsGet(null, 2, out buffer) != 0)
                    throw new InvalidOperationException("The server's account domain could not be read.");
                return new SecurityIdentifier(Marshal.ReadIntPtr(buffer, IntPtr.Size));
            }
            finally
            {
                if (buffer != IntPtr.Zero) NetApiBufferFree(buffer);
            }
        }

        private const int ErrorMoreData = 234;
        private const int ErrorNoSuchAlias = 1376;
        private const int NerrGroupNotFound = 2220;
        private const int NerrUserNotFound = 2221;
        private const uint AccountDisabled = 2;
        private const uint ForceRediscovery = 0x1;
        private const uint DirectoryServiceRequired = 0x10;
        private const uint ReturnDnsName = 0x40000000;

        [StructLayout(LayoutKind.Sequential)]
        private struct UserInfo1
        {
            public IntPtr Name;
            public IntPtr Password;
            public uint PasswordAge;
            public uint Privilege;
            public IntPtr HomeDirectory;
            public IntPtr Comment;
            public uint Flags;
            public IntPtr ScriptPath;
        }

        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int NetLocalGroupGetMembers(string server, string group, int level, out IntPtr buffer, int preferredLength, out int read, out int total, ref IntPtr resume);
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int NetUserGetInfo(string server, string user, int level, out IntPtr buffer);
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int NetUserModalsGet(string server, int level, out IntPtr buffer);
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int DsGetDcName(string computer, string domain, IntPtr domainGuid, string site, uint flags, out IntPtr buffer);
        [DllImport("netapi32.dll")]
        private static extern int NetApiBufferFree(IntPtr buffer);

        private static SecurityIdentifier ParseSid(string value)
        {
            string text = (value ?? string.Empty).Trim();
            if (text.Length == 0 || text.Length > 184 || HasControlCharacters(text))
                throw new InvalidOperationException("HyperWatch role-group SID is invalid.");
            return new SecurityIdentifier(text);
        }

        private static string CreateProxyAssertion(string secret, string username, string userSid, string role)
        {
            string timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
            byte[] nonceBytes = new byte[16];
            using (RandomNumberGenerator random = RandomNumberGenerator.Create())
            {
                random.GetBytes(nonceBytes);
            }
            string nonce = ToLowerHex(nonceBytes);
            string payload = "HW1" + CanonicalField(timestamp) + CanonicalField(nonce) +
                CanonicalField(username) + CanonicalField(userSid) + CanonicalField(role);
            byte[] signature;
            using (HMACSHA256 hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret)))
            {
                signature = hmac.ComputeHash(Encoding.UTF8.GetBytes(payload));
            }
            return "v1." + timestamp + "." + nonce + "." + ToLowerHex(signature);
        }

        // HTTP headers carry only ASCII reliably. Send any other account name as
        // one encoded word. Windows account names cannot contain '=' or '?', so
        // the two forms cannot be confused. The assertion signs the real name.
        private static string HeaderSafeName(string value)
        {
            for (int i = 0; i < value.Length; i++)
                if (value[i] < ' ' || value[i] > '~')
                    return "=?utf-8?B?" + Convert.ToBase64String(Encoding.UTF8.GetBytes(value)) + "?=";
            return value;
        }

        private static string CanonicalField(string value)
        {
            return Encoding.UTF8.GetByteCount(value).ToString(CultureInfo.InvariantCulture) + ":" + value;
        }

        private static string ToLowerHex(byte[] bytes)
        {
            StringBuilder result = new StringBuilder(bytes.Length * 2);
            for (int i = 0; i < bytes.Length; i++) result.Append(bytes[i].ToString("x2", CultureInfo.InvariantCulture));
            return result.ToString();
        }

        private static bool ValidSecret(string value)
        {
            if (string.IsNullOrEmpty(value) || value.Length < 32 || value.Length > 1024) return false;
            string lower = value.ToLowerInvariant();
            if (lower.Contains("replace-with") || lower.Contains("changeme") ||
                lower.Contains("password") || lower.Contains("secret")) return false;
            return !HasControlCharacters(value);
        }

        private static bool HasControlCharacters(string value)
        {
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                if (c == '\r' || c == '\n' || c == '\0') return true;
            }
            return false;
        }

        private static void Reject(HttpContext context, int statusCode)
        {
            context.Response.StatusCode = statusCode;
            context.Response.TrySkipIisCustomErrors = true;
            context.Response.ContentType = "text/plain; charset=utf-8";
            context.Response.Write("HyperWatch authentication bridge rejected the request.");
            context.ApplicationInstance.CompleteRequest();
        }
    }
}
