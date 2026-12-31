// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    internal sealed class GatewayPathCustody : IDisposable
    {
        [StructLayout(LayoutKind.Sequential)] private struct Information
        {
            internal uint Attributes;
            internal System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
            internal uint Volume, High, Low, Links, IndexHigh, IndexLow;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out Information information);
        private readonly List<SafeFileHandle> held = new List<SafeFileHandle>();
        private bool acquired,closed;
        internal GatewayPathCustody(){}
        internal GatewayPathCustody(string path,bool directory,bool privateLeaf)
        {try{Acquire(path,directory,privateLeaf);}catch{Dispose();throw;}}
        internal void Acquire(string path,bool directory,bool privateLeaf)
        {Acquire(path,directory,privateLeaf,true);}
        internal static GatewayPathCustody HoldPackageDirectory(string path)
        {
            GatewayPathCustody custody = new GatewayPathCustody();
            try { custody.Acquire(path,true,false,false); return custody; }
            catch { custody.Dispose(); throw; }
        }
        private void Acquire(string path,bool directory,bool privateLeaf,bool checkOwnerAcl)
        {
            if(acquired || closed)throw new OwnerFailure("GW_STATE_CUSTODY_USED");acquired=true;
            if(checkOwnerAcl)GatewayPath.AssertAbsolute(path);
            else if(String.IsNullOrEmpty(path) || path.Length<3 || path[1]!=':' || path[2]!='\\' ||
                !String.Equals(Path.GetFullPath(path),path,StringComparison.Ordinal))
                throw new OwnerFailure("GW_BUNDLE_DIRECTORY");
            List<string> paths = new List<string>(); string current = path;
            while (current != null) { paths.Add(current); DirectoryInfo parent = Directory.GetParent(current); current = parent == null ? null : parent.FullName; }
            paths.Reverse();
            {
                for (int i = 0; i < paths.Count; i++)
                {
                    bool leaf = i == paths.Count - 1, isDirectory = !leaf || directory;
                    SafeFileHandle handle = CreateFileW(paths[i], 0x20080, 3, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
                    held.Add(handle); Information info;
                    if (handle.IsInvalid || !GetFileInformationByHandle(handle, out info)) throw new OwnerFailure("GW_STATE_CUSTODY");
                    if ((info.Attributes & 0x400) != 0 || ((info.Attributes & 0x10) != 0) != isDirectory || (!isDirectory && info.Links != 1))
                        throw new OwnerFailure("GW_STATE_CUSTODY");
                    if (!checkOwnerAcl) continue;
                    FileSystemSecurity acl = isDirectory ? (FileSystemSecurity)Directory.GetAccessControl(paths[i], AccessControlSections.Owner | AccessControlSections.Access) :
                        File.GetAccessControl(paths[i], AccessControlSections.Owner | AccessControlSections.Access);
                    // Ancestors may permit unrelated file creation, but never
                    // replacement/security changes. Private state permits no
                    // data access to any identity outside SYSTEM/Administrators.
                    int danger = leaf && privateLeaf ? unchecked((int)0xF01F01FF) : unchecked((int)0x500D0040);
                    HashSet<string> trusted = leaf && privateLeaf ? new HashSet<string>(new string[] {"S-1-5-18", "S-1-5-32-544"}) : ProfileAcl.Administrators();
                    ProfileAcl.Assert(acl.GetSecurityDescriptorBinaryForm(), trusted, danger);
                    if (leaf && privateLeaf) AssertPrivate(acl.GetSecurityDescriptorBinaryForm(), isDirectory);
                }
            }
        }
        internal static void AssertPrivate(byte[] bytes, bool directory)
        {
            RawSecurityDescriptor raw = new RawSecurityDescriptor(bytes, 0);
            if (raw.Owner == null || (raw.Owner.Value != "S-1-5-18" && raw.Owner.Value != "S-1-5-32-544") ||
                (raw.ControlFlags & ControlFlags.DiscretionaryAclPresent) == 0 || raw.DiscretionaryAcl == null ||
                (directory && (raw.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0)) throw new OwnerFailure("GW_STATE_PRIVATE_ACL");
            HashSet<string> full = new HashSet<string>();
            foreach (GenericAce entry in raw.DiscretionaryAcl)
            {
                CommonAce ace = entry as CommonAce;
                if (ace == null || ace.IsCallback || ace.AceQualifier != AceQualifier.AccessAllowed ||
                    (ace.SecurityIdentifier.Value != "S-1-5-18" && ace.SecurityIdentifier.Value != "S-1-5-32-544"))
                    throw new OwnerFailure("GW_STATE_PRIVATE_ACL");
                if ((ace.AceFlags & AceFlags.InheritOnly) == 0 && (ace.AccessMask & 0x1F01FF) == 0x1F01FF &&
                    (!directory || (ace.AceFlags & (AceFlags.ContainerInherit | AceFlags.ObjectInherit)) == (AceFlags.ContainerInherit | AceFlags.ObjectInherit)))
                    full.Add(ace.SecurityIdentifier.Value);
            }
            if (full.Count != 2) throw new OwnerFailure("GW_STATE_PRIVATE_ACL");
        }
        public void Dispose() { closed=true;for (int i = held.Count - 1; i >= 0; i--) held[i].Dispose(); held.Clear(); }
    }

    internal static class GatewayOrdinaryStoreWrite
    {
        // Validate and persist the same encoded image, never a mutable caller alias.
        internal static byte[] Capture(GatewayRecord next){return GatewayRecordCodec.Encode(next);}
        internal static void AssertCurrent(GatewayRecord current,long revision)
        {
            if(current==null)throw new OwnerFailure("GW_STATE_REVISION");current.Validate();
            // Ordinary generic writes have no native stopped/publication
            // capability. Never erase a pending import or its recovery anchor.
            if(current.Pending=="import")throw new OwnerFailure("GW_STATE_IMPORT_PUBLICATION_REQUIRED");
            if(current.Revision!=revision)throw new OwnerFailure("GW_STATE_REVISION");
        }
    }
    internal sealed partial class NativeGatewayStore : IGatewayStore
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateDirectoryW(string path, ref WorkerNative.SecurityAttributes security);
        internal static string StateRoot { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "HyperWatch-HostHelper", "gateway"); } }
        private readonly string path;
        private GatewayPathCustody custody;
        private FileStream reservation;
        private readonly object io = new object();
        private bool closed, uncertain;
        private NativeRuntimeAdmission runtimeAdmission;
        private NativeGatewayRuntime.OwnedRemoval removalWrite;
        private GatewayCoreLifetimeChannel.NativeClaim forwardCore;
        // A live claim is attached once by the owning composition. Read and
        // disposal deliberately remain available for evidence and dead-owner
        // safety recovery; neither one authorizes a later mutation.
        internal void BindCore(GatewayCoreLifetimeChannel.NativeClaim actual)
        {
            if(actual==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");actual.Check();
            lock(io){AssertOpen();if(forwardCore!=null)throw new OwnerFailure("GW_STATE_CORE_ALREADY_BOUND");actual.Check();forwardCore=actual;}
        }
        internal GatewayCoreLifetimeChannel.NativeClaim RequireForwardCore()
        {GatewayCoreLifetimeChannel.NativeClaim actual=forwardCore;if(actual==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");actual.Check();return actual;}
        internal void AssertForwardCore(){RequireForwardCore();}
        private void FenceForward()
        {if(removalWrite!=null)removalWrite.FenceStore(this);GatewayCoreLifetimeChannel.NativeClaim actual=forwardCore;if(actual!=null)actual.Check();}
        private void FenceRuntimeWrite()
        {if(removalWrite!=null)removalWrite.FenceStore(this);else if(runtimeAdmission!=null)runtimeAdmission.Fence();}

        internal void AttachRuntimeAdmission(NativeRuntimeAdmission actual)
        {lock(io){AssertOpen();if(actual==null || runtimeAdmission!=null)throw new OwnerFailure("GW_RUNTIME_ADMISSION_STORE");actual.AssertStore(this);runtimeAdmission=actual;}}
        private NativeGatewayStore(string directory, bool createLock)
        {
            path = Path.Combine(directory, "installation.state");
            custody = new GatewayPathCustody(directory, true, true);
            try
            {
                AssertNamespace(null);
                string lockPath = Path.Combine(directory, "installation.lock");
                // Creation requires a fresh lock; inspection opens an existing
                // one and never creates/replaces persistent state.
                if (File.Exists(lockPath)) using (new GatewayPathCustody(lockPath, false, true)) { }
                reservation = new FileStream(lockPath, createLock ? FileMode.CreateNew : FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                if (reservation.Length != 0) throw new OwnerFailure("GW_STATE_LOCK_CONTENT");
            }
            catch { if (reservation != null) reservation.Dispose(); custody.Dispose(); throw; }
        }
        internal static void AssertRuntimeNamespace(){AssertNamespace(null);}
        // The rollback record is written to one new file and then replaces the
        // main record. The checks between those steps expect exactly that file;
        // every other pending file means an interrupted write.
        internal static bool KnownFile(string name,string staged)
        {
            if(name=="installation.state" || name=="installation.lock")return true;
            return staged!=null && name==staged && Regex.IsMatch(staged,"\\A[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\\.pending\\z");
        }
        private static void AssertNamespace(string staged)
        {
            foreach (string directory in Directory.GetDirectories(StateRoot)) throw new OwnerFailure("GW_STATE_NAMESPACE");
            foreach (string file in Directory.GetFiles(StateRoot))
            {
                string name = Path.GetFileName(file);
                if (KnownFile(name, staged)) continue;
                Match tombstone = Regex.Match(name, "\\Aremoved-([0-9a-f-]{36})-([0-9]+)\\.state\\z");
                if (!tombstone.Success) throw new OwnerFailure("GW_STATE_NAMESPACE_RECONCILE_REQUIRED");
                using (new GatewayPathCustody(file, false, true))
                {
                    FileInfo info = new FileInfo(file); if (info.Length > 32768) throw new OwnerFailure("GW_STATE_BOUNDS");
                    GatewayRecord record = GatewayRecordCodec.Decode(File.ReadAllBytes(file));
                    if (record.Phase != "removed" || record.Pending != "" || record.PossiblyRunning || record.Credential.Length != 0 ||
                        record.InstallationId != tombstone.Groups[1].Value || record.Revision.ToString(System.Globalization.CultureInfo.InvariantCulture) != tombstone.Groups[2].Value)
                        throw new OwnerFailure("GW_STATE_TOMBSTONE");
                }
            }
        }
        private static DirectorySecurity DirectoryAcl()
        {
            DirectorySecurity acl = new DirectorySecurity(); acl.SetAccessRuleProtection(true, false);
            acl.SetOwner(new SecurityIdentifier("S-1-5-32-544"));
            foreach (string sid in new string[] {"S-1-5-18", "S-1-5-32-544"})
                acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid), FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            return acl;
        }
        internal static NativeGatewayStore OpenExisting()
        {
            new NativeOwnerPlatform().AssertHelper();
            return new NativeGatewayStore(StateRoot, false);
        }
        internal static NativeGatewayStore OpenForInspection()
        {
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                if (identity.User.Value != "S-1-5-18" && !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                    throw new OwnerFailure("GW_STATE_INSPECTION_IDENTITY");
            using (WindowsIdentity impersonated = WindowsIdentity.GetCurrent(true))
                if (impersonated != null) throw new OwnerFailure("GW_STATE_INSPECTION_IMPERSONATION");
            return new NativeGatewayStore(StateRoot, false);
        }
        internal static NativeGatewayStore Create(GatewayRecord initial)
        {
            GatewayPublicationHold.AssertAbsent();
            NativeOwnerPlatform platform = new NativeOwnerPlatform(); platform.AssertHelper(); initial.Validate();
            if (initial.Revision != 0 || initial.Phase != "reserved" || initial.Pending != "" || initial.OwnerSid != "" || initial.MachineSid != platform.MachineSid())
                throw new OwnerFailure("GW_STATE_INITIAL");
            string parent = Path.GetDirectoryName(StateRoot);
            // Never create or adopt the privileged parent implicitly. Existing
            // installation owns it and must have protected it before opt-in.
            using (new GatewayPathCustody(parent, true, true))
            {
                if (Directory.Exists(StateRoot) || File.Exists(StateRoot)) throw new OwnerFailure("GW_STATE_COLLISION");
                byte[] descriptor = DirectoryAcl().GetSecurityDescriptorBinaryForm(); IntPtr memory = Marshal.AllocHGlobal(descriptor.Length);
                try
                {
                    Marshal.Copy(descriptor, 0, memory, descriptor.Length);
                    WorkerNative.SecurityAttributes security = new WorkerNative.SecurityAttributes(); security.Size = Marshal.SizeOf(typeof(WorkerNative.SecurityAttributes)); security.Descriptor = memory;
                    // CreateDirectoryW fails on an existing name. The managed
                    // CreateDirectory overload would silently adopt it.
                    if (!CreateDirectoryW(StateRoot, ref security)) throw new OwnerFailure("GW_STATE_CREATE_COLLISION");
                }
                finally { Marshal.FreeHGlobal(memory); }
            }
            NativeGatewayStore store = new NativeGatewayStore(StateRoot, true);
            try { store.Write(-1, initial); return store; }
            catch { store.Dispose(); throw; }
        }
        private void AssertOpen() { if (closed || uncertain || (installationAllocated && !installationCreating)) throw new OwnerFailure("GW_STATE_REOPEN_REQUIRED"); }
        public GatewayRecord Read()
        { lock (io) return ReadCore(); }
        private GatewayRecord ReadCore()
        {
            AssertOpen(); AssertNamespace(stagedRollback);
            using (new GatewayPathCustody(path, false, true))
            using (FileStream stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (stream.Length > 32768) throw new OwnerFailure("GW_STATE_BOUNDS");
                byte[] bytes = new byte[(int)stream.Length]; int offset = 0;
                while (offset < bytes.Length) { int count = stream.Read(bytes, offset, bytes.Length - offset); if (count == 0) throw new OwnerFailure("GW_STATE_TRUNCATED"); offset += count; }
                return GatewayRecordCodec.Decode(bytes);
            }
        }
        public void ArchiveRemoved(GatewayRecord record)
        { lock (io) ArchiveRemovedCore(record); }
        private void ArchiveRemovedCore(GatewayRecord record)
        {
            if(removalWrite==null)GatewayPublicationHold.AssertAbsent();else removalWrite.AssertArchive(this,record);
            AssertOpen(); FenceForward(); GatewayRecord current = Read();
            if (record.Phase != "removed" || record.Pending != "" || record.PossiblyRunning || record.Credential.Length != 0 ||
                !Equal(GatewayRecordCodec.Encode(current), GatewayRecordCodec.Encode(record))) throw new OwnerFailure("GW_STATE_TOMBSTONE");
            string archive = Path.Combine(StateRoot, "removed-" + record.InstallationId + "-" + record.Revision.ToString(System.Globalization.CultureInfo.InvariantCulture) + ".state");
            byte[] bytes = GatewayRecordCodec.Encode(record);
            if (File.Exists(archive))
            {
                using (new GatewayPathCustody(archive, false, true))
                    if (!Equal(bytes, File.ReadAllBytes(archive))) throw new OwnerFailure("GW_STATE_TOMBSTONE_COLLISION");
                FenceForward();return;
            }
            FileSecurity archiveAcl=FileAcl();FenceForward();
            try{
                using (FileStream stream = new FileStream(archive, FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 1, FileOptions.WriteThrough, archiveAcl))
                { FenceForward();stream.Write(bytes, 0, bytes.Length);FenceForward();stream.Flush(true); }
                using (new GatewayPathCustody(archive, false, true))
                    if (!Equal(bytes, File.ReadAllBytes(archive))) throw new OwnerFailure("GW_STATE_TOMBSTONE_READBACK");
                FenceForward();
            }catch{uncertain=true;throw;}
        }
        internal static FileSecurity FileAcl()
        {
            FileSecurity acl = new FileSecurity(); acl.SetAccessRuleProtection(true, false); acl.SetOwner(new SecurityIdentifier("S-1-5-18"));
            foreach (string sid in new string[] {"S-1-5-18", "S-1-5-32-544"}) acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid), FileSystemRights.FullControl, AccessControlType.Allow));
            return acl;
        }
        public void Write(long expectedRevision, GatewayRecord next)
        {
            if(installationClaim!=null)installationClaim.PrepareWrite(this,expectedRevision,next);
            lock(io){if(runtimeAdmission==null){try{WriteCore(expectedRevision,next);}catch{if(installationClaim!=null)uncertain=true;throw;}}else try{runtimeAdmission.WithLive(delegate{WriteCore(expectedRevision,next);});}catch{uncertain=true;runtimeAdmission.RevokeStore(this);throw;}}
        }
        internal void WriteForRemoval(NativeGatewayRuntime.OwnedRemoval claim,long expectedRevision,GatewayRecord next)
        {
            if(claim==null)throw new OwnerFailure("GW_REMOVAL_STORE_CLAIM");
            lock(io){AssertOpen();if(removalWrite!=null || runtimeAdmission==null || installationClaim!=null)throw new OwnerFailure("GW_REMOVAL_STORE_CLAIM");
                claim.AssertWrite(this,ReadCore(),next);removalWrite=claim;
                try{WriteCore(expectedRevision,next);}catch{uncertain=true;throw;}finally{removalWrite=null;}
            }
        }
        internal void ArchiveRemovedForRemoval(NativeGatewayRuntime.OwnedRemoval claim,GatewayRecord removed)
        {
            if(claim==null)throw new OwnerFailure("GW_REMOVAL_STORE_CLAIM");
            lock(io){AssertOpen();if(removalWrite!=null || runtimeAdmission==null || installationClaim!=null)throw new OwnerFailure("GW_REMOVAL_STORE_CLAIM");
                claim.AssertArchive(this,removed);removalWrite=claim;
                try{ArchiveRemovedCore(removed);}catch{uncertain=true;throw;}finally{removalWrite=null;}
            }
        }
        private void WriteCore(long expectedRevision, GatewayRecord next)
        {
            if(removalWrite!=null)removalWrite.FenceStore(this);else if(runtimeAdmission==null)GatewayPublicationHold.AssertAbsent();else runtimeAdmission.AssertStore(this);
            AssertOpen(); FenceForward(); byte[] bytes = GatewayOrdinaryStoreWrite.Capture(next); next = GatewayRecordCodec.Decode(bytes);if(installationClaim!=null)installationClaim.AssertWriteImage(this,expectedRevision,bytes);
            GatewayPathCustody.AssertPrivate(Directory.GetAccessControl(StateRoot, AccessControlSections.Owner | AccessControlSections.Access).GetSecurityDescriptorBinaryForm(), true);
            if (next.Revision != checked(expectedRevision + 1)) throw new OwnerFailure("GW_STATE_REVISION");
            if (expectedRevision == -1)
            { if (File.Exists(path) || Directory.Exists(path)) throw new OwnerFailure("GW_STATE_COLLISION"); }
            else {GatewayRecord current=ReadCore();GatewayOrdinaryStoreWrite.AssertCurrent(current,expectedRevision);if(removalWrite!=null)removalWrite.AssertWrite(this,current,next);else if(runtimeAdmission!=null)runtimeAdmission.AssertWrite(this,current,next);}
            string temporary = Path.Combine(StateRoot, Guid.NewGuid().ToString("D") + ".pending");
            bool began = false;
            try
            {
                FileSecurity temporaryAcl=FileAcl();began = true;FenceForward();if(installationClaim!=null)installationClaim.FenceWrite(this);
                using (FileStream stream = new FileStream(temporary, FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 1, FileOptions.WriteThrough, temporaryAcl))
                { FenceRuntimeWrite();FenceForward();if(installationClaim!=null)installationClaim.FenceWrite(this);stream.Write(bytes, 0, bytes.Length);FenceRuntimeWrite();FenceForward();if(installationClaim!=null)installationClaim.FenceWrite(this);stream.Flush(true); }
                using (new GatewayPathCustody(temporary, false, true)) { }
                // A single exclusive store lease covers compare/write/replace.
                // No backup secret copy or automatic pruning is produced.
                FenceRuntimeWrite();FenceForward();if(installationClaim!=null)installationClaim.FenceWrite(this);if (expectedRevision == -1) File.Move(temporary, path);
                else if (removalWrite != null) ReplaceRecord(temporary, path);
                else File.Replace(temporary, path, null, false);
                byte[] readback = GatewayRecordCodec.Encode(Read());
                if (!Equal(bytes, readback)) throw new OwnerFailure("GW_STATE_READBACK");FenceForward();if(installationClaim!=null)installationClaim.CommitWrite(this,readback);
            }
            catch
            {
                if (began) uncertain = true;
                // Preserve a partial file as evidence; never retry a mutation
                // after an uncertain durable write in this store instance.
                throw;
            }
        }
        // One rename, so an interruption leaves either the old record or the
        // new one. File.Replace moves the old file aside first and can leave a
        // third name behind, which a continued removal would have to refuse. A
        // virus scanner can hold the old file for a moment.
        internal static void ReplaceRecord(string temporary, string target)
        {
            for (int attempt = 0; ; attempt++)
            {
                if (GatewayStageNative.MoveFileExW(temporary, target, 9)) return;
                int error = Marshal.GetLastWin32Error();
                if ((error != 5 && error != 32) || attempt == 40) throw new OwnerFailure("GW_STATE_REPLACE");
                System.Threading.Thread.Sleep(250);
            }
        }
        private static bool Equal(byte[] left, byte[] right)
        { if (left.Length != right.Length) return false; int difference = 0; for (int i = 0; i < left.Length; i++) difference |= left[i] ^ right[i]; return difference == 0; }
        internal void ReplaceImported(NativeImportStopReceipt.PublicationPermit permit)
        {
            lock(io)
            {
                AssertOpen();FenceForward();if(permit==null)throw new OwnerFailure("GW_PUBLICATION_PERMIT");
                GatewayPathCustody.AssertPrivate(Directory.GetAccessControl(StateRoot,AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),true);
                GatewayRecord current=ReadCore(),next=permit.Consume(this,current);
                if(current.Pending!="import" || next.Pending!="" || next.Phase!="stopped" || next.PossiblyRunning || next.Revision!=checked(current.Revision+1))throw new OwnerFailure("GW_PUBLICATION_PERMIT");
                try
                {
                    // No source/context callback under io; only exact native
                    // staged-file checks and a final monotonic freshness check.
                    FenceForward();permit.Replace(path);permit.AssertPublished(path);
                    if(!Equal(GatewayRecordCodec.Encode(ReadCore()),GatewayRecordCodec.Encode(next)))throw new OwnerFailure("GW_PUBLICATION_READBACK");FenceForward();
                }
                catch{uncertain=true;throw;}
            }
        }
        public void Dispose()
        {lock(io){if(closed)return;if(runtimeAdmission!=null)runtimeAdmission.CloseStore(this,CloseCore);else CloseCore();}}
        private void CloseCore(){if(reservation!=null){reservation.Dispose();reservation=null;}if(custody!=null){custody.Dispose();custody=null;}CloseInstallationCreationParent();closed=true;}
    }

    internal static class GatewayCredential
    {
        [StructLayout(LayoutKind.Sequential)] private struct Blob { internal uint Length; internal IntPtr Data; }
        [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptProtectData(ref Blob input, string description, ref Blob entropy, IntPtr reserved, IntPtr prompt, uint flags, out Blob output);
        [DllImport("crypt32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptUnprotectData(ref Blob input, IntPtr description, ref Blob entropy, IntPtr reserved, IntPtr prompt, uint flags, out Blob output);
        [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr memory);
        private static Blob Native(byte[] bytes)
        {
            Blob result = new Blob(); result.Length = (uint)bytes.Length; result.Data = Marshal.AllocHGlobal(bytes.Length);
            Marshal.Copy(bytes, 0, result.Data, bytes.Length); return result;
        }
        private static void Zero(ref Blob blob, bool local)
        {
            if (blob.Data != IntPtr.Zero)
            {
                for (uint i = 0; i < blob.Length; i++) Marshal.WriteByte(blob.Data, checked((int)i), 0);
                if (local) LocalFree(blob.Data); else Marshal.FreeHGlobal(blob.Data);
                blob.Data = IntPtr.Zero; blob.Length = 0;
            }
        }
        private static byte[] Entropy(GatewayRecord state)
        {
            OwnerBinding binding = state.Binding();
            if (new SecurityIdentifier(binding.OwnerSid).AccountDomainSid.Value != state.MachineSid) throw new OwnerFailure("GW_STATE_MACHINE");
            using (SHA256 hash = SHA256.Create()) return hash.ComputeHash(Encoding.UTF8.GetBytes("HyperWatch/gateway/1.3.7/schema9\n" +
                state.InstallationId + "\n" + state.MachineSid + "\n" + state.OwnerSid + "\n" + state.SourceCommit + "\n" + state.SourceTree + "\n" + state.BundleSha256));
        }
        internal static byte[] Protect(GatewayRecord state, SecureString secret, Action finalFence=null)
        {
            if (secret == null || secret.Length < 32 || secret.Length > 256) throw new OwnerFailure("GW_STATE_CREDENTIAL");
            new NativeOwnerPlatform().AssertHelper();
            Blob input = new Blob(), entropy = new Blob(), output = new Blob();
            try
            {
                input.Data = Marshal.SecureStringToGlobalAllocUnicode(secret); input.Length = (uint)(secret.Length * 2);
                entropy = Native(Entropy(state));
                if(finalFence!=null)finalFence();
                if (!CryptProtectData(ref input, null, ref entropy, IntPtr.Zero, IntPtr.Zero, 5, out output) || output.Data == IntPtr.Zero || output.Length < 1 || output.Length > 16384)
                    throw new OwnerFailure("GW_STATE_CREDENTIAL");
                byte[] encrypted = new byte[output.Length]; Marshal.Copy(output.Data, encrypted, 0, encrypted.Length);if(finalFence!=null)finalFence();return encrypted;
            }
            finally { if (input.Data != IntPtr.Zero) Marshal.ZeroFreeGlobalAllocUnicode(input.Data); Zero(ref entropy, false); Zero(ref output, true); }
        }
        internal static SecureString Unprotect(GatewayRecord state, Action finalFence=null)
        {
            new NativeOwnerPlatform().AssertHelper();
            Blob input = new Blob(), entropy = new Blob(), output = new Blob(); SecureString result = new SecureString();
            try
            {
                input = Native(state.Credential); entropy = Native(Entropy(state));
                if(finalFence!=null)finalFence();
                if (!CryptUnprotectData(ref input, IntPtr.Zero, ref entropy, IntPtr.Zero, IntPtr.Zero, 1, out output) || output.Data == IntPtr.Zero ||
                    output.Length < 64 || output.Length > 512 || (output.Length & 1) != 0) throw new OwnerFailure("GW_STATE_CREDENTIAL");
                for (int i = 0; i < output.Length; i += 2)
                { char character = (char)Marshal.ReadInt16(output.Data, i); if (character == '\0' || Char.IsSurrogate(character)) throw new OwnerFailure("GW_STATE_CREDENTIAL"); result.AppendChar(character); }
                result.MakeReadOnly();if(finalFence!=null)finalFence();return result;
            }
            catch { result.Dispose(); throw new OwnerFailure("GW_STATE_CREDENTIAL"); }
            finally { Zero(ref input, false); Zero(ref entropy, false); Zero(ref output, true); }
        }
    }
}
