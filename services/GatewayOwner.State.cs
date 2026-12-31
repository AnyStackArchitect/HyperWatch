// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.IO;
using System.Security;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace HyperWatch.GatewayOwner
{
    // This record is private HostHelper state, never an IPC request or export.
    internal sealed class GatewayRecord
    {
        internal string InstallationId, MachineSid, SourceCommit, SourceTree, BundleSha256;
        internal string OwnerSid = "", Profile = "", Registration = "", Storage = "";
        internal string StorageIdentity = "", DiskIdentity = "";
        internal string Phase = "reserved", Pending = "", OperationId = "";
        internal long Revision;
        internal bool PossiblyRunning;
        internal byte[] Credential = new byte[0];
        internal string AccountName { get { return "HWG" + InstallationId.Replace("-", "").Substring(0, 16); } }
        internal string DistributionName { get { return "HyperWatch-Gateway-" + InstallationId; } }

        internal GatewayRecord Copy() { return GatewayRecordCodec.Decode(GatewayRecordCodec.Encode(this)); }
        internal OwnerBinding Binding()
        { return new OwnerBinding(InstallationId, OwnerSid, SourceCommit, SourceTree, BundleSha256); }
        internal void Validate()
        {
            // Reuse the source/UUID/SID policy without inventing an owner SID.
            SecurityIdentifier machine;
            try { machine = new SecurityIdentifier(MachineSid); }
            catch { throw new OwnerFailure("GW_STATE_MACHINE"); }
            if (machine.Value != MachineSid || !MachineSid.StartsWith("S-1-5-21-", StringComparison.Ordinal) || MachineSid.Split('-').Length != 7)
                throw new OwnerFailure("GW_STATE_MACHINE");
            new OwnerBinding(InstallationId, OwnerSid == "" ? MachineSid + "-1000" : OwnerSid, SourceCommit, SourceTree, BundleSha256);
            if (OwnerSid != "" && new SecurityIdentifier(OwnerSid).AccountDomainSid.Value != MachineSid) throw new OwnerFailure("GW_STATE_OWNER");
            if (Revision < 0 || Revision == Int64.MaxValue || Credential == null || Credential.Length > 16384) throw new OwnerFailure("GW_STATE_BOUNDS");
            string[] phases = { "reserved", "owner-disabled", "owner", "profile", "imported", "stopped", "removed" };
            string[] effects = { "", "create-owner", "enable-owner", "prepare-profile", "import", "start", "stop", "unregister", "remove-owner" };
            if (Array.IndexOf(phases, Phase) < 0 || Array.IndexOf(effects, Pending) < 0) throw new OwnerFailure("GW_STATE_PHASE");
            Guid operation;
            if ((Pending == "") != (OperationId == "") || (Pending != "" && (!Guid.TryParseExact(OperationId, "D", out operation) || operation.ToString("D") != OperationId)))
                throw new OwnerFailure("GW_STATE_OPERATION");
            if (Profile == null || Storage == null || Registration == null || OwnerSid == null) throw new OwnerFailure("GW_STATE_FIELDS");
            if (OwnerSid == "" && (Phase != "reserved" || Credential.Length != 0 || Profile != "" || Storage != "" || Registration != ""))
                throw new OwnerFailure("GW_STATE_OWNER");
            if (OwnerSid != "" && Credential.Length == 0 && Phase != "removed") throw new OwnerFailure("GW_STATE_CREDENTIAL");
            if (Phase != "reserved" && OwnerSid == "") throw new OwnerFailure("GW_STATE_OWNER");
            if (Phase == "reserved" && OwnerSid != "") throw new OwnerFailure("GW_STATE_OWNER");
            if ((Phase == "owner-disabled" || Phase == "owner") && (Profile != "" || Storage != "" || Registration != "")) throw new OwnerFailure("GW_STATE_PHASE_FIELDS");
            if ((Phase == "profile" || Phase == "removed") && (Storage != "" || Registration != "")) throw new OwnerFailure("GW_STATE_PHASE_FIELDS");
            if (Profile != "") { GatewayPath.AssertAbsolute(Profile); if (!String.Equals(Path.GetFileName(Profile), AccountName, StringComparison.OrdinalIgnoreCase)) throw new OwnerFailure("GW_STATE_PROFILE"); }
            if (Storage != "") { GatewayPath.AssertAbsolute(Storage); if (Path.GetFileName(Storage) != InstallationId) throw new OwnerFailure("GW_STATE_STORAGE"); }
            if (Storage == "")
            { if (StorageIdentity != "" || DiskIdentity != "") throw new OwnerFailure("GW_STATE_STORAGE_IDENTITY"); }
            else { GatewayObjectIdentity.Assert(StorageIdentity); GatewayObjectIdentity.Assert(DiskIdentity); }
            Guid registration;
            if (Registration != "" && (!Guid.TryParseExact(Registration, "B", out registration) || registration.ToString("B") != Registration))
                throw new OwnerFailure("GW_STATE_REGISTRATION");
            if ((Phase == "profile" || Phase == "imported" || Phase == "stopped") && Profile == "") throw new OwnerFailure("GW_STATE_PROFILE");
            if ((Phase == "imported" || Phase == "stopped") && (Registration == "" || Storage == "")) throw new OwnerFailure("GW_STATE_REGISTRATION");
            if (PossiblyRunning && (Registration == "" || Storage == "" || OwnerSid == "" || Phase == "removed"))
                throw new OwnerFailure("GW_STATE_RUNNING");
            bool validPending = Pending == "" ||
                (Pending == "create-owner" && Phase == "reserved" && OwnerSid == "") ||
                (Pending == "enable-owner" && Phase == "owner-disabled") ||
                (Pending == "prepare-profile" && Phase == "owner" && Profile == "") ||
                (Pending == "import" && Phase == "profile" && Registration == "" && Storage == "") ||
                ((Pending == "start" || Pending == "stop") && (Phase == "stopped" || Phase == "imported")) ||
                (Pending == "unregister" && Phase == "stopped" && !PossiblyRunning) ||
                (Pending == "remove-owner" && (Phase == "owner-disabled" || Phase == "owner" || Phase == "profile") && !PossiblyRunning);
            if (!validPending) throw new OwnerFailure("GW_STATE_OPERATION_PHASE");
            if ((Pending == "start" || Phase == "imported") && !PossiblyRunning) throw new OwnerFailure("GW_STATE_RUNNING");
            if (Phase == "stopped" && PossiblyRunning && Pending != "start" && Pending != "stop") throw new OwnerFailure("GW_STATE_RUNNING");
        }
    }

    internal static class GatewayPath
    {
        internal static void AssertAbsolute(string path)
        {
            if (String.IsNullOrEmpty(path) || path.Length < 4 || path.Length > 240 || path[1] != ':' || path[2] != '\\' ||
                !Char.IsLetter(path[0]) || path.IndexOfAny(new char[] {'\0', '\r', '\n', '"', '%', '/', '*', '?'}) >= 0 ||
                path.IndexOf(':', 2) >= 0 || path.EndsWith("\\", StringComparison.Ordinal) || Path.GetFullPath(path) != path)
                throw new OwnerFailure("GW_STATE_PATH");
            foreach (string part in path.Substring(3).Split('\\'))
            {
                string stem = part.Split('.')[0].ToUpperInvariant();
                if (part.Length == 0 || part.EndsWith(".", StringComparison.Ordinal) || part.EndsWith(" ", StringComparison.Ordinal) ||
                    stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" ||
                    (stem.Length == 4 && (stem.StartsWith("COM", StringComparison.Ordinal) || stem.StartsWith("LPT", StringComparison.Ordinal)) && stem[3] >= '1' && stem[3] <= '9'))
                    throw new OwnerFailure("GW_STATE_PATH");
            }
        }
    }

    internal static class GatewayRecordCodec
    {
        private static readonly Encoding Utf8 = new UTF8Encoding(false, true);
        private static void Text(BinaryWriter writer, string value)
        {
            if (value == null) throw new OwnerFailure("GW_STATE_FIELDS");
            byte[] bytes = Utf8.GetBytes(value);
            if (bytes.Length > 1024) throw new OwnerFailure("GW_STATE_BOUNDS");
            writer.Write(bytes.Length); writer.Write(bytes);
        }
        private static byte[] Bytes(BinaryReader reader, int limit)
        {
            int length = reader.ReadInt32();
            if (length < 0 || length > limit) throw new OwnerFailure("GW_STATE_BOUNDS");
            byte[] bytes = reader.ReadBytes(length);
            if (bytes.Length != length) throw new OwnerFailure("GW_STATE_TRUNCATED");
            return bytes;
        }
        private static string Text(BinaryReader reader) { return Utf8.GetString(Bytes(reader, 1024)); }
        internal static byte[] Encode(GatewayRecord record)
        {
            record.Validate();
            using (MemoryStream stream = new MemoryStream())
            using (BinaryWriter writer = new BinaryWriter(stream, Utf8))
            {
                writer.Write(0x48574731); writer.Write(2); writer.Write(9); Text(writer, "1.3.7");
                writer.Write(record.Revision);
                foreach (string field in new string[] {record.InstallationId, record.MachineSid, record.SourceCommit, record.SourceTree, record.BundleSha256,
                    record.OwnerSid, record.Profile, record.Registration, record.Storage, record.StorageIdentity, record.DiskIdentity, record.Phase, record.Pending, record.OperationId}) Text(writer, field);
                writer.Write(record.PossiblyRunning ? (byte)1 : (byte)0);
                writer.Write(record.Credential.Length); writer.Write(record.Credential);
                writer.Flush(); return stream.ToArray();
            }
        }
        internal static GatewayRecord Decode(byte[] bytes)
        {
            if (bytes == null || bytes.Length > 32768) throw new OwnerFailure("GW_STATE_BOUNDS");
            try
            {
                using (MemoryStream stream = new MemoryStream(bytes, false))
                using (BinaryReader reader = new BinaryReader(stream, Utf8))
                {
                    if (reader.ReadInt32() != 0x48574731 || reader.ReadInt32() != 2 || reader.ReadInt32() != 9 || Text(reader) != "1.3.7")
                        throw new OwnerFailure("GW_STATE_VERSION");
                    GatewayRecord record = new GatewayRecord(); record.Revision = reader.ReadInt64();
                    record.InstallationId = Text(reader); record.MachineSid = Text(reader); record.SourceCommit = Text(reader); record.SourceTree = Text(reader);
                    record.BundleSha256 = Text(reader); record.OwnerSid = Text(reader); record.Profile = Text(reader); record.Registration = Text(reader);
                    record.Storage = Text(reader); record.StorageIdentity = Text(reader); record.DiskIdentity = Text(reader);
                    record.Phase = Text(reader); record.Pending = Text(reader); record.OperationId = Text(reader);
                    byte running = reader.ReadByte(); if (running > 1) throw new OwnerFailure("GW_STATE_RUNNING");
                    record.PossiblyRunning = running == 1; record.Credential = Bytes(reader, 16384);
                    if (stream.Position != stream.Length) throw new OwnerFailure("GW_STATE_TRAILING");
                    record.Validate(); return record;
                }
            }
            catch (OwnerFailure) { throw; }
            catch { throw new OwnerFailure("GW_STATE_CORRUPT"); }
        }
    }

    internal interface IGatewayStore : IDisposable
    {
        GatewayRecord Read();
        // Must be atomic, flushed, exclusive and compare the preceding revision.
        void Write(long expectedRevision, GatewayRecord next);
        void ArchiveRemoved(GatewayRecord record);
    }

    internal interface IGatewayEffects
    {
        void VerifyPackageAndBundle(GatewayRecord record);
        // All methods use derived names and independently measured ownership.
        // They return measured facts only, never caller-supplied claims.
        void CreateOwner(GatewayRecord result);
        void EnableOwner(GatewayRecord record);
        void PrepareProfile(GatewayRecord result);
        void Import(GatewayRecord result);
        void AssertOwnership(GatewayRecord record);
        void Start(GatewayRecord record);
        void StopAndConfirm(GatewayRecord record);
        void UnregisterAndConfirm(GatewayRecord record);
        void RemoveOwnerAndConfirm(GatewayRecord record);
    }

    internal sealed class GatewayLifecycle
    {
        private readonly IGatewayStore store;
        private readonly IGatewayEffects effects;
        private readonly object sync = new object();
        private bool poisoned;
        internal GatewayLifecycle(IGatewayStore state, IGatewayEffects platform)
        { if (state == null || platform == null) throw new OwnerFailure("GW_STATE_INPUT"); store = state; effects = platform; }
        private GatewayRecord Read()
        {
            if (poisoned) throw new OwnerFailure("GW_STATE_REOPEN_REQUIRED");
            GatewayRecord state = store.Read(); state.Validate(); return state;
        }
        private void Write(GatewayRecord previous, GatewayRecord next)
        {
            next.Revision = checked(previous.Revision + 1); next.Validate();
            try { store.Write(previous.Revision, next); }
            catch { poisoned = true; throw new OwnerFailure("GW_STATE_WRITE_UNCONFIRMED"); }
        }
        private GatewayRecord Begin(GatewayRecord record, string operation)
        {
            if (record.Pending != "") throw new OwnerFailure("GW_STATE_RECONCILE_REQUIRED");
            GatewayRecord next = record.Copy(); next.Pending = operation; next.OperationId = Guid.NewGuid().ToString("D");
            if (operation == "start") next.PossiblyRunning = true;
            Write(record, next); return next;
        }
        private void Complete(GatewayRecord intent, GatewayRecord outcome, string phase)
        {
            // Effects may fill measured owner/profile/registration facts; they
            // cannot change the transaction, package or previous source identity.
            if (intent.InstallationId != outcome.InstallationId || intent.MachineSid != outcome.MachineSid || intent.SourceCommit != outcome.SourceCommit ||
                intent.SourceTree != outcome.SourceTree || intent.BundleSha256 != outcome.BundleSha256 || intent.OperationId != outcome.OperationId || intent.Pending != outcome.Pending)
                throw new OwnerFailure("GW_STATE_EFFECT_DRIFT");
            GatewayRecord permitted = intent.Copy();
            if (intent.Pending == "create-owner") { permitted.OwnerSid = outcome.OwnerSid; permitted.Credential = outcome.Credential; }
            else if (intent.Pending == "prepare-profile") permitted.Profile = outcome.Profile;
            else if (intent.Pending == "import") { permitted.Registration = outcome.Registration; permitted.Storage = outcome.Storage; permitted.StorageIdentity = outcome.StorageIdentity; permitted.DiskIdentity = outcome.DiskIdentity; }
            else if (intent.Pending == "stop") permitted.PossiblyRunning = false;
            else if (intent.Pending == "unregister") { permitted.Registration = ""; permitted.Storage = ""; permitted.StorageIdentity = ""; permitted.DiskIdentity = ""; }
            else if (intent.Pending == "remove-owner") permitted.Credential = new byte[0];
            // Compare after applying the terminal phase, since an unregister
            // outcome deliberately lacks the preceding installed registration.
            permitted.Phase = phase; outcome.Phase = phase;
            permitted.Pending = ""; permitted.OperationId = ""; outcome.Pending = ""; outcome.OperationId = "";
            byte[] expected, actual;
            try { expected = GatewayRecordCodec.Encode(permitted); actual = GatewayRecordCodec.Encode(outcome); }
            catch (OwnerFailure) { throw new OwnerFailure("GW_STATE_EFFECT_DRIFT"); }
            if (expected.Length != actual.Length) throw new OwnerFailure("GW_STATE_EFFECT_DRIFT");
            for (int i = 0; i < expected.Length; i++) if (expected[i] != actual[i]) throw new OwnerFailure("GW_STATE_EFFECT_DRIFT");
            outcome.Pending = ""; outcome.OperationId = ""; outcome.Phase = phase;
            Write(intent, outcome);
        }
        private GatewayRecord PrepareInstallCore()
        {
            GatewayRecord record = Read();
            if (record.Pending != "" || record.PossiblyRunning) throw new OwnerFailure("GW_STATE_RECONCILE_REQUIRED");
            effects.VerifyPackageAndBundle(record.Copy());
            if (record.Phase == "reserved")
            {
                GatewayRecord intent = Begin(record, "create-owner"), result = intent.Copy();
                effects.CreateOwner(result); Complete(intent, result, "owner-disabled"); record = Read();
            }
            if (record.Phase == "owner-disabled")
            {
                effects.AssertOwnership(record.Copy());
                GatewayRecord intent = Begin(record, "enable-owner");
                effects.EnableOwner(intent.Copy()); Complete(intent, intent.Copy(), "owner"); record = Read();
            }
            if (record.Phase == "owner")
            {
                effects.AssertOwnership(record.Copy());
                GatewayRecord intent = Begin(record, "prepare-profile"), result = intent.Copy();
                effects.PrepareProfile(result); Complete(intent, result, "profile"); record = Read();
            }
            return record;
        }
        // Explicit terminal boundary for the contained import composition.
        // No pending record is replayed; the native caller must own a fresh
        // installation store. This phase algorithm grants no cold authority.
        internal GatewayRecord PrepareImport()
        {
            lock(sync)
            {
                GatewayRecord before=Read();
                if(before.Pending!="" || before.PossiblyRunning || (before.Phase!="reserved" && before.Phase!="owner-disabled" && before.Phase!="owner" && before.Phase!="profile"))throw new OwnerFailure("GW_PREPARATION_PHASE");
                GatewayRecord record=PrepareInstallCore();
                if(record.Phase!="profile")throw new OwnerFailure("GW_PREPARATION_PHASE");
                effects.AssertOwnership(record.Copy());return Begin(record,"import").Copy();
            }
        }
        internal void Install()
        {
            lock (sync)
            {
                GatewayRecord record=PrepareInstallCore();
                if (record.Phase == "profile")
                {
                    effects.AssertOwnership(record.Copy());
                    GatewayRecord intent = Begin(record, "import"), result = intent.Copy();
                    effects.Import(result); Complete(intent, result, "stopped"); record = Read();
                }
                if (record.Phase != "stopped") throw new OwnerFailure("GW_STATE_INSTALL_PHASE");
                effects.AssertOwnership(record.Copy());
            }
        }
        internal void ReserveReplacement(GatewayRecord replacement)
        {
            lock (sync)
            {
                GatewayRecord previous = Read(); replacement.Validate();
                if (previous.Phase != "removed" || previous.Pending != "" || previous.PossiblyRunning || previous.Credential.Length != 0 ||
                    replacement.Phase != "reserved" || replacement.Pending != "" || replacement.PossiblyRunning || replacement.OwnerSid != "" ||
                    previous.InstallationId == replacement.InstallationId || previous.MachineSid != replacement.MachineSid)
                    throw new OwnerFailure("GW_STATE_REPLACEMENT");
                effects.VerifyPackageAndBundle(replacement.Copy());
                // Tombstone must be flushed and verified before retiring the
                // current installation. Never overwrite prior owner history.
                try { store.ArchiveRemoved(previous.Copy()); }
                catch { poisoned = true; throw new OwnerFailure("GW_STATE_ARCHIVE_UNCONFIRMED"); }
                Write(previous, replacement.Copy());
            }
        }
        internal void Start()
        {
            lock (sync)
            {
                GatewayRecord record = Read();
                if (record.Pending != "" || record.PossiblyRunning || record.Phase != "stopped") throw new OwnerFailure("GW_STATE_START_PHASE");
                effects.VerifyPackageAndBundle(record.Copy()); effects.AssertOwnership(record.Copy());
                GatewayRecord intent = Begin(record, "start");
                // PossiblyRunning is durable BEFORE any resume/WSL effect.
                effects.Start(intent.Copy()); Complete(intent, intent.Copy(), "imported");
            }
        }
        internal void Stop()
        {
            lock (sync)
            {
                GatewayRecord record = Read();
                // Recovery is allowed after an expired/failed launch and after
                // a crash between start intent and completion. Other uncertain
                // mutations are never automatically replayed or adopted.
                if ((record.Pending != "" && record.Pending != "start" && record.Pending != "stop") ||
                    (record.Phase != "imported" && record.Phase != "stopped")) throw new OwnerFailure("GW_STATE_RECONCILE_REQUIRED");
                effects.AssertOwnership(record.Copy());
                GatewayRecord intent;
                if (record.Pending != "")
                {
                    intent = record.Copy(); intent.Pending = "stop"; intent.OperationId = Guid.NewGuid().ToString("D"); Write(record, intent);
                }
                else intent = Begin(record, "stop");
                // Stop authority does not depend on the ordinary launch lease.
                effects.StopAndConfirm(intent.Copy());
                GatewayRecord result = intent.Copy(); result.PossiblyRunning = false; Complete(intent, result, "stopped");
            }
        }
        internal void Remove()
        {
            lock (sync)
            {
                GatewayRecord record = Read();
                if (record.Pending != "") throw new OwnerFailure("GW_STATE_RECONCILE_REQUIRED");
                if (record.Phase == "removed") return;
                if (record.Phase == "imported" || record.Phase == "stopped")
                {
                    Stop(); record = Read(); effects.AssertOwnership(record.Copy());
                    GatewayRecord intent = Begin(record, "unregister");
                    effects.UnregisterAndConfirm(intent.Copy());
                    GatewayRecord result = intent.Copy(); result.Registration = ""; result.Storage = ""; result.StorageIdentity = ""; result.DiskIdentity = ""; Complete(intent, result, "profile"); record = Read();
                }
                if (record.Phase != "owner-disabled" && record.Phase != "owner" && record.Phase != "profile") throw new OwnerFailure("GW_STATE_REMOVE_PHASE");
                effects.AssertOwnership(record.Copy());
                GatewayRecord removeIntent = Begin(record, "remove-owner");
                effects.RemoveOwnerAndConfirm(removeIntent.Copy());
                GatewayRecord removed = removeIntent.Copy(); removed.Credential = new byte[0]; Complete(removeIntent, removed, "removed");
            }
        }
    }
}
